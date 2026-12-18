//! Client side of the auxiliary filesystem storage protocol.
//!
//! [`StorageClient`] encodes requests from [`crate::vm_fs_proto`] with a rolling request id,
//! exchanges frames through a [`FrameTransport`], and decodes checksummed responses. The
//! transport is the only hardware-specific piece: tests and in-process hosts use
//! [`InProcessTransport`], while a future kernel mailbox can implement [`FrameTransport`]
//! over a blocking IPC call.
//!
//! Large files are moved in protocol-bounded chunks: [`StorageClient::write_all`] splits data
//! into [`MAX_WRITE_CHUNK`] (512-byte) writes whose transfer offsets start at `0` and advance
//! by chunk length, setting `commit` only on the final chunk when committing. Starting at
//! offset `0` replaces any abandoned staged bytes, so retries start clean.
//! [`StorageClient::read_all`] loops [`MAX_READ_LEN`] (512-byte) reads up to
//! [`MAX_CLIENT_READ`] bytes while verifying offset and total length consistency.

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::vm_fs_proto::{
    decode_response, encode_request, ListPayload, ProtocolError, Request, Response,
    ResponsePayload, StatPayload, StorageErrorCode, MAX_READ_LEN, MAX_WRITE_CHUNK,
};
use crate::vm_storage_service::{StorageBackend, StorageService};

/// Size of the stack reply buffer passed to the transport for one response frame.
pub(crate) const REPLY_BUFFER_LEN: usize = 1024;
/// Maximum total bytes one [`StorageClient::read_all`] call may assemble.
pub(crate) const MAX_CLIENT_READ: usize = 1024 * 1024;

/// Failure from a storage client operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientError {
    /// The request could not be encoded (for example an invalid name or oversized chunk).
    Encode(ProtocolError),
    /// The transport itself failed with a transport-specific error code.
    Transport(i64),
    /// The transport reply was not a valid response frame.
    Decode(ProtocolError),
    /// The transport claimed more reply bytes than the reply buffer can hold.
    InvalidReplyLength(usize),
    /// The response frame carried a different request id than the request.
    RequestIdMismatch {
        /// Request id sent with the request.
        expected: u16,
        /// Request id found in the response frame.
        actual: u16,
    },
    /// The service rejected the operation with a storage error code.
    Storage(StorageErrorCode),
    /// The service returned a successful response with an unexpected payload shape or fields.
    UnexpectedResponse,
    /// The requested bound exceeds a protocol or client limit.
    TooLarge,
}

/// Synchronous request/reply frame transport (kernel IPC call or in-process harness).
pub(crate) trait FrameTransport {
    /// Deliver one request frame and write the reply frame into `reply`.
    ///
    /// Returns the number of reply bytes written, or a transport-specific error code.
    fn call(&mut self, request: &[u8], reply: &mut [u8]) -> Result<usize, i64>;
}

/// Client over a [`FrameTransport`] using the bounded storage RPC protocol.
pub(crate) struct StorageClient<T: FrameTransport> {
    transport: T,
    next_request_id: u16,
}

impl<T: FrameTransport> StorageClient<T> {
    /// Create a client whose first request uses request id `1`.
    pub(crate) fn new(transport: T) -> Self {
        Self {
            transport,
            next_request_id: 1,
        }
    }

    fn allocate_request_id(&mut self) -> u16 {
        let id = if self.next_request_id == 0 {
            1
        } else {
            self.next_request_id
        };
        self.next_request_id = id.wrapping_add(1);
        id
    }

    /// Send one request and return the decoded response whose request id matches.
    pub(crate) fn call(&mut self, request: &Request) -> Result<Response, ClientError> {
        let request_id = self.allocate_request_id();
        let frame = encode_request(request_id, request).map_err(ClientError::Encode)?;
        let mut reply = [0u8; REPLY_BUFFER_LEN];
        let len = self
            .transport
            .call(&frame, &mut reply)
            .map_err(ClientError::Transport)?;
        if len > reply.len() {
            return Err(ClientError::InvalidReplyLength(len));
        }
        let reply_slice = reply
            .get(..len)
            .ok_or(ClientError::InvalidReplyLength(len))?;
        let (reply_id, response) = decode_response(reply_slice).map_err(ClientError::Decode)?;
        if reply_id != request_id {
            return Err(ClientError::RequestIdMismatch {
                expected: request_id,
                actual: reply_id,
            });
        }
        Ok(response)
    }

    fn expect_empty(&mut self, request: Request) -> Result<(), ClientError> {
        match self.call(&request)? {
            Response::Ok {
                payload: ResponsePayload::Empty,
            } => Ok(()),
            Response::Err(code) => Err(ClientError::Storage(code)),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// List committed files. The service returns at most one bounded page and sets
    /// `truncated` when more entries exist.
    pub(crate) fn list(&mut self) -> Result<ListPayload, ClientError> {
        match self.call(&Request::List)? {
            Response::Ok {
                payload: ResponsePayload::List(payload),
            } => Ok(payload),
            Response::Err(code) => Err(ClientError::Storage(code)),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Stat one file, returning `Ok(None)` when the service reports `NotFound`.
    pub(crate) fn stat(&mut self, name: &str) -> Result<Option<StatPayload>, ClientError> {
        match self.call(&Request::Stat {
            name: String::from(name),
        })? {
            Response::Ok {
                payload: ResponsePayload::Stat(payload),
            } => Ok(Some(payload)),
            Response::Err(StorageErrorCode::NotFound) => Ok(None),
            Response::Err(code) => Err(ClientError::Storage(code)),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Read a complete file, bounded by `max_total` and [`MAX_CLIENT_READ`].
    ///
    /// Chunks are requested at contiguous offsets with at most [`MAX_READ_LEN`] bytes each.
    /// Every response must match the requested offset, keep the same `total_len`, fit within
    /// `max_total`, and advance the offset until the reported total length is reached.
    pub(crate) fn read_all(
        &mut self,
        name: &str,
        max_total: usize,
    ) -> Result<Vec<u8>, ClientError> {
        if max_total > MAX_CLIENT_READ {
            return Err(ClientError::TooLarge);
        }
        let mut out = Vec::new();
        let mut expected_total: Option<u32> = None;
        loop {
            let offset = u32::try_from(out.len()).map_err(|_| ClientError::TooLarge)?;
            let remaining = max_total.saturating_sub(out.len());
            let max_len = remaining.min(MAX_READ_LEN);
            let max_len_u32 = u32::try_from(max_len).map_err(|_| ClientError::TooLarge)?;

            let response = self.call(&Request::Read {
                name: String::from(name),
                offset,
                max_len: max_len_u32,
            })?;
            let payload = match response {
                Response::Ok {
                    payload: ResponsePayload::Read(payload),
                } => payload,
                Response::Err(code) => return Err(ClientError::Storage(code)),
                _ => return Err(ClientError::UnexpectedResponse),
            };

            if payload.offset != offset {
                return Err(ClientError::UnexpectedResponse);
            }
            match expected_total {
                Some(total) if payload.total_len != total => {
                    return Err(ClientError::UnexpectedResponse);
                }
                Some(_) => {}
                None => expected_total = Some(payload.total_len),
            }
            if payload.data.len() > max_len || payload.data.len() > MAX_READ_LEN {
                return Err(ClientError::UnexpectedResponse);
            }
            let data_len =
                u32::try_from(payload.data.len()).map_err(|_| ClientError::UnexpectedResponse)?;
            let end = payload
                .offset
                .checked_add(data_len)
                .ok_or(ClientError::UnexpectedResponse)?;
            if end > payload.total_len {
                return Err(ClientError::UnexpectedResponse);
            }
            let total = usize::try_from(payload.total_len).map_err(|_| ClientError::TooLarge)?;
            if total > max_total {
                return Err(ClientError::TooLarge);
            }
            out.extend_from_slice(&payload.data);
            if out.len() >= total {
                if out.len() != total {
                    return Err(ClientError::UnexpectedResponse);
                }
                return Ok(out);
            }
            if payload.data.is_empty() {
                return Err(ClientError::UnexpectedResponse);
            }
        }
    }

    /// Write a complete file as one or more bounded write chunks.
    ///
    /// Chunks are framed by transfer offset starting at `0` and advancing by each chunk's
    /// length, so a transfer that starts after a failure replaces any abandoned staged bytes.
    /// When `commit` is `true`, every chunk except the final one is sent with `commit = false`
    /// and the final chunk is sent with `commit = true`, so an interrupted transfer leaves no
    /// committed file. When `commit` is `false`, all chunks are staged without committing; the
    /// caller completes them with a later committing write or discards them with
    /// [`StorageClient::flush`]. Empty data sends one empty offset-0 write carrying `commit`.
    ///
    /// If a chunk fails, the error is returned immediately; already staged chunks remain
    /// uncommitted until the next write for the same name, which starts again at offset `0`,
    /// or a flush.
    pub(crate) fn write_all(
        &mut self,
        name: &str,
        data: &[u8],
        commit: bool,
    ) -> Result<(), ClientError> {
        if u32::try_from(data.len()).is_err() {
            return Err(ClientError::TooLarge);
        }
        if data.is_empty() {
            return self.expect_empty(Request::Write {
                name: String::from(name),
                offset: 0,
                data: Vec::new(),
                commit,
            });
        }
        let chunk_count = data.len().div_ceil(MAX_WRITE_CHUNK);
        let mut offset = 0u32;
        for (index, chunk) in data.chunks(MAX_WRITE_CHUNK).enumerate() {
            let is_last = index + 1 == chunk_count;
            let chunk_len = u32::try_from(chunk.len()).map_err(|_| ClientError::TooLarge)?;
            let request = Request::Write {
                name: String::from(name),
                offset,
                data: chunk.to_vec(),
                commit: commit && is_last,
            };
            self.expect_empty(request)?;
            offset = offset.checked_add(chunk_len).ok_or(ClientError::TooLarge)?;
        }
        Ok(())
    }

    /// Delete one committed file.
    pub(crate) fn delete(&mut self, name: &str) -> Result<(), ClientError> {
        self.expect_empty(Request::Delete {
            name: String::from(name),
        })
    }

    /// Discard staged uncommitted write chunks and confirm the service is reachable.
    pub(crate) fn flush(&mut self) -> Result<(), ClientError> {
        self.expect_empty(Request::Flush)
    }
}

/// In-process [`FrameTransport`] that calls a [`StorageService`] directly through a
/// `RefCell`. Intended for host tests and fallback operation without a kernel mailbox.
pub(crate) struct InProcessTransport<'a, B: StorageBackend> {
    service: &'a RefCell<StorageService<B>>,
}

impl<'a, B: StorageBackend> InProcessTransport<'a, B> {
    /// Connect to `service`.
    pub(crate) fn new(service: &'a RefCell<StorageService<B>>) -> Self {
        Self { service }
    }
}

impl<'a, B: StorageBackend> FrameTransport for InProcessTransport<'a, B> {
    fn call(&mut self, request: &[u8], reply: &mut [u8]) -> Result<usize, i64> {
        let mut service = self.service.try_borrow_mut().map_err(|_| -1i64)?;
        let response = service.handle_frame(request);
        if response.len() > reply.len() {
            return Err(-1i64);
        }
        let len = response.len();
        let slot = reply.get_mut(..len).ok_or(-1i64)?;
        slot.copy_from_slice(&response);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_fs_proto::{
        decode_request, encode_response, FileEntry, ListPayload, ProtocolError, ReadPayload,
        Request, Response, ResponsePayload, StatPayload, StorageErrorCode,
    };
    use crate::vm_storage_service::{MemoryBackend, StorageService};
    use alloc::rc::Rc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    struct SpyTransport<T: FrameTransport> {
        inner: T,
        request_ids: Vec<u16>,
        offsets: Vec<u32>,
        commits: Vec<bool>,
    }

    impl<T: FrameTransport> FrameTransport for SpyTransport<T> {
        fn call(&mut self, request: &[u8], reply: &mut [u8]) -> Result<usize, i64> {
            if let Ok((id, decoded)) = decode_request(request) {
                self.request_ids.push(id);
                if let Request::Write { offset, commit, .. } = decoded {
                    self.offsets.push(offset);
                    self.commits.push(commit);
                }
            }
            self.inner.call(request, reply)
        }
    }

    struct FailingWriteTransport<T: FrameTransport> {
        inner: T,
        fail_on_write: usize,
        write_count: usize,
        code: i64,
        offsets: Vec<u32>,
        commits: Vec<bool>,
    }

    impl<T: FrameTransport> FrameTransport for FailingWriteTransport<T> {
        fn call(&mut self, request: &[u8], reply: &mut [u8]) -> Result<usize, i64> {
            if let Ok((_, decoded)) = decode_request(request) {
                if let Request::Write { offset, commit, .. } = decoded {
                    self.write_count += 1;
                    self.offsets.push(offset);
                    self.commits.push(commit);
                    if self.write_count == self.fail_on_write {
                        return Err(self.code);
                    }
                }
            }
            self.inner.call(request, reply)
        }
    }

    struct FailingTransport {
        code: i64,
    }

    impl FrameTransport for FailingTransport {
        fn call(&mut self, _request: &[u8], _reply: &mut [u8]) -> Result<usize, i64> {
            Err(self.code)
        }
    }

    struct WrongIdTransport;

    impl FrameTransport for WrongIdTransport {
        fn call(&mut self, request: &[u8], reply: &mut [u8]) -> Result<usize, i64> {
            let (id, _) = decode_request(request).map_err(|_| -1i64)?;
            let frame = encode_response(id.wrapping_add(1), &Response::Err(StorageErrorCode::Invalid))
                .map_err(|_| -2i64)?;
            let len = frame.len();
            let slot = reply.get_mut(..len).ok_or(-3i64)?;
            slot.copy_from_slice(&frame);
            Ok(len)
        }
    }

    struct LongReplyTransport;

    impl FrameTransport for LongReplyTransport {
        fn call(&mut self, _request: &[u8], _reply: &mut [u8]) -> Result<usize, i64> {
            Ok(REPLY_BUFFER_LEN + 1)
        }
    }

    struct CorruptReplyTransport;

    impl FrameTransport for CorruptReplyTransport {
        fn call(&mut self, _request: &[u8], reply: &mut [u8]) -> Result<usize, i64> {
            let len = 32;
            let slot = reply.get_mut(..len).ok_or(-1i64)?;
            slot.fill(0xAA);
            Ok(len)
        }
    }

    struct ScriptTransport {
        responses: Vec<Response>,
        next: usize,
    }

    impl FrameTransport for ScriptTransport {
        fn call(&mut self, request: &[u8], reply: &mut [u8]) -> Result<usize, i64> {
            let (id, _) = decode_request(request).map_err(|_| -1i64)?;
            let response = match self.responses.get(self.next) {
                Some(response) => response.clone(),
                None => Response::Err(StorageErrorCode::Invalid),
            };
            self.next += 1;
            let frame = encode_response(id, &response).map_err(|_| -2i64)?;
            let len = frame.len();
            let slot = reply.get_mut(..len).ok_or(-3i64)?;
            slot.copy_from_slice(&frame);
            Ok(len)
        }
    }

    #[test]
    fn helpers_roundtrip_through_in_process_transport() {
        let service = Rc::new(RefCell::new(StorageService::new(MemoryBackend::new())));
        let mut client = StorageClient::new(InProcessTransport::new(&service));

        let empty = client.list();
        assert_eq!(
            empty,
            Ok(ListPayload {
                used_sectors: None,
                version: None,
                truncated: false,
                entries: Vec::new(),
            })
        );
        assert_eq!(client.stat("notes.txt"), Ok(None));
        assert_eq!(client.flush(), Ok(()));
        assert_eq!(client.write_all("notes.txt", b"hello", true), Ok(()));
        assert_eq!(
            client.stat("notes.txt"),
            Ok(Some(StatPayload {
                size: 5,
                used_sectors: None,
                version: None,
            }))
        );
        assert_eq!(
            client.list(),
            Ok(ListPayload {
                used_sectors: None,
                version: None,
                truncated: false,
                entries: vec![FileEntry {
                    name: String::from("notes.txt"),
                    size: 5,
                }],
            })
        );
        assert_eq!(client.read_all("notes.txt", 16), Ok(b"hello".to_vec()));
        assert_eq!(client.read_all("notes.txt", 0), Err(ClientError::TooLarge));
        assert_eq!(client.delete("notes.txt"), Ok(()));
        assert_eq!(client.stat("notes.txt"), Ok(None));
        assert_eq!(
            client.read_all("notes.txt", 16),
            Err(ClientError::Storage(StorageErrorCode::NotFound))
        );
        assert_eq!(
            client.delete("notes.txt"),
            Err(ClientError::Storage(StorageErrorCode::NotFound))
        );
        let stats = service.borrow().stats();
        assert_eq!(stats.requests_ok, 8);
        assert_eq!(stats.errors, 4);
    }

    #[test]
    fn chunked_write_and_read_with_commit_semantics() {
        let service = RefCell::new(StorageService::new(MemoryBackend::new()));
        let mut client = StorageClient::new(SpyTransport {
            inner: InProcessTransport::new(&service),
            request_ids: Vec::new(),
            offsets: Vec::new(),
            commits: Vec::new(),
        });

        let data: Vec<u8> = (0..1500).map(|index| (index % 251) as u8).collect();
        assert_eq!(client.write_all("large.bin", &data, true), Ok(()));
        assert_eq!(client.transport.offsets, vec![0, 512, 1024]);
        assert_eq!(client.transport.commits, vec![false, false, true]);
        assert_eq!(client.transport.request_ids, vec![1, 2, 3]);

        client.transport.commits.clear();
        client.transport.offsets.clear();
        client.transport.request_ids.clear();
        assert_eq!(client.read_all("large.bin", 1500), Ok(data));
        assert_eq!(client.transport.request_ids, vec![4, 5, 6]);
        assert!(client.transport.commits.is_empty());
        assert!(client.transport.offsets.is_empty());

        // A non-committing write_all stages all chunks and leaves the committed file intact.
        client.transport.commits.clear();
        client.transport.offsets.clear();
        assert_eq!(client.write_all("staged.bin", &vec![9u8; 1024], false), Ok(()));
        assert_eq!(client.transport.offsets, vec![0, 512]);
        assert_eq!(client.transport.commits, vec![false, false]);
        assert_eq!(client.stat("staged.bin"), Ok(None));
        assert_eq!(client.flush(), Ok(()));
        assert_eq!(client.stat("staged.bin"), Ok(None));

        // Empty data still sends one write carrying the commit flag.
        client.transport.commits.clear();
        client.transport.offsets.clear();
        assert_eq!(client.write_all("empty.txt", &[], true), Ok(()));
        assert_eq!(client.transport.offsets, vec![0]);
        assert_eq!(client.transport.commits, vec![true]);
        assert_eq!(
            client.stat("empty.txt"),
            Ok(Some(StatPayload {
                size: 0,
                used_sectors: None,
                version: None,
            }))
        );
        assert_eq!(client.read_all("empty.txt", 1), Ok(Vec::new()));
    }

    #[test]
    fn request_ids_wrap_and_skip_zero() {
        let service = RefCell::new(StorageService::new(MemoryBackend::new()));
        let mut client = StorageClient::new(SpyTransport {
            inner: InProcessTransport::new(&service),
            request_ids: Vec::new(),
            offsets: Vec::new(),
            commits: Vec::new(),
        });
        client.next_request_id = u16::MAX - 1;
        for _ in 0..4 {
            assert_eq!(client.flush(), Ok(()));
        }
        assert_eq!(
            client.transport.request_ids,
            vec![u16::MAX - 1, u16::MAX, 1, 2]
        );
    }

    #[test]
    fn rejects_oversized_chunks_and_invalid_names() {
        let service = RefCell::new(StorageService::new(MemoryBackend::new()));
        let mut client = StorageClient::new(InProcessTransport::new(&service));

        assert_eq!(
            client.read_all("x", MAX_CLIENT_READ + 1),
            Err(ClientError::TooLarge)
        );
        assert_eq!(
            client.call(&Request::Write {
                name: String::from("x"),
                offset: 0,
                data: vec![0u8; MAX_WRITE_CHUNK + 1],
                commit: true,
            }),
            Err(ClientError::Encode(ProtocolError::TooLarge))
        );
        assert_eq!(
            client.call(&Request::Read {
                name: String::from("x"),
                offset: 0,
                max_len: MAX_READ_LEN as u32 + 1,
            }),
            Err(ClientError::Encode(ProtocolError::TooLarge))
        );
        assert_eq!(
            client.write_all("bad/name", b"x", true),
            Err(ClientError::Encode(ProtocolError::BadName))
        );
        assert_eq!(
            client.write_all("", b"x", true),
            Err(ClientError::Encode(ProtocolError::BadName))
        );
        let too_long = "a".repeat(crate::vm_fs_proto::MAX_NAME_LEN + 1);
        assert_eq!(
            client.read_all(&too_long, 10),
            Err(ClientError::Encode(ProtocolError::BadName))
        );

        assert_eq!(client.write_all("tiny", b"0123456789", true), Ok(()));
        assert_eq!(
            client.read_all("tiny", 4),
            Err(ClientError::TooLarge)
        );
        assert_eq!(client.read_all("tiny", 10), Ok(b"0123456789".to_vec()));
        assert_eq!(client.read_all("tiny", MAX_CLIENT_READ), Ok(b"0123456789".to_vec()));
    }

    #[test]
    fn maps_transport_decode_and_request_id_errors() {
        let mut failing = StorageClient::new(FailingTransport { code: -7 });
        assert_eq!(failing.flush(), Err(ClientError::Transport(-7)));

        let mut wrong_id = StorageClient::new(WrongIdTransport);
        assert_eq!(
            wrong_id.flush(),
            Err(ClientError::RequestIdMismatch {
                expected: 1,
                actual: 2,
            })
        );

        let mut long_reply = StorageClient::new(LongReplyTransport);
        assert_eq!(
            long_reply.flush(),
            Err(ClientError::InvalidReplyLength(REPLY_BUFFER_LEN + 1))
        );

        let mut corrupt = StorageClient::new(CorruptReplyTransport);
        assert!(matches!(
            corrupt.flush(),
            Err(ClientError::Decode(_))
        ));
    }

    #[test]
    fn rejects_unexpected_payload_shapes() {
        let mut list_client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::Empty,
            }],
            next: 0,
        });
        assert_eq!(list_client.list(), Err(ClientError::UnexpectedResponse));

        let mut stat_client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::List(ListPayload {
                    used_sectors: None,
                    version: None,
                    truncated: false,
                    entries: Vec::new(),
                }),
            }],
            next: 0,
        });
        assert_eq!(
            stat_client.stat("a"),
            Err(ClientError::UnexpectedResponse)
        );

        let mut write_client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::Stat(StatPayload {
                    size: 1,
                    used_sectors: None,
                    version: None,
                }),
            }],
            next: 0,
        });
        assert_eq!(
            write_client.write_all("a", b"x", true),
            Err(ClientError::UnexpectedResponse)
        );
    }

    #[test]
    fn rejects_inconsistent_read_responses() {
        // Offset mismatch.
        let mut client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 1,
                    total_len: 4,
                    data: vec![1, 2, 3, 4],
                }),
            }],
            next: 0,
        });
        assert_eq!(
            client.read_all("a", 4),
            Err(ClientError::UnexpectedResponse)
        );

        // Data extends past the declared total length.
        let mut client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 2,
                    data: vec![1, 2, 3],
                }),
            }],
            next: 0,
        });
        assert_eq!(
            client.read_all("a", 10),
            Err(ClientError::UnexpectedResponse)
        );

        // Data exceeds the requested chunk max_len.
        let mut client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 4,
                    data: vec![1, 2, 3, 4],
                }),
            }],
            next: 0,
        });
        assert_eq!(
            client.read_all("a", 2),
            Err(ClientError::UnexpectedResponse)
        );

        // Empty data while more bytes remain.
        let mut client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 5,
                    data: Vec::new(),
                }),
            }],
            next: 0,
        });
        assert_eq!(
            client.read_all("a", 16),
            Err(ClientError::UnexpectedResponse)
        );

        // Reported total length exceeds max_total.
        let mut client = StorageClient::new(ScriptTransport {
            responses: vec![Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 10,
                    data: vec![1, 2, 3, 4],
                }),
            }],
            next: 0,
        });
        assert_eq!(client.read_all("a", 4), Err(ClientError::TooLarge));

        // Total length changes between chunks.
        let mut client = StorageClient::new(ScriptTransport {
            responses: vec![
                Response::Ok {
                    payload: ResponsePayload::Read(ReadPayload {
                        offset: 0,
                        total_len: 600,
                        data: vec![7u8; MAX_READ_LEN],
                    }),
                },
                Response::Ok {
                    payload: ResponsePayload::Read(ReadPayload {
                        offset: MAX_READ_LEN as u32,
                        total_len: 601,
                        data: vec![8u8; 89],
                    }),
                },
            ],
            next: 0,
        });
        assert_eq!(
            client.read_all("a", 700),
            Err(ClientError::UnexpectedResponse)
        );
    }

    #[test]
    fn read_all_handles_exact_chunk_boundaries() {
        let service = RefCell::new(StorageService::new(MemoryBackend::new()));
        let mut client = StorageClient::new(InProcessTransport::new(&service));
        for len in [1usize, MAX_READ_LEN - 1, MAX_READ_LEN, MAX_READ_LEN + 1, 1024] {
            let data: Vec<u8> = (0..len).map(|index| (index % 239) as u8).collect();
            assert_eq!(client.write_all("boundary.bin", &data, true), Ok(()));
            assert_eq!(client.read_all("boundary.bin", len), Ok(data));
        }
    }

    #[test]
    fn chunked_write_retries_cleanly_after_failure() {
        // Failure on the second chunk leaves the first chunk staged at offset 0.
        let service = RefCell::new(StorageService::new(MemoryBackend::new()));
        let mut client = StorageClient::new(FailingWriteTransport {
            inner: InProcessTransport::new(&service),
            fail_on_write: 2,
            write_count: 0,
            code: -9,
            offsets: Vec::new(),
            commits: Vec::new(),
        });
        let first = vec![0xAAu8; 1300];
        assert_eq!(
            client.write_all("retry.bin", &first, true),
            Err(ClientError::Transport(-9))
        );
        assert_eq!(client.transport.offsets, vec![0, 512]);
        assert_eq!(client.transport.commits, vec![false, false]);

        let second: Vec<u8> = (0..1300).map(|index| (index % 251) as u8).collect();
        assert_eq!(client.write_all("retry.bin", &second, true), Ok(()));
        assert_eq!(
            client.transport.offsets,
            vec![0, 512, 0, 512, 1024]
        );
        assert_eq!(
            client.transport.commits,
            vec![false, false, false, false, true]
        );
        assert_eq!(client.read_all("retry.bin", 1300), Ok(second));

        // Failure on the committing chunk leaves two chunks staged; the retry starts at 0.
        let service = RefCell::new(StorageService::new(MemoryBackend::new()));
        let mut client = StorageClient::new(FailingWriteTransport {
            inner: InProcessTransport::new(&service),
            fail_on_write: 3,
            write_count: 0,
            code: -9,
            offsets: Vec::new(),
            commits: Vec::new(),
        });
        let attempt = vec![0xBBu8; 1300];
        assert_eq!(
            client.write_all("commit-retry.bin", &attempt, true),
            Err(ClientError::Transport(-9))
        );
        assert_eq!(client.transport.offsets, vec![0, 512, 1024]);
        assert_eq!(client.transport.commits, vec![false, false, true]);
        let retry: Vec<u8> = (0..700).map(|index| (index % 199) as u8).collect();
        assert_eq!(client.write_all("commit-retry.bin", &retry, true), Ok(()));
        assert_eq!(
            client.transport.offsets,
            vec![0, 512, 1024, 0, 512]
        );
        assert_eq!(
            client.transport.commits,
            vec![false, false, true, false, true]
        );
        assert_eq!(client.read_all("commit-retry.bin", 700), Ok(retry));
    }
}
