//! Service side of the auxiliary filesystem storage protocol.
//!
//! [`StorageService`] owns a [`StorageBackend`] and turns one checksummed request frame from
//! [`crate::vm_fs_proto`] into one checksummed response frame. It never panics on untrusted
//! bytes: undecodable frames produce an error response with request id `0`.
//!
//! [`MemoryBackend`] is a deterministic, bounded in-memory backend with AuxFS-like limits
//! (64 files, 31-byte printable ASCII names, 8 MiB per file, 32 MiB per volume). It is used
//! for host tests and as an optional fallback when no block device is available.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::vm_fs_proto::{
    bounded_slice, decode_request, encode_response, validate_name, FileEntry, ListPayload,
    ProtocolError, ReadPayload, Request, Response, ResponsePayload, StatPayload,
    StorageErrorCode, MAX_LIST_ENTRIES, MAX_READ_LEN, MAX_WRITE_CHUNK,
};

/// Maximum number of committed files in [`MemoryBackend`].
pub(crate) const MAX_FILES: usize = 64;
/// Maximum size of one file in [`MemoryBackend`].
pub(crate) const MAX_FILE_SIZE: usize = 8 * 1024 * 1024;
/// Maximum total committed bytes in [`MemoryBackend`].
pub(crate) const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;

/// Storage operations backing [`StorageService`].
///
/// Names passed to backend methods have already passed [`validate_name`] when they arrive
/// through [`StorageService::handle_frame`], but backends must validate names again when used
/// directly. Chunked writes are framed by byte `offset`: offset `0` starts (and replaces) a
/// fresh staged transfer for the name, while a nonzero offset must equal the current staged
/// length or [`StorageErrorCode::Invalid`] is returned without changing staging. With
/// `commit = false`, `data` is appended to staged bytes; with `commit = true`, staged data
/// plus `data` atomically replaces the committed file. Size/space failures and failed commits
/// discard staged bytes for the name; `flush` also discards all staged bytes.
pub(crate) trait StorageBackend {
    /// List committed files as `(name, size)` pairs. Order is not significant.
    fn list(&mut self) -> Result<Vec<(String, u32)>, StorageErrorCode>;
    /// Return `Some((name, size))` for a committed file, or `None` when absent.
    fn stat(&mut self, name: &str) -> Result<Option<(String, u32)>, StorageErrorCode>;
    /// Read up to `max_len` bytes (at most [`MAX_READ_LEN`]) starting at `offset`.
    ///
    /// Returns `(data, total_len)` where `total_len` is the committed file size. An offset at
    /// or past the end yields empty data and the unchanged total length.
    fn read(
        &mut self,
        name: &str,
        offset: u32,
        max_len: u32,
    ) -> Result<(Vec<u8>, u32), StorageErrorCode>;
    /// Write `data` at transfer `offset` for `name`, staging when `commit` is `false` and
    /// atomically committing the staged data plus `data` when `true`.
    fn write(
        &mut self,
        name: &str,
        offset: u32,
        data: &[u8],
        commit: bool,
    ) -> Result<(), StorageErrorCode>;
    /// Delete a committed file and discard any staged data for it.
    fn delete(&mut self, name: &str) -> Result<(), StorageErrorCode>;
    /// Discard staged uncommitted data. Committed writes are already durable.
    fn flush(&mut self) -> Result<(), StorageErrorCode>;
}

/// Counters describing frames handled by [`StorageService`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ServiceStats {
    /// Number of requests answered with a successful response.
    pub requests_ok: u64,
    /// Number of requests answered with an error response, including undecodable frames.
    pub errors: u64,
}

/// Frame-level storage service over a [`StorageBackend`].
#[derive(Debug)]
pub(crate) struct StorageService<B: StorageBackend> {
    backend: B,
    stats: ServiceStats,
}

impl<B: StorageBackend> StorageService<B> {
    /// Create a service backed by `backend`.
    pub(crate) fn new(backend: B) -> Self {
        Self {
            backend,
            stats: ServiceStats::default(),
        }
    }

    /// Return the running frame counters.
    pub(crate) fn stats(&self) -> ServiceStats {
        self.stats
    }

    /// Handle one complete request frame and always return a well-formed response frame.
    ///
    /// Undecodable frames (bad magic, checksum, bounds, name, or trailing bytes) return an
    /// error response with request id `0`. Snapshot requests are currently rejected with
    /// [`StorageErrorCode::Denied`] because workspace snapshots are not delegated to this
    /// service yet.
    pub(crate) fn handle_frame(&mut self, frame: &[u8]) -> Vec<u8> {
        let (request_id, request) = match decode_request(frame) {
            Ok(parsed) => parsed,
            Err(error) => {
                self.stats.errors = self.stats.errors.saturating_add(1);
                return error_frame(0, protocol_error_code(error));
            }
        };

        let response = self.dispatch(&request);
        match encode_response(request_id, &response) {
            Ok(encoded) => {
                match &response {
                    Response::Ok { .. } => {
                        self.stats.requests_ok = self.stats.requests_ok.saturating_add(1);
                    }
                    Response::Err(_) => {
                        self.stats.errors = self.stats.errors.saturating_add(1);
                    }
                }
                encoded
            }
            Err(_) => {
                self.stats.errors = self.stats.errors.saturating_add(1);
                error_frame(request_id, StorageErrorCode::Invalid)
            }
        }
    }

    fn dispatch(&mut self, request: &Request) -> Response {
        match request {
            Request::List => self.handle_list(),
            Request::Stat { name } => self.handle_stat(name),
            Request::Read {
                name,
                offset,
                max_len,
            } => self.handle_read(name, *offset, *max_len),
            Request::Write {
                name,
                offset,
                data,
                commit,
            } => self.handle_write(name, *offset, data, *commit),
            Request::Delete { name } => self.handle_delete(name),
            Request::Flush => match self.backend.flush() {
                Ok(()) => ok_empty(),
                Err(code) => Response::Err(code),
            },
            Request::SnapshotSave | Request::SnapshotRestore => {
                Response::Err(StorageErrorCode::Denied)
            }
        }
    }

    fn handle_list(&mut self) -> Response {
        let mut entries = match self.backend.list() {
            Ok(entries) => entries,
            Err(code) => return Response::Err(code),
        };
        if entries.iter().any(|(name, _)| !validate_name(name)) {
            return Response::Err(StorageErrorCode::Corrupt);
        }
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        let truncated = entries.len() > MAX_LIST_ENTRIES;
        entries.truncate(MAX_LIST_ENTRIES);
        let entries = entries
            .into_iter()
            .map(|(name, size)| FileEntry { name, size })
            .collect();
        Response::Ok {
            payload: ResponsePayload::List(ListPayload {
                used_sectors: None,
                version: None,
                truncated,
                entries,
            }),
        }
    }

    fn handle_stat(&mut self, name: &str) -> Response {
        if !validate_name(name) {
            return Response::Err(StorageErrorCode::BadName);
        }
        match self.backend.stat(name) {
            Ok(Some((_canonical, size))) => Response::Ok {
                payload: ResponsePayload::Stat(StatPayload {
                    size,
                    used_sectors: None,
                    version: None,
                }),
            },
            Ok(None) => Response::Err(StorageErrorCode::NotFound),
            Err(code) => Response::Err(code),
        }
    }

    fn handle_read(&mut self, name: &str, offset: u32, max_len: u32) -> Response {
        if !validate_name(name) {
            return Response::Err(StorageErrorCode::BadName);
        }
        if max_len > MAX_READ_LEN as u32 {
            return Response::Err(StorageErrorCode::TooLarge);
        }
        match self.backend.read(name, offset, max_len) {
            Ok((data, total_len)) => {
                if data.len() > MAX_READ_LEN {
                    return Response::Err(StorageErrorCode::Corrupt);
                }
                let data_len = match u32::try_from(data.len()) {
                    Ok(value) => value,
                    Err(_) => return Response::Err(StorageErrorCode::Corrupt),
                };
                if data_len > max_len {
                    return Response::Err(StorageErrorCode::Corrupt);
                }
                if data_len > 0 {
                    let end = match offset.checked_add(data_len) {
                        Some(value) => value,
                        None => return Response::Err(StorageErrorCode::Corrupt),
                    };
                    if end > total_len {
                        return Response::Err(StorageErrorCode::Corrupt);
                    }
                }
                Response::Ok {
                    payload: ResponsePayload::Read(ReadPayload {
                        offset,
                        total_len,
                        data,
                    }),
                }
            }
            Err(code) => Response::Err(code),
        }
    }

    fn handle_write(&mut self, name: &str, offset: u32, data: &[u8], commit: bool) -> Response {
        if !validate_name(name) {
            return Response::Err(StorageErrorCode::BadName);
        }
        if data.len() > MAX_WRITE_CHUNK {
            return Response::Err(StorageErrorCode::TooLarge);
        }
        match self.backend.write(name, offset, data, commit) {
            Ok(()) => ok_empty(),
            Err(code) => Response::Err(code),
        }
    }

    fn handle_delete(&mut self, name: &str) -> Response {
        if !validate_name(name) {
            return Response::Err(StorageErrorCode::BadName);
        }
        match self.backend.delete(name) {
            Ok(()) => ok_empty(),
            Err(code) => Response::Err(code),
        }
    }
}

fn ok_empty() -> Response {
    Response::Ok {
        payload: ResponsePayload::Empty,
    }
}

fn error_frame(request_id: u16, code: StorageErrorCode) -> Vec<u8> {
    match encode_response(request_id, &Response::Err(code)) {
        Ok(frame) => frame,
        Err(_) => Vec::new(),
    }
}

fn protocol_error_code(error: ProtocolError) -> StorageErrorCode {
    match error {
        ProtocolError::TooLarge => StorageErrorCode::TooLarge,
        ProtocolError::BadName => StorageErrorCode::BadName,
        _ => StorageErrorCode::Invalid,
    }
}

/// Bounded deterministic in-memory [`StorageBackend`].
///
/// Files and staged transfers live in `BTreeMap`s so listing is deterministic. The union of
/// committed and staged names is capped at [`MAX_FILES`], and committed plus staged bytes are
/// capped together at [`MAX_TOTAL_BYTES`], so abandoned transfers cannot grow memory without
/// bound. An offset-0 write discards stale staged bytes for that name and starts a fresh
/// transfer; nonzero offsets must match the staged length exactly. Staged data is discarded by
/// [`StorageBackend::flush`], by failed commits or staging bound failures, and by deleting the
/// name.
#[derive(Debug, Default)]
pub(crate) struct MemoryBackend {
    files: BTreeMap<String, Vec<u8>>,
    staged: BTreeMap<String, Vec<u8>>,
}

impl MemoryBackend {
    /// Create an empty volume.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn committed_bytes(&self) -> usize {
        self.files
            .values()
            .fold(0usize, |total, data| total.saturating_add(data.len()))
    }

    fn staged_bytes(&self) -> usize {
        self.staged
            .values()
            .fold(0usize, |total, data| total.saturating_add(data.len()))
    }

    fn distinct_name_count(&self) -> usize {
        let mut count = self.files.len();
        for name in self.staged.keys() {
            if !self.files.contains_key(name) {
                count = count.saturating_add(1);
            }
        }
        count
    }
}

impl StorageBackend for MemoryBackend {
    fn list(&mut self) -> Result<Vec<(String, u32)>, StorageErrorCode> {
        let mut out = Vec::with_capacity(self.files.len());
        for (name, data) in &self.files {
            let size = u32::try_from(data.len()).map_err(|_| StorageErrorCode::Corrupt)?;
            out.push((name.clone(), size));
        }
        Ok(out)
    }

    fn stat(&mut self, name: &str) -> Result<Option<(String, u32)>, StorageErrorCode> {
        if !validate_name(name) {
            return Err(StorageErrorCode::BadName);
        }
        match self.files.get(name) {
            Some(data) => {
                let size = u32::try_from(data.len()).map_err(|_| StorageErrorCode::Corrupt)?;
                Ok(Some((String::from(name), size)))
            }
            None => Ok(None),
        }
    }

    fn read(
        &mut self,
        name: &str,
        offset: u32,
        max_len: u32,
    ) -> Result<(Vec<u8>, u32), StorageErrorCode> {
        if !validate_name(name) {
            return Err(StorageErrorCode::BadName);
        }
        if max_len > MAX_READ_LEN as u32 {
            return Err(StorageErrorCode::TooLarge);
        }
        let data = self.files.get(name).ok_or(StorageErrorCode::NotFound)?;
        let total_len = u32::try_from(data.len()).map_err(|_| StorageErrorCode::Corrupt)?;
        let slice = bounded_slice(data, offset, max_len);
        Ok((slice.to_vec(), total_len))
    }

    fn write(
        &mut self,
        name: &str,
        offset: u32,
        data: &[u8],
        commit: bool,
    ) -> Result<(), StorageErrorCode> {
        if !validate_name(name) {
            return Err(StorageErrorCode::BadName);
        }
        if data.len() > MAX_FILE_SIZE {
            self.staged.remove(name);
            return Err(StorageErrorCode::TooLarge);
        }

        // Offset 0 starts a fresh transfer and discards any abandoned staged bytes.
        if offset == 0 {
            self.staged.remove(name);
        }
        let staged_len = self.staged.get(name).map_or(0, Vec::len);
        let staged_len_u32 = match u32::try_from(staged_len) {
            Ok(value) => value,
            Err(_) => {
                self.staged.remove(name);
                return Err(StorageErrorCode::Corrupt);
            }
        };
        if offset != staged_len_u32 {
            return Err(StorageErrorCode::Invalid);
        }
        let new_staged_len = match staged_len.checked_add(data.len()) {
            Some(len) if len <= MAX_FILE_SIZE => len,
            _ => {
                self.staged.remove(name);
                return Err(StorageErrorCode::TooLarge);
            }
        };

        if !commit {
            if data.is_empty() {
                return Ok(());
            }
            let staged_present = self.staged.contains_key(name);
            if !staged_present
                && !self.files.contains_key(name)
                && self.distinct_name_count() >= MAX_FILES
            {
                return Err(StorageErrorCode::NoSpace);
            }
            let total = self
                .committed_bytes()
                .saturating_add(self.staged_bytes().saturating_sub(staged_len))
                .saturating_add(new_staged_len);
            if total > MAX_TOTAL_BYTES {
                self.staged.remove(name);
                return Err(StorageErrorCode::NoSpace);
            }
            self.staged
                .entry(String::from(name))
                .or_default()
                .extend_from_slice(data);
            return Ok(());
        }

        let staged = self.staged.remove(name);
        let had_staged = staged.is_some();
        let mut combined = match staged {
            Some(bytes) => bytes,
            None => Vec::new(),
        };
        combined.extend_from_slice(data);
        let new_len = combined.len();
        if !self.files.contains_key(name)
            && !had_staged
            && self.distinct_name_count() >= MAX_FILES
        {
            return Err(StorageErrorCode::NoSpace);
        }
        let mut total = new_len;
        for (existing_name, existing_data) in &self.files {
            if existing_name != name {
                total = total.saturating_add(existing_data.len());
            }
        }
        total = total.saturating_add(self.staged_bytes());
        if total > MAX_TOTAL_BYTES {
            return Err(StorageErrorCode::NoSpace);
        }

        self.files.insert(String::from(name), combined);
        Ok(())
    }

    fn delete(&mut self, name: &str) -> Result<(), StorageErrorCode> {
        if !validate_name(name) {
            return Err(StorageErrorCode::BadName);
        }
        self.staged.remove(name);
        match self.files.remove(name) {
            Some(_) => Ok(()),
            None => Err(StorageErrorCode::NotFound),
        }
    }

    fn flush(&mut self) -> Result<(), StorageErrorCode> {
        self.staged.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_fs_proto::{
        crc32, decode_response, encode_request, HEADER_LEN, MAX_FRAME_SIZE, OP_STAT, OP_WRITE,
        PROTOCOL_MAGIC, PROTOCOL_VERSION,
    };
    use alloc::format;
    use alloc::vec;

    fn send<B: StorageBackend>(
        service: &mut StorageService<B>,
        id: u16,
        request: &Request,
    ) -> Response {
        let frame = match encode_request(id, request) {
            Ok(frame) => frame,
            Err(_) => {
                assert!(false, "request encoding failed");
                return Response::Err(StorageErrorCode::Invalid);
            }
        };
        let reply = service.handle_frame(&frame);
        match decode_response(&reply) {
            Ok((reply_id, response)) => {
                assert_eq!(reply_id, id);
                response
            }
            Err(_) => {
                assert!(false, "response decoding failed");
                Response::Err(StorageErrorCode::Invalid)
            }
        }
    }

    fn raw_request_frame(op: u8, request_id: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&PROTOCOL_MAGIC);
        frame.push(PROTOCOL_VERSION);
        frame.push(op);
        frame.extend_from_slice(&request_id.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        let mut crc_input = Vec::new();
        crc_input.extend_from_slice(&frame);
        crc_input.extend_from_slice(payload);
        frame.extend_from_slice(&crc32(&crc_input).to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn error_from_raw<B: StorageBackend>(
        service: &mut StorageService<B>,
        frame: &[u8],
    ) -> (u16, StorageErrorCode) {
        let reply = service.handle_frame(frame);
        match decode_response(&reply) {
            Ok((id, Response::Err(code))) => (id, code),
            _ => {
                assert!(false, "expected error response");
                (0, StorageErrorCode::Invalid)
            }
        }
    }

    #[test]
    fn roundtrip_list_stat_read_write_delete_flush() {
        let mut service = StorageService::new(MemoryBackend::new());
        assert_eq!(send(&mut service, 1, &Request::List), ok_empty_or_list_empty());
        assert_eq!(send(&mut service, 2, &Request::Flush), ok_empty());

        let write = Request::Write {
            name: String::from("notes.txt"),
            offset: 0,
            data: b"hello".to_vec(),
            commit: true,
        };
        assert_eq!(send(&mut service, 3, &write), ok_empty());

        let stat = send(
            &mut service,
            4,
            &Request::Stat {
                name: String::from("notes.txt"),
            },
        );
        assert_eq!(
            stat,
            Response::Ok {
                payload: ResponsePayload::Stat(StatPayload {
                    size: 5,
                    used_sectors: None,
                    version: None,
                }),
            }
        );

        let read = send(
            &mut service,
            5,
            &Request::Read {
                name: String::from("notes.txt"),
                offset: 1,
                max_len: 3,
            },
        );
        assert_eq!(
            read,
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 1,
                    total_len: 5,
                    data: b"ell".to_vec(),
                }),
            }
        );

        let past_end = send(
            &mut service,
            6,
            &Request::Read {
                name: String::from("notes.txt"),
                offset: 99,
                max_len: 4,
            },
        );
        assert_eq!(
            past_end,
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 99,
                    total_len: 5,
                    data: Vec::new(),
                }),
            }
        );

        let list = send(&mut service, 7, &Request::List);
        match list {
            Response::Ok {
                payload: ResponsePayload::List(payload),
            } => {
                assert!(!payload.truncated);
                assert_eq!(payload.used_sectors, None);
                assert_eq!(payload.version, None);
                assert_eq!(
                    payload.entries,
                    vec![FileEntry {
                        name: String::from("notes.txt"),
                        size: 5,
                    }]
                );
            }
            _ => assert!(false, "expected list payload"),
        }

        let delete = send(
            &mut service,
            8,
            &Request::Delete {
                name: String::from("notes.txt"),
            },
        );
        assert_eq!(delete, ok_empty());
        assert_eq!(
            send(
                &mut service,
                9,
                &Request::Stat {
                    name: String::from("notes.txt"),
                }
            ),
            Response::Err(StorageErrorCode::NotFound)
        );
    }

    fn ok_empty() -> Response {
        Response::Ok {
            payload: ResponsePayload::Empty,
        }
    }

    fn ok_empty_or_list_empty() -> Response {
        Response::Ok {
            payload: ResponsePayload::List(ListPayload {
                used_sectors: None,
                version: None,
                truncated: false,
                entries: Vec::new(),
            }),
        }
    }

    #[test]
    fn chunked_write_is_staged_until_commit_and_commit_replaces() {
        let mut service = StorageService::new(MemoryBackend::new());
        let name = String::from("chunked.bin");
        assert_eq!(
            send(
                &mut service,
                1,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"abc".to_vec(),
                    commit: false,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                2,
                &Request::Stat { name: name.clone() }
            ),
            Response::Err(StorageErrorCode::NotFound)
        );
        assert_eq!(
            send(
                &mut service,
                3,
                &Request::Read {
                    name: name.clone(),
                    offset: 0,
                    max_len: 16,
                }
            ),
            Response::Err(StorageErrorCode::NotFound)
        );
        assert_eq!(
            send(
                &mut service,
                4,
                &Request::Write {
                    name: name.clone(),
                    offset: 3,
                    data: b"def".to_vec(),
                    commit: true,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                5,
                &Request::Read {
                    name: name.clone(),
                    offset: 0,
                    max_len: 16,
                }
            ),
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 6,
                    data: b"abcdef".to_vec(),
                }),
            }
        );

        // Starting a new staged write replaces any staged data and the commit replaces the
        // committed file with staged bytes plus the final chunk.
        assert_eq!(
            send(
                &mut service,
                6,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"XXXX".to_vec(),
                    commit: false,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                7,
                &Request::Write {
                    name: name.clone(),
                    offset: 4,
                    data: b"YY".to_vec(),
                    commit: false,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                8,
                &Request::Flush
            ),
            ok_empty()
        );
        // Flush discards staged bytes without touching the committed file.
        assert_eq!(
            send(
                &mut service,
                9,
                &Request::Read {
                    name: name.clone(),
                    offset: 0,
                    max_len: 16,
                }
            ),
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 6,
                    data: b"abcdef".to_vec(),
                }),
            }
        );
        assert_eq!(
            send(
                &mut service,
                10,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"ZZ".to_vec(),
                    commit: true,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                11,
                &Request::Read {
                    name: name.clone(),
                    offset: 0,
                    max_len: 16,
                }
            ),
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 2,
                    data: b"ZZ".to_vec(),
                }),
            }
        );
    }

    #[test]
    fn list_is_sorted_bounded_and_marks_truncation() {
        let mut service = StorageService::new(MemoryBackend::new());
        for index in 0..(MAX_LIST_ENTRIES + 4) {
            let name = format!("file{index:02}");
            assert_eq!(
                send(
                    &mut service,
                    index as u16 + 1,
                    &Request::Write {
                        name,
                        offset: 0,
                        data: vec![index as u8],
                        commit: true,
                    }
                ),
                ok_empty()
            );
        }
        match send(&mut service, 999, &Request::List) {
            Response::Ok {
                payload: ResponsePayload::List(payload),
            } => {
                assert!(payload.truncated);
                assert_eq!(payload.entries.len(), MAX_LIST_ENTRIES);
                assert_eq!(payload.entries[0].name, "file00");
                assert_eq!(
                    payload.entries[MAX_LIST_ENTRIES - 1].name,
                    format!("file{:02}", MAX_LIST_ENTRIES - 1)
                );
            }
            _ => assert!(false, "expected truncated list"),
        }
    }

    #[test]
    fn rejects_oversized_chunks_and_bad_requests() {
        let mut service = StorageService::new(MemoryBackend::new());

        // Protocol encoding rejects >512 byte write chunks and >512 byte read requests.
        assert_eq!(
            encode_request(
                1,
                &Request::Write {
                    name: String::from("x"),
                    offset: 0,
                    data: vec![0u8; MAX_WRITE_CHUNK + 1],
                    commit: true,
                }
            )
            .err(),
            Some(ProtocolError::TooLarge)
        );
        assert_eq!(
            encode_request(
                1,
                &Request::Read {
                    name: String::from("x"),
                    offset: 0,
                    max_len: MAX_READ_LEN as u32 + 1,
                }
            )
            .err(),
            Some(ProtocolError::TooLarge)
        );

        // A hand-built Write frame claiming a 513-byte chunk is rejected by the codec.
        let oversized_write = raw_request_frame(
            OP_WRITE,
            7,
            &[1, b'x', 0, 0, 0, 0, 1, 1, 2, 0, 0],
        );
        assert_eq!(
            error_from_raw(&mut service, &oversized_write),
            (0, StorageErrorCode::TooLarge)
        );

        // A hand-built Read frame with max_len 513.
        let mut oversized_read_payload = vec![1, b'x'];
        oversized_read_payload.extend_from_slice(&0u32.to_le_bytes());
        oversized_read_payload.extend_from_slice(&(MAX_READ_LEN as u32 + 1).to_le_bytes());
        let oversized_read = raw_request_frame(crate::vm_fs_proto::OP_READ, 8, &oversized_read_payload);
        assert_eq!(
            error_from_raw(&mut service, &oversized_read),
            (0, StorageErrorCode::TooLarge)
        );

        // Invalid and too-long names are rejected before dispatch.
        assert_eq!(
            error_from_raw(&mut service, &raw_request_frame(OP_STAT, 9, &[3, b'a', b'/', b'b'])),
            (0, StorageErrorCode::BadName)
        );
        let mut too_long_payload = vec![crate::vm_fs_proto::MAX_NAME_LEN as u8 + 1];
        too_long_payload.extend(core::iter::repeat(b'a').take(crate::vm_fs_proto::MAX_NAME_LEN + 1));
        assert_eq!(
            error_from_raw(&mut service, &raw_request_frame(OP_STAT, 10, &too_long_payload)),
            (0, StorageErrorCode::BadName)
        );

        // Direct dispatch also enforces name validation defensively.
        assert_eq!(
            service.dispatch(&Request::Stat {
                name: String::from("bad/name"),
            }),
            Response::Err(StorageErrorCode::BadName)
        );
        assert_eq!(
            service.dispatch(&Request::Write {
                name: String::from(""),
                offset: 0,
                data: Vec::new(),
                commit: true,
            }),
            Response::Err(StorageErrorCode::BadName)
        );
        assert_eq!(
            service.dispatch(&Request::Read {
                name: String::from("ok"),
                offset: 0,
                max_len: MAX_READ_LEN as u32 + 1,
            }),
            Response::Err(StorageErrorCode::TooLarge)
        );
        assert_eq!(
            service.dispatch(&Request::Write {
                name: String::from("ok"),
                offset: 0,
                data: vec![0u8; MAX_WRITE_CHUNK + 1],
                commit: true,
            }),
            Response::Err(StorageErrorCode::TooLarge)
        );

        // Oversized complete frames are rejected without allocation or panic.
        let oversized_frame = vec![0u8; MAX_FRAME_SIZE + 1];
        assert_eq!(
            error_from_raw(&mut service, &oversized_frame),
            (0, StorageErrorCode::TooLarge)
        );
    }

    #[test]
    fn rejects_corrupt_frames_missing_files_and_snapshots() {
        let mut service = StorageService::new(MemoryBackend::new());
        let missing_stat = Request::Stat {
            name: String::from("missing"),
        };
        assert_eq!(
            send(&mut service, 1, &missing_stat),
            Response::Err(StorageErrorCode::NotFound)
        );
        assert_eq!(
            send(
                &mut service,
                2,
                &Request::Read {
                    name: String::from("missing"),
                    offset: 0,
                    max_len: 8,
                }
            ),
            Response::Err(StorageErrorCode::NotFound)
        );
        assert_eq!(
            send(
                &mut service,
                3,
                &Request::Delete {
                    name: String::from("missing"),
                }
            ),
            Response::Err(StorageErrorCode::NotFound)
        );

        // Corrupt checksum, empty frame, truncated frame, and trailing garbage.
        let frame = match encode_request(4, &missing_stat) {
            Ok(frame) => frame,
            Err(_) => {
                assert!(false, "encode failed");
                return;
            }
        };
        let mut corrupt = frame.clone();
        if let Some(last) = corrupt.last_mut() {
            *last ^= 0xFF;
        }
        assert_eq!(
            error_from_raw(&mut service, &corrupt),
            (0, StorageErrorCode::Invalid)
        );
        assert_eq!(
            error_from_raw(&mut service, &[]),
            (0, StorageErrorCode::Invalid)
        );
        assert_eq!(
            error_from_raw(&mut service, &frame[..HEADER_LEN - 1]),
            (0, StorageErrorCode::Invalid)
        );
        let mut trailing = frame;
        trailing.push(0);
        assert_eq!(
            error_from_raw(&mut service, &trailing),
            (0, StorageErrorCode::Invalid)
        );

        // Snapshot requests are explicitly rejected while not delegated.
        assert_eq!(
            send(&mut service, 5, &Request::SnapshotSave),
            Response::Err(StorageErrorCode::Denied)
        );
        assert_eq!(
            send(&mut service, 6, &Request::SnapshotRestore),
            Response::Err(StorageErrorCode::Denied)
        );
    }

    #[test]
    fn stats_count_successes_and_errors() {
        let mut service = StorageService::new(MemoryBackend::new());
        assert_eq!(
            service.stats(),
            ServiceStats {
                requests_ok: 0,
                errors: 0
            }
        );
        assert_eq!(send(&mut service, 1, &Request::Flush), ok_empty());
        assert_eq!(
            send(&mut service, 2, &Request::SnapshotSave),
            Response::Err(StorageErrorCode::Denied)
        );
        let _ = error_from_raw(&mut service, &[]);
        assert_eq!(
            service.stats(),
            ServiceStats {
                requests_ok: 1,
                errors: 2
            }
        );
    }

    #[test]
    fn backend_errors_and_bad_backend_output_are_mapped() {
        struct FixedBackend;
        impl StorageBackend for FixedBackend {
            fn list(&mut self) -> Result<Vec<(String, u32)>, StorageErrorCode> {
                Ok(vec![(String::from("bad/name"), 1)])
            }
            fn stat(&mut self, _name: &str) -> Result<Option<(String, u32)>, StorageErrorCode> {
                Err(StorageErrorCode::Corrupt)
            }
            fn read(
                &mut self,
                _name: &str,
                _offset: u32,
                _max_len: u32,
            ) -> Result<(Vec<u8>, u32), StorageErrorCode> {
                Ok((vec![0u8; MAX_READ_LEN + 1], 0))
            }
            fn write(
                &mut self,
                _name: &str,
                _offset: u32,
                _data: &[u8],
                _commit: bool,
            ) -> Result<(), StorageErrorCode> {
                Err(StorageErrorCode::NoSpace)
            }
            fn delete(&mut self, _name: &str) -> Result<(), StorageErrorCode> {
                Err(StorageErrorCode::Busy)
            }
            fn flush(&mut self) -> Result<(), StorageErrorCode> {
                Err(StorageErrorCode::Io)
            }
        }

        let mut service = StorageService::new(FixedBackend);
        assert_eq!(
            send(&mut service, 1, &Request::List),
            Response::Err(StorageErrorCode::Corrupt)
        );
        assert_eq!(
            send(
                &mut service,
                2,
                &Request::Stat {
                    name: String::from("a"),
                }
            ),
            Response::Err(StorageErrorCode::Corrupt)
        );
        assert_eq!(
            send(
                &mut service,
                3,
                &Request::Read {
                    name: String::from("a"),
                    offset: 0,
                    max_len: 10,
                }
            ),
            Response::Err(StorageErrorCode::Corrupt)
        );
        assert_eq!(
            send(
                &mut service,
                4,
                &Request::Write {
                    name: String::from("a"),
                    offset: 0,
                    data: b"x".to_vec(),
                    commit: true,
                }
            ),
            Response::Err(StorageErrorCode::NoSpace)
        );
        assert_eq!(
            send(
                &mut service,
                5,
                &Request::Delete {
                    name: String::from("a"),
                }
            ),
            Response::Err(StorageErrorCode::Busy)
        );
        assert_eq!(
            send(&mut service, 6, &Request::Flush),
            Response::Err(StorageErrorCode::Io)
        );
    }

    #[test]
    fn memory_backend_enforces_bounds() {
        let mut backend = MemoryBackend::new();

        // Invalid names are rejected by the backend itself.
        assert_eq!(
            backend.stat("bad/name"),
            Err(StorageErrorCode::BadName)
        );
        assert_eq!(
            backend.write("bad/name", 0, b"x", true),
            Err(StorageErrorCode::BadName)
        );
        assert_eq!(backend.delete(""), Err(StorageErrorCode::BadName));
        assert_eq!(
            backend.read(&"a".repeat(crate::vm_fs_proto::MAX_NAME_LEN + 1), 0, 1),
            Err(StorageErrorCode::BadName)
        );
        assert_eq!(backend.list(), Ok(Vec::new()));

        // File size limit: 8 MiB per file.
        let too_big = vec![1u8; MAX_FILE_SIZE + 1];
        assert_eq!(
            backend.write("big.bin", 0, &too_big, true),
            Err(StorageErrorCode::TooLarge)
        );
        assert_eq!(backend.stat("big.bin"), Ok(None));
        assert_eq!(
            backend.read("big.bin", 0, MAX_READ_LEN as u32 + 1),
            Err(StorageErrorCode::TooLarge)
        );

        // Staged chunks accumulate up to the per-file limit and are dropped on overflow.
        assert_eq!(
            backend.write("staged.bin", 0, &vec![7u8; MAX_FILE_SIZE], false),
            Ok(())
        );
        assert_eq!(
            backend.write("staged.bin", MAX_FILE_SIZE as u32, &[8u8], true),
            Err(StorageErrorCode::TooLarge)
        );
        // The failed commit discarded staging, so a nonzero offset no longer matches.
        assert_eq!(
            backend.write("staged.bin", MAX_FILE_SIZE as u32, &[9u8], false),
            Err(StorageErrorCode::Invalid)
        );
        assert_eq!(backend.stat("staged.bin"), Ok(None));
        assert_eq!(backend.flush(), Ok(()));

        // Empty files are valid.
        assert_eq!(backend.write("empty.txt", 0, &[], true), Ok(()));
        assert_eq!(
            backend.stat("empty.txt"),
            Ok(Some((String::from("empty.txt"), 0)))
        );
        assert_eq!(
            backend.read("empty.txt", 0, MAX_READ_LEN as u32),
            Ok((Vec::new(), 0))
        );

        // 64-file limit.
        assert_eq!(backend.delete("empty.txt"), Ok(()));
        for index in 0..MAX_FILES {
            let name = format!("f{index:02}");
            assert_eq!(backend.write(&name, 0, b"x", true), Ok(()));
        }
        assert_eq!(
            backend.write("overflow.txt", 0, b"x", true),
            Err(StorageErrorCode::NoSpace)
        );
        assert_eq!(
            backend.write("staged-overflow", 0, b"x", false),
            Err(StorageErrorCode::NoSpace)
        );
        // Staging a replacement for an existing committed name does not need a new slot.
        assert_eq!(backend.write("f01", 0, b"replacement", false), Ok(()));
        assert_eq!(backend.write("f01", 11, b"!", true), Ok(()));
        assert_eq!(
            backend.read("f01", 0, MAX_READ_LEN as u32),
            Ok((b"replacement!".to_vec(), 12))
        );
        assert_eq!(backend.delete("f00"), Ok(()));
        assert_eq!(backend.write("overflow.txt", 0, b"x", true), Ok(()));
        assert_eq!(backend.stat("f00"), Ok(None));
        assert_eq!(
            backend.stat("overflow.txt"),
            Ok(Some((String::from("overflow.txt"), 1)))
        );
    }

    #[test]
    fn memory_backend_enforces_volume_limit() {
        let mut backend = MemoryBackend::new();
        for index in 0..(MAX_TOTAL_BYTES / MAX_FILE_SIZE) {
            let name = format!("big{index}");
            assert_eq!(
                backend.write(&name, 0, &vec![3u8; MAX_FILE_SIZE], true),
                Ok(())
            );
        }
        assert_eq!(
            backend.write("one-more", 0, b"x", true),
            Err(StorageErrorCode::NoSpace)
        );
        // Staged bytes share the same total limit as committed bytes.
        assert_eq!(
            backend.write("staged-on-full", 0, b"x", false),
            Err(StorageErrorCode::NoSpace)
        );
        assert_eq!(
            backend.write("big0", 0, b"x", false),
            Err(StorageErrorCode::NoSpace)
        );
        // Overwriting an existing full file with the same size still fits.
        assert_eq!(
            backend.write("big0", 0, &vec![4u8; MAX_FILE_SIZE], true),
            Ok(())
        );
    }

    #[test]
    fn fresh_offset_zero_write_replaces_stale_staged_bytes() {
        let mut service = StorageService::new(MemoryBackend::new());
        let name = String::from("transfer.bin");
        assert_eq!(
            send(
                &mut service,
                1,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"AAA".to_vec(),
                    commit: false,
                }
            ),
            ok_empty()
        );
        // A new transfer starts at offset 0 and discards the abandoned bytes.
        assert_eq!(
            send(
                &mut service,
                2,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"BBB".to_vec(),
                    commit: false,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                3,
                &Request::Write {
                    name: name.clone(),
                    offset: 3,
                    data: b"CCC".to_vec(),
                    commit: true,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                4,
                &Request::Read {
                    name: name.clone(),
                    offset: 0,
                    max_len: 16,
                }
            ),
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 6,
                    data: b"BBBCCC".to_vec(),
                }),
            }
        );

        // A fresh offset-0 commit also discards stale staged bytes.
        assert_eq!(
            send(
                &mut service,
                5,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"stale".to_vec(),
                    commit: false,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                6,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"new".to_vec(),
                    commit: true,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                7,
                &Request::Read {
                    name: name.clone(),
                    offset: 0,
                    max_len: 16,
                }
            ),
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 3,
                    data: b"new".to_vec(),
                }),
            }
        );
    }

    #[test]
    fn nonzero_offset_mismatch_is_rejected_without_changing_staging() {
        let mut service = StorageService::new(MemoryBackend::new());
        let name = String::from("staged.bin");
        assert_eq!(
            send(
                &mut service,
                1,
                &Request::Write {
                    name: name.clone(),
                    offset: 0,
                    data: b"abc".to_vec(),
                    commit: false,
                }
            ),
            ok_empty()
        );
        // Gap, overlap, and committing at a mismatched offset are all Invalid.
        for (id, offset, commit) in [(2u16, 4u32, false), (3, 2, false), (4, 5, true)] {
            assert_eq!(
                send(
                    &mut service,
                    id,
                    &Request::Write {
                        name: name.clone(),
                        offset,
                        data: b"X".to_vec(),
                        commit,
                    }
                ),
                Response::Err(StorageErrorCode::Invalid)
            );
        }
        assert_eq!(
            send(
                &mut service,
                5,
                &Request::Stat { name: name.clone() }
            ),
            Response::Err(StorageErrorCode::NotFound)
        );
        // The staged bytes were untouched, so the exact next offset commits them.
        assert_eq!(
            send(
                &mut service,
                6,
                &Request::Write {
                    name: name.clone(),
                    offset: 3,
                    data: b"def".to_vec(),
                    commit: true,
                }
            ),
            ok_empty()
        );
        assert_eq!(
            send(
                &mut service,
                7,
                &Request::Read {
                    name: name.clone(),
                    offset: 0,
                    max_len: 16,
                }
            ),
            Response::Ok {
                payload: ResponsePayload::Read(ReadPayload {
                    offset: 0,
                    total_len: 6,
                    data: b"abcdef".to_vec(),
                }),
            }
        );

        // A nonzero offset with no staged transfer is rejected.
        assert_eq!(
            send(
                &mut service,
                8,
                &Request::Write {
                    name: String::from("fresh.bin"),
                    offset: 1,
                    data: b"x".to_vec(),
                    commit: true,
                }
            ),
            Response::Err(StorageErrorCode::Invalid)
        );
        assert_eq!(
            send(
                &mut service,
                9,
                &Request::Stat {
                    name: String::from("fresh.bin"),
                }
            ),
            Response::Err(StorageErrorCode::NotFound)
        );
    }

    #[test]
    fn staged_limits_apply_across_names() {
        let mut backend = MemoryBackend::new();

        // Staged bytes from multiple names share the total volume limit.
        for index in 0..(MAX_TOTAL_BYTES / MAX_FILE_SIZE) {
            let name = format!("staged{index}");
            assert_eq!(
                backend.write(&name, 0, &vec![5u8; MAX_FILE_SIZE], false),
                Ok(())
            );
        }
        assert_eq!(
            backend.write("staged-extra", 0, b"x", false),
            Err(StorageErrorCode::NoSpace)
        );
        assert_eq!(
            backend.write("staged-extra", 1, b"x", false),
            Err(StorageErrorCode::Invalid)
        );
        assert_eq!(backend.flush(), Ok(()));
        assert_eq!(backend.list(), Ok(Vec::new()));

        // Staged and committed names share the 64-name limit.
        for index in 0..MAX_FILES {
            let name = format!("s{index:02}");
            assert_eq!(backend.write(&name, 0, b"x", false), Ok(()));
        }
        assert_eq!(
            backend.write("s-overflow", 0, b"x", false),
            Err(StorageErrorCode::NoSpace)
        );
        // Extending an already staged name does not consume another name slot.
        assert_eq!(backend.write("s00", 1, b"y", false), Ok(()));
        assert_eq!(backend.write("s00", 2, b"z", true), Ok(()));
        assert_eq!(
            backend.read("s00", 0, MAX_READ_LEN as u32),
            Ok((b"xyz".to_vec(), 3))
        );
        assert_eq!(
            backend.write("s-overflow", 0, b"x", false),
            Err(StorageErrorCode::NoSpace)
        );
        // Flush clears all staging but keeps committed files.
        assert_eq!(backend.flush(), Ok(()));
        assert_eq!(
            backend.stat("s00"),
            Ok(Some((String::from("s00"), 3)))
        );
        assert_eq!(backend.stat("s01"), Ok(None));
        assert_eq!(backend.write("s-overflow", 0, b"x", false), Ok(()));
    }
}
