//! Deterministic offline peer used to exercise the network service without
//! physical network devices. Models an endpoint-bound server that presents a
//! certificate and speaks the authenticated, AEAD-protected fixture protocol.

use core::fmt;

use auxos_identity_service::crypto::{TAG_BYTES, aead_open, aead_seal, hmac_sha256};

use crate::transport::{self, Transcript};
use crate::{
    CLIENT_NONCE_BYTES, Certificate, Endpoint, MAX_MESSAGE_BYTES, NetworkError, SERVER_NONCE_BYTES,
};

/// Deterministic fixture server bound to one endpoint and certificate.
pub struct FixtureServer {
    endpoint: Endpoint,
    certificate: Certificate,
    transport_psk: [u8; 32],
    nonce_seed: [u8; 16],
    session_counter: u64,
    completed_exchanges: u32,
    rejected_handshakes: u32,
    pending: Option<PendingSession>,
}

impl fmt::Debug for FixtureServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixtureServer")
            .field("endpoint", &self.endpoint)
            .field("certificate", &self.certificate)
            .field("transport_psk", &"<redacted>")
            .field("nonce_seed", &"<redacted>")
            .field("completed_exchanges", &self.completed_exchanges)
            .field("rejected_handshakes", &self.rejected_handshakes)
            .finish()
    }
}

#[derive(Clone, Copy)]
struct PendingSession {
    endpoint: Endpoint,
    client_nonce: [u8; CLIENT_NONCE_BYTES],
    server_nonce: [u8; SERVER_NONCE_BYTES],
    server_hello_mac: [u8; 32],
}

pub(crate) struct ServerHello {
    pub(crate) certificate: Certificate,
    pub(crate) server_nonce: [u8; SERVER_NONCE_BYTES],
    pub(crate) server_hello_mac: [u8; 32],
}

pub(crate) struct ServerReply {
    pub(crate) ciphertext: [u8; MAX_MESSAGE_BYTES],
    pub(crate) len: usize,
    pub(crate) tag: [u8; TAG_BYTES],
}

impl FixtureServer {
    pub fn new(
        endpoint: Endpoint,
        certificate: Certificate,
        transport_psk: [u8; 32],
        nonce_seed: [u8; 16],
    ) -> Self {
        Self {
            endpoint,
            certificate,
            transport_psk,
            nonce_seed,
            session_counter: 0,
            completed_exchanges: 0,
            rejected_handshakes: 0,
            pending: None,
        }
    }

    pub fn endpoint(&self) -> Endpoint {
        self.endpoint
    }

    pub fn certificate(&self) -> Certificate {
        self.certificate
    }

    pub fn completed_exchanges(&self) -> u32 {
        self.completed_exchanges
    }

    pub fn rejected_handshakes(&self) -> u32 {
        self.rejected_handshakes
    }

    pub(crate) fn accept_hello(
        &mut self,
        endpoint: Endpoint,
        client_nonce: [u8; CLIENT_NONCE_BYTES],
        client_hello_mac: &[u8; 32],
    ) -> Result<ServerHello, NetworkError> {
        if endpoint != self.endpoint {
            self.rejected_handshakes = self.rejected_handshakes.saturating_add(1);
            return Err(NetworkError::UndeclaredDestination);
        }
        let expected = transport::client_hello_mac(&self.transport_psk, &endpoint, &client_nonce)?;
        if !transport::constant_time_eq(&expected, client_hello_mac) {
            self.rejected_handshakes = self.rejected_handshakes.saturating_add(1);
            return Err(NetworkError::TransportAuthentication);
        }
        let server_nonce = self.next_nonce()?;
        let server_hello_mac = transport::server_hello_mac(
            &self.transport_psk,
            &endpoint,
            &client_nonce,
            &server_nonce,
            self.certificate.signature(),
        )?;
        self.pending = Some(PendingSession {
            endpoint,
            client_nonce,
            server_nonce,
            server_hello_mac,
        });
        Ok(ServerHello {
            certificate: self.certificate,
            server_nonce,
            server_hello_mac,
        })
    }

    pub(crate) fn serve(
        &mut self,
        client_finish_mac: &[u8; 32],
        request_ciphertext: &[u8],
        request_tag: &[u8; TAG_BYTES],
    ) -> Result<ServerReply, NetworkError> {
        let pending = match self.pending.take() {
            Some(pending) => pending,
            None => {
                self.rejected_handshakes = self.rejected_handshakes.saturating_add(1);
                return Err(NetworkError::HandshakeRejected);
            }
        };
        if request_ciphertext.len() > MAX_MESSAGE_BYTES {
            self.rejected_handshakes = self.rejected_handshakes.saturating_add(1);
            return Err(NetworkError::PayloadTooLarge);
        }
        let expected_finish = transport::client_finish_mac(
            &self.transport_psk,
            &pending.endpoint,
            &pending.client_nonce,
            &pending.server_nonce,
            self.certificate.signature(),
            &pending.server_hello_mac,
        )?;
        if !transport::constant_time_eq(&expected_finish, client_finish_mac) {
            self.rejected_handshakes = self.rejected_handshakes.saturating_add(1);
            return Err(NetworkError::TransportAuthentication);
        }
        let keys = transport::derive_session_keys(
            &self.transport_psk,
            &pending.endpoint,
            &pending.client_nonce,
            &pending.server_nonce,
            self.certificate.signature(),
        )?;
        let request_aad = transport::request_aad(
            &pending.endpoint,
            &pending.client_nonce,
            &pending.server_nonce,
            self.certificate.signature(),
        )?;
        let request_len = request_ciphertext.len();
        let mut plaintext = [0u8; MAX_MESSAGE_BYTES];
        aead_open(
            &keys.request_key,
            &keys.request_nonce,
            request_aad.as_slice(),
            request_ciphertext,
            request_tag,
            &mut plaintext[..request_len],
        )
        .map_err(|_| {
            self.rejected_handshakes = self.rejected_handshakes.saturating_add(1);
            NetworkError::TransportAuthentication
        })?;
        let response_aad = transport::response_aad(
            &pending.endpoint,
            &pending.client_nonce,
            &pending.server_nonce,
            self.certificate.signature(),
        )?;
        let mut ciphertext = [0u8; MAX_MESSAGE_BYTES];
        let mut tag = [0u8; TAG_BYTES];
        aead_seal(
            &keys.response_key,
            &keys.response_nonce,
            response_aad.as_slice(),
            &plaintext[..request_len],
            &mut ciphertext[..request_len],
            &mut tag,
        )
        .map_err(|_| NetworkError::CryptoFailure)?;
        self.completed_exchanges = self.completed_exchanges.saturating_add(1);
        Ok(ServerReply {
            ciphertext,
            len: request_len,
            tag,
        })
    }

    fn next_nonce(&mut self) -> Result<[u8; SERVER_NONCE_BYTES], NetworkError> {
        let mut transcript = Transcript::new(b"AUXOS-NET-FIXTURE-NONCE-V1")?;
        transcript.push(&self.nonce_seed)?;
        transcript.push(&self.session_counter.to_be_bytes())?;
        let digest = hmac_sha256(&self.nonce_seed, transcript.as_slice());
        let next = self
            .session_counter
            .checked_add(1)
            .ok_or(NetworkError::SessionExhausted)?;
        self.session_counter = next;
        let mut nonce = [0u8; SERVER_NONCE_BYTES];
        nonce.copy_from_slice(&digest[..SERVER_NONCE_BYTES]);
        Ok(nonce)
    }
}
