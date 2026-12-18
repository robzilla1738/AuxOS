//! Deterministic transcript construction and session-key derivation for the
//! fixture authenticated transport. Uses the reviewed primitives exposed by the
//! identity service (`HMAC-SHA256`, `HKDF-SHA256`).

use auxos_identity_service::crypto::{
    AEAD_KEY_BYTES, NONCE_BYTES, hkdf_expand, hkdf_extract, hmac_sha256,
};

use crate::{
    CERTIFICATE_MAC_BYTES, CLIENT_NONCE_BYTES, Endpoint, HostName, NetworkError, SERVER_NONCE_BYTES,
};

const MAX_TRANSCRIPT_BYTES: usize = 256;

/// Fixed-capacity transcript builder. All fields are length-prefixed or fixed
/// width so two parties cannot disagree on encoding.
pub(crate) struct Transcript {
    buffer: [u8; MAX_TRANSCRIPT_BYTES],
    len: usize,
}

impl Transcript {
    pub(crate) fn new(label: &[u8]) -> Result<Self, NetworkError> {
        let mut transcript = Self {
            buffer: [0u8; MAX_TRANSCRIPT_BYTES],
            len: 0,
        };
        transcript.push(label)?;
        Ok(transcript)
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<(), NetworkError> {
        let end = self
            .len
            .checked_add(bytes.len())
            .ok_or(NetworkError::LengthLimit)?;
        if end > self.buffer.len() {
            return Err(NetworkError::LengthLimit);
        }
        self.buffer[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    pub(crate) fn push_endpoint(&mut self, endpoint: &Endpoint) -> Result<(), NetworkError> {
        let host = endpoint.host.as_bytes();
        let len = u8::try_from(host.len()).map_err(|_| NetworkError::LengthLimit)?;
        self.push(&[len])?;
        self.push(host)?;
        self.push(&endpoint.port.to_be_bytes())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buffer[..self.len]
    }
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut index = 0usize;
    while index < left.len() {
        diff |= left[index] ^ right[index];
        index += 1;
    }
    diff == 0
}

fn context(
    label: &[u8],
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
    certificate_mac: &[u8; CERTIFICATE_MAC_BYTES],
) -> Result<Transcript, NetworkError> {
    let mut transcript = Transcript::new(label)?;
    transcript.push_endpoint(endpoint)?;
    transcript.push(client_nonce)?;
    transcript.push(server_nonce)?;
    transcript.push(certificate_mac)?;
    Ok(transcript)
}

pub(crate) fn certificate_mac(
    issuer_key: &[u8; 32],
    server_name: &HostName,
    not_before: u64,
    not_after: u64,
) -> Result<[u8; CERTIFICATE_MAC_BYTES], NetworkError> {
    let mut transcript = Transcript::new(b"AUXOS-NET-CERT-V1")?;
    let host = server_name.as_bytes();
    let len = u8::try_from(host.len()).map_err(|_| NetworkError::LengthLimit)?;
    transcript.push(&[len])?;
    transcript.push(host)?;
    transcript.push(&not_before.to_be_bytes())?;
    transcript.push(&not_after.to_be_bytes())?;
    Ok(hmac_sha256(issuer_key, transcript.as_slice()))
}

pub(crate) fn client_hello_mac(
    transport_psk: &[u8; 32],
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
) -> Result<[u8; 32], NetworkError> {
    let mut transcript = Transcript::new(b"AUXOS-NET-CLIENT-HELLO-V1")?;
    transcript.push_endpoint(endpoint)?;
    transcript.push(client_nonce)?;
    Ok(hmac_sha256(transport_psk, transcript.as_slice()))
}

pub(crate) fn server_hello_mac(
    transport_psk: &[u8; 32],
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
    certificate_mac: &[u8; CERTIFICATE_MAC_BYTES],
) -> Result<[u8; 32], NetworkError> {
    let transcript = context(
        b"AUXOS-NET-SERVER-HELLO-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
    )?;
    Ok(hmac_sha256(transport_psk, transcript.as_slice()))
}

pub(crate) fn client_finish_mac(
    transport_psk: &[u8; 32],
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
    certificate_mac: &[u8; CERTIFICATE_MAC_BYTES],
    server_hello_mac: &[u8; 32],
) -> Result<[u8; 32], NetworkError> {
    let mut transcript = context(
        b"AUXOS-NET-CLIENT-FINISH-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
    )?;
    transcript.push(server_hello_mac)?;
    Ok(hmac_sha256(transport_psk, transcript.as_slice()))
}

pub(crate) struct SessionKeys {
    pub(crate) request_key: [u8; AEAD_KEY_BYTES],
    pub(crate) response_key: [u8; AEAD_KEY_BYTES],
    pub(crate) request_nonce: [u8; NONCE_BYTES],
    pub(crate) response_nonce: [u8; NONCE_BYTES],
}

fn expand(
    prk: &[u8; 32],
    label: &[u8],
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
    certificate_mac: &[u8; CERTIFICATE_MAC_BYTES],
    out: &mut [u8],
) -> Result<(), NetworkError> {
    let transcript = context(label, endpoint, client_nonce, server_nonce, certificate_mac)?;
    hkdf_expand(prk, transcript.as_slice(), out).map_err(|_| NetworkError::CryptoFailure)
}

pub(crate) fn derive_session_keys(
    transport_psk: &[u8; 32],
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
    certificate_mac: &[u8; CERTIFICATE_MAC_BYTES],
) -> Result<SessionKeys, NetworkError> {
    let mut salt = [0u8; CLIENT_NONCE_BYTES + SERVER_NONCE_BYTES];
    salt[..CLIENT_NONCE_BYTES].copy_from_slice(client_nonce);
    salt[CLIENT_NONCE_BYTES..].copy_from_slice(server_nonce);
    let prk = hkdf_extract(&salt, transport_psk);
    let mut keys = SessionKeys {
        request_key: [0u8; AEAD_KEY_BYTES],
        response_key: [0u8; AEAD_KEY_BYTES],
        request_nonce: [0u8; NONCE_BYTES],
        response_nonce: [0u8; NONCE_BYTES],
    };
    expand(
        &prk,
        b"AUXOS-NET-KEY-REQUEST-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
        &mut keys.request_key,
    )?;
    expand(
        &prk,
        b"AUXOS-NET-KEY-RESPONSE-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
        &mut keys.response_key,
    )?;
    expand(
        &prk,
        b"AUXOS-NET-NONCE-REQUEST-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
        &mut keys.request_nonce,
    )?;
    expand(
        &prk,
        b"AUXOS-NET-NONCE-RESPONSE-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
        &mut keys.response_nonce,
    )?;
    Ok(keys)
}

pub(crate) fn request_aad(
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
    certificate_mac: &[u8; CERTIFICATE_MAC_BYTES],
) -> Result<Transcript, NetworkError> {
    context(
        b"AUXOS-NET-AAD-REQUEST-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
    )
}

pub(crate) fn response_aad(
    endpoint: &Endpoint,
    client_nonce: &[u8; CLIENT_NONCE_BYTES],
    server_nonce: &[u8; SERVER_NONCE_BYTES],
    certificate_mac: &[u8; CERTIFICATE_MAC_BYTES],
) -> Result<Transcript, NetworkError> {
    context(
        b"AUXOS-NET-AAD-RESPONSE-V1",
        endpoint,
        client_nonce,
        server_nonce,
        certificate_mac,
    )
}
