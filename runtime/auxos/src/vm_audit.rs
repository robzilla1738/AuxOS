//! Bounded, deterministic persistent audit log for the VM preview desktop.
//!
//! The log keeps the most recent [`MAX_ENTRIES`] records in a ring with
//! monotonically increasing sequence numbers and exports them as a canonical,
//! newline-terminated text file (`audit.log`). The codec is `no_std` + `alloc`,
//! contains no unsafe code, never panics on untrusted bytes, and bounds every
//! collection and loop.
//!
//! Line format (one record per LF-terminated line):
//!
//! ```text
//! v1|<seq>|<ticks_ms>|<result>|<action>|<detail>|<crc32hex>\n
//! ```
//!
//! - `v1`: format version.
//! - `seq`: decimal `u32` (canonical, no leading zeros), strictly increasing.
//! - `ticks_ms`: decimal `u64` (canonical, no leading zeros).
//! - `result`: `ok`, `denied`, or `error`.
//! - `action`: 1..=24 bytes from `[a-z0-9_.-]`.
//! - `detail`: 0..=96 printable ASCII bytes (`0x20..=0x7E`) excluding `|`.
//! - `crc32hex`: 8 lowercase hex digits of the IEEE CRC-32 over every byte
//!   before the final `|` (that is, `v1|...|detail`).
//!
//! [`parse_log`] is strict: every line must be complete, canonical, valid, and
//! CRC-clean, sequences must strictly increase, and at most [`MAX_ENTRIES`]
//! lines are accepted. [`parse_log_recover`] keeps the longest valid prefix and
//! discards the first invalid or truncated line plus everything after it (an
//! oversized input is rejected wholesale and reported as one discarded line).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum number of entries retained in the in-memory ring and on disk.
pub(crate) const MAX_ENTRIES: usize = 128;
/// Maximum `action` length in bytes.
pub(crate) const MAX_ACTION_LEN: usize = 24;
/// Maximum `detail` length in ASCII bytes.
pub(crate) const MAX_DETAIL_LEN: usize = 96;
/// Maximum accepted `audit.log` size in bytes.
pub(crate) const MAX_LOG_BYTES: usize = 64 * 1024;
/// Maximum encoded line length excluding the terminating newline.
pub(crate) const MAX_LINE_BYTES: usize = 172;

const MAX_CRC_LEN: usize = 8;
const MAX_DECIMAL_U64_LEN: usize = 20;
const MAX_FIELDS: usize = 7;
const MAX_SEPARATORS: usize = MAX_FIELDS - 1;

const _: () = assert!(MAX_ENTRIES * (MAX_LINE_BYTES + 1) <= MAX_LOG_BYTES);

/// Outcome recorded for one audit action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditResult {
    Ok,
    Denied,
    Error,
}

impl AuditResult {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// One validated audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditEntry {
    pub seq: u32,
    pub ticks_ms: u64,
    pub action: String,
    pub detail: String,
    pub result: AuditResult,
}

/// Why an audit record, log, or restore request was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditError {
    LogTooLarge,
    LineTooLong,
    TooManyLines,
    TooManyEntries,
    TruncatedLog,
    MalformedLine,
    InvalidVersion,
    InvalidSeq,
    InvalidTicks,
    InvalidResult,
    InvalidAction,
    InvalidDetail,
    InvalidChecksum,
    DuplicateSeq,
    OutOfOrderSeq,
    SequenceExhausted,
}

impl AuditError {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::LogTooLarge => "audit log exceeds size limit",
            Self::LineTooLong => "audit line exceeds length limit",
            Self::TooManyLines => "audit log exceeds line limit",
            Self::TooManyEntries => "audit restore exceeds entry limit",
            Self::TruncatedLog => "audit log is missing its final newline",
            Self::MalformedLine => "audit line is malformed",
            Self::InvalidVersion => "unsupported audit log version",
            Self::InvalidSeq => "invalid audit sequence number",
            Self::InvalidTicks => "invalid audit timestamp",
            Self::InvalidResult => "invalid audit result",
            Self::InvalidAction => "invalid audit action",
            Self::InvalidDetail => "invalid audit detail",
            Self::InvalidChecksum => "audit line checksum mismatch",
            Self::DuplicateSeq => "duplicate audit sequence number",
            Self::OutOfOrderSeq => "audit sequence numbers are not increasing",
            Self::SequenceExhausted => "audit sequence space exhausted",
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded in-memory audit ring with deterministic text persistence.
#[derive(Debug)]
pub(crate) struct AuditLog {
    entries: VecDeque<AuditEntry>,
    next_seq: Option<u32>,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLog {
    /// Create an empty log whose next recorded sequence number is `1`.
    pub(crate) fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_ENTRIES),
            next_seq: Some(1),
        }
    }

    /// Validate and append one record, evicting the oldest entry when full.
    ///
    /// Returns the assigned sequence number. Invalid actions or details are
    /// rejected without mutating the log.
    pub(crate) fn record(
        &mut self,
        ticks_ms: u64,
        action: &str,
        detail: &str,
        result: AuditResult,
    ) -> Result<u32, AuditError> {
        if !valid_action_bytes(action.as_bytes()) {
            return Err(AuditError::InvalidAction);
        }
        if !valid_detail_bytes(detail.as_bytes()) {
            return Err(AuditError::InvalidDetail);
        }
        let seq = self.next_seq.ok_or(AuditError::SequenceExhausted)?;
        if self.entries.len() >= MAX_ENTRIES {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(AuditEntry {
            seq,
            ticks_ms,
            action: String::from(action),
            detail: String::from(detail),
            result,
        });
        self.next_seq = seq.checked_add(1);
        Ok(seq)
    }

    /// Retained entries, oldest first.
    pub(crate) fn entries(&self) -> &VecDeque<AuditEntry> {
        &self.entries
    }

    /// Up to `n` most recent entries, oldest first.
    pub(crate) fn recent(&self, n: usize) -> Vec<AuditEntry> {
        let take = n.min(self.entries.len());
        let skip = self.entries.len() - take;
        self.entries.iter().skip(skip).cloned().collect()
    }

    /// Number of retained entries.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the log holds no entries.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop every entry and reset sequence numbering to `1`.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.next_seq = Some(1);
    }

    /// Encode the retained entries as canonical newline-terminated `audit.log`
    /// bytes. The output is at most [`MAX_LOG_BYTES`] bytes (in fact at most
    /// `MAX_ENTRIES * (MAX_LINE_BYTES + 1)`).
    pub(crate) fn encode_log(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len() * (MAX_LINE_BYTES + 1));
        for entry in &self.entries {
            encode_record(&mut out, entry);
        }
        out
    }

    /// Replace the ring with already-decoded entries.
    ///
    /// Validates every entry and its strictly increasing sequence order before
    /// mutating the log, so a rejected restore leaves the current state intact.
    /// The next recorded sequence number becomes `last.seq + 1`, or `1` when
    /// restoring an empty log.
    pub(crate) fn restore(&mut self, entries: Vec<AuditEntry>) -> Result<(), AuditError> {
        if entries.len() > MAX_ENTRIES {
            return Err(AuditError::TooManyEntries);
        }
        let mut previous: Option<u32> = None;
        for entry in &entries {
            if !valid_action_bytes(entry.action.as_bytes()) {
                return Err(AuditError::InvalidAction);
            }
            if !valid_detail_bytes(entry.detail.as_bytes()) {
                return Err(AuditError::InvalidDetail);
            }
            if let Some(prev) = previous {
                if entry.seq == prev {
                    return Err(AuditError::DuplicateSeq);
                }
                if entry.seq < prev {
                    return Err(AuditError::OutOfOrderSeq);
                }
            }
            previous = Some(entry.seq);
        }
        let next_seq = match entries.last() {
            Some(last) => last.seq.checked_add(1),
            None => Some(1),
        };
        let mut ring = VecDeque::with_capacity(MAX_ENTRIES);
        for entry in entries {
            ring.push_back(entry);
        }
        self.entries = ring;
        self.next_seq = next_seq;
        Ok(())
    }

    /// Strictly parse `bytes` and restore them into the ring. On error the
    /// current log is left unchanged.
    pub(crate) fn restore_log(&mut self, bytes: &[u8]) -> Result<(), AuditError> {
        let entries = parse_log(bytes)?;
        self.restore(entries)
    }

    /// Recover the valid prefix of `bytes`, restore it into the ring, and
    /// return the number of discarded lines.
    pub(crate) fn restore_log_recover(&mut self, bytes: &[u8]) -> usize {
        let (entries, discarded) = parse_log_recover(bytes);
        if self.restore(entries).is_err() {
            self.clear();
        }
        discarded
    }
}

/// Strictly parse an entire `audit.log` image.
///
/// Rejects oversized input, missing final newline, malformed or non-canonical
/// lines, injected or invalid fields, CRC mismatches, duplicate or decreasing
/// sequence numbers, and more than [`MAX_ENTRIES`] lines.
pub(crate) fn parse_log(bytes: &[u8]) -> Result<Vec<AuditEntry>, AuditError> {
    if bytes.len() > MAX_LOG_BYTES {
        return Err(AuditError::LogTooLarge);
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.ends_with(b"\n") {
        return Err(AuditError::TruncatedLog);
    }
    let body = &bytes[..bytes.len() - 1];
    let mut entries: Vec<AuditEntry> = Vec::with_capacity(MAX_ENTRIES.min(body.len() + 1));
    for line in body.split(|&byte| byte == b'\n') {
        if entries.len() >= MAX_ENTRIES {
            return Err(AuditError::TooManyLines);
        }
        let previous = entries.last().map(|entry| entry.seq);
        let entry = parse_record_line(line, previous)?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Recover the longest valid prefix of an `audit.log` image.
///
/// Returns the accepted entries and the number of discarded lines: the first
/// invalid or truncated line plus every following line. Oversized input is
/// rejected wholesale and reported as one discarded line.
pub(crate) fn parse_log_recover(bytes: &[u8]) -> (Vec<AuditEntry>, usize) {
    if bytes.is_empty() {
        return (Vec::new(), 0);
    }
    if bytes.len() > MAX_LOG_BYTES {
        return (Vec::new(), 1);
    }
    let mut entries: Vec<AuditEntry> = Vec::with_capacity(MAX_ENTRIES.min(bytes.len() + 1));
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(offset) = bytes[pos..].iter().position(|&byte| byte == b'\n') else {
            // Unterminated final line: treat it as torn and drop it.
            return (entries, 1);
        };
        let line_end = pos + offset;
        let line = &bytes[pos..line_end];
        if entries.len() >= MAX_ENTRIES {
            return (entries, count_lines_from(bytes, pos));
        }
        let previous = entries.last().map(|entry| entry.seq);
        match parse_record_line(line, previous) {
            Ok(entry) => entries.push(entry),
            Err(_) => return (entries, count_lines_from(bytes, pos)),
        }
        pos = line_end + 1;
    }
    (entries, 0)
}

fn count_lines_from(bytes: &[u8], pos: usize) -> usize {
    let mut lines = 0usize;
    for &byte in &bytes[pos..] {
        if byte == b'\n' {
            lines += 1;
        }
    }
    if !bytes.ends_with(b"\n") {
        lines += 1;
    }
    lines
}

fn encode_record(out: &mut Vec<u8>, entry: &AuditEntry) {
    let start = out.len();
    out.extend_from_slice(b"v1|");
    append_u64(out, entry.seq as u64);
    out.push(b'|');
    append_u64(out, entry.ticks_ms);
    out.push(b'|');
    out.extend_from_slice(entry.result.as_str().as_bytes());
    out.push(b'|');
    out.extend_from_slice(entry.action.as_bytes());
    out.push(b'|');
    out.extend_from_slice(entry.detail.as_bytes());
    let crc = crc32(&out[start..]);
    out.push(b'|');
    append_hex8(out, crc);
    out.push(b'\n');
}

fn append_u64(out: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0u8; MAX_DECIMAL_U64_LEN];
    let mut index = digits.len();
    loop {
        index -= 1;
        digits[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[index..]);
}

fn append_hex8(out: &mut Vec<u8>, value: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in (0..8).rev() {
        let nibble = ((value >> (shift * 4)) & 0xF) as usize;
        out.push(HEX[nibble]);
    }
}

fn parse_record_line(line: &[u8], previous: Option<u32>) -> Result<AuditEntry, AuditError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(AuditError::LineTooLong);
    }
    if line.is_empty() {
        return Err(AuditError::MalformedLine);
    }
    let mut fields: [&[u8]; MAX_FIELDS] = [&[]; MAX_FIELDS];
    let mut field_count = 0usize;
    let mut start = 0usize;
    let mut last_separator = 0usize;
    for (index, &byte) in line.iter().enumerate() {
        if byte == b'|' {
            if field_count >= MAX_SEPARATORS {
                return Err(AuditError::MalformedLine);
            }
            fields[field_count] = &line[start..index];
            last_separator = index;
            field_count += 1;
            start = index + 1;
        }
    }
    if field_count != MAX_SEPARATORS {
        return Err(AuditError::MalformedLine);
    }
    fields[MAX_FIELDS - 1] = &line[start..];

    let stored_crc = parse_hex8(fields[MAX_FIELDS - 1]).ok_or(AuditError::InvalidChecksum)?;
    if crc32(&line[..last_separator]) != stored_crc {
        return Err(AuditError::InvalidChecksum);
    }
    if fields[0] != b"v1" {
        return Err(AuditError::InvalidVersion);
    }
    let seq = parse_u32(fields[1]).ok_or(AuditError::InvalidSeq)?;
    let ticks_ms = parse_u64(fields[2]).ok_or(AuditError::InvalidTicks)?;
    let result = parse_result(fields[3]).ok_or(AuditError::InvalidResult)?;
    if !valid_action_bytes(fields[4]) {
        return Err(AuditError::InvalidAction);
    }
    if !valid_detail_bytes(fields[5]) {
        return Err(AuditError::InvalidDetail);
    }
    if let Some(prev) = previous {
        if seq == prev {
            return Err(AuditError::DuplicateSeq);
        }
        if seq < prev {
            return Err(AuditError::OutOfOrderSeq);
        }
    }
    let action = core::str::from_utf8(fields[4]).map_err(|_| AuditError::InvalidAction)?;
    let detail = core::str::from_utf8(fields[5]).map_err(|_| AuditError::InvalidDetail)?;
    Ok(AuditEntry {
        seq,
        ticks_ms,
        action: String::from(action),
        detail: String::from(detail),
        result,
    })
}

fn parse_result(bytes: &[u8]) -> Option<AuditResult> {
    match bytes {
        b"ok" => Some(AuditResult::Ok),
        b"denied" => Some(AuditResult::Denied),
        b"error" => Some(AuditResult::Error),
        _ => None,
    }
}

fn parse_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > MAX_DECIMAL_U64_LEN {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let mut value = 0u64;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

fn parse_u32(bytes: &[u8]) -> Option<u32> {
    u32::try_from(parse_u64(bytes)?).ok()
}

fn parse_hex8(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != MAX_CRC_LEN {
        return None;
    }
    let mut value = 0u32;
    for &byte in bytes {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return None,
        };
        value = (value << 4) | u32::from(digit);
    }
    Some(value)
}

fn valid_action_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_ACTION_LEN
        && bytes
            .iter()
            .all(|&byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

fn valid_detail_bytes(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_DETAIL_LEN
        && bytes
            .iter()
            .all(|&byte| (0x20..=0x7E).contains(&byte) && byte != b'|')
}

fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = build_crc32_table();
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ TABLE[index];
    }
    crc ^ 0xFFFF_FFFF
}

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    fn entry(
        seq: u32,
        ticks_ms: u64,
        action: &str,
        detail: &str,
        result: AuditResult,
    ) -> AuditEntry {
        AuditEntry {
            seq,
            ticks_ms,
            action: String::from(action),
            detail: String::from(detail),
            result,
        }
    }

    fn line_with_crc(body: &str) -> String {
        let mut line = String::from(body);
        line.push('|');
        let mut crc_bytes = Vec::new();
        append_hex8(&mut crc_bytes, crc32(body.as_bytes()));
        line.push_str(core::str::from_utf8(&crc_bytes).unwrap_or(""));
        line.push('\n');
        line
    }

    #[test]
    fn round_trip_empty_and_populated() {
        let empty = AuditLog::new();
        assert!(empty.is_empty());
        let encoded_empty = empty.encode_log();
        assert!(encoded_empty.is_empty());
        assert_eq!(parse_log(&encoded_empty), Ok(Vec::new()));
        assert_eq!(parse_log_recover(&encoded_empty), (Vec::new(), 0));

        let mut log = AuditLog::new();
        assert_eq!(log.record(0, "boot", "vm.start", AuditResult::Ok), Ok(1));
        assert_eq!(
            log.record(125, "file.open", "notes.txt", AuditResult::Denied),
            Ok(2)
        );
        assert_eq!(log.record(999, "shell.exec", "", AuditResult::Error), Ok(3));
        assert_eq!(
            log.record(19_000, "read.file-1_a", "a b :;[]{}!?", AuditResult::Ok),
            Ok(4)
        );
        assert_eq!(log.len(), 4);

        let encoded = log.encode_log();
        assert!(encoded.ends_with(b"\n"));
        assert!(encoded.len() <= MAX_LOG_BYTES);
        assert_eq!(
            parse_log(&encoded),
            Ok(log.entries().iter().cloned().collect())
        );
        assert_eq!(
            parse_log(&encoded).ok(),
            Some(log.entries().iter().cloned().collect())
        );
        assert_eq!(
            parse_log_recover(&encoded),
            (log.entries().iter().cloned().collect(), 0)
        );

        let mut restored = AuditLog::new();
        assert_eq!(restored.restore_log(&encoded), Ok(()));
        assert_eq!(restored.entries(), log.entries());
        assert_eq!(
            restored.record(20_000, "after", "restore", AuditResult::Ok),
            Ok(5)
        );

        let expected_line = line_with_crc("v1|1|0|ok|boot|vm.start");
        assert_eq!(expected_line, "v1|1|0|ok|boot|vm.start|248a8e3c\n");
        assert!(core::str::from_utf8(&encoded)
            .unwrap_or("")
            .starts_with(&expected_line));
    }

    #[test]
    fn line_format_prefix_and_results() {
        let mut log = AuditLog::new();
        assert_eq!(log.record(42, "act", "det", AuditResult::Ok), Ok(1));
        assert_eq!(log.record(43, "act", "det", AuditResult::Denied), Ok(2));
        assert_eq!(log.record(44, "act", "det", AuditResult::Error), Ok(3));
        let encoded = log.encode_log();
        let text = core::str::from_utf8(&encoded).unwrap_or("");
        assert!(text.starts_with("v1|1|42|ok|act|det|"));
        assert!(text.contains("\nv1|2|43|denied|act|det|"));
        assert!(text.contains("\nv1|3|44|error|act|det|"));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        for line in lines {
            let (_, crc) = line.rsplit_once('|').unwrap_or_default();
            assert_eq!(crc.len(), MAX_CRC_LEN);
            assert!(crc.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        }
    }

    #[test]
    fn full_ring_evicts_oldest_with_monotonic_seq() {
        let mut log = AuditLog::new();
        let total = MAX_ENTRIES + 5;
        for index in 0..total {
            let seq = log.record(
                index as u64,
                "evt",
                "ring",
                if index % 2 == 0 {
                    AuditResult::Ok
                } else {
                    AuditResult::Denied
                },
            );
            assert_eq!(seq, Ok(index as u32 + 1));
        }
        assert_eq!(log.len(), MAX_ENTRIES);
        assert_eq!(log.entries().front().map(|entry| entry.seq), Some(6));
        assert_eq!(
            log.entries().back().map(|entry| entry.seq),
            Some(total as u32)
        );
        assert!(log.recent(0).is_empty());
        let last_three: Vec<u32> = log.recent(3).iter().map(|entry| entry.seq).collect();
        assert_eq!(
            last_three,
            vec![total as u32 - 2, total as u32 - 1, total as u32]
        );
        assert_eq!(log.recent(MAX_ENTRIES + 50).len(), MAX_ENTRIES);
        assert_eq!(log.recent(MAX_ENTRIES)[0].seq, 6);

        let encoded = log.encode_log();
        let parsed = parse_log(&encoded);
        assert_eq!(parsed, Ok(log.entries().iter().cloned().collect()));
        assert_eq!(
            log.record(total as u64, "evt", "after", AuditResult::Ok),
            Ok(total as u32 + 1)
        );
        assert_eq!(log.len(), MAX_ENTRIES);
        assert_eq!(log.entries().front().map(|entry| entry.seq), Some(7));
    }

    #[test]
    fn torn_and_corrupt_lines_recover_valid_prefix() {
        let mut log = AuditLog::new();
        assert_eq!(log.record(1, "one", "first", AuditResult::Ok), Ok(1));
        assert_eq!(log.record(2, "two", "second", AuditResult::Ok), Ok(2));
        assert_eq!(log.record(3, "three", "third", AuditResult::Ok), Ok(3));
        let encoded = log.encode_log();
        let all: Vec<AuditEntry> = log.entries().iter().cloned().collect();

        // Truncated final line without newline: strict rejects, recover drops it.
        let truncated = &encoded[..encoded.len() - 4];
        assert_eq!(parse_log(truncated), Err(AuditError::TruncatedLog));
        assert_eq!(parse_log_recover(truncated), (all[..2].to_vec(), 1));
        let mut torn_tail = encoded.clone();
        torn_tail.extend_from_slice(b"v1|4|999|ok|four|fou");
        assert_eq!(parse_log(&torn_tail), Err(AuditError::TruncatedLog));
        assert_eq!(parse_log_recover(&torn_tail), (all.clone(), 1));

        // Corrupt middle line: strict rejects, recover keeps only the prefix.
        let mut corrupt_middle = encoded.clone();
        let second_start = encoded
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let second_line = &encoded[second_start..];
        let detail_at = second_line.iter().position(|&b| b == b's').unwrap_or(0);
        corrupt_middle[second_start + detail_at] = b'X';
        assert_eq!(parse_log(&corrupt_middle), Err(AuditError::InvalidChecksum));
        assert_eq!(
            parse_log_recover(&corrupt_middle),
            (vec![all[0].clone()], 2)
        );

        // Corrupt last line drops only that line.
        let mut corrupt_last = encoded.clone();
        let last_newline_before = encoded[..encoded.len() - 1]
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        corrupt_last[last_newline_before] = b'x';
        assert_eq!(parse_log(&corrupt_last), Err(AuditError::InvalidChecksum));
        assert_eq!(parse_log_recover(&corrupt_last), (all[..2].to_vec(), 1));

        // Blank line and trailing garbage are discarded from the prefix.
        let mut blank_line = encoded.clone();
        blank_line.extend_from_slice(b"\n");
        assert_eq!(parse_log(&blank_line), Err(AuditError::MalformedLine));
        assert_eq!(parse_log_recover(&blank_line), (all.clone(), 1));

        // A valid line after corruption is still discarded (prefix semantics).
        let mut corrupt_then_valid = encoded.clone();
        corrupt_then_valid[second_start] = b'V';
        corrupt_then_valid.extend_from_slice(&encoded);
        assert!(parse_log(&corrupt_then_valid).is_err());
        assert_eq!(
            parse_log_recover(&corrupt_then_valid),
            (vec![all[0].clone()], 5)
        );

        // Empty, garbage-only, and oversized inputs.
        assert_eq!(parse_log_recover(b""), (Vec::new(), 0));
        assert_eq!(parse_log(b"garbage"), Err(AuditError::TruncatedLog));
        assert_eq!(parse_log_recover(b"garbage"), (Vec::new(), 1));
        let oversized = vec![b'a'; MAX_LOG_BYTES + 1];
        assert_eq!(parse_log(&oversized), Err(AuditError::LogTooLarge));
        assert_eq!(parse_log_recover(&oversized), (Vec::new(), 1));

        // A valid line missing only its newline is still torn.
        let no_newline = &encoded[..encoded.len() - 1];
        assert_eq!(parse_log(no_newline), Err(AuditError::TruncatedLog));
        assert_eq!(parse_log_recover(no_newline), (all[..2].to_vec(), 1));
    }

    #[test]
    fn record_rejects_field_injection_and_invalid_fields() {
        let mut log = AuditLog::new();
        assert_eq!(log.record(0, "ok", "ok", AuditResult::Ok), Ok(1));

        for action in [
            "",
            "bad|action",
            "bad action",
            "UPPER",
            "line\nbreak",
            "tab\there",
            "nul\0byte",
            "é",
            "aaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert_eq!(
                log.record(1, action, "detail", AuditResult::Denied),
                Err(AuditError::InvalidAction),
                "{action:?}"
            );
        }
        for detail in [
            "pipe|inject",
            "line\ninject",
            "carriage\rinject",
            "tab\tinject",
            "ctl\u{1f}inject",
            "del\u{7f}inject",
            "é",
            &"d".repeat(MAX_DETAIL_LEN + 1)[..],
        ] {
            assert_eq!(
                log.record(1, "action", detail, AuditResult::Error),
                Err(AuditError::InvalidDetail),
                "{detail:?}"
            );
        }
        assert_eq!(log.len(), 1);

        // Maximum-size valid fields are accepted.
        let max_action = "a".repeat(MAX_ACTION_LEN);
        let max_detail = "d".repeat(MAX_DETAIL_LEN);
        assert_eq!(
            log.record(2, &max_action, &max_detail, AuditResult::Ok),
            Ok(2)
        );
        let encoded = log.encode_log();
        assert_eq!(
            parse_log(&encoded),
            Ok(log.entries().iter().cloned().collect())
        );
    }

    #[test]
    fn parser_rejects_injected_fields_even_with_valid_crc() {
        let cases = [
            ("v1|1|0|ok|bad name|detail", AuditError::InvalidAction),
            ("v1|1|0|ok|UPPER|detail", AuditError::InvalidAction),
            ("v1|1|0|ok||detail", AuditError::InvalidAction),
            ("v1|1|0|ok|act|bad|detail", AuditError::MalformedLine),
            ("v1|1|0|ok|act|tab\there", AuditError::InvalidDetail),
            ("v1|1|0|ok|act|line\nbreak", AuditError::InvalidDetail),
            ("v1|1|0|ok|act|ctl\u{1f}", AuditError::InvalidDetail),
            ("v1|2|0|maybe|act|detail", AuditError::InvalidResult),
            ("v2|1|0|ok|act|detail", AuditError::InvalidVersion),
            ("v1|abc|0|ok|act|detail", AuditError::InvalidSeq),
            ("v1|01|0|ok|act|detail", AuditError::InvalidSeq),
            (
                "v1|999999999999999999999|0|ok|act|detail",
                AuditError::InvalidSeq,
            ),
            ("v1|1|abc|ok|act|detail", AuditError::InvalidTicks),
            ("v1|1|01|ok|act|detail", AuditError::InvalidTicks),
            (
                "v1|1|999999999999999999999|ok|act|detail",
                AuditError::InvalidTicks,
            ),
        ];
        for (body, expected) in cases {
            let forged = line_with_crc(body);
            // A detail containing a newline splits into malformed lines.
            let result = parse_log(forged.as_bytes());
            if body.contains('\n') {
                assert!(result.is_err(), "{body:?}");
            } else {
                assert_eq!(result, Err(expected), "{body:?}");
            }
        }
        // Truncated field count and blank line.
        assert_eq!(
            parse_log(b"v1|1|0|ok|act\n"),
            Err(AuditError::MalformedLine)
        );
        assert_eq!(parse_log(b"\n"), Err(AuditError::MalformedLine));
        // Oversized line.
        let long_line = "a".repeat(MAX_LINE_BYTES);
        let oversized_line = line_with_crc(&long_line);
        assert_eq!(
            parse_log(oversized_line.as_bytes()),
            Err(AuditError::LineTooLong)
        );
    }

    #[test]
    fn crc_failure_and_sequence_rejection() {
        let mut log = AuditLog::new();
        assert_eq!(log.record(10, "alpha", "detail", AuditResult::Ok), Ok(1));
        let encoded = log.encode_log();

        let mut bad_detail_crc = encoded.clone();
        let pos = bad_detail_crc.iter().position(|&b| b == b'd').unwrap_or(0);
        bad_detail_crc[pos] = b'e';
        assert_eq!(parse_log(&bad_detail_crc), Err(AuditError::InvalidChecksum));

        let mut bad_crc_field = encoded.clone();
        let crc_pos = bad_crc_field.len() - 2;
        bad_crc_field[crc_pos] = if bad_crc_field[crc_pos] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert_eq!(parse_log(&bad_crc_field), Err(AuditError::InvalidChecksum));

        let mut uppercase_crc = encoded.clone();
        uppercase_crc[encoded.len() - 2] = b'A';
        assert_eq!(parse_log(&uppercase_crc), Err(AuditError::InvalidChecksum));

        let mut wrong_length_crc = encoded.clone();
        let _ = wrong_length_crc.pop();
        let _ = wrong_length_crc.pop();
        wrong_length_crc.push(b'\n');
        assert_eq!(
            parse_log(&wrong_length_crc),
            Err(AuditError::InvalidChecksum)
        );

        let duplicate = line_with_crc("v1|1|11|ok|beta|detail");
        let mut dup_log = String::from(core::str::from_utf8(&encoded).unwrap_or(""));
        dup_log.push_str(&duplicate);
        assert_eq!(parse_log(dup_log.as_bytes()), Err(AuditError::DuplicateSeq));

        let out_of_order =
            line_with_crc("v1|5|11|ok|beta|detail") + &line_with_crc("v1|4|12|ok|gamma|detail");
        assert_eq!(
            parse_log(out_of_order.as_bytes()),
            Err(AuditError::OutOfOrderSeq)
        );
    }

    #[test]
    fn parser_bounds_and_too_many_lines() {
        let mut too_many = String::new();
        for seq in 1..=MAX_ENTRIES + 1 {
            too_many.push_str(&line_with_crc(&alloc::format!("v1|{seq}|0|ok|act|detail")));
        }
        assert_eq!(
            parse_log(too_many.as_bytes()),
            Err(AuditError::TooManyLines)
        );
        let (entries, discarded) = parse_log_recover(too_many.as_bytes());
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert_eq!(discarded, 1);
        assert_eq!(
            entries.last().map(|entry| entry.seq),
            Some(MAX_ENTRIES as u32)
        );

        let max_log = vec![b'x'; MAX_LOG_BYTES];
        assert!(parse_log(&max_log).is_err());
        assert!(parse_log(&vec![b'x'; MAX_LOG_BYTES + 1]).is_err());
        assert_eq!(
            parse_log(&vec![b'x'; MAX_LOG_BYTES + 1]),
            Err(AuditError::LogTooLarge)
        );
    }

    #[test]
    fn restore_validates_atomically_and_bounds_sequence() {
        let mut log = AuditLog::new();
        assert_eq!(log.record(1, "keep", "me", AuditResult::Ok), Ok(1));
        let before = log.entries().clone();

        let too_many: Vec<AuditEntry> = (1..=(MAX_ENTRIES as u32 + 1))
            .map(|seq| entry(seq, 0, "act", "detail", AuditResult::Ok))
            .collect();
        assert_eq!(log.restore(too_many), Err(AuditError::TooManyEntries));
        assert_eq!(log.entries(), &before);

        let bad_action = vec![entry(1, 0, "bad|action", "detail", AuditResult::Ok)];
        assert_eq!(log.restore(bad_action), Err(AuditError::InvalidAction));
        assert_eq!(log.entries(), &before);

        let bad_detail = vec![entry(1, 0, "action", "bad\ndetail", AuditResult::Ok)];
        assert_eq!(log.restore(bad_detail), Err(AuditError::InvalidDetail));
        assert_eq!(log.entries(), &before);

        let duplicate = vec![
            entry(1, 0, "act", "one", AuditResult::Ok),
            entry(1, 1, "act", "two", AuditResult::Ok),
        ];
        assert_eq!(log.restore(duplicate), Err(AuditError::DuplicateSeq));
        assert_eq!(log.entries(), &before);

        let out_of_order = vec![
            entry(2, 0, "act", "one", AuditResult::Ok),
            entry(1, 1, "act", "two", AuditResult::Ok),
        ];
        assert_eq!(log.restore(out_of_order), Err(AuditError::OutOfOrderSeq));
        assert_eq!(log.entries(), &before);

        // Strict restore failure also leaves the ring unchanged.
        assert_eq!(
            log.restore_log(b"v1|1|0|ok|act|detail|deadbeef\n"),
            Err(AuditError::InvalidChecksum)
        );
        assert_eq!(log.entries(), &before);

        // Sequence exhaustion at u32::MAX rejects further records.
        assert_eq!(
            log.restore(vec![entry(u32::MAX, 0, "last", "entry", AuditResult::Ok)]),
            Ok(())
        );
        assert_eq!(
            log.record(5, "next", "fail", AuditResult::Ok),
            Err(AuditError::SequenceExhausted)
        );
        assert_eq!(log.len(), 1);
        log.clear();
        assert!(log.is_empty());
        assert_eq!(log.record(7, "fresh", "start", AuditResult::Ok), Ok(1));

        // Recover helper restores the valid prefix and reports discards.
        let mut recover_log = AuditLog::new();
        assert_eq!(recover_log.restore_log_recover(b""), 0);
        assert!(recover_log.is_empty());
        let mut text = String::new();
        text.push_str(&line_with_crc("v1|10|1|ok|one|first"));
        text.push_str(&line_with_crc("v1|11|2|ok|two|second"));
        text.push_str("torn-tail");
        assert_eq!(recover_log.restore_log_recover(text.as_bytes()), 1);
        assert_eq!(recover_log.len(), 2);
        assert_eq!(
            recover_log.entries().back().map(|entry| entry.seq),
            Some(11)
        );
        assert_eq!(
            recover_log.record(3, "three", "third", AuditResult::Ok),
            Ok(12)
        );
    }

    #[test]
    fn error_and_result_strings_are_stable() {
        assert_eq!(AuditResult::Ok.as_str(), "ok");
        assert_eq!(AuditResult::Denied.as_str(), "denied");
        assert_eq!(AuditResult::Error.as_str(), "error");
        assert_eq!(
            AuditError::InvalidChecksum.to_string(),
            "audit line checksum mismatch"
        );
        assert_eq!(
            AuditError::DuplicateSeq.as_str(),
            "duplicate audit sequence number"
        );
        assert_eq!(AuditLog::default().len(), 0);
    }
}
