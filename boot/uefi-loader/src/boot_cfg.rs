//! Pure UEFI-independent AuxOS A/B boot record parser.
//!
//! Kept in its own module with no firmware dependencies so the strict parser can be
//! compiled and unit-tested on the host with `rustc --test`.

/// Canonical boot record accepted by [`parse_boot_cfg`]:
/// `auxboot v1\nactive=a\n` or `auxboot v1\nactive=b\n`.
pub(crate) const MAX_BOOT_CFG_BYTES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Slot {
    A,
    B,
}

/// Strictly parse the canonical ASCII boot record (`auxboot v1\nactive=a|b\n`).
/// Any other bytes, non-ASCII content, or trailing data are rejected; callers then
/// default to slot A.
pub(crate) fn parse_boot_cfg(bytes: &[u8]) -> Result<Slot, &'static str> {
    if bytes.len() > MAX_BOOT_CFG_BYTES {
        return Err("boot_cfg_too_large");
    }
    if !bytes.is_ascii() {
        return Err("boot_cfg_not_ascii");
    }
    let text = core::str::from_utf8(bytes).map_err(|_| "boot_cfg_not_ascii")?;
    let mut lines = text.split('\n');
    if lines.next() != Some("auxboot v1") {
        return Err("boot_cfg_bad_header");
    }
    let active = match lines.next() {
        Some("active=a") => Slot::A,
        Some("active=b") => Slot::B,
        Some(_) => return Err("boot_cfg_bad_active"),
        None => return Err("boot_cfg_missing_active"),
    };
    match lines.next() {
        Some("") => {}
        Some(_) => return Err("boot_cfg_trailing_data"),
        None => return Err("boot_cfg_missing_newline"),
    }
    if lines.next().is_some() {
        return Err("boot_cfg_trailing_data");
    }
    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::{MAX_BOOT_CFG_BYTES, Slot, parse_boot_cfg};

    fn err_reason(bytes: &[u8]) -> Option<&'static str> {
        parse_boot_cfg(bytes).err()
    }

    #[test]
    fn accepts_canonical_slot_a_and_b() {
        assert!(matches!(
            parse_boot_cfg(b"auxboot v1\nactive=a\n"),
            Ok(Slot::A)
        ));
        assert!(matches!(
            parse_boot_cfg(b"auxboot v1\nactive=b\n"),
            Ok(Slot::B)
        ));
    }

    #[test]
    fn rejects_missing_final_newline() {
        assert_eq!(
            err_reason(b"auxboot v1\nactive=a"),
            Some("boot_cfg_missing_newline")
        );
        assert_eq!(
            err_reason(b"auxboot v1\nactive=b"),
            Some("boot_cfg_missing_newline")
        );
    }

    #[test]
    fn rejects_extra_or_bare_newlines_and_trailing_data() {
        assert_eq!(
            err_reason(b"auxboot v1\nactive=a\n\n"),
            Some("boot_cfg_trailing_data")
        );
        assert_eq!(
            err_reason(b"auxboot v1\nactive=a\nextra\n"),
            Some("boot_cfg_trailing_data")
        );
        assert_eq!(
            err_reason(b"auxboot v1\nactive=a\n "),
            Some("boot_cfg_trailing_data")
        );
        assert_eq!(
            err_reason(b"auxboot v1\nactive=a\r\n"),
            Some("boot_cfg_bad_active")
        );
    }

    #[test]
    fn rejects_crlf_line_endings() {
        assert_eq!(
            err_reason(b"auxboot v1\r\nactive=a\r\n"),
            Some("boot_cfg_bad_header")
        );
    }

    #[test]
    fn rejects_bad_header_and_empty() {
        assert_eq!(err_reason(b""), Some("boot_cfg_bad_header"));
        assert_eq!(
            err_reason(b"auxboot v2\nactive=a\n"),
            Some("boot_cfg_bad_header")
        );
        assert_eq!(
            err_reason(b"AuxBoot v1\nactive=a\n"),
            Some("boot_cfg_bad_header")
        );
        assert_eq!(
            err_reason(b"auxboot v1 \nactive=a\n"),
            Some("boot_cfg_bad_header")
        );
    }

    #[test]
    fn rejects_missing_or_bad_active_line() {
        assert_eq!(err_reason(b"auxboot v1"), Some("boot_cfg_missing_active"));
        assert_eq!(
            err_reason(b"auxboot v1\nactive=c\n"),
            Some("boot_cfg_bad_active")
        );
        assert_eq!(
            err_reason(b"auxboot v1\nactive=A\n"),
            Some("boot_cfg_bad_active")
        );
        assert_eq!(
            err_reason(b"auxboot v1\nactive=a \n"),
            Some("boot_cfg_bad_active")
        );
        assert_eq!(err_reason(b"auxboot v1\n"), Some("boot_cfg_bad_active"));
        assert_eq!(err_reason(b"auxboot v1\n\n"), Some("boot_cfg_bad_active"));
    }

    #[test]
    fn rejects_oversized_input() {
        let mut oversized = [b' '; MAX_BOOT_CFG_BYTES + 1];
        oversized[..20].copy_from_slice(b"auxboot v1\nactive=a\n");
        assert_eq!(parse_boot_cfg(&oversized).err(), Some("boot_cfg_too_large"));
        assert_eq!(
            parse_boot_cfg(&[b' '; MAX_BOOT_CFG_BYTES]).err(),
            Some("boot_cfg_bad_header")
        );
        assert!(matches!(
            parse_boot_cfg(b"auxboot v1\nactive=a\n",),
            Ok(Slot::A)
        ));
    }

    #[test]
    fn rejects_non_ascii_and_invalid_utf8() {
        assert_eq!(
            err_reason(b"auxboot v1\nactive=\xFF\n"),
            Some("boot_cfg_not_ascii")
        );
        assert_eq!(
            err_reason("auxboot v1\nactive=\u{e9}\n".as_bytes()),
            Some("boot_cfg_not_ascii")
        );
        assert_eq!(err_reason(&[0xFF, 0xFE, 0xFD]), Some("boot_cfg_not_ascii"));
    }
}
