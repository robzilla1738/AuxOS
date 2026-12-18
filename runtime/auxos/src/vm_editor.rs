//! Small single-cursor UTF-8 text buffer for the VM preview Notes app.
//!
//! The buffer is `no_std` + `alloc`, has no unsafe code, and never panics on user input.
//! Invariants:
//! - `text` is valid UTF-8 (`String`) and at most `MAX_LEN` bytes.
//! - `cursor` is a byte offset into `text` and always lies on a UTF-8 character boundary.

use alloc::string::String;
use alloc::vec::Vec;

/// Maximum buffer size in bytes, matching the AuxFS file cap (16 KiB).
pub(crate) const MAX_LEN: usize = 16 * 1024;

pub(crate) struct EditorBuffer {
    text: String,
    cursor: usize,
}

impl EditorBuffer {
    pub(crate) fn new() -> Self {
        Self {
            text: String::new(),
            cursor: 0,
        }
    }

    /// Replace the buffer with `text` (truncated to `MAX_LEN` bytes on a char boundary).
    /// The cursor is placed at the end of the loaded text.
    pub(crate) fn load(&mut self, text: &str) {
        self.text.clear();
        let end = floor_char_boundary(text, MAX_LEN);
        self.text.push_str(&text[..end]);
        self.cursor = self.text.len();
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }

    /// Byte offset of the cursor; always on a UTF-8 character boundary.
    pub(crate) fn cursor(&self) -> usize {
        self.cursor
    }

    /// Insert `ch` at the cursor if it fits within `MAX_LEN`. Cursor advances past `ch`.
    pub(crate) fn insert_char(&mut self, ch: char) {
        let _ = self.try_insert_char(ch);
    }

    /// Delete the character before the cursor, if any. No-op at offset 0.
    pub(crate) fn backspace(&mut self) {
        let _ = self.delete_before_cursor();
    }

    /// Insert a line break at the cursor if it fits within `MAX_LEN`.
    pub(crate) fn insert_newline(&mut self) {
        let _ = self.try_insert_char('\n');
    }

    /// Move the cursor one character left, stopping at offset 0.
    pub(crate) fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor = prev_char_boundary(&self.text, self.cursor);
        }
    }

    /// Move the cursor one character right, stopping at the end of the buffer.
    pub(crate) fn move_right(&mut self) {
        if self.cursor < self.text.len() {
            self.cursor = next_char_boundary(&self.text, self.cursor);
        }
    }

    /// Move the cursor to the start of the current line.
    pub(crate) fn move_home(&mut self) {
        self.cursor = line_start(&self.text, self.cursor);
    }

    /// Move the cursor to the end of the current line (before its `\n`, if any).
    pub(crate) fn move_end(&mut self) {
        self.cursor = line_end(&self.text, self.cursor);
    }

    /// Empty the buffer and reset the cursor.
    pub(crate) fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }

    /// Apply a PS/2-style key value. Returns `true` if the buffer changed.
    ///
    /// - `0x08`: backspace (cursor position may change without text length changing)
    /// - `0x0A` / `0x0D`: newline
    /// - `0x20..=0x7E`: printable ASCII
    /// - anything else: ignored
    pub(crate) fn handle_key(&mut self, key: u32) -> bool {
        match key {
            0x08 => self.delete_before_cursor(),
            0x0A | 0x0D => self.try_insert_char('\n'),
            0x20..=0x7E => match char::from_u32(key) {
                Some(ch) => self.try_insert_char(ch),
                None => false,
            },
            _ => false,
        }
    }

    /// Lines of the buffer split on `\n`; used by line-based or wrapped rendering.
    pub(crate) fn lines(&self) -> Vec<&str> {
        self.text.split('\n').collect()
    }

    /// Returns `true` when `ch` was inserted (cursor moves either way).
    fn try_insert_char(&mut self, ch: char) -> bool {
        if !self.text.is_char_boundary(self.cursor) {
            return false;
        }
        let Some(new_len) = self.text.len().checked_add(ch.len_utf8()) else {
            return false;
        };
        if new_len > MAX_LEN {
            return false;
        }
        self.text.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
        true
    }

    /// Delete the character before the cursor. Returns `true` if the cursor moved.
    fn delete_before_cursor(&mut self) -> bool {
        if self.cursor == 0 || !self.text.is_char_boundary(self.cursor) {
            return false;
        }
        let start = prev_char_boundary(&self.text, self.cursor);
        self.text.remove(start);
        self.cursor = start;
        true
    }
}

/// Largest char boundary `<= index` in `s` (clamped to `s.len()`).
fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Boundary of the character preceding `cursor`; caller guarantees `cursor > 0`.
fn prev_char_boundary(s: &str, mut cursor: usize) -> usize {
    cursor -= 1;
    while cursor > 0 && !s.is_char_boundary(cursor) {
        cursor -= 1;
    }
    cursor
}

/// Boundary of the character following `cursor`; caller guarantees `cursor < s.len()`.
fn next_char_boundary(s: &str, mut cursor: usize) -> usize {
    cursor += 1;
    while cursor < s.len() && !s.is_char_boundary(cursor) {
        cursor += 1;
    }
    cursor
}

/// Start of the line containing `cursor` (just after the previous `\n`, or 0).
fn line_start(s: &str, cursor: usize) -> usize {
    match s[..cursor].rfind('\n') {
        Some(index) => index + 1,
        None => 0,
    }
}

/// End of the line containing `cursor` (offset of the next `\n`, or `s.len()`).
fn line_end(s: &str, cursor: usize) -> usize {
    match s[cursor..].find('\n') {
        Some(offset) => cursor + offset,
        None => s.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_backspace_and_char_boundaries() {
        let mut buffer = EditorBuffer::new();
        buffer.insert_char('a');
        buffer.insert_char('é');
        buffer.insert_char('b');
        assert_eq!(buffer.as_str(), "aéb");
        assert_eq!(buffer.cursor(), 4);

        buffer.move_left();
        assert_eq!(buffer.cursor(), 3);
        buffer.backspace();
        assert_eq!(buffer.as_str(), "ab");
        assert_eq!(buffer.cursor(), 1);

        buffer.move_left();
        buffer.move_left();
        assert_eq!(buffer.cursor(), 0);
        buffer.backspace();
        assert_eq!(buffer.as_str(), "ab");
    }

    #[test]
    fn home_and_end_operate_on_current_line() {
        let mut buffer = EditorBuffer::new();
        buffer.load("one\ntwo\nthree");
        buffer.move_home();
        assert_eq!(buffer.cursor(), 8);
        buffer.move_left();
        buffer.move_home();
        assert_eq!(buffer.cursor(), 4);
        buffer.move_end();
        assert_eq!(buffer.cursor(), 7);
        buffer.move_right();
        assert_eq!(buffer.cursor(), 8);
        buffer.move_end();
        assert_eq!(buffer.cursor(), 13);
    }

    #[test]
    fn handle_key_inserts_printable_and_newlines() {
        let mut buffer = EditorBuffer::new();
        assert!(buffer.handle_key('A' as u32));
        assert!(buffer.handle_key(0x20));
        assert!(!buffer.handle_key(0x1F));
        assert!(!buffer.handle_key(0x7F));
        assert!(buffer.handle_key(0x0D));
        assert!(buffer.handle_key(0x0A));
        assert_eq!(buffer.as_str(), "A \n\n");
        assert_eq!(buffer.lines(), ["A ", "", ""]);
        assert!(buffer.handle_key(0x08));
        assert_eq!(buffer.as_str(), "A \n");
        buffer.clear();
        assert_eq!(buffer.as_str(), "");
        assert_eq!(buffer.cursor(), 0);
        assert!(!buffer.handle_key(0x08));
    }

    #[test]
    fn load_and_insert_respect_cap() {
        let mut buffer = EditorBuffer::new();
        let big = "x".repeat(MAX_LEN + 10);
        buffer.load(&big);
        assert_eq!(buffer.as_str().len(), MAX_LEN);
        assert_eq!(buffer.cursor(), MAX_LEN);
        assert!(!buffer.handle_key('z' as u32));
        assert_eq!(buffer.as_str().len(), MAX_LEN);

        let mut unicode = EditorBuffer::new();
        unicode.load(&"é".repeat(MAX_LEN));
        assert_eq!(unicode.as_str().len(), MAX_LEN);
        assert!(unicode.as_str().is_char_boundary(unicode.as_str().len()));
    }
}
