//! Encoding-agnostic line splitter for child-process pipes.
//!
//! Intel PresentMon 2.x writes its console/stdout output through the wide CRT, so a piped
//! `--output_stdout` stream is UTF-16LE with a `FF FE` byte-order mark, not UTF-8. Reading it with
//! `BufRead::lines()` fails on the very first line (the BOM is invalid UTF-8) and silently drops
//! every CSV row. This decoder sniffs the encoding from the first bytes (BOM or NUL pattern),
//! decodes incrementally across arbitrary read boundaries, and yields complete lines.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[derive(Debug, Default)]
pub struct StreamLineDecoder {
    encoding: Option<StreamEncoding>,
    raw: Vec<u8>,
    text: String,
}

impl StreamLineDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn encoding(&self) -> Option<StreamEncoding> {
        self.encoding
    }

    /// Feeds raw pipe bytes; returns every line completed by them (without `\r\n`).
    pub fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.raw.extend_from_slice(bytes);
        if self.encoding.is_none() && !self.sniff(false) {
            return Vec::new();
        }
        self.decode_available(false);
        self.take_lines(false)
    }

    /// Flushes whatever is buffered at EOF (a trailing line without a newline).
    pub fn finish(&mut self) -> Vec<String> {
        if self.encoding.is_none() {
            self.sniff(true);
        }
        self.decode_available(true);
        self.take_lines(true)
    }

    /// Detects the encoding and strips a BOM. Returns false while more bytes are needed.
    fn sniff(&mut self, at_eof: bool) -> bool {
        let r = &self.raw;
        let (enc, bom) = if r.starts_with(&[0xFF, 0xFE]) {
            (StreamEncoding::Utf16Le, 2)
        } else if r.starts_with(&[0xFE, 0xFF]) {
            (StreamEncoding::Utf16Be, 2)
        } else if r.starts_with(&[0xEF, 0xBB, 0xBF]) {
            (StreamEncoding::Utf8, 3)
        } else if !at_eof && (r.len() < 2 || (r.len() < 3 && r.starts_with(&[0xEF, 0xBB]))) {
            return false;
        } else if r.len() >= 2 && r[0] != 0 && r[1] == 0 {
            (StreamEncoding::Utf16Le, 0)
        } else if r.len() >= 2 && r[0] == 0 && r[1] != 0 {
            (StreamEncoding::Utf16Be, 0)
        } else {
            (StreamEncoding::Utf8, 0)
        };
        self.raw.drain(..bom);
        self.encoding = Some(enc);
        true
    }

    fn decode_available(&mut self, at_eof: bool) {
        match self.encoding {
            Some(StreamEncoding::Utf8) | None => self.decode_utf8(at_eof),
            Some(enc) => self.decode_utf16(enc == StreamEncoding::Utf16Le, at_eof),
        }
    }

    fn decode_utf8(&mut self, at_eof: bool) {
        loop {
            match std::str::from_utf8(&self.raw) {
                Ok(s) => {
                    self.text.push_str(s);
                    self.raw.clear();
                    return;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    // SAFETY-free: the prefix was just validated.
                    self.text.push_str(std::str::from_utf8(&self.raw[..valid]).unwrap_or_default());
                    match e.error_len() {
                        Some(bad) => {
                            self.text.push(char::REPLACEMENT_CHARACTER);
                            self.raw.drain(..valid + bad);
                        }
                        None => {
                            // Incomplete sequence at the end: keep it for the next read.
                            self.raw.drain(..valid);
                            if at_eof {
                                self.text.push(char::REPLACEMENT_CHARACTER);
                                self.raw.clear();
                            }
                            return;
                        }
                    }
                }
            }
        }
    }

    fn decode_utf16(&mut self, little_endian: bool, at_eof: bool) {
        let mut usable = self.raw.len() & !1;
        let unit_at = |b: &[u8], i: usize| -> u16 {
            if little_endian {
                u16::from_le_bytes([b[i], b[i + 1]])
            } else {
                u16::from_be_bytes([b[i], b[i + 1]])
            }
        };
        // Do not split a surrogate pair across reads.
        if !at_eof && usable >= 2 {
            let last = unit_at(&self.raw, usable - 2);
            if (0xD800..=0xDBFF).contains(&last) {
                usable -= 2;
            }
        }
        let units: Vec<u16> = (0..usable).step_by(2).map(|i| unit_at(&self.raw, i)).collect();
        self.text.extend(
            char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
        );
        self.raw.drain(..usable);
        if at_eof && !self.raw.is_empty() {
            self.text.push(char::REPLACEMENT_CHARACTER);
            self.raw.clear();
        }
    }

    fn take_lines(&mut self, at_eof: bool) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(pos) = self.text.find('\n') {
            let line: String = self.text.drain(..=pos).collect();
            out.push(clean_line(&line));
        }
        if at_eof && !self.text.is_empty() {
            let rest = std::mem::take(&mut self.text);
            out.push(clean_line(&rest));
        }
        out
    }
}

fn clean_line(line: &str) -> String {
    line.trim_end_matches(['\n', '\r'])
        .trim_start_matches('\u{FEFF}')
        .replace('\0', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le_with_bom(s: &str) -> Vec<u8> {
        let mut out = vec![0xFF, 0xFE];
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn feed_in_chunks(bytes: &[u8], chunk: usize) -> Vec<String> {
        let mut d = StreamLineDecoder::new();
        let mut lines = Vec::new();
        for c in bytes.chunks(chunk) {
            lines.extend(d.push(c));
        }
        lines.extend(d.finish());
        lines
    }

    #[test]
    fn decodes_presentmon_utf16le_stdout_split_at_odd_offsets() {
        let text = "Application,ProcessID,FrameTime\r\nxcl.exe,4420,33.33\r\nxcl.exe,4420,16.6";
        let bytes = utf16le_with_bom(text);
        for chunk in [1, 3, 7, 4096] {
            let lines = feed_in_chunks(&bytes, chunk);
            assert_eq!(
                lines,
                vec!["Application,ProcessID,FrameTime", "xcl.exe,4420,33.33", "xcl.exe,4420,16.6"],
                "chunk size {chunk}"
            );
        }
    }

    #[test]
    fn detects_utf16le_without_bom_and_keeps_surrogate_pairs() {
        let mut bytes = Vec::new();
        for u in "a\u{1F600}b\n".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(feed_in_chunks(&bytes, 3), vec!["a\u{1F600}b"]);
    }

    #[test]
    fn passes_utf8_through_with_or_without_bom() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice("caf\u{e9},1\nrow,2\n".as_bytes());
        assert_eq!(feed_in_chunks(&bytes, 1), vec!["caf\u{e9},1", "row,2"]);
        assert_eq!(feed_in_chunks(b"plain\r\nascii", 2), vec!["plain", "ascii"]);
        let mut d = StreamLineDecoder::new();
        d.push(b"x\n");
        assert_eq!(d.encoding(), Some(StreamEncoding::Utf8));
    }

    #[test]
    fn invalid_bytes_do_not_stop_the_stream() {
        let lines = feed_in_chunks(b"ok\n\xFFbad\nnext\n", 4);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2], "next");
    }
}
