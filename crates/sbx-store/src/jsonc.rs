//! Spec-accurate JSONC comment stripper.

/// Strips `//` line comments and `/* ... */` block comments from JSONC input
/// while preserving string literals (including escaped quotes and backslashes)
/// and line breaks so `serde_json` error line numbers remain accurate.
///
/// An unterminated block comment (`/*` without a matching `*/`) is left intact
/// so downstream `serde_json` parsing reports a syntax error rather than
/// silently truncating the document.
pub fn strip_jsonc_comments(input: &str) -> String {
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0;

    while i < len {
        match bytes[i] {
            b'"' => {
                out.push(b'"');
                i += 1;
                while i < len {
                    let b = bytes[i];
                    out.push(b);
                    i += 1;
                    if b == b'\\' {
                        if i < len {
                            out.push(bytes[i]);
                            i += 1;
                        }
                    } else if b == b'"' {
                        break;
                    }
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                let mut j = i + 2;
                let mut closed = false;
                while j + 1 < len {
                    if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                        closed = true;
                        break;
                    }
                    j += 1;
                }
                if !closed {
                    out.extend_from_slice(&bytes[i..]);
                    break;
                }
                out.push(b' ');
                for &b in &bytes[i + 2..j] {
                    if b == b'\n' || b == b'\r' {
                        out.push(b);
                    }
                }
                i = j + 2;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }

    String::from_utf8(out).expect("JSONC comment stripping preserves UTF-8 validity")
}
