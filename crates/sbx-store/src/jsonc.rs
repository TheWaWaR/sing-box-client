//! Spec-accurate JSONC preprocessor (comments + trailing commas).

/// Strips `//` line comments, `/* ... */` block comments, and trailing commas
/// before `}` or `]` from JSONC input while preserving string literals
/// (including escaped quotes and backslashes) and line breaks so `serde_json`
/// error line numbers remain accurate.
///
/// An unterminated block comment (`/*` without a matching `*/`) is left intact
/// so downstream `serde_json` parsing reports a syntax error rather than
/// silently truncating the document.
pub fn strip_jsonc_comments(input: &str) -> String {
    let no_comments = strip_comments_only(input);
    strip_trailing_commas(&no_comments)
}

fn strip_comments_only(input: &str) -> String {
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

fn strip_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;
    let mut last_sig: Option<u8> = None;

    while i < len {
        if in_string {
            let b = bytes[i];
            if b == b'\\' && i + 1 < len {
                out.push('\\');
                i += 1;
                let ch = input[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_string = false;
                last_sig = Some(b'"');
                out.push('"');
                i += 1;
                continue;
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        if bytes[i] == b',' {
            // Only drop a trailing comma if it follows an actual element/member
            // (never turn invalid `[,]`, `{,}`, `[1,,]`, or `{"a":,}` into valid JSON).
            let precedes_valid_value = !matches!(
                last_sig,
                None | Some(b'[') | Some(b'{') | Some(b',') | Some(b':')
            );
            if precedes_valid_value {
                let mut j = i + 1;
                while j < len && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                if j < len && (bytes[j] == b'}' || bytes[j] == b']') {
                    i += 1;
                    continue;
                }
            }
            last_sig = Some(b',');
            out.push(',');
            i += 1;
            continue;
        }

        let b = bytes[i];
        if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            last_sig = Some(b);
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}
