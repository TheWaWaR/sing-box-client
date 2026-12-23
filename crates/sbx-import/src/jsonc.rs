//! UTF-8-safe JSONC (comments + trailing commas) preprocessor.

/// Strips UTF-8 BOM, `//` line comments, `/* ... */` block comments, and trailing commas
/// before `}` or `]` while preserving string literals and line count.
pub fn strip_jsonc(input: &str) -> String {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let no_comments = strip_comments(input);
    strip_trailing_commas(&no_comments)
}

fn strip_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;

    while i < len {
        if in_string {
            let b = bytes[i];
            if b == b'\\' && i + 1 < len {
                // Copy backslash and the next UTF-8 char intact.
                out.push('\\');
                i += 1;
                let ch = input[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_string = false;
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

        // Line comment: // ...
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }

        // Block comment: /* ... */
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                let ch = input[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
            if closed {
                // Emit a separating space so adjacent tokens (e.g. `1/*c*/2`) do not fuse.
                out.push(' ');
            } else {
                // Preserve an invalid token so downstream JSON parsing rejects unterminated `/*`.
                out.push_str("/*");
            }
            continue;
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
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
