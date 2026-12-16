//! Structural inspection of a complete JPEG body.
//!
//! Marker framing is validated, but coding tables and pixels are not decoded.

/// Returns a copy with entropy-coded bytes removed, while retaining segment
/// metadata for ordinary rule inspection. Invalid and trailing data are refused.
pub(super) fn inspectable_jpeg(bytes: &[u8]) -> Result<Vec<u8>, ()> {
    static PHP_SHORT: std::sync::LazyLock<regex::bytes::Regex> = std::sync::LazyLock::new(|| {
        regex::bytes::Regex::new(
            r"(?i)<\?\s*(?:echo|print|eval|include|require|system|exec|shell_exec|passthru)\b",
        )
        .unwrap()
    });
    if !bytes.starts_with(&[0xff, 0xd8]) {
        return Err(());
    }
    // Executable PHP tags are not meaningful in a JPEG, even inside a scan.
    if bytes
        .windows(5)
        .any(|window| window.eq_ignore_ascii_case(b"<?php"))
        || bytes.windows(3).any(|window| window == b"<?=")
        || PHP_SHORT.is_match(bytes)
    {
        return Err(());
    }
    let mut out = bytes.to_vec();
    let mut i = 2usize;
    let mut frame = false;
    let mut scan = false;
    while i < bytes.len() {
        if bytes[i] != 0xff {
            return Err(());
        }
        while i < bytes.len() && bytes[i] == 0xff {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(());
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xd9 {
            return if frame && scan && i == bytes.len() {
                // Short PHP tags in metadata must not be treated as harmless text.
                if out.windows(2).any(|window| window == b"<?") {
                    return Err(());
                }
                for byte in &mut out {
                    if !byte.is_ascii_graphic() && !byte.is_ascii_whitespace() {
                        *byte = b' ';
                    }
                }
                Ok(out)
            } else {
                Err(())
            };
        }
        if marker == 0x00 || marker == 0xd8 || (0xd0..=0xd7).contains(&marker) || marker == 0x01 {
            return Err(());
        }
        if i + 2 > bytes.len() {
            return Err(());
        }
        let length = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if length < 2 || i.checked_add(length).is_none_or(|end| end > bytes.len()) {
            return Err(());
        }
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            if length < 8 || bytes[i + 3..i + 5] == [0, 0] || bytes[i + 5..i + 7] == [0, 0] {
                return Err(());
            }
            let components = bytes[i + 7] as usize;
            if components == 0 || length != 8 + 3 * components {
                return Err(());
            }
            frame = true;
        }
        if marker == 0xda {
            if length < 6 {
                return Err(());
            }
            let components = bytes[i + 2] as usize;
            if components == 0 || length != 6 + 2 * components {
                return Err(());
            }
        }
        // Coding tables and frame/scan headers are binary, not metadata.
        // APP and comment segments remain visible to the textual rules.
        if !matches!(marker, 0xe0..=0xef | 0xfe) {
            out[i..i + length].fill(b' ');
        }
        i += length;
        if marker != 0xda {
            continue;
        }
        if !frame {
            return Err(());
        }
        scan = true;
        while i < bytes.len() {
            if bytes[i] != 0xff {
                out[i] = b' ';
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && bytes[i] == 0xff {
                i += 1;
            }
            if i == bytes.len() {
                return Err(());
            }
            if bytes[i] == 0x00 || (0xd0..=0xd7).contains(&bytes[i]) {
                out[start..=i].fill(b' ');
                i += 1;
            } else {
                i = start;
                break;
            }
        }
    }
    Err(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const JPEG: &[u8] = include_bytes!("jpeg_regression.jpg");
    #[test]
    fn rejects_fake_truncated_and_appended_files() {
        assert!(inspectable_jpeg(JPEG).is_ok());
        assert!(inspectable_jpeg(b"\xff\xd8\xff<?php echo 1;").is_err());
        assert!(inspectable_jpeg(b"\xff\xd8\xff\xc0\x00\x02\xff\xda\x00\x02\xff\xd9").is_err());
        assert!(inspectable_jpeg(&JPEG[..JPEG.len() - 1]).is_err());
        let mut appended = JPEG.to_vec();
        appended.extend_from_slice(b"<?php echo 1; ?>");
        assert!(inspectable_jpeg(&appended).is_err());
        let mut short_tag = JPEG[..JPEG.len() - 2].to_vec();
        short_tag.extend_from_slice(b"<? echo 1; ?>");
        short_tag.extend_from_slice(&[0xff, 0xd9]);
        assert!(inspectable_jpeg(&short_tag).is_err());
        let mut metadata = JPEG[..2].to_vec();
        let php = b"<?php echo 1; ?>";
        metadata.extend_from_slice(&[0xff, 0xfe]);
        metadata.extend_from_slice(&((php.len() + 2) as u16).to_be_bytes());
        metadata.extend_from_slice(php);
        metadata.extend_from_slice(&JPEG[2..]);
        assert!(inspectable_jpeg(&metadata).is_err());
    }
}
