//! Bounded structural parsing for raster request bodies.

use base64::Engine as _;

/// Decode and validate complete image data URIs before inspecting their
/// metadata. Other text remains unchanged and is still evaluated normally.
pub(super) fn embedded_images(input: &str) -> Result<(String, Vec<Vec<u8>>), ()> {
    static DATA_URI: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)data:image/(jpeg|png|gif|webp|bmp);base64,([A-Za-z0-9+/=]+)")
            .unwrap()
    });
    let mut output = String::with_capacity(input.len());
    let mut images = Vec::new();
    let mut end = 0;
    for capture in DATA_URI.captures_iter(input) {
        let whole = capture.get(0).ok_or(())?;
        let media = format!(
            "image/{}",
            capture.get(1).ok_or(())?.as_str().to_ascii_lowercase()
        );
        let data = base64::engine::general_purpose::STANDARD
            .decode(capture.get(2).ok_or(())?.as_str())
            .map_err(|_| ())?;
        let metadata = inspectable_image(&data, &media)?;
        output.push_str(&input[end..whole.start()]);
        output.push_str(&String::from_utf8_lossy(&metadata));
        images.push(data);
        end = whole.end();
    }
    output.push_str(&input[end..]);
    Ok((output, images))
}

pub fn raster_media(media: &str) -> Option<&'static str> {
    let value = media.split(';').next()?.trim();
    [
        "image/jpeg",
        "image/png",
        "image/gif",
        "image/webp",
        "image/bmp",
    ]
    .into_iter()
    .find(|candidate| candidate.eq_ignore_ascii_case(value))
}

pub(super) fn inspectable_image(body: &[u8], media: &str) -> Result<Vec<u8>, ()> {
    if media == "image/jpeg" {
        return super::jpeg::inspectable_jpeg(body);
    }
    static PHP_SHORT: std::sync::LazyLock<regex::bytes::Regex> = std::sync::LazyLock::new(|| {
        regex::bytes::Regex::new(
            r"(?i)<\?\s*(?:echo|print|eval|include|require|system|exec|shell_exec|passthru)\b",
        )
        .unwrap()
    });
    if body.windows(5).any(|w| w.eq_ignore_ascii_case(b"<?php"))
        || body.windows(3).any(|w| w == b"<?=")
        || PHP_SHORT.is_match(body)
    {
        return Err(());
    }
    let mut out = body.to_vec();
    match media {
        "image/png" => png(body, &mut out)?,
        "image/gif" => gif(body, &mut out)?,
        "image/webp" => webp(body, &mut out)?,
        "image/bmp" => bmp(body, &mut out)?,
        _ => return Err(()),
    }
    if out.windows(2).any(|w| w == b"<?") {
        return Err(());
    }
    for b in &mut out {
        if !b.is_ascii_graphic() && !b.is_ascii_whitespace() {
            *b = b' ';
        }
    }
    Ok(out)
}

fn bmp(b: &[u8], out: &mut [u8]) -> Result<(), ()> {
    if b.len() < 54 || &b[..2] != b"BM" {
        return Err(());
    }
    let le32 = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let le16 = |at: usize| u16::from_le_bytes(b[at..at + 2].try_into().unwrap());
    let file_size = le32(2) as usize;
    let offset = le32(10) as usize;
    let dib = le32(14) as usize;
    if file_size != b.len()
        || dib < 40
        || 14usize.checked_add(dib).is_none_or(|v| v > offset)
        || offset > b.len()
    {
        return Err(());
    }
    let width = le32(18) as i32;
    let height = le32(22) as i32;
    let bits = le16(28);
    if width <= 0
        || height == 0
        || height == i32::MIN
        || le16(26) != 1
        || !matches!(bits, 1 | 4 | 8 | 16 | 24 | 32)
        || le32(30) != 0
    {
        return Err(());
    }
    let row = (width as usize)
        .checked_mul(bits as usize)
        .and_then(|v| v.checked_add(31))
        .map(|v| (v / 32) * 4)
        .ok_or(())?;
    let image_size = row.checked_mul(height.unsigned_abs() as usize).ok_or(())?;
    if offset.checked_add(image_size) != Some(b.len()) {
        return Err(());
    }
    out[14 + dib..].fill(b' ');
    Ok(())
}

fn png(b: &[u8], out: &mut [u8]) -> Result<(), ()> {
    if !b.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(());
    }
    let mut i = 8usize;
    let mut header = false;
    let mut data = false;
    while i < b.len() {
        if i + 12 > b.len() {
            return Err(());
        }
        let n = u32::from_be_bytes(b[i..i + 4].try_into().map_err(|_| ())?) as usize;
        let end = i
            .checked_add(12)
            .and_then(|v| v.checked_add(n))
            .filter(|v| *v <= b.len())
            .ok_or(())?;
        let typ = &b[i + 4..i + 8];
        let expected = u32::from_be_bytes(b[end - 4..end].try_into().map_err(|_| ())?);
        if crc32fast::hash(&b[i + 4..end - 4]) != expected {
            return Err(());
        }
        // Chunk framing and checksums are binary, not textual metadata.
        out[i..i + 8].fill(b' ');
        out[end - 4..end].fill(b' ');
        if !header {
            if typ != b"IHDR"
                || n != 13
                || b[i + 8..i + 12] == [0, 0, 0, 0]
                || b[i + 12..i + 16] == [0, 0, 0, 0]
                || b[i + 18] != 0
                || b[i + 19] != 0
                || b[i + 20] > 1
            {
                return Err(());
            }
            header = true;
        } else if typ == b"IHDR" {
            return Err(());
        }
        if typ == b"IDAT" {
            data = true;
            out[i + 8..end - 4].fill(b' ');
        }
        if matches!(
            typ,
            b"IHDR"
                | b"PLTE"
                | b"tRNS"
                | b"gAMA"
                | b"cHRM"
                | b"sRGB"
                | b"pHYs"
                | b"acTL"
                | b"fcTL"
                | b"IEND"
        ) {
            out[i + 8..end - 4].fill(b' ');
        }
        // Compressed textual metadata cannot be inspected as plaintext here.
        if typ == b"zTXt" {
            return Err(());
        }
        if typ == b"iTXt" {
            let payload = &b[i + 8..end - 4];
            let separator = payload.iter().position(|byte| *byte == 0).ok_or(())?;
            if payload.get(separator + 1) != Some(&0) {
                return Err(());
            }
        }
        if typ == b"fdAT" {
            if n < 4 {
                return Err(());
            }
            out[i + 12..end - 4].fill(b' ');
        }
        if typ == b"IEND" {
            return if n == 0 && data && end == b.len() {
                Ok(())
            } else {
                Err(())
            };
        }
        i = end;
    }
    Err(())
}

fn subblocks(b: &[u8], out: &mut [u8], i: &mut usize, hide: bool) -> Result<(), ()> {
    loop {
        let n = *b.get(*i).ok_or(())? as usize;
        *i += 1;
        if n == 0 {
            return Ok(());
        }
        let end = i.checked_add(n).filter(|end| *end <= b.len()).ok_or(())?;
        if hide {
            out[*i..end].fill(b' ');
        }
        *i = end;
    }
}

fn gif(b: &[u8], out: &mut [u8]) -> Result<(), ()> {
    if b.len() < 13
        || !matches!(&b[..6], b"GIF87a" | b"GIF89a")
        || b[6..8] == [0, 0]
        || b[8..10] == [0, 0]
    {
        return Err(());
    }
    let mut i = 13usize;
    let packed = b[10];
    if packed & 0x80 != 0 {
        i += 3 * (1usize << ((packed & 7) + 1));
    }
    if i > b.len() {
        return Err(());
    }
    out[13..i].fill(b' ');
    let mut frame = false;
    while i < b.len() {
        match b[i] {
            0x3b => {
                return if frame && i + 1 == b.len() {
                    Ok(())
                } else {
                    Err(())
                };
            }
            0x21 => {
                if i + 2 > b.len() {
                    return Err(());
                }
                i += 2;
                subblocks(b, out, &mut i, false)?;
            }
            0x2c => {
                if i + 10 > b.len() {
                    return Err(());
                }
                let flags = b[i + 9];
                i += 10;
                if flags & 0x80 != 0 {
                    let end = i
                        .checked_add(3 * (1usize << ((flags & 7) + 1)))
                        .filter(|end| *end <= b.len())
                        .ok_or(())?;
                    out[i..end].fill(b' ');
                    i = end;
                }
                if i >= b.len() || !(2..=8).contains(&b[i]) {
                    return Err(());
                }
                i += 1;
                subblocks(b, out, &mut i, true)?;
                frame = true;
            }
            _ => return Err(()),
        }
    }
    Err(())
}

fn webp_chunks(b: &[u8], out: &mut [u8], start: usize, end: usize) -> Result<bool, ()> {
    let mut i = start;
    let mut image = false;
    while i < end {
        if i + 8 > end {
            return Err(());
        }
        let kind = &b[i..i + 4];
        let n = u32::from_le_bytes(b[i + 4..i + 8].try_into().map_err(|_| ())?) as usize;
        let data = i + 8;
        let limit = data.checked_add(n).filter(|x| *x <= end).ok_or(())?;
        let next = limit.checked_add(n & 1).filter(|x| *x <= end).ok_or(())?;
        if kind == b"VP8 " || kind == b"VP8L" || kind == b"ALPH" {
            if n == 0
                || (kind == b"VP8 " && (n < 10 || &b[data + 3..data + 6] != b"\x9d\x01\x2a"))
                || (kind == b"VP8L" && (n < 5 || b[data] != 0x2f))
            {
                return Err(());
            }
            out[data..limit].fill(b' ');
            if kind != b"ALPH" {
                image = true;
            }
        } else if kind == b"ANMF" {
            if n < 16 || !webp_chunks(b, out, data + 16, limit)? {
                return Err(());
            }
            image = true;
        }
        i = next;
    }
    Ok(image)
}
fn webp(b: &[u8], out: &mut [u8]) -> Result<(), ()> {
    if b.len() < 12 || &b[..4] != b"RIFF" || &b[8..12] != b"WEBP" {
        return Err(());
    }
    let n = u32::from_le_bytes(b[4..8].try_into().map_err(|_| ())?) as usize;
    if n.checked_add(8) != Some(b.len()) || !webp_chunks(b, out, 12, b.len())? {
        return Err(());
    }
    Ok(())
}
