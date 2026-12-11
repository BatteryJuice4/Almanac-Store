//! Icons for the website: an app's `icon.pbm` (P1 or P4) as a 1-bit PNG.

/// CRC-32 (ISO 3309), as PNG and ZIP use it.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

/// Reads a PBM: (width, height, rows of bits, 1 = black, packed 8 to a byte).
pub fn read_pbm(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut i = 0;
    let mut token = |data: &[u8]| -> Option<String> {
        loop {
            while i < data.len() && data[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < data.len() && data[i] == b'#' {
                while i < data.len() && data[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            break;
        }
        let s = i;
        while i < data.len() && !data[i].is_ascii_whitespace() && data[i] != b'#' {
            i += 1;
        }
        (i > s).then(|| String::from_utf8_lossy(&data[s..i]).into_owned())
    };
    let magic = token(data)?;
    let w: u32 = token(data)?.parse().ok()?;
    let h: u32 = token(data)?.parse().ok()?;
    if w == 0 || h == 0 || w > 256 || h > 256 {
        return None;
    }
    let stride = w.div_ceil(8) as usize;
    let mut rows = vec![0u8; stride * h as usize];
    match magic.as_str() {
        "P4" => {
            let start = i + 1; // one whitespace byte after the height
            let n = rows.len();
            rows.copy_from_slice(data.get(start..start + n)?);
        }
        "P1" => {
            let mut n = 0usize;
            while n < (w * h) as usize {
                while i < data.len() && (data[i].is_ascii_whitespace()) {
                    i += 1;
                }
                if i < data.len() && data[i] == b'#' {
                    while i < data.len() && data[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                let c = *data.get(i)?;
                i += 1;
                let (x, y) = (n % w as usize, n / w as usize);
                match c {
                    b'1' => rows[y * stride + x / 8] |= 0x80 >> (x % 8),
                    b'0' => {}
                    _ => return None,
                }
                n += 1;
            }
        }
        _ => return None,
    }
    Some((w, h, rows))
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    let c = crc32(&out[start..]);
    out.extend_from_slice(&c.to_be_bytes());
}

/// A PBM as a PNG (1-bit greyscale), or None if it isn't a PBM.
pub fn pbm_to_png(pbm: &[u8]) -> Option<Vec<u8>> {
    let (w, h, rows) = read_pbm(pbm)?;
    let stride = w.div_ceil(8) as usize;
    let mut raw = Vec::with_capacity((stride + 1) * h as usize);
    for y in 0..h as usize {
        raw.push(0); // no filter
        raw.extend(rows[y * stride..(y + 1) * stride].iter().map(|b| !b)); // PNG: 0 is black
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[1, 0, 0, 0, 0]); // 1 bit, greyscale
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &miniz_oxide::deflate::compress_to_vec_zlib(&raw, 9));
    chunk(&mut out, b"IEND", &[]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbm() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let (w, h, rows) = read_pbm(b"P1\n# c\n3 2\n1 0 1\n0 1 0\n").unwrap();
        assert_eq!((w, h, rows), (3, 2, vec![0xa0, 0x40]));
        let (_, _, rows) = read_pbm(b"P4\n3 2\n\xa0\x40").unwrap();
        assert_eq!(rows, vec![0xa0, 0x40]);
        let png = pbm_to_png(b"P1 3 2 101010").unwrap();
        assert!(png.starts_with(b"\x89PNG"));
        assert!(read_pbm(b"P1 3 2 10").is_none());
    }
}
