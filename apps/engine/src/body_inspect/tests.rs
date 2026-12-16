use super::*;

#[test]
fn multipart_reads_split_boundaries_and_inspects_names_and_decoded_fields() {
    let body = b"--sample\r\nContent-Disposition: form-data; name=\"image\"; filename*=UTF-8''cover%20page.jpg\r\n\r\nignored-binary\r\n--sample\r\nContent-Disposition: form-data; name=\"description\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhel=6Co=\r\nworld\r\n--sample--\r\n";
    let mut seen = Vec::new();
    let mut inspect = |bytes: &[u8]| {
        seen.push(String::from_utf8_lossy(bytes).into_owned());
        Ok::<_, ()>(())
    };
    for size in 1..=20 {
        let mut scanner = Multipart::new("sample");
        for (index, chunk) in body.chunks(size).enumerate() {
            scanner
                .push(chunk, (index + 1) * size >= body.len(), &mut inspect)
                .unwrap();
        }
    }
    for [filename, file, field] in seen.as_chunks::<3>().0 {
        assert_eq!(filename, "image= filename=cover page.jpg");
        assert_eq!(file, "ignored-binary");
        assert_eq!(field, "description=helloworld");
    }
    assert_eq!(seen.len(), 60);
}

#[test]
fn multipart_image_is_sent_complete_across_boundaries() {
    use base64::Engine as _;
    let image = include_bytes!("../rules/image_regression.png");
    let mut body=b"--sample\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.png\"\r\nContent-Type: image/png\r\n\r\n".to_vec();
    body.extend_from_slice(image);
    body.extend_from_slice(b"\r\n--sample--\r\n");
    for size in [1, 7, 1024, 8192] {
        let mut scanner = Multipart::new("sample");
        let mut samples = Vec::new();
        for (index, chunk) in body.chunks(size).enumerate() {
            scanner
                .push(chunk, (index + 1) * size >= body.len(), &mut |s| {
                    samples.push(s.to_vec());
                    Ok::<_, ()>(())
                })
                .unwrap();
        }
        assert_eq!(samples.len(), 2);
        let encoded = std::str::from_utf8(&samples[1])
            .unwrap()
            .strip_prefix("data:image/png;base64,")
            .unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap(),
            image
        );
    }
}

#[test]
fn text_inspection_includes_matches_across_window_boundaries() {
    let mut window = Window::default();
    let mut inspect = |bytes: &[u8]| {
        if memchr::memmem::find(bytes, b"fixture-marker").is_some() {
            Err(())
        } else {
            Ok(())
        }
    };
    window.push(&vec![b'a'; WINDOW - 4], &mut inspect).unwrap();
    window.push(b"fixture-", &mut inspect).unwrap();
    window.push(b"marker", &mut inspect).unwrap();
    assert!(matches!(
        window.finish(&mut inspect),
        Err(Failure::Blocked(()))
    ));
}

#[test]
fn truncated_multipart_is_rejected() {
    let mut scanner = Multipart::new("sample");
    let body = b"--sample\r\nContent-Disposition: form-data; name=x\r\n\r\ntruncated";
    let mut inspect = |_: &[u8]| Ok::<_, ()>(());
    assert!(matches!(
        scanner.push(body, true, &mut inspect),
        Err(Failure::Invalid)
    ));
}
