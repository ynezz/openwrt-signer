#![no_main]

use libfuzzer_sys::fuzz_target;
use openwrt_signer::assuan::{
    format_assuan_data_line_zeroizing, parse_chv_status, unescape_assuan_data,
};

fuzz_target!(|data: &[u8]| {
    let mut out = Vec::new();
    let _ = unescape_assuan_data(data, &mut out);

    let line = format_assuan_data_line_zeroizing(data);
    assert!(line.starts_with(b"D ") && line.ends_with(b"\n"));
    let mut roundtrip = Vec::new();
    unescape_assuan_data(&line[2..line.len() - 1], &mut roundtrip)
        .expect("escaped Assuan failed decode");
    assert_eq!(roundtrip.as_slice(), data);

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_chv_status(s);
    }
});
