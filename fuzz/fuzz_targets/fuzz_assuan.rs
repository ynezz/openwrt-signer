#![no_main]

use libfuzzer_sys::fuzz_target;
use openwrt_signer::assuan::{escape_assuan_data, parse_chv_status, unescape_assuan_data};

fuzz_target!(|data: &[u8]| {
    let mut out = Vec::new();
    let _ = unescape_assuan_data(data, &mut out);

    let escaped = escape_assuan_data(data);
    let mut roundtrip = Vec::new();
    unescape_assuan_data(escaped.as_bytes(), &mut roundtrip).expect("escaped Assuan failed decode");
    assert_eq!(roundtrip.as_slice(), data);

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_chv_status(s);
    }
});
