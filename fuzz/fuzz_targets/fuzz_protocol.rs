#![no_main]

use libfuzzer_sys::fuzz_target;
use openwrt_signer::crypto::{decode_apk_key_id, validate_apk_payload, ADB_SCHEMA_INDEX};
use openwrt_signer::protocol::{parse_headers, validate_request_headers};

fuzz_target!(|data: &[u8]| {
    if let Ok(headers) = parse_headers(data) {
        if let Ok(op) = validate_request_headers(&headers) {
            if op == "apk_sign" {
                if let Some(kid_str) = headers.get("key_id") {
                    if let Ok(kid) = decode_apk_key_id(kid_str) {
                        let _ = validate_apk_payload(data, &kid, &[ADB_SCHEMA_INDEX]);
                    }
                }
            }
        }
    }
    // Also fuzz validate_apk_payload directly on raw inputs
    let dummy_id = [0x42u8; 16];
    let _ = validate_apk_payload(data, &dummy_id, &[ADB_SCHEMA_INDEX]);
});
