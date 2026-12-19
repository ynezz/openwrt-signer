#![no_main]

use libfuzzer_sys::fuzz_target;
use openwrt_signer::crypto::{ADB_SCHEMA_INDEX, validate_apk_payload};
use openwrt_signer::protocol::{ParsedRequest, parse_headers, validate_request_headers};

fuzz_target!(|data: &[u8]| {
    if let Ok(headers) = parse_headers(data) {
        if let Ok(ParsedRequest::ApkSign { key_id, .. }) = validate_request_headers(&headers) {
            let _ = validate_apk_payload(data, &key_id, &[ADB_SCHEMA_INDEX]);
        }
    }
    // Also fuzz validate_apk_payload directly on raw inputs
    let dummy_id = [0x42u8; 16];
    let _ = validate_apk_payload(data, &dummy_id, &[ADB_SCHEMA_INDEX]);
});
