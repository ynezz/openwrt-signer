#![no_main]

use libfuzzer_sys::fuzz_target;
use openwrt_signer::config::DaemonConfig;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = DaemonConfig::parse(s, None);
    }
});
