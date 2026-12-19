#![no_main]

use libfuzzer_sys::fuzz_target;
use openwrt_signer::crypto::{encode_minimal_der_ecdsa, parse_strict_der_ecdsa};
use p256::ecdsa::Signature;

fuzz_target!(|data: &[u8]| {
    if let Ok(rs) = parse_strict_der_ecdsa(data) {
        // Any DER accepted by our strict parser must also be accepted by p256 with identical (r||s)
        let sig = Signature::from_der(data).expect("strict DER rejected by p256");
        let sig_bytes = sig.to_bytes();
        assert_eq!(&sig_bytes[..], &rs[..]);

        // Re-encoding must reproduce exact minimal DER bytes
        let reencoded =
            encode_minimal_der_ecdsa(&rs[..32], &rs[32..64]).expect("canonical re-encode failed");
        assert_eq!(reencoded.as_slice(), data);
    }
});
