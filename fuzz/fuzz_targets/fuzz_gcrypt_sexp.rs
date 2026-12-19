#![no_main]

use libfuzzer_sys::fuzz_target;
use openwrt_signer::crypto::{
    encode_minimal_der_ecdsa, parse_gcrypt_ecdsa_sexp, parse_strict_der_ecdsa,
};

fuzz_target!(|data: &[u8]| {
    if let Ok((r, s)) = parse_gcrypt_ecdsa_sexp(data) {
        if let Ok(der) = encode_minimal_der_ecdsa(&r, &s) {
            let _ = parse_strict_der_ecdsa(&der).expect("encoded minimal DER failed strict parse");
        }
    }
});
