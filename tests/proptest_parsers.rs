use openwrt_signer::assuan::{
    escape_assuan_data, format_assuan_data_line_zeroizing, parse_chv_status, unescape_assuan_data,
};
use openwrt_signer::config::DaemonConfig;
use openwrt_signer::crypto::{
    ADB_SIGN_V0_INPUT_LEN, APK_DIGEST_SHA512, encode_minimal_der_ecdsa, parse_gcrypt_ecdsa_sexp,
    parse_strict_der_ecdsa, validate_apk_payload,
};
use openwrt_signer::protocol::{
    MAX_HEADER_LEN, encode_headers, parse_headers, validate_request_headers,
};
use p256::ecdsa::Signature;
use proptest::prelude::*;
use std::collections::BTreeMap;

/// NIST P-256 curve order `n` (big-endian).
const P256_ORDER_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn valid_header_key_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            prop::char::range('a', 'z'),
            prop::char::range('0', '9'),
            Just('_'),
        ],
        1..=24,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn printable_ascii_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(0x20u8..=0x7eu8, 0..=64)
        .prop_map(|bytes| String::from_utf8(bytes).unwrap())
}

fn valid_p256_scalar_strategy() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>().prop_map(|mut s| {
        if s == [0u8; 32] {
            s[31] = 1;
        }
        if s >= P256_ORDER_N {
            // Clear top byte so scalar is strictly < n and still non-zero
            s[0] = 0;
            if s == [0u8; 32] {
                s[31] = 1;
            }
        }
        s
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parse_headers_never_panics_on_arbitrary_bytes(raw in prop::collection::vec(any::<u8>(), 0..=4200)) {
        if let Ok(map) = parse_headers(&raw) {
            prop_assert!(!raw.is_empty() && raw.len() <= MAX_HEADER_LEN);
            prop_assert_eq!(raw.last().copied(), Some(b'\n'));
            let _ = validate_request_headers(&map);
        }
    }

    #[test]
    fn encode_then_parse_headers_roundtrips(
        entries in prop::collection::btree_map(valid_header_key_strategy(), printable_ascii_strategy(), 1..=12)
    ) {
        let pairs: Vec<(&str, &str)> = entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let encoded = encode_headers(&pairs).unwrap();
        let decoded = parse_headers(&encoded).unwrap();
        let expected: BTreeMap<String, String> = entries;
        prop_assert_eq!(decoded, expected);
    }

    #[test]
    fn validate_apk_payload_enforces_exact_policy_invariants(
        body in prop::collection::vec(any::<u8>(), 0..=128),
        key_id in any::<[u8; 16]>(),
        allowed_schemas in prop::collection::vec(any::<u32>(), 0..=4),
    ) {
        if let Ok(schema) = validate_apk_payload(&body, &key_id, &allowed_schemas) {
            prop_assert_eq!(body.len(), ADB_SIGN_V0_INPUT_LEN);
            prop_assert_eq!(u32::from_le_bytes([body[0], body[1], body[2], body[3]]), schema);
            prop_assert!(allowed_schemas.contains(&schema));
            prop_assert_eq!(body[4], 0);
            prop_assert_eq!(body[5], APK_DIGEST_SHA512);
            prop_assert_eq!(&body[6..22], &key_id[..]);
        }
    }

    #[test]
    fn parse_strict_der_ecdsa_matches_p256_and_canonical_reencode(
        raw in prop::collection::vec(any::<u8>(), 0..=96)
    ) {
        if let Ok(rs) = parse_strict_der_ecdsa(&raw) {
            // Must be accepted by p256's ASN.1 DER parser with identical (r || s)
            let p256_sig = Signature::from_der(&raw).expect("strict DER must be accepted by p256");
            let sig_bytes = p256_sig.to_bytes();
            prop_assert_eq!(&sig_bytes[..], &rs[..]);

            // Re-encoding must reproduce the exact input bytes (strict minimalism proof)
            let reencoded = encode_minimal_der_ecdsa(&rs[..32], &rs[32..64]).unwrap();
            prop_assert_eq!(reencoded, raw);
        }
    }

    #[test]
    fn encode_minimal_der_ecdsa_roundtrips_for_all_valid_scalars(
        r in valid_p256_scalar_strategy(),
        s in valid_p256_scalar_strategy(),
        r_lead_zeros in 0usize..=4,
        s_lead_zeros in 0usize..=4,
    ) {
        let mut r_in = vec![0u8; r_lead_zeros];
        r_in.extend_from_slice(&r);
        let mut s_in = vec![0u8; s_lead_zeros];
        s_in.extend_from_slice(&s);

        let der = encode_minimal_der_ecdsa(&r_in, &s_in).unwrap();
        let rs = parse_strict_der_ecdsa(&der).unwrap();
        prop_assert_eq!(&rs[..32], &r[..]);
        prop_assert_eq!(&rs[32..64], &s[..]);

        let p256_sig = Signature::from_der(&der).unwrap();
        let sig_bytes = p256_sig.to_bytes();
        prop_assert_eq!(&sig_bytes[..], &rs[..]);
    }

    #[test]
    fn parse_gcrypt_ecdsa_sexp_never_panics_and_roundtrips(
        raw in prop::collection::vec(any::<u8>(), 0..=256),
        r in prop::collection::vec(any::<u8>(), 1..=33),
        s in prop::collection::vec(any::<u8>(), 1..=33),
        swap_order in any::<bool>(),
    ) {
        if let Ok((pr, ps)) = parse_gcrypt_ecdsa_sexp(&raw) {
            let _ = encode_minimal_der_ecdsa(&pr, &ps);
        }

        let mut sexp = Vec::new();
        sexp.extend_from_slice(b"(7:sig-val(5:ecdsa");
        if swap_order {
            sexp.extend_from_slice(format!("(1:s{}:", s.len()).as_bytes());
            sexp.extend_from_slice(&s);
            sexp.extend_from_slice(format!(")(1:r{}:", r.len()).as_bytes());
            sexp.extend_from_slice(&r);
        } else {
            sexp.extend_from_slice(format!("(1:r{}:", r.len()).as_bytes());
            sexp.extend_from_slice(&r);
            sexp.extend_from_slice(format!(")(1:s{}:", s.len()).as_bytes());
            sexp.extend_from_slice(&s);
        }
        sexp.extend_from_slice(b")))");

        let (parsed_r, parsed_s) = parse_gcrypt_ecdsa_sexp(&sexp).unwrap();
        prop_assert_eq!(parsed_r, r);
        prop_assert_eq!(parsed_s, s);
    }

    #[test]
    fn assuan_escape_unescape_roundtrips_and_never_panics(
        raw in prop::collection::vec(any::<u8>(), 0..=512),
        chv in prop::collection::vec(any::<char>(), 0..=128).prop_map(|v| v.into_iter().collect::<String>()),
    ) {
        let mut scratch = Vec::new();
        let _ = unescape_assuan_data(&raw, &mut scratch);

        let escaped = escape_assuan_data(&raw);
        let mut roundtrip = Vec::new();
        unescape_assuan_data(escaped.as_bytes(), &mut roundtrip).unwrap();
        prop_assert_eq!(&roundtrip, &raw);

        // Also round-trip the exact production zeroizing D-line formatter.
        let prod_line = format_assuan_data_line_zeroizing(&raw);
        prop_assert!(prod_line.starts_with(b"D "));
        prop_assert_eq!(prod_line.last().copied(), Some(b'\n'));
        let mut prod_roundtrip = Vec::new();
        unescape_assuan_data(&prod_line[2..prod_line.len() - 1], &mut prod_roundtrip).unwrap();
        prop_assert_eq!(prod_roundtrip, raw);

        let _ = parse_chv_status(&chv);
    }

    #[test]
    fn daemon_config_parse_never_panics_on_arbitrary_text(
        input in prop::collection::vec(any::<char>(), 0..=512).prop_map(|v| v.into_iter().collect::<String>())
    ) {
        let _ = DaemonConfig::parse(&input, None);
    }
}
