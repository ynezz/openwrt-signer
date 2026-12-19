# openwrt-signer

Policy-enforcing hardware signing daemon and client for OpenWrt Buildbot
APK repository indexes (`packages.adb`) and detached GPG signatures.

`openwrt-signer` runs on the Buildbot host under the `locksmith` user and
exposes a narrow Unix domain socket to buildmaster containers so containers
never need direct access to `gpg-agent` (`S.gpg-agent`) or unrestricted
smartcard operations.

## Architecture

- **Single static binary (multi-call):**
  - `openwrt-signer serve --config /etc/openwrt-signer/config.ini` — host daemon (`Type=notify`, `SO_PEERCRED` UID authorization, bounded concurrency/memory/timeouts, audit logging).
  - `openwrt-signer unlock --config /etc/openwrt-signer/config.ini` — interactive host-side Nitrokey 3 PIN unlock covering both OpenPGP PW1 `0x81` (SIG) and `0x82` (AUT) with zero automatic PIN retries.
  - `openwrt-signer status [--socket <path>]` — queries card presence, serial match, retry counters, slot states, and configured keys.
  - `openwrt-signer sign-apk --digest sha512 --key-id <32-hex>` — signs an 86-byte `adb_sign_v0` index payload from stdin and writes minimal RFC 3279 DER ECDSA bytes to stdout.
  - `openwrt-signer sign-gpg --key-id <id> [--comment <text>]` — requests a detached ASCII-armored OpenPGP signature over stdin payload.
  - `openwrt-apk-signer <digest> <32-hex-key-id>` (symlink to `openwrt-signer`) — `apk adbsign --sign-cmd` compatible entrypoint.
- **Backends:**
  - `gpg-agent-p256`: talks directly to `locksmith`'s local `S.gpg-agent` via Assuan (`OPTION pinentry-mode=cancel`), verifies expected Nitrokey serial before `PKSIGN`, computes `SHA-512(body)[..32]` for P-256 ECDSA, encodes minimal DER (`<= 72 B`), and self-verifies against the configured public key before returning.
  - `local-pem-p256`: software P-256 key backend for automated testing and transitional rotation overlap.
  - `gpg_key`: invokes host `gpg --batch --pinentry-mode cancel --local-user <pinned_subkey_fpr>!` in an isolated process group with bounded timeout and guaranteed descendant reaping.

## Configuration

Example `/etc/openwrt-signer/config.ini`:

```ini
[daemon]
socket_path = /run/locksmith/signer/signer.sock
allowed_uids = 1000
status_uids = 0,1000,1007
gnupghome = /home/locksmith/.gnupg
gpg_agent_socket = /home/locksmith/.gnupg/S.gpg-agent
gpg_bin = /usr/bin/gpg
expected_card_serial = D276000124010304000FDA2EFB370000
max_connections = 16
max_total_payload_bytes = 67108864
max_gpg_payload_bytes = 16777216
request_timeout_secs = 30
queue_timeout_secs = 15
backend_timeout_secs = 10

[apk_key main-nk3]
backend = gpg-agent-p256
keygrip = 6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3
pubkey_path = /etc/openwrt-signer/apk-keys/main/nk3-aut.pub
key_id = 04fc989a44449ce3c32edd61bfc5ddd0
allowed_schemas = indx

[gpg_key main-sig]
pinned_subkey_fpr = E2D317B7649F3433A7AEB3E16F7EF4547F3C46E9
aliases = 0x1D53D1877742E911,E2D317B7649F3433A7AEB3E16F7EF4547F3C46E9
```

GPG `aliases` (and wire `gpg_detach_sign` `key_id` values) must be 1–128
characters from `[0-9A-Za-z_.!-]`.

## Building and Testing

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Static musl release build:

```bash
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --locked --target x86_64-unknown-linux-musl
```

Coverage-guided fuzzing (requires nightly Rust and `cargo-fuzz`):

```bash
cargo +nightly fuzz run fuzz_protocol
cargo +nightly fuzz run fuzz_der_ecdsa
cargo +nightly fuzz run fuzz_gcrypt_sexp
cargo +nightly fuzz run fuzz_assuan
cargo +nightly fuzz run fuzz_config
```

## Releases

Tagging `vX.Y.Z` triggers `.github/workflows/release.yml`, which verifies tests
and publishes statically linked `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl` binaries, tarballs, and `SHA256SUMS`.

## License

GPL-2.0-only
