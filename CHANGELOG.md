# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-02

Two-factor authentication for Laravel for Rust.

**Added**
- `TwoFactor`, taken as a handler argument, which makes secrets, `otpauth://` URLs, QR codes as SVG and codes, and checks the codes users type.
- `verify_once`, which lets a code pass once per user, and earlier codes not at all.
- `Secret`, which reads and writes base32, and reads the 10-byte secrets Fortify and google2fa made.
- `RecoveryCodes`, eight single-use codes that replace themselves when used.
- `TwoFactorServiceProvider` and `TwoFactorConfig`, for issuer, digits, period, window, algorithm and secret size, read from `TWO_FACTOR_*` variables. The application won't start with a config no authenticator app can show.
- `verify_once` checks one code at a time per user, so codes sent at once can't both pass.
- The test vectors of RFC 4226 and RFC 6238, for SHA1, SHA256 and SHA512, run with `cargo test`.
