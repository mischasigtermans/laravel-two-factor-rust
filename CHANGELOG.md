# Changelog

All notable changes to this project are documented in this file.

## Unreleased

**Fixed**
- `verify_once` no longer relies on a cache lock. Each period gets a mark that the store adds atomically, so a code passes once even when a request outlives its lock, and an older write can't reopen a code.
- `TwoFactorServiceProvider` refuses to start when the default cache store is `discard`, which would let `verify_once` pass a code any number of times.
- `TwoFactorConfig::validate` refuses a period over a day (86400 seconds), which could overflow how long a code stays valid.
- `TwoFactorConfig::validate` refuses an issuer with a `:`, which the `otpauth://` label uses to split the issuer from the account. The service provider checks `APP_NAME` too when it stands in for the issuer.
- Reading a base32 secret refuses a length or last character no bytes encode to, such as 17 characters, instead of dropping the extra bits.

**Changed**
- Codes and recovery codes are compared with the `subtle` crate.
- `qr_code_svg` says its SVG is at least 192 pixels wide.
- The README confirms two-factor with the code the user types, limits tries before `verify_once`, and redeems recovery codes in a transaction that locks the user's row.
- The README says which cache stores `verify_once` works with.

**Added**
- `try_qr_code_svg`, which returns `Error::QrCode` for a URL too long for a QR code, where `qr_code_svg` panics.
- `MAX_PERIOD`, the longest period a config may have.

## [0.1.0] - 2026-12-02

Two-factor authentication for Laravel for Rust.

**Added**
- `TwoFactor`, taken as a handler argument, which makes secrets, `otpauth://` URLs, QR codes as SVG and codes, and checks the codes users type.
- `verify_once`, which lets a code pass once per user: one use per period, and earlier codes not at all.
- `Secret`, which reads and writes base32, and reads the 10-byte secrets Fortify and google2fa made.
- `RecoveryCodes`, single-use codes that replace themselves when used, as many as the caller asks for.
- `TwoFactorServiceProvider` and `TwoFactorConfig`, for issuer, digits, period, window, algorithm and secret size, read from `TWO_FACTOR_*` variables. The application won't start with a config no authenticator app can show.
- `verify_once` checks one code at a time per user, so codes sent at once can't both pass.
- The test vectors of RFC 4226 and RFC 6238, for SHA1, SHA256 and SHA512, run with `cargo test`.
