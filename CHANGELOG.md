# Changelog

## [Unreleased]

**Changed**
- Requires laravel-rust 0.3: `AnyTransaction` is now `Transaction` and `AnyRow` is `db::Row`.

## [0.4.0] - 2026-12-07

**Added**
- The `one-time-passwords` feature, a community port of spatie/laravel-one-time-passwords 1.1.3. It sends login codes by mail, and by SMS for users with a number.
- PHP's `one_time_passwords` table and migration, and `HasOneTimePasswords` to create, send and consume codes and log in with them.
- `OneTimePasswordNotification` on Laravel for Rust's mail and SMS channels.
- Expiry, the per-user rate limit and origin binding by IP address and user agent.
- The create and consume actions, the password generator, both events, the config keys and PHP's messages in its eight locales.
- A login form at `/one-time-password` in place of the Livewire component. `http::mount` sets its email and redirect from your own handler, and its POST routes allow 20 requests a minute per IP address.
- `one-time-passwords:prune`, which deletes expired codes.

**Unchanged**
- The TOTP API. Without the feature, the crate builds as before.

## [0.3.0] - 2026-12-04

**Changed**
- Requires laravel-rust 0.2.

## [0.2.0] - 2026-12-02

**Added**
- `TwoFactor::attempt`: one rate limit per user for confirming, logging in and recovery codes. Five tries, then one more every 12 seconds.
- `TWO_FACTOR_CACHE_STORE`, to keep `verify_once`'s marks in a store of their own.

**Changed**
- `url` and `qr_code_svg` return a `Result`: an account with a `:`, or a URL too long for a QR code, is an error instead of a broken URL or a panic.
- `verify_once` marks each period instead of taking a lock, so a code passes once even when the cache is slow.
- Codes and recovery codes are compared in constant time.

**Fixed**
- The application won't start with a `discard` or `failover` cache store, a period over a day, or an issuer or `APP_NAME` with a `:`.
- `verify_once` fails a code that expired while the cache was slow.
- A base32 secret with a length or last character no bytes encode to is refused.

**Upgrading**
- Stop the 0.1.0 workers and wait `period x (2 x window + 1)` seconds, 90 at the defaults, before starting the new ones. Otherwise a code used in that span can pass once more.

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
