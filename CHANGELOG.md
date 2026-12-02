# Changelog

All notable changes to this project are documented in this file.

## Unreleased

**Fixed**
- `verify_once` no longer relies on a cache lock. Each period gets a mark that the store adds atomically, so a code passes once even when a request outlives its lock, and an older write can't reopen a code.
- `TwoFactorServiceProvider` refuses to start when `verify_once`'s cache store is `discard`, whose `add` always returns `false`, so no code would pass. It refuses a `failover` store too, which can move to another store when one fails, where a missing mark doesn't mean it was never set.
- `verify_once` checks its cache store itself, so a `TwoFactor` from `new` or `default`, which boot never sees, refuses a `discard` or `failover` store too.
- The service provider refuses a `discard` or `failover` default store as well, since rate limits count there.
- `verify_once` reads the clock again once its counter is marked, and fails a code that expired while the cache was slow. The mark stays.
- When the same digits are the code of two counters in the window, `verify_at` returns the latest, so `verify_once` uses up both.
- `TwoFactorConfig::validate` refuses a period over a day (86400 seconds), which could overflow how long a code stays valid.
- `TwoFactorConfig::validate` refuses an issuer with a `:`, which the `otpauth://` label uses to split the issuer from the account. The service provider checks `APP_NAME` too when it stands in for the issuer.
- Reading a base32 secret refuses a length or last character no bytes encode to, such as 17 characters, instead of dropping the extra bits.

**Changed**
- Codes and recovery codes are compared with the `subtle` crate, which compares every byte of every candidate and picks the match without branching.
- `try_qr_code_svg` refuses an account with a `:`, with `Error::InvalidAccount`, and `qr_code_svg` panics on one.
- `qr_code_svg` says its SVG is at least 192 pixels wide.
- The README keeps a new secret pending until it's confirmed, refuses to replace a confirmed one, confirms with `verify_once` in a transaction that locks the user's row, and limits tries on confirming, logging in and recovering.
- The README says which cache stores `verify_once` works with, that marks a store loses early let a code pass again, that workers need synchronized clocks, and that with the `database` cache store the answer is final only once the surrounding transaction commits.
- The docs say a counter (period) passes once, rather than a code.
- The README's `challenge` loads and locks the user's row in a transaction, checks the code, and logs in after the commit. It says how to keep SQLite from "database is locked" with a cache connection to the same file, and that a `verify_once` call dropped partway can use up counters.

**Added**
- `try_qr_code_svg`, which returns `Error::QrCode` for a URL too long for a QR code, where `qr_code_svg` panics.
- `MAX_PERIOD`, the longest period a config may have.
- `TwoFactor::attempt` and `ATTEMPTS_PER_MINUTE`: one rate limit per user that confirmation, logins and recovery codes share: five tries at once, then one more every 12 seconds.
- `try_url`, which refuses an account with a `:`, and `Error::InvalidAccount`.
- `TwoFactorConfig::cache_store`, read from `TWO_FACTOR_CACHE_STORE`, to keep `verify_once`'s marks in a store of their own.

**Upgrading**
- 0.1.0 workers keep `two-factor:{key}:last` and `two-factor:{key}:lock`, and new ones `two-factor:{key}:step:{counter}`, so don't run both at once. Stop the old workers and keep code checks closed for `period x (2 x window + 1)` seconds, counted from the last check an old worker made (90 seconds at the defaults), before starting the new ones, or accept that a code used in that span can pass once more.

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
