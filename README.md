# Laravel Two Factor for Rust

[![crates.io](https://img.shields.io/crates/v/laravel-two-factor-rust.svg?style=flat-square)](https://crates.io/crates/laravel-two-factor-rust)
[![docs.rs](https://img.shields.io/docsrs/laravel-two-factor-rust?style=flat-square)](https://docs.rs/laravel-two-factor-rust)

Two-factor authentication with one-time codes from an authenticator app, for [Laravel for Rust](https://laravel.com/rust). Codes follow RFC 6238, so they work with Google Authenticator, 1Password, Authy and every other app that scans a QR code.

## Installation

Requires Rust 1.99 and `laravel-rust` 0.1.

```sh
cargo add laravel-two-factor-rust
```

The crate is imported as `laravel_two_factor`. Add the service provider:

```rust
use laravel::Application;
use laravel_two_factor::TwoFactorServiceProvider;

Application::configure().with_providers(|providers| {
    providers.add(TwoFactorServiceProvider);
});
```

## Usage

Take a `TwoFactor` as a handler argument. It carries the application's config, and the name the app shows above the code is `APP_NAME`.

### Turning it on

Give the user a secret, show it as a QR code, and turn two-factor on once they type a code from their app. That last step proves they scanned it.

```rust
use laravel_two_factor::{RecoveryCodes, TwoFactor};

let two_factor = TwoFactor::default();
let secret = two_factor.generate_secret()?;

let svg = two_factor.qr_code_svg(&secret, "taylor@example.com");
let url = two_factor.url(&secret, "taylor@example.com");

// The user types the code their app shows.
let code = two_factor.code(&secret);
assert!(two_factor.verify(&secret, &code));

// Store these encrypted, and show the recovery codes once.
let stored_secret = secret.to_base32();
let recovery_codes = RecoveryCodes::generate(8);
# Ok::<(), laravel_two_factor::Error>(())
```

Store the secret and the recovery codes in encrypted columns, which never go out in a response:

```rust
use laravel::crypt::Encrypted;
use laravel::model::model;
use laravel::time::Timestamp;

#[model]
pub struct User {
    pub id: i64,
    #[serde(skip)]
    pub two_factor_secret: Option<Encrypted<String>>,
    #[serde(skip)]
    pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>,
    pub two_factor_confirmed_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```

### Logging in

Check the code with `verify_once` and a key for the user, such as their ID:

```rust
use laravel_two_factor::{Secret, TwoFactor};

async fn challenge(two_factor: TwoFactor, secret: &Secret, user_id: i64, code: &str) -> laravel::Result<bool> {
    two_factor.verify_once(secret, code, &user_id.to_string()).await
}
```

A code passes once. After it passes, that code and every earlier one fail for that user until they expire, so a code someone saw over the user's shoulder can't log in again. The cache keeps the last period that passed, per user.

Codes ignore spaces and hyphens, so `123 456` passes, and a code that starts with a zero keeps it.

### Recovery codes

Each recovery code logs in once, and a used code makes way for a new one, so the user keeps eight:

```rust
use laravel_two_factor::RecoveryCodes;

let mut codes = RecoveryCodes::generate(8);
let code = codes[0].clone();

assert!(RecoveryCodes::redeem(&mut codes, &code));
assert!(!RecoveryCodes::redeem(&mut codes, &code));
assert_eq!(codes.len(), 8);
```

Save the codes again after a redeem.

## Configuration

Set any of these in `.env`:

| Variable | Default | Means |
| --- | --- | --- |
| `TWO_FACTOR_ISSUER` | `APP_NAME` | The name the app shows above the code |
| `TWO_FACTOR_DIGITS` | `6` | Digits per code: 6, 7 or 8 |
| `TWO_FACTOR_PERIOD` | `30` | Seconds per code |
| `TWO_FACTOR_WINDOW` | `1` | Periods before and after the current one that also pass, up to 10 |
| `TWO_FACTOR_ALGORITHM` | `SHA1` | `SHA1`, `SHA256` or `SHA512` |
| `TWO_FACTOR_SECRET_BYTES` | `20` | Bytes in a new secret, at least 16 |

Or change them in `with_config` with `config.section_mut::<TwoFactorConfig>()`. The application won't start with a value no authenticator app can show, such as 9 digits or a period of 0.

The window allows for a phone whose clock is a little off. At `1`, a code passes for about 90 seconds. At `0`, only for its own 30, and a user who types slowly gets rejected.

Keep the defaults unless every user's app supports the change. Google Authenticator ignores `algorithm`, `digits` and `period`, and shows six-digit SHA1 codes every 30 seconds whatever the QR code says.

## Secrets from Fortify or google2fa

Fortify and google2fa have long made secrets of 16 base32 characters, 10 bytes. Those still read, with `"ADUMJO5634NPDEKW".parse::<Secret>()`, and their codes match. New secrets are 20 bytes. Secrets read in either case, with or without `=` padding, spaces or hyphens.

## Testing

```sh
cargo test
```

`tests/codes.rs` checks the codes against the test vectors of RFC 4226 and RFC 6238, for SHA1, SHA256 and SHA512, and against google2fa's own expected codes. `tests/laravel.rs` logs in with a code inside an application, with the clock moved by the test, and checks that a code passes once.

## Credits

- [Mischa Sigtermans](https://github.com/mischasigtermans)

## License

MIT
