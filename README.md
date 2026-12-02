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

Store the secret and the recovery codes in encrypted columns, which never go out in a response:

```rust
use laravel::crypt::Encrypted;
use laravel::model::model;
use laravel::time::Timestamp;

#[model]
pub struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub two_factor_secret: Option<Encrypted<String>>,
    #[serde(skip)]
    pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>,
    pub two_factor_confirmed_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
```

Give the user a secret and show it as a QR code. Two-factor stays off until they confirm it:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::model::update;
use laravel_two_factor::TwoFactor;

async fn enable(two_factor: TwoFactor, mut user: User) -> laravel::Result<String> {
    let secret = two_factor.generate_secret()?;
    let svg = two_factor.try_qr_code_svg(&secret, &user.email)?;

    update!(user {
        two_factor_secret: secret.to_base32(),
        two_factor_confirmed_at: None,
    })
    .await?;

    Ok(svg)
}
```

Then the user types the code their app shows. A code that passes proves they scanned it, so only then does two-factor turn on, and they get their recovery codes, which you show once:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::model::update;
use laravel_two_factor::{RecoveryCodes, Secret, TwoFactor};

async fn confirm(two_factor: TwoFactor, mut user: User, code: String) -> laravel::Result<Option<Vec<String>>> {
    let Some(stored) = &user.two_factor_secret else {
        return Ok(None);
    };
    let secret: Secret = stored.parse()?;

    if !two_factor.verify(&secret, &code) {
        return Ok(None);
    }

    let recovery_codes = RecoveryCodes::generate(8);

    update!(user {
        two_factor_confirmed_at: laravel::now(),
        two_factor_recovery_codes: recovery_codes.clone(),
    })
    .await?;

    Ok(Some(recovery_codes))
}
```

`two_factor.url(&secret, &user.email)` gives the `otpauth://` URL itself, for a link on a phone. Neither the issuer nor the account may contain a `:`.

### Logging in

Limit the tries first, then check the code with `verify_once` and a key for the user, such as their ID:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::rate_limit::{self, Limit};
use laravel_two_factor::{Secret, TwoFactor};

async fn challenge(two_factor: TwoFactor, user: User, code: String) -> laravel::Result<bool> {
    // Five tries a minute per user. Past that, the response is a 429.
    rate_limit::attempt(&format!("two-factor-challenge:{}", user.id), Limit::per_minute(5)).await??;

    let Some(stored) = &user.two_factor_secret else {
        return Ok(false);
    };
    let secret: Secret = stored.parse()?;

    two_factor.verify_once(&secret, &code, &user.id.to_string()).await
}
```

A code passes once: one use per period, per user. After it passes, that code and every earlier one fail for that user until they expire, so a code someone saw over the user's shoulder can't log in again. That isn't a limit on guesses, though. Without the rate limit, someone could try every code. The `Throttle` middleware on the route works too.

`verify_once` keeps what passed in the default cache store. With more than one process, such as several servers or workers, use a store they share and that lasts, like `database` or `redis`. The `memory` store only works for a single process. The service provider won't start with the `discard` store, which forgets every write.

Codes ignore spaces and hyphens, so `123 456` passes, and a code that starts with a zero keeps it.

### Recovery codes

Each recovery code logs in once, and a used code makes way for a new one, so the user keeps as many as you gave them, eight here:

```rust
use laravel_two_factor::RecoveryCodes;

let mut codes = RecoveryCodes::generate(8);
let code = codes[0].clone();

assert!(RecoveryCodes::redeem(&mut codes, &code));
assert!(!RecoveryCodes::redeem(&mut codes, &code));
assert_eq!(codes.len(), 8);
```

Two requests with the same code could both read the old codes before either saves. So redeem inside a transaction that locks the user's row, and log the user in only once it commits:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel::model::update;
use laravel_two_factor::RecoveryCodes;

async fn recover(user_id: i64, code: String) -> laravel::Result<bool> {
    let redeemed = db::transaction(async |_| {
        let mut user = User::query()
            .filter(User::id.eq(user_id))
            .lock_for_update()
            .first_or_fail()
            .await?;
        let Some(stored) = &user.two_factor_recovery_codes else {
            return Ok(false);
        };
        let mut codes = stored.to_vec();

        if !RecoveryCodes::redeem(&mut codes, &code) {
            return Ok(false);
        }

        update!(user { two_factor_recovery_codes: codes }).await?;

        Ok(true)
    })
    .await?;

    // Committed: log the user in only now.
    Ok(redeemed)
}
```

SQLite has no row locks, but it lets one transaction write at a time, so a second redeem waits or fails instead of passing.

## Configuration

Set any of these in `.env`:

| Variable | Default | Means |
| --- | --- | --- |
| `TWO_FACTOR_ISSUER` | `APP_NAME` | The name the app shows above the code, without a `:` |
| `TWO_FACTOR_DIGITS` | `6` | Digits per code: 6, 7 or 8 |
| `TWO_FACTOR_PERIOD` | `30` | Seconds per code, up to 86400 |
| `TWO_FACTOR_WINDOW` | `1` | Periods before and after the current one that also pass, up to 10 |
| `TWO_FACTOR_ALGORITHM` | `SHA1` | `SHA1`, `SHA256` or `SHA512` |
| `TWO_FACTOR_SECRET_BYTES` | `20` | Bytes in a new secret, at least 16 |

Or change them in `with_config` with `config.section_mut::<TwoFactorConfig>()`. The application won't start with a value no authenticator app can show, such as 9 digits, a period of 0 or an issuer with a `:`. That includes `APP_NAME` when it stands in for the issuer.

The window allows for a phone whose clock is a little off. At `1`, a code passes for about 90 seconds. At `0`, only for its own 30, and a user who types slowly gets rejected.

Keep the defaults unless every user's app supports the change. Google Authenticator ignores `algorithm`, `digits` and `period`, and shows six-digit SHA1 codes every 30 seconds whatever the QR code says.

## Secrets from Fortify or google2fa

Fortify and google2fa have long made secrets of 16 base32 characters, 10 bytes. Those still read, with `"ADUMJO5634NPDEKW".parse::<Secret>()`, and their codes match. New secrets are 20 bytes. Secrets read in either case, with or without `=` padding, spaces or hyphens. A length or last character no bytes encode to is refused.

## Testing

```sh
cargo test
```

`tests/codes.rs` checks the codes against the test vectors of RFC 4226 and RFC 6238, for SHA1, SHA256 and SHA512, and against google2fa's own expected codes. `tests/laravel.rs` logs in with a code inside an application, with the clock moved by the test, and checks that a code passes once.

## Credits

- [Mischa Sigtermans](https://github.com/mischasigtermans)

## License

MIT
