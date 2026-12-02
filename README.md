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

Take a `TwoFactor` as a handler argument, or call `TwoFactor::from_app()`. Either way it carries the application's config, and the name the app shows above the code is `APP_NAME`. `TwoFactor::new` and `TwoFactor::default` take the config you give them, for code outside the application. Whichever you use, `verify_once` and `attempt` refuse a `discard` or `failover` cache store.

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

Every handler below needs an authenticated user. The ones that turn two-factor on or change it also need one who recently confirmed their password, so a session someone left open can't swap in their own secret.

Give the user a secret and show it as a QR code. The secret stays pending, with no `two_factor_confirmed_at`, until they confirm it. A user who already has two-factor on has to turn it off first, so their working secret isn't replaced by one they never scanned. Old recovery codes go too:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel::model::update;
use laravel_two_factor::TwoFactor;

async fn enable(two_factor: TwoFactor, user_id: i64) -> laravel::Result<String> {
    db::transaction(async |_| {
        let mut user = User::query()
            .filter(User::id.eq(user_id))
            .lock_for_update()
            .first_or_fail()
            .await?;
        laravel::abort_if(user.two_factor_confirmed_at.is_some(), 409)?;

        let secret = two_factor.generate_secret()?;
        let svg = two_factor.try_qr_code_svg(&secret, &user.email)?;

        update!(user {
            two_factor_secret: secret.to_base32(),
            two_factor_recovery_codes: None,
        })
        .await?;

        Ok(svg)
    })
    .await
}
```

Then the user types the code their app shows. A code that passes proves they scanned the pending secret, so only then does two-factor turn on, and they get their recovery codes, which you show once. The row stays locked from the check to the update, so the secret that's confirmed is the one the code was checked against. `verify_once` uses the code up under the user's key, so it can't log in afterwards:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel::model::update;
use laravel_two_factor::{RecoveryCodes, Secret, TwoFactor};

async fn confirm(two_factor: TwoFactor, user_id: i64, code: String) -> laravel::Result<Option<Vec<String>>> {
    two_factor.attempt(&user_id.to_string()).await??;

    let recovery_codes = db::transaction(async |_| {
        let mut user = User::query()
            .filter(User::id.eq(user_id))
            .lock_for_update()
            .first_or_fail()
            .await?;
        // Only a pending secret: one that's set and not confirmed yet.
        let (Some(stored), None) = (&user.two_factor_secret, &user.two_factor_confirmed_at) else {
            return Ok(None);
        };
        let secret: Secret = stored.parse()?;

        if !two_factor.verify_once(&secret, &code, &user_id.to_string()).await? {
            return Ok(None);
        }

        let recovery_codes = RecoveryCodes::generate(8);

        update!(user {
            two_factor_confirmed_at: laravel::now(),
            two_factor_recovery_codes: recovery_codes.clone(),
        })
        .await?;

        Ok(Some(recovery_codes))
    })
    .await?;

    // Committed: show the recovery codes only now.
    Ok(recovery_codes)
}
```

`two_factor.try_url(&secret, &user.email)` gives the `otpauth://` URL itself, for a link on a phone. Neither the issuer nor the account may contain a `:`, and `try_url` and `try_qr_code_svg` refuse an account that does.

### Logging in

Limit the tries first. Then, in a transaction, load the user again and lock their row, so the secret you check is the current one and two-factor is still on. Check the code with `verify_once` and a key for the user, such as their ID, and log them in only once the transaction commits:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel_two_factor::{Secret, TwoFactor};

async fn challenge(two_factor: TwoFactor, user_id: i64, code: String) -> laravel::Result<bool> {
    // Five tries a minute per user, shared with recovery codes. Past that, the response is a 429.
    two_factor.attempt(&user_id.to_string()).await??;

    let passed = db::transaction(async |_| {
        let user = User::query()
            .filter(User::id.eq(user_id))
            .lock_for_update()
            .first_or_fail()
            .await?;
        let (Some(stored), Some(_)) = (&user.two_factor_secret, &user.two_factor_confirmed_at) else {
            return Ok(false);
        };
        let secret: Secret = stored.parse()?;

        two_factor.verify_once(&secret, &code, &user_id.to_string()).await
    })
    .await?;

    // Committed: log the user in only now.
    Ok(passed)
}
```

Each counter, the period a code belongs to, passes once per user. After a code passes, its counter and every earlier one in the window fail for that user until they expire. That isn't a limit on guesses, though. Without the rate limit, someone could try every code. `attempt` gives each user one bucket that confirmation, login and recovery codes share. It allows five tries at once, then gives one back every 12 seconds. It keeps the bucket in the default cache store, as every rate limit does, so the service provider refuses a `discard` or `failover` default store too. With more than one process, that default store must be shared as well, even when `TWO_FACTOR_CACHE_STORE` names another.

`verify_once` keeps its marks in the default cache store, or the one `TWO_FACTOR_CACHE_STORE` names. With more than one process, such as several servers or workers, use a store they share, like `database` or `redis`, and keep their clocks in sync. The `memory` store only works for a single process. The service provider won't start with a `discard` store, whose `add` always fails so no code would pass, or with a `failover` store, which can move to another store that never saw a mark. A mark the store loses before it expires, to a restart, an eviction or a flush, lets its code pass once more.

With the `database` cache store, a `verify_once` call inside a transaction on the cache's connection writes its mark in that transaction. Its answer is only final once the transaction commits. So log the user in after the commit, as the examples do, or give the cache its own connection with `DB_CACHE_CONNECTION`.

On SQLite, that own connection must not be to the same database file. The transaction holds the file's write lock, so the cache's write on the second connection fails with "database is locked". Either share the transaction's connection and log the user in after the commit, or keep the marks in a separate database file or in Redis, with a store of their own that `TWO_FACTOR_CACHE_STORE` names.

A `verify_once` call that's dropped partway, such as by a timeout, can still use up counters: the earlier ones it marked first, and its own when it got that far.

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

Two requests with the same code could both read the old codes before either saves. So limit the tries with the same `attempt` as logins, redeem inside a transaction that locks the user's row, and log the user in only once it commits. Only a user who confirmed two-factor can redeem:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel::model::update;
use laravel_two_factor::{RecoveryCodes, TwoFactor};

async fn recover(two_factor: TwoFactor, user_id: i64, code: String) -> laravel::Result<bool> {
    // The same count as logins.
    two_factor.attempt(&user_id.to_string()).await??;

    let redeemed = db::transaction(async |_| {
        let mut user = User::query()
            .filter(User::id.eq(user_id))
            .lock_for_update()
            .first_or_fail()
            .await?;
        let (Some(stored), Some(_)) = (&user.two_factor_recovery_codes, &user.two_factor_confirmed_at) else {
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
| `TWO_FACTOR_CACHE_STORE` | `CACHE_STORE` | The cache store `verify_once` keeps its marks in, neither `discard` nor `failover` |

`CACHE_STORE` itself can't be `discard` or `failover` either, since `attempt` counts tries there.

Or change them in `with_config` with `config.section_mut::<TwoFactorConfig>()`. The application won't start with a value no authenticator app can show, such as 9 digits, a period of 0 or an issuer with a `:`. That includes `APP_NAME` when it stands in for the issuer.

The window allows for a phone whose clock is a little off. At `1`, a code passes for about 90 seconds. At `0`, only for its own 30, and a user who types slowly gets rejected.

Keep the defaults unless every user's app supports the change. Google Authenticator ignores `algorithm`, `digits` and `period`, and shows six-digit SHA1 codes every 30 seconds whatever the QR code says.

## Upgrading from 0.1

0.1.0 kept the last period that passed under `two-factor:{key}:last`, with a lock at `two-factor:{key}:lock`. Now each counter gets its own mark, at `two-factor:{key}:step:{counter}`. The two don't see each other's keys, so don't run old and new workers at once. Stop the old ones, and keep code checks closed for `period x (2 x window + 1)` seconds, counted from the last check an old worker made, before you start the new ones. That's 90 seconds at the defaults. Otherwise a code used in that span can pass once more.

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
