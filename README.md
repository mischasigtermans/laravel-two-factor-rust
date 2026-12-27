# Laravel Two Factor for Rust

[![crates.io](https://img.shields.io/crates/v/laravel-two-factor-rust.svg?style=flat-square)](https://crates.io/crates/laravel-two-factor-rust)
[![docs.rs](https://img.shields.io/docsrs/laravel-two-factor-rust?style=flat-square)](https://docs.rs/laravel-two-factor-rust)

> **No longer maintained.** Laravel for Rust has [two-factor authentication](https://laravel.com/rust/docs/two-factor-authentication) built in, with authenticator app codes, QR codes and recovery codes. Its docs don't cover codes by mail or SMS, which this crate has. Published versions stay on crates.io.

Laravel Two Factor for Rust adds two-factor authentication with codes from an authenticator app to a [Laravel for Rust](https://laravel.com/rust) app. Codes follow RFC 6238, so they work with Google Authenticator, 1Password, Authy and any app that scans a QR code. With the `one-time-passwords` feature, it also sends [one-time login codes](#one-time-passwords) by mail or SMS, as a port of spatie/laravel-one-time-passwords.

## Installation

```sh
cargo add laravel-two-factor-rust
```

The crate is imported as `laravel_two_factor`. Register its service provider:

```rust
use laravel::Application;
use laravel_two_factor::TwoFactorServiceProvider;

Application::configure().with_providers(|providers| {
    providers.add(TwoFactorServiceProvider);
});
```

## Setup

Add three columns to `users`:

```rust
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.text("two_factor_secret").nullable();
            table.text("two_factor_recovery_codes").nullable();
            table.timestamp("two_factor_confirmed_at").nullable();
        })
        .await
}
```

Keep the secret and the recovery codes encrypted, and out of responses:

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

## Enabling

Take a `TwoFactor` as a handler argument. Give the user a pending secret and show it as a QR code. A user who already confirmed two-factor turns it off first, so a secret they never scanned can't replace theirs:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel::model::update;
use laravel_two_factor::TwoFactor;

async fn enable(two_factor: TwoFactor, user_id: i64) -> laravel::Result<String> {
    db::transaction(async |_| {
        let mut user = User::query().filter(User::id.eq(user_id)).lock_for_update().first_or_fail().await?;
        laravel::abort_if(user.two_factor_confirmed_at.is_some(), 409)?;

        let secret = two_factor.generate_secret()?;
        let svg = two_factor.qr_code_svg(&secret, &user.email)?;
        update!(user { two_factor_secret: secret.to_base32(), two_factor_recovery_codes: None }).await?;

        Ok(svg)
    })
    .await
}
```

Two-factor turns on once the user types the code their app shows. Show the recovery codes once, after the commit:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel::model::update;
use laravel_two_factor::{RecoveryCodes, Secret, TwoFactor};

async fn confirm(two_factor: TwoFactor, user_id: i64, code: String) -> laravel::Result<Option<Vec<String>>> {
    two_factor.attempt(&user_id.to_string()).await??;

    db::transaction(async |_| {
        let mut user = User::query().filter(User::id.eq(user_id)).lock_for_update().first_or_fail().await?;
        let (Some(stored), None) = (&user.two_factor_secret, &user.two_factor_confirmed_at) else {
            return Ok(None);
        };
        let secret: Secret = stored.parse()?;

        if !two_factor.verify_once(&secret, &code, &user_id.to_string()).await? {
            return Ok(None);
        }

        let recovery_codes = RecoveryCodes::generate(8);
        update!(user { two_factor_confirmed_at: laravel::now(), two_factor_recovery_codes: recovery_codes.clone() })
            .await?;

        Ok(Some(recovery_codes))
    })
    .await
}
```

## Logging in

Limit the tries, lock the user's row so the secret you check is the current one, check the code with `verify_once`, and log the user in only after the transaction commits:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel_two_factor::{Secret, TwoFactor};

async fn challenge(two_factor: TwoFactor, user_id: i64, code: String) -> laravel::Result<bool> {
    two_factor.attempt(&user_id.to_string()).await??;

    let passed = db::transaction(async |_| {
        let user = User::query().filter(User::id.eq(user_id)).lock_for_update().first_or_fail().await?;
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

Each code passes once per user. Spaces and hyphens in it are ignored.

## Recovery codes

Each recovery code logs in once, and a used one is replaced, so the user keeps eight. Redeem under the same rate limit and row lock:

```rust
# use laravel::crypt::Encrypted; use laravel::model::model; use laravel::time::Timestamp;
# #[model] pub struct User { pub id: i64, pub email: String, #[serde(skip)] pub two_factor_secret: Option<Encrypted<String>>, #[serde(skip)] pub two_factor_recovery_codes: Option<Encrypted<Vec<String>>>, pub two_factor_confirmed_at: Option<Timestamp>, pub created_at: Timestamp, pub updated_at: Timestamp }
use laravel::db;
use laravel::model::update;
use laravel_two_factor::{RecoveryCodes, TwoFactor};

async fn recover(two_factor: TwoFactor, user_id: i64, code: String) -> laravel::Result<bool> {
    two_factor.attempt(&user_id.to_string()).await??;

    let redeemed = db::transaction(async |_| {
        let mut user = User::query().filter(User::id.eq(user_id)).lock_for_update().first_or_fail().await?;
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

## Configuration

| Variable | Default | Means |
| --- | --- | --- |
| `TWO_FACTOR_ISSUER` | `APP_NAME` | The name the app shows above the code, without a `:` |
| `TWO_FACTOR_DIGITS` | `6` | Digits per code: 6, 7 or 8 |
| `TWO_FACTOR_PERIOD` | `30` | Seconds per code, up to 86400 |
| `TWO_FACTOR_WINDOW` | `1` | Periods before and after the current one that also pass, up to 10 |
| `TWO_FACTOR_ALGORITHM` | `SHA1` | `SHA1`, `SHA256` or `SHA512` |
| `TWO_FACTOR_SECRET_BYTES` | `20` | Bytes in a new secret, at least 16 |
| `TWO_FACTOR_CACHE_STORE` | `CACHE_STORE` | The cache store `verify_once` keeps its marks in |

The application won't start with a value no authenticator app can show. Google Authenticator ignores the algorithm, digits and period, so keep the defaults unless every user's app supports the change.

## Production notes

- With more than one process, use a shared cache store such as `database` or `redis`, and keep the servers' clocks in sync.
- `discard` and `failover` cache stores are refused, for `CACHE_STORE` and `TWO_FACTOR_CACHE_STORE` both.
- `attempt` gives each user one bucket of five tries, then one more every 12 seconds, shared by confirming, logging in and recovering.
- With the `database` cache store, a code's check is final only once its transaction commits, so log in after the commit.
- Secrets that Fortify or google2fa stored, 16 base32 characters, keep working.
- Upgrading from 0.1.0: stop the old workers and wait `period x (2 x window + 1)` seconds, 90 at the defaults, before starting the new ones.

## One-time passwords

The `one-time-passwords` feature adds a port of [spatie/laravel-one-time-passwords](https://github.com/spatie/laravel-one-time-passwords) 1.1.3: users log in with a short code sent to them by mail or SMS. It's a community port, not made by Spatie. The TOTP API above doesn't change with it.

```sh
cargo add laravel-two-factor-rust --features one-time-passwords
```

### Setup

Implement `HasOneTimePasswords` for your user, the port of PHP's trait, and register the provider. The user needs a `ReceivesMail` address:

```rust,ignore
use laravel_two_factor::one_time_passwords::{HasOneTimePasswords, OneTimePasswordsServiceProvider};

impl HasOneTimePasswords for User {}

Application::configure().with_providers(|providers| {
    providers.add(OneTimePasswordsServiceProvider::<User>::new());
});
```

The provider adds the `one_time_passwords` table, with PHP's columns, to your migrations. Then run `laravel migrate` to create it. The provider also adds `one-time-passwords:prune`, which deletes expired codes as PHP's `model:prune` does. Schedule it daily.

### Creating, sending and consuming codes

Each method takes the request, because a code works only from the IP address and user agent that requested it:

```rust,ignore
// Create a code and mail it with OneTimePasswordNotification.
user.send_one_time_password(&request, None).await?;

// Create one without sending it, lasting 10 minutes.
let one_time_password = user.create_one_time_password(&request, Some(10)).await?;

// Consume a code. A right code is deleted, so it works once.
let result = user.consume_one_time_password(&code, &request).await?;

// Or consume it and log the user in.
let result = user.attempt_login_using_one_time_password(&auth, &code, &request, false).await?;
if !result.is_ok() {
    invalid!(one_time_password => result.validation_message());
}
```

`ConsumeOneTimePasswordResult` has PHP's cases: `Ok`, `NoOneTimePasswordsFound`, `IncorrectOneTimePassword`, `DifferentOrigin`, `OneTimePasswordExpired` and `RateLimitExceeded`. `OneTimePasswordRule::new(&user).validate("field", &code, &request)` turns a wrong code into a validation error on the field.

### SMS

Mail works with no SMS code. To text codes too, return the user's number and list both channels:

```rust,ignore
impl HasOneTimePasswords for User {
    fn one_time_password_sms_number(&self) -> Option<PhoneNumber> {
        self.phone.as_deref().map(PhoneNumber::new)
    }
}
```

```ini
ONE_TIME_PASSWORDS_CHANNELS=mail,sms
```

The text goes through Laravel for Rust's [SMS](https://laravel.com/rust/docs/sms) configuration. A user without a number only gets the mail. To send your own notification instead, override `notify_one_time_password`.

### The login form

`OneTimePasswordsServiceProvider::new().login_routes()` adds the port of PHP's Livewire component: a page at `/one-time-password` that asks for an email address, sends a code, and logs the user in. After the login it goes to `ONE_TIME_PASSWORDS_REDIRECT_SUCCESSFUL_AUTHENTICATION_TO`.

PHP's component takes `email` and `redirect-to` from the Blade view that mounts it. Here your own handler passes them to `http::mount`, and the visitor can't set either:

```rust,ignore
use laravel::http::Request;
use laravel::view::View;
use laravel_two_factor::one_time_passwords::http::{self, Mount};

async fn checkout_login(request: Request) -> laravel::Result<View> {
    http::mount(&request, Mount {
        email: None,
        redirect_to: Some("/checkout".into()),
    })
}
```

A fixed `email` skips the first step. A `redirect_to` that isn't a path on this site, such as `//evil.test` or one with a control character or backslash, falls back to `ONE_TIME_PASSWORDS_REDIRECT_SUCCESSFUL_AUTHENTICATION_TO`. The form's routes still come from `login_routes()`.

Override the views at `resources/views/vendor/one-time-passwords/`: `email-form.html`, `one-time-password-form.html` and `mail.html`.

### Events and actions

`OneTimePasswordSuccessfullyConsumed` and `FailedToConsumeOneTimePassword` are dispatched as in PHP. The provider takes replacements for PHP's configurable classes: `create_action`, `consume_action`, `origin_enforcer` (`DoNotEnforceOrigin` turns the check off) and `password_generator`. The action traits have PHP's protected methods as default methods, so you override only the step you need.

### Configuration

| Variable | Default | PHP's key |
| --- | --- | --- |
| `ONE_TIME_PASSWORDS_DEFAULT_EXPIRES_IN_MINUTES` | `2` | `default_expires_in_minutes` |
| `ONE_TIME_PASSWORDS_ONLY_ONE_ACTIVE_ONE_TIME_PASSWORD_PER_USER` | `true` | `only_one_active_one_time_password_per_user` |
| `ONE_TIME_PASSWORDS_ENFORCE_SAME_ORIGIN` | `true` | `enforce_same_origin` |
| `ONE_TIME_PASSWORDS_PASSWORD_LENGTH` | `6` | `password_length` |
| `ONE_TIME_PASSWORDS_REDIRECT_SUCCESSFUL_AUTHENTICATION_TO` | `/dashboard` | `redirect_successful_authentication_to` |
| `ONE_TIME_PASSWORDS_MAX_ATTEMPTS_PER_USER` | `5` | `rate_limit_attempts.max_attempts_per_user` |
| `ONE_TIME_PASSWORDS_TIME_WINDOW_IN_SECONDS` | `60` | `rate_limit_attempts.time_window_in_seconds` |
| `ONE_TIME_PASSWORDS_THROTTLE` | `20` | none, posts to the login form per IP address a minute. `0` turns it off |
| `ONE_TIME_PASSWORDS_CHANNELS` | `mail` | the notification's `via` |
| `ONE_TIME_PASSWORDS_LOCALE` | `en` | none, PHP uses the app locale. One of `ar`, `de`, `en`, `fr`, `nl`, `pt_BR`, `pt_PT` or `ru` |

### Differences from PHP

- Class settings (`model`, `notification`, `origin_enforcer`, `password_generator`, `actions`) are provider methods and trait overrides, not config keys. There's no custom model class: the row type is `OneTimePassword`.
- The notification goes to `OneTimePasswordRecipient<User>`, which carries the user's address and number, so a mail-only user implements no SMS trait. Assert on it in tests: `assert_sent_to::<OneTimePasswordNotification>(&OneTimePasswordRecipient(user))`.
- The methods take the request, which PHP reads from the container, and `attempt_login_using_one_time_password` takes the `Auth` guard.
- Users need an `i64` key, and the login form finds them by an `email` column.
- Messages are compiled in, picked by `ONE_TIME_PASSWORDS_LOCALE` rather than the app's locale. PHP leaves `rate_limit_exceeded` untranslated in most locales, and so does this port.
- The login form is server-rendered HTML, with no Livewire live updates and no Flux OTP input. The resend button doesn't show "Code sent" for two seconds. Its state lives in the session, and `http::mount` takes what PHP's `mount()` takes.
- Rate limits use Laravel for Rust's token bucket. After five tries, one more comes back every 12 seconds, where PHP resets its window after 60. The form's send limit of ten a minute per address works the same way, and counts the address lowercased, so changing its case doesn't get around it.
- The form's POST routes also allow 20 requests a minute per IP address (`ONE_TIME_PASSWORDS_THROTTLE`), a limit PHP doesn't have. It slows one client guessing codes or looking up addresses across many accounts.
- A failed consume takes at least 100 ms, as with PHP's `Timebox`. On the login form, every failed code submission takes as long, an unknown address included, and an unknown address gets the wrong-code message. The email form still says "We could not find a user with that email address.", as PHP does, so it tells a visitor whether an address has an account. The code is compared in constant time. When two requests consume one code at once, only one passes.
- The CLI command is `one-time-passwords:prune`, not `model:prune`.

## License

MIT
