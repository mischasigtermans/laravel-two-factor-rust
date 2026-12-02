//! Two-factor authentication with one-time codes from an authenticator app, for
//! [Laravel for Rust](https://laravel.com/rust).
//!
//! Give a user a [`Secret`], show it as a QR code, and check the six-digit codes their app shows:
//!
//! ```
//! use laravel_two_factor::{Secret, TwoFactor};
//!
//! let two_factor = TwoFactor::default();
//! let secret = two_factor.generate_secret()?;
//!
//! // Shown once, for the user to scan with their app.
//! let svg = two_factor.try_qr_code_svg(&secret, "taylor@example.com")?;
//!
//! // A self-test of the primitives: in an application, the code comes from the user's app.
//! let code = two_factor.code(&secret);
//! assert!(two_factor.verify(&secret, &code));
//! # Ok::<(), laravel_two_factor::Error>(())
//! ```
//!
//! Inside the application, take [`TwoFactor`] as a handler argument: it carries the
//! application's [`TwoFactorConfig`], and its issuer defaults to `APP_NAME`.

mod hotp;
mod recovery;
mod secret;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::axum::extract::FromRequestParts;
use laravel::axum::http::request::Parts;
use laravel::config::cache::StoreConfig;
use laravel::config::{Config, Env, Section};
use laravel::container::Container;
use laravel::context::Context;
use laravel::foundation::ServiceProvider;
use laravel::rate_limit::{self, Limit, Quota, TooManyAttempts};
use qrcode::QrCode;
use qrcode::render::svg;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

pub use crate::recovery::RecoveryCodes;
pub use crate::secret::{MIN_SECRET_BYTES, MIN_STORED_SECRET_BYTES, Secret};

/// The hash function codes are derived with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// HMAC-SHA1, which every authenticator app supports.
    #[default]
    Sha1,
    /// HMAC-SHA256. Google Authenticator ignores it and shows wrong codes.
    Sha256,
    /// HMAC-SHA512. Google Authenticator ignores it and shows wrong codes.
    Sha512,
}

impl std::str::FromStr for Algorithm {
    type Err = Error;

    /// Reads `SHA1`, `SHA256` or `SHA512`, in either case, as `TWO_FACTOR_ALGORITHM` holds it.
    fn from_str(name: &str) -> Result<Self, Error> {
        match name.to_ascii_uppercase().as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(Error::InvalidConfig("the algorithm must be SHA1, SHA256 or SHA512")),
        }
    }
}

impl Algorithm {
    /// The name `otpauth://` URLs use: `SHA1`, `SHA256` or `SHA512`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// How codes are made and checked.
///
/// The defaults are what every authenticator app shows: six digits, a new code every 30 seconds,
/// and HMAC-SHA1. The service provider reads each field from its `TWO_FACTOR_*` environment
/// variable, and refuses to boot the application with values no app can show. Change them in
/// `.env`, or in `with_config`:
///
/// ```
/// use laravel_two_factor::TwoFactorConfig;
///
/// let config = TwoFactorConfig {
///     issuer: Some("Steddle".into()),
///     window: 0,
///     ..TwoFactorConfig::default()
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Section)]
pub struct TwoFactorConfig {
    /// The name the app shows above the code. `None` uses the application's `APP_NAME`. It can't
    /// hold a `:`, which `otpauth://` labels use to split the issuer from the account.
    #[env("TWO_FACTOR_ISSUER")]
    pub issuer: Option<String>,
    /// Digits per code: 6 to 8.
    #[env("TWO_FACTOR_DIGITS", default = 6)]
    pub digits: u32,
    /// Seconds each code lasts, from 1 to 86,400 (a day).
    #[env("TWO_FACTOR_PERIOD", default = 30)]
    pub period: u64,
    /// Codes this many periods before and after the current one also pass, to allow for a phone
    /// whose clock is a little off. `1` accepts a code for about 90 seconds.
    #[env("TWO_FACTOR_WINDOW", default = 1)]
    pub window: u64,
    /// The hash function codes are derived with.
    #[env("TWO_FACTOR_ALGORITHM", default = Algorithm::Sha1)]
    pub algorithm: Algorithm,
    /// Bytes in a new secret, at least 16. 20 bytes (160 bits) is what RFC 4226 recommends.
    #[env("TWO_FACTOR_SECRET_BYTES", default = 20)]
    pub secret_bytes: usize,
    /// The cache store [`verify_once`](TwoFactor::verify_once) keeps its marks in. `None` uses
    /// the default store. A `discard` or `failover` store is refused, here and as the default
    /// store, which [`TwoFactor::attempt`] counts tries in.
    #[env("TWO_FACTOR_CACHE_STORE")]
    pub cache_store: Option<String>,
}

impl TwoFactorConfig {
    /// Checks that apps can show the codes this config makes.
    ///
    /// # Errors
    ///
    /// Fails when the issuer holds a `:`, `digits` is outside 6 to 8, `period` is outside 1 to
    /// [`MAX_PERIOD`] seconds, `window` is over 10, or `secret_bytes` is below
    /// [`MIN_SECRET_BYTES`].
    pub fn validate(&self) -> Result<(), Error> {
        if self.issuer.as_deref().is_some_and(|issuer| issuer.contains(':')) {
            return Err(Error::InvalidConfig("the issuer can't contain a colon"));
        }
        if !(6..=8).contains(&self.digits) {
            return Err(Error::InvalidConfig("digits must be 6, 7 or 8"));
        }
        if self.period == 0 {
            return Err(Error::InvalidConfig("the period must be at least 1 second"));
        }
        if self.period > MAX_PERIOD {
            return Err(Error::InvalidConfig("the period must be a day (86400 seconds) or less"));
        }
        if self.window > 10 {
            return Err(Error::InvalidConfig("the window must be 10 periods or fewer"));
        }
        if self.secret_bytes < MIN_SECRET_BYTES {
            return Err(Error::SecretTooShort);
        }

        Ok(())
    }
}

/// The longest [`TwoFactorConfig::period`]: a day, in seconds. It keeps the time a code stays
/// valid, `period * (2 * window + 1)`, far inside what a cache expiry can hold.
pub const MAX_PERIOD: u64 = 86_400;

/// The tries at a code or a recovery code [`TwoFactor::attempt`] allows per key, together, each
/// minute.
pub const ATTEMPTS_PER_MINUTE: u32 = 5;

/// What can go wrong with a secret, a config or a QR code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A new secret would hold fewer than [`MIN_SECRET_BYTES`] bytes, or an existing one fewer
    /// than [`MIN_STORED_SECRET_BYTES`].
    #[error("the two-factor secret is too short: a new one needs 16 bytes, an existing one 10 (16 base32 characters)")]
    SecretTooShort,
    /// The secret isn't base32: it has a character outside the alphabet, or a length or last
    /// character no bytes encode to.
    #[error(
        "a two-factor secret must be base32: the letters A to Z and digits 2 to 7, as many as whole bytes encode to"
    )]
    InvalidSecret,
    /// The operating system couldn't provide random bytes.
    #[error("the operating system couldn't provide random bytes")]
    Random,
    /// A [`TwoFactorConfig`] value no authenticator app can show.
    #[error("invalid two-factor config: {0}")]
    InvalidConfig(&'static str),
    /// The `otpauth://` URL is too long for a QR code, because the issuer and account are.
    #[error("the two-factor URL is too long for a QR code")]
    QrCode,
    /// The account holds a `:`, which `otpauth://` labels use to split the issuer from the
    /// account.
    #[error("the two-factor account name can't contain a colon")]
    InvalidAccount,
}

/// Makes secrets, QR codes and codes, and checks the codes users type.
///
/// As a handler argument, or from [`from_app`](Self::from_app), it carries the application's
/// [`TwoFactorConfig`]. Use one of those inside the application. [`TwoFactor::new`] and
/// [`TwoFactor::default`] take the config you give them instead, which suits code outside it.
/// Whichever way it's built, [`verify_once`](Self::verify_once) and [`attempt`](Self::attempt)
/// refuse a cache store they can't trust.
#[derive(Clone, Debug, Default)]
pub struct TwoFactor {
    config: TwoFactorConfig,
}

impl TwoFactor {
    /// Two-factor with the given config.
    ///
    /// # Errors
    ///
    /// Fails when the config doesn't [validate](TwoFactorConfig::validate).
    pub fn new(config: TwoFactorConfig) -> Result<Self, Error> {
        config.validate()?;

        Ok(Self { config })
    }

    /// Two-factor with the application's config, or the defaults outside the application.
    ///
    /// # Errors
    ///
    /// Fails when the application's config doesn't [validate](TwoFactorConfig::validate), which
    /// the service provider already stops at boot.
    pub fn from_app() -> Result<Self, Error> {
        let Some(config) = Context::current().map(|_| laravel::config()) else {
            return Ok(Self::default());
        };

        Self::new(effective_config(&config))
    }

    /// The config codes are made and checked with.
    #[must_use]
    pub fn config(&self) -> &TwoFactorConfig {
        &self.config
    }

    /// A new random secret of [`TwoFactorConfig::secret_bytes`] bytes.
    ///
    /// # Errors
    ///
    /// Fails when the configured size is below [`MIN_SECRET_BYTES`], or when the operating system
    /// can't provide random bytes.
    pub fn generate_secret(&self) -> Result<Secret, Error> {
        Secret::generate(self.config.secret_bytes)
    }

    /// The `otpauth://totp/` URL an authenticator app adds an account from. `account` is the
    /// name the app shows under the issuer, usually the user's email address.
    ///
    /// The account must not contain a `:`, which the label uses to split the issuer from the
    /// account. One that does is percent-encoded as `%3A`, which some apps still read as the split.
    /// [`try_url`](Self::try_url) refuses it instead.
    #[must_use]
    pub fn url(&self, secret: &Secret, account: &str) -> String {
        let label = match &self.config.issuer {
            Some(issuer) => format!("{}:{}", encode(issuer), encode(account)),
            None => encode(account),
        };
        let mut url = format!("otpauth://totp/{label}?secret={}", secret.to_base32());

        if let Some(issuer) = &self.config.issuer {
            url.push_str("&issuer=");
            url.push_str(&encode(issuer));
        }

        let _ = write!(
            url,
            "&algorithm={}&digits={}&period={}",
            self.config.algorithm.as_str(),
            self.config.digits,
            self.config.period
        );

        url
    }

    /// The [`url`](Self::url), refusing an account that holds a `:`.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::InvalidAccount`] when the account holds a `:`.
    pub fn try_url(&self, secret: &Secret, account: &str) -> Result<String, Error> {
        if account.contains(':') {
            return Err(Error::InvalidAccount);
        }

        Ok(self.url(secret, account))
    }

    /// The [`try_url`](Self::try_url) as a QR code: an SVG image at least 192 pixels wide, black
    /// on white.
    ///
    /// # Panics
    ///
    /// Panics when the account holds a `:`, or when the URL is too long for a QR code.
    /// [`try_qr_code_svg`](Self::try_qr_code_svg) returns an error instead.
    #[must_use]
    pub fn qr_code_svg(&self, secret: &Secret, account: &str) -> String {
        self.try_qr_code_svg(secret, account)
            .expect("an otpauth URL with an account without a colon, short enough for a QR code")
    }

    /// The [`try_url`](Self::try_url) as a QR code: an SVG image at least 192 pixels wide, black
    /// on white.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::InvalidAccount`] when the account holds a `:`, and with
    /// [`Error::QrCode`] when the URL is too long for a QR code.
    pub fn try_qr_code_svg(&self, secret: &Secret, account: &str) -> Result<String, Error> {
        let code = QrCode::new(self.try_url(secret, account)?).map_err(|_| Error::QrCode)?;

        Ok(code
            .render::<svg::Color<'_>>()
            .min_dimensions(192, 192)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build())
    }

    /// The code the user's app shows now.
    #[must_use]
    pub fn code(&self, secret: &Secret) -> String {
        self.code_at(secret, now())
    }

    /// The code the app shows at `time`, in seconds since the Unix epoch.
    #[must_use]
    pub fn code_at(&self, secret: &Secret, time: u64) -> String {
        hotp::code(secret, self.step(time), &self.config)
    }

    /// Whether `code` is the app's code now, or within [`TwoFactorConfig::window`] periods of it.
    /// Spaces and hyphens in the code are ignored.
    ///
    /// This doesn't stop a code from being used twice. Use [`verify_once`](Self::verify_once)
    /// for logins.
    #[must_use]
    pub fn verify(&self, secret: &Secret, code: &str) -> bool {
        self.verify_at(secret, code, now()).is_some()
    }

    /// The counter (period) `code` belongs to, when it passes at `time`, in seconds since the Unix
    /// epoch. When the same digits are the code for more than one counter in the window, it's the
    /// latest of them, so [`verify_once`](Self::verify_once) uses up every one of them.
    #[must_use]
    pub fn verify_at(&self, secret: &Secret, code: &str, time: u64) -> Option<u64> {
        let code: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        let digits = usize::try_from(self.config.digits.clamp(6, 8)).unwrap_or(6);

        if code.len() != digits || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }

        let current = self.step(time);
        let first = current.saturating_sub(self.config.window);
        let last = current.saturating_add(self.config.window);

        // Compare every byte of every step's code, and pick the match without branching, so the
        // time taken doesn't tell which step matched.
        let mut found = Choice::from(0);
        let mut matched = 0;

        for step in first..=last {
            let equal = hotp::code(secret, step, &self.config).as_bytes().ct_eq(code.as_bytes());
            matched.conditional_assign(&step, equal);
            found |= equal;
        }

        bool::from(found).then_some(matched)
    }

    /// Counts a try at a code or a recovery code for `key`, such as the user's ID, and says
    /// whether it's within [`ATTEMPTS_PER_MINUTE`]: five at once, then one more every 12 seconds.
    /// Confirmation, logins and recovery codes share the bucket. In a handler, `??` turns a try over the limit into a `429`.
    ///
    /// The count lives in the default cache store, as every [rate limit](laravel::rate_limit)
    /// does. With more than one process, it has to be a store they share.
    ///
    /// # Errors
    ///
    /// Fails when the default store is a `discard` or `failover` store, or when the cache is
    /// unavailable.
    ///
    /// # Panics
    ///
    /// Panics outside the application, which the cache belongs to.
    pub async fn attempt(&self, key: &str) -> laravel::Result<Result<Quota, TooManyAttempts>> {
        let config = laravel::config();
        check_store(&config, &config.cache.default)?;

        rate_limit::attempt(
            &format!("two-factor:{key}:attempts"),
            Limit::per_minute(ATTEMPTS_PER_MINUTE),
        )
        .await
    }

    /// Like [`verify`](Self::verify), and each counter (period) passes once only. After a code
    /// passes for `key`, such as the user's ID, its counter and every earlier one in the window
    /// fail until they expire. RFC 6238 asks this of every server. It doesn't limit how many codes
    /// someone may guess, which takes a [rate limit](laravel::rate_limit).
    ///
    /// The cache store [`TwoFactorConfig::cache_store`] names, or the default one, keeps a mark
    /// per counter that passed, or that a later code made too old, for as long as a code from it
    /// could still pass. With more than one process, it has to be a store they share, such as
    /// `database` or `redis`, and their clocks have to agree: the `memory` store only works for a
    /// single process. A mark the store loses early, to a restart, an eviction or a flush, lets
    /// its code pass once more. With the `database` store, a call inside a transaction on the
    /// same connection writes its mark in that transaction, so the result is only final once the
    /// transaction commits.
    ///
    /// A call dropped partway, such as by a timeout, can still use up counters: the earlier ones
    /// it marked, and its own when it marked that before it was dropped.
    ///
    /// # Errors
    ///
    /// Fails when the store is a `discard` or `failover` store, or when the cache is unavailable.
    ///
    /// # Panics
    ///
    /// Panics outside the application, which the cache belongs to.
    pub async fn verify_once(&self, secret: &Secret, code: &str, key: &str) -> laravel::Result<bool> {
        let config = laravel::config();
        let name = self.config.cache_store.as_deref().unwrap_or(&config.cache.default);
        check_store(&config, name)?;
        let cache = laravel::cache::store(name)?;

        let time = now();
        let Some(step) = self.verify_at(secret, code, time) else {
            return Ok(false);
        };
        let first = self.step(time).saturating_sub(self.config.window);

        let seconds = self.config.period * (2 * self.config.window + 1);
        let ttl = laravel::time::ToSpan::seconds(i64::try_from(seconds).unwrap_or(i64::MAX));

        // Each counter gets a mark, set with `add`, which the store does atomically: of everyone
        // adding the same key, one succeeds. A code passes when this request is the one that marks
        // its counter. Before that, mark every earlier counter in the window, so they fail from the
        // moment this one passes. A lock with a lease, or a "last counter" value that requests read
        // and then overwrite, goes wrong when a slow request outlives the lease or writes an older
        // counter after a newer one. Marks only ever get added, so there's nothing to go stale.
        for earlier in first..step {
            cache
                .add(&format!("two-factor:{key}:step:{earlier}"), true, ttl)
                .await?;
        }

        if !cache.add(&format!("two-factor:{key}:step:{step}"), true, ttl).await? {
            return Ok(false);
        }

        // The cache can take long enough for the code to expire meanwhile. Its mark stays, and it
        // passes only when it's still in the window now.
        let current = self.step(now());

        Ok(current.saturating_sub(self.config.window) <= step && step <= current.saturating_add(self.config.window))
    }

    fn step(&self, time: u64) -> u64 {
        time / self.config.period
    }
}

/// Takes [`TwoFactor`] as a handler argument, with the application's config.
impl<S: Send + Sync> FromRequestParts<S> for TwoFactor {
    type Rejection = laravel::Error;

    async fn from_request_parts(_parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::from_app()?)
    }
}

/// Sets the default [`TwoFactorConfig`]. Change it in `with_config`:
///
/// ```
/// use laravel::Application;
/// use laravel_two_factor::{TwoFactorConfig, TwoFactorServiceProvider};
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(TwoFactorServiceProvider);
///     })
///     .with_config(|config, _| {
///         config.section_mut::<TwoFactorConfig>().window = 0;
///     });
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct TwoFactorServiceProvider;

impl ServiceProvider for TwoFactorServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    /// Stops the application from starting with a config no authenticator app can show, or with
    /// a cache store [`verify_once`](TwoFactor::verify_once) or [`attempt`](TwoFactor::attempt)
    /// can't trust: the default store, which rate limits use, and `TWO_FACTOR_CACHE_STORE`.
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        let two_factor = effective_config(config);
        two_factor.validate()?;

        check_store(config, &config.cache.default)?;

        if let Some(name) = &two_factor.cache_store {
            if !config.cache.stores.contains_key(name) {
                return Err(laravel::Error::msg(format!(
                    "two-factor's cache store `{name}` isn't defined"
                )));
            }
            check_store(config, name)?;
        }

        Ok(())
    }
}

/// Refuses a cache store whose answers two-factor can't trust. A `discard` store's `add` always
/// returns `false`, so no code would pass, and its compare and swap always succeeds, so no rate
/// limit would hold. A `failover` store moves to its next store when one fails, and a mark or a
/// count missing from that one doesn't mean it was never set.
fn check_store(config: &Config, name: &str) -> laravel::Result<()> {
    match config.cache.stores.get(name) {
        Some(StoreConfig::Discard) => Err(laravel::Error::msg(format!(
            "two-factor needs a cache store that keeps values, and `{name}` is a discard store"
        ))),
        Some(StoreConfig::Failover(_)) => Err(laravel::Error::msg(format!(
            "two-factor needs one cache store it can trust, and `{name}` is a failover store; \
             use one of its stores instead"
        ))),
        _ => Ok(()),
    }
}

/// The application's [`TwoFactorConfig`], with the issuer defaulting to `APP_NAME`.
fn effective_config(config: &Config) -> TwoFactorConfig {
    let mut two_factor = config.get::<TwoFactorConfig>().cloned().unwrap_or_default();

    if two_factor.issuer.is_none() && !config.app.name.is_empty() {
        two_factor.issuer = Some(config.app.name.clone());
    }

    two_factor
}

/// The time in seconds since the Unix epoch: the application's clock, which tests can move, or
/// the system's outside the application.
fn now() -> u64 {
    match Context::current() {
        Some(_) => u64::try_from(laravel::now().timestamp().as_second()).unwrap_or(0),
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    }
}

/// Percent-encodes everything but unreserved characters, as `otpauth://` labels and parameters
/// need.
fn encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());

    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }

    encoded
}
