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
//! let svg = two_factor.qr_code_svg(&secret, "taylor@example.com");
//!
//! // The code the app shows right now passes.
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
use laravel::config::{Config, Env, Section};
use laravel::container::Container;
use laravel::context::Context;
use laravel::foundation::ServiceProvider;
use qrcode::QrCode;
use qrcode::render::svg;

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
    /// The name the app shows above the code. `None` uses the application's `APP_NAME`.
    #[env("TWO_FACTOR_ISSUER")]
    pub issuer: Option<String>,
    /// Digits per code: 6 to 8.
    #[env("TWO_FACTOR_DIGITS", default = 6)]
    pub digits: u32,
    /// Seconds each code lasts, at least 1.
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
}

impl TwoFactorConfig {
    /// Checks that apps can show the codes this config makes.
    ///
    /// # Errors
    ///
    /// Fails when `digits` is outside 6 to 8, `period` is 0, `window` is over 10, or
    /// `secret_bytes` is below [`MIN_SECRET_BYTES`].
    pub fn validate(&self) -> Result<(), Error> {
        if !(6..=8).contains(&self.digits) {
            return Err(Error::InvalidConfig("digits must be 6, 7 or 8"));
        }
        if self.period == 0 {
            return Err(Error::InvalidConfig("the period must be at least 1 second"));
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

/// What can go wrong with a secret or a config.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A new secret would hold fewer than [`MIN_SECRET_BYTES`] bytes, or an existing one fewer
    /// than [`MIN_STORED_SECRET_BYTES`].
    #[error("the two-factor secret is too short: a new one needs 16 bytes, an existing one 10 (16 base32 characters)")]
    SecretTooShort,
    /// The secret has a character outside the base32 alphabet.
    #[error("a two-factor secret may only hold the base32 letters A to Z and digits 2 to 7")]
    InvalidSecret,
    /// The operating system couldn't provide random bytes.
    #[error("the operating system couldn't provide random bytes")]
    Random,
    /// A [`TwoFactorConfig`] value no authenticator app can show.
    #[error("invalid two-factor config: {0}")]
    InvalidConfig(&'static str),
}

/// Makes secrets, QR codes and codes, and checks the codes users type.
///
/// As a handler argument, it carries the application's [`TwoFactorConfig`]. Built with
/// [`TwoFactor::default`] outside the application, it uses the defaults.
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
        let mut two_factor = config.get::<TwoFactorConfig>().cloned().unwrap_or_default();

        if two_factor.issuer.is_none() && !config.app.name.is_empty() {
            two_factor.issuer = Some(config.app.name.clone());
        }

        Self::new(two_factor)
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

    /// The [`url`](Self::url) as a QR code: an SVG image 192 pixels wide, black on white.
    ///
    /// # Panics
    ///
    /// Panics when the URL is too long for a QR code, which takes an issuer and account of over
    /// 2,000 characters together.
    #[must_use]
    pub fn qr_code_svg(&self, secret: &Secret, account: &str) -> String {
        QrCode::new(self.url(secret, account))
            .expect("an otpauth URL fits in a QR code")
            .render::<svg::Color<'_>>()
            .min_dimensions(192, 192)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .build()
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

    /// The period `code` belongs to, when it passes at `time`, in seconds since the Unix epoch.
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

        // Check every step in the window, so the time taken doesn't tell which one matched.
        (first..=last).fold(None, |found, step| {
            let matches = constant_time_eq(hotp::code(secret, step, &self.config).as_bytes(), code.as_bytes());
            found.or(matches.then_some(step))
        })
    }

    /// Like [`verify`](Self::verify), and a code passes once only. After a code passes for `key`,
    /// such as the user's ID, that code and every earlier one fail until they expire, so a code
    /// someone saw over a user's shoulder can't log in again. RFC 6238 asks this of every server.
    ///
    /// The cache keeps the last period that passed per `key`, for as long as a code from it could
    /// still pass.
    ///
    /// # Errors
    ///
    /// Fails when the cache is unavailable.
    ///
    /// # Panics
    ///
    /// Panics outside the application, which the cache belongs to.
    pub async fn verify_once(&self, secret: &Secret, code: &str, key: &str) -> laravel::Result<bool> {
        let Some(step) = self.verify_at(secret, code, now()) else {
            return Ok(false);
        };
        let last_key = format!("two-factor:{key}:last");

        let seconds = self.config.period * (2 * self.config.window + 1);
        let ttl = laravel::time::ToSpan::seconds(i64::try_from(seconds).unwrap_or(i64::MAX));

        // One check at a time per key, so two codes sent at once can't both pass. A request that
        // finds the lock taken fails, as a second submit of the same code would.
        let passed = laravel::cache::lock(&format!("two-factor:{key}:lock"), laravel::time::ToSpan::seconds(10))?
            .get(|| async {
                if laravel::cache::get::<u64>(&last_key)
                    .await?
                    .is_some_and(|last| step <= last)
                {
                    return Ok(false);
                }

                laravel::cache::put(&last_key, step, ttl).await?;

                Ok(true)
            })
            .await?;

        Ok(passed == Some(true))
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

    /// Stops the application from starting with a config no authenticator app can show.
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        Ok(app.config().section::<TwoFactorConfig>().validate()?)
    }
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

/// Compares in time that depends on the length only, not on where the bytes differ.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.iter().zip(right).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}
