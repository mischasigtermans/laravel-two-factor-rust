//! A port of [spatie/laravel-one-time-passwords](https://github.com/spatie/laravel-one-time-passwords)
//! 1.1.3: users log in with a short code sent to them by mail or SMS. A community port, not made by
//! Spatie. Turn it on with the `one-time-passwords` feature.
//!
//! ```no_run
//! # use laravel::auth::{Authenticatable, RememberToken};
//! # use laravel::hash::PasswordHash;
//! # use laravel::mail::Address;
//! # use laravel::model::model;
//! # use laravel::notification::ReceivesMail;
//! # use laravel::time::Timestamp;
//! # #[model]
//! # #[derive(Authenticatable)]
//! # pub struct User {
//! #     pub id: i64,
//! #     pub email: String,
//! #     #[serde(skip)]
//! #     pub password: PasswordHash,
//! #     #[serde(skip)]
//! #     pub remember_token: Option<RememberToken>,
//! #     pub created_at: Timestamp,
//! #     pub updated_at: Timestamp,
//! # }
//! # impl ReceivesMail for User {
//! #     fn mail_address(&self) -> Option<Address> { Some(Address::new(&self.email)) }
//! # }
//! use laravel_two_factor::one_time_passwords::{HasOneTimePasswords, OneTimePasswordsServiceProvider};
//!
//! impl HasOneTimePasswords for User {}
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(OneTimePasswordsServiceProvider::<User>::new());
//! });
//! ```

pub mod actions;
mod events;
mod generator;
pub mod http;
mod messages;
mod model;
mod notification;
mod origin;

use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::auth::{Auth, Authenticatable};
use laravel::config::{Config, Env, Section};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::Request;
use laravel::model::Model;
use laravel::notification::ReceivesMail;
use laravel::sms::PhoneNumber;
use laravel::validation::InvalidInput;
use serde::{Deserialize, Serialize};

pub use self::actions::{
    ConsumeOneTimePasswordAction, CreateOneTimePasswordAction, DefaultConsumeOneTimePasswordAction,
    DefaultCreateOneTimePasswordAction,
};
pub use self::events::{FailedToConsumeOneTimePassword, OneTimePasswordSuccessfullyConsumed};
pub use self::generator::{NumericOneTimePasswordGenerator, OneTimePasswordGenerator};
pub use self::messages::Messages;
pub use self::model::{OneTimePassword, OneTimePasswordCode, Prune};
pub use self::notification::{OneTimePasswordMail, OneTimePasswordNotification, OneTimePasswordRecipient};
pub use self::origin::{DefaultOriginEnforcer, DoNotEnforceOrigin, OriginEnforcer};

/// The settings of `config/one-time-passwords.php`, with the same defaults. The class settings,
/// such as `origin_enforcer` and `actions`, are methods of [`OneTimePasswordsServiceProvider`].
#[derive(Clone, Debug, PartialEq, Eq, Section)]
pub struct OneTimePasswordsConfig {
    /// Minutes a code lasts.
    #[env("ONE_TIME_PASSWORDS_DEFAULT_EXPIRES_IN_MINUTES", default = 2)]
    pub default_expires_in_minutes: u32,
    /// Whether a new code deletes the user's older ones.
    #[env("ONE_TIME_PASSWORDS_ONLY_ONE_ACTIVE_ONE_TIME_PASSWORD_PER_USER", default = true)]
    pub only_one_active_one_time_password_per_user: bool,
    /// Whether a code works only from the IP address and user agent it was requested from. `false`
    /// uses [`DoNotEnforceOrigin`] whatever enforcer is set.
    #[env("ONE_TIME_PASSWORDS_ENFORCE_SAME_ORIGIN", default = true)]
    pub enforce_same_origin: bool,
    /// Characters per code, 1 to 255.
    #[env("ONE_TIME_PASSWORDS_PASSWORD_LENGTH", default = 6)]
    pub password_length: usize,
    /// Where the login form sends a user who logged in.
    #[env("ONE_TIME_PASSWORDS_REDIRECT_SUCCESSFUL_AUTHENTICATION_TO", default = "/dashboard")]
    pub redirect_successful_authentication_to: String,
    /// Tries at consuming a code each user gets per `time_window_in_seconds`, PHP's
    /// `rate_limit_attempts.max_attempts_per_user`.
    #[env("ONE_TIME_PASSWORDS_MAX_ATTEMPTS_PER_USER", default = 5)]
    pub max_attempts_per_user: u32,
    /// PHP's `rate_limit_attempts.time_window_in_seconds`.
    #[env("ONE_TIME_PASSWORDS_TIME_WINDOW_IN_SECONDS", default = 60)]
    pub time_window_in_seconds: u32,
    /// How many posts one client (an IP address) may make to the login form a minute, across all
    /// addresses. Not in PHP. `0` turns the limit off.
    #[env("ONE_TIME_PASSWORDS_THROTTLE", default = 20)]
    pub throttle: u32,
    /// The channels [`OneTimePasswordNotification`] sends on: `mail`, `sms` or both, separated by
    /// commas. Empty sends mail, as PHP does.
    #[env("ONE_TIME_PASSWORDS_CHANNELS", separator = ",")]
    pub channels: Vec<String>,
    /// The language of the mail, the form and the error messages: one of [`Messages::LOCALES`].
    #[env("ONE_TIME_PASSWORDS_LOCALE", default = "en")]
    pub locale: String,
}

impl OneTimePasswordsConfig {
    /// The messages of [`locale`](Self::locale), or English for a locale PHP doesn't ship.
    #[must_use]
    pub fn messages(&self) -> &'static Messages {
        Messages::for_locale(&self.locale).unwrap_or(&messages::EN)
    }

    /// The [`channels`](Self::channels) as [`Channel`]s: mail when none is set.
    ///
    /// # Errors
    ///
    /// Fails with a message when a channel isn't `mail` or `sms`.
    pub fn channels(&self) -> Result<Vec<Channel>, String> {
        let names: Vec<&str> = self
            .channels
            .iter()
            .map(|name| name.trim())
            .filter(|name| !name.is_empty())
            .collect();
        if names.is_empty() {
            return Ok(vec![Channel::Mail]);
        }

        names.into_iter().map(str::parse).collect()
    }

    /// Checks the values the package can work with.
    ///
    /// # Errors
    ///
    /// Fails when a number is zero, the length is over 255, a channel isn't `mail` or `sms`, or the
    /// locale isn't one PHP ships.
    pub fn validate(&self) -> laravel::Result<()> {
        let fail = |message: &str| {
            Err(laravel::Error::msg(format!(
                "invalid one-time passwords config: {message}"
            )))
        };

        if self.default_expires_in_minutes == 0 {
            return fail("default_expires_in_minutes must be at least 1");
        }
        if !(1..=255).contains(&self.password_length) {
            return fail("password_length must be 1 to 255");
        }
        if self.max_attempts_per_user == 0 || self.time_window_in_seconds == 0 {
            return fail("max_attempts_per_user and time_window_in_seconds must be at least 1");
        }
        if let Err(message) = self.channels() {
            return fail(&message);
        }
        if Messages::for_locale(&self.locale).is_none() {
            return fail("locale must be ar, de, en, fr, nl, pt_BR, pt_PT or ru");
        }

        Ok(())
    }
}

/// A channel [`OneTimePasswordNotification`] sends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Channel {
    /// Email, through the user's [`ReceivesMail`] address.
    Mail,
    /// A text message, to the user's
    /// [`one_time_password_sms_number`](HasOneTimePasswords::one_time_password_sms_number).
    Sms,
}

impl std::str::FromStr for Channel {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "mail" => Ok(Self::Mail),
            "sms" => Ok(Self::Sms),
            other => Err(format!(
                "`{other}` isn't a one-time password channel: use `mail` or `sms`"
            )),
        }
    }
}

/// How consuming a code went, as PHP's `ConsumeOneTimePasswordResult`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConsumeOneTimePasswordResult {
    /// The code was right, and is now used up.
    Ok,
    /// The user has no codes.
    NoOneTimePasswordsFound,
    /// No code of the user is this one.
    IncorrectOneTimePassword,
    /// The code was requested from another IP address or user agent.
    DifferentOrigin,
    /// The code has expired.
    OneTimePasswordExpired,
    /// The user tried too often.
    RateLimitExceeded,
}

impl ConsumeOneTimePasswordResult {
    /// Whether the code was right.
    #[must_use]
    pub fn is_ok(self) -> bool {
        self == Self::Ok
    }

    /// PHP's value, such as `incorrectOneTimePassword`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NoOneTimePasswordsFound => "noOneTimePasswordsFound",
            Self::IncorrectOneTimePassword => "incorrectOneTimePassword",
            Self::DifferentOrigin => "differentOrigin",
            Self::OneTimePasswordExpired => "oneTimePasswordExpired",
            Self::RateLimitExceeded => "rateLimitExceeded",
        }
    }

    /// The message to show the user, in the configured locale. Empty for `Ok`.
    #[must_use]
    pub fn validation_message(self) -> &'static str {
        let messages = config().messages();

        match self {
            Self::Ok => "",
            Self::NoOneTimePasswordsFound => messages.no_one_time_passwords_found,
            Self::IncorrectOneTimePassword => messages.incorrect_one_time_password,
            Self::DifferentOrigin => messages.different_origin,
            Self::OneTimePasswordExpired => messages.one_time_password_expired,
            Self::RateLimitExceeded => messages.rate_limit_exceeded,
        }
    }
}

/// A user who can log in with a code, as PHP's `HasOneTimePasswords` trait. Every method has PHP's
/// default, so the impl is usually empty.
///
/// The user receives the code by mail, at their [`ReceivesMail`] address. To text it too, return
/// their number from [`one_time_password_sms_number`](Self::one_time_password_sms_number) and add
/// `sms` to `ONE_TIME_PASSWORDS_CHANNELS`. A mail-only user writes no SMS code.
pub trait HasOneTimePasswords:
    Model<Key = i64> + Authenticatable<Id = i64> + ReceivesMail + Clone + Send + Sync + 'static
{
    /// The number to text codes to, or `None`, the default, to skip SMS for this user. A user
    /// who implements `ReceivesSms` returns `self.sms_number()`.
    fn one_time_password_sms_number(&self) -> Option<PhoneNumber> {
        None
    }

    /// The user's codes, oldest first.
    fn one_time_passwords(&self) -> impl Future<Output = laravel::Result<Vec<OneTimePassword>>> + Send {
        let id = self.auth_id();
        async move {
            OneTimePassword::query()
                .filter(OneTimePassword::authenticatable_type.eq(Self::META.morph.to_owned()))
                .filter(OneTimePassword::authenticatable_id.eq(id))
                .order_by(OneTimePassword::id)
                .get()
                .await
        }
    }

    /// Deletes every code of the user.
    fn delete_all_one_time_passwords(&self) -> impl Future<Output = laravel::Result<()>> + Send {
        let id = self.auth_id();
        async move {
            OneTimePassword::query()
                .filter(OneTimePassword::authenticatable_type.eq(Self::META.morph.to_owned()))
                .filter(OneTimePassword::authenticatable_id.eq(id))
                .delete()
                .await?;
            Ok(())
        }
    }

    /// Creates a code bound to the request's origin, without sending it. It lasts
    /// `expires_in_minutes`, or `default_expires_in_minutes`.
    fn create_one_time_password(
        &self,
        request: &Request,
        expires_in_minutes: Option<u32>,
    ) -> impl Future<Output = laravel::Result<OneTimePassword>> + Send {
        async move {
            let services = services::<Self>().await?;
            let minutes = expires_in_minutes.unwrap_or(config().default_expires_in_minutes);

            services.create_action.execute(self, Some(minutes), request).await
        }
    }

    /// Creates a code and sends it with [`notify_one_time_password`](Self::notify_one_time_password).
    fn send_one_time_password(
        &self,
        request: &Request,
        expires_in_minutes: Option<u32>,
    ) -> impl Future<Output = laravel::Result<OneTimePassword>> + Send {
        async move {
            let one_time_password = self.create_one_time_password(request, expires_in_minutes).await?;
            self.notify_one_time_password(one_time_password.clone()).await?;

            Ok(one_time_password)
        }
    }

    /// Sends the code with [`OneTimePasswordNotification`] to the user's
    /// [`OneTimePasswordRecipient`], at once. Override it to send your own notification, as PHP's
    /// `notification` setting does.
    fn notify_one_time_password(
        &self,
        one_time_password: OneTimePassword,
    ) -> impl Future<Output = laravel::Result<()>> + Send {
        async move {
            laravel::notification::to(&OneTimePasswordRecipient(self.clone()))
                .send(OneTimePasswordNotification { one_time_password })
                .await
        }
    }

    /// Consumes the code with the configured consume action. A code that's right is deleted, so it
    /// works once.
    fn consume_one_time_password(
        &self,
        password: &str,
        request: &Request,
    ) -> impl Future<Output = laravel::Result<ConsumeOneTimePasswordResult>> + Send {
        async move {
            let services = services::<Self>().await?;

            services.consume_action.execute(self, password, request).await
        }
    }

    /// Consumes the code and, when it's right, logs the user in. Logging in regenerates the
    /// session ID.
    fn attempt_login_using_one_time_password(
        &self,
        auth: &Auth<Self>,
        password: &str,
        request: &Request,
        remember: bool,
    ) -> impl Future<Output = laravel::Result<ConsumeOneTimePasswordResult>> + Send {
        async move {
            let result = self.consume_one_time_password(password, request).await?;

            if result.is_ok() {
                auth.login(self).remember(remember).await?;
            }

            Ok(result)
        }
    }
}

/// Validates a code as PHP's `OneTimePasswordRule`: consumes it, and fails with its
/// [message](ConsumeOneTimePasswordResult::validation_message) on the field when it isn't right.
#[derive(Debug)]
pub struct OneTimePasswordRule<'a, U> {
    user: &'a U,
}

impl<'a, U: HasOneTimePasswords> OneTimePasswordRule<'a, U> {
    /// The rule for the user.
    #[must_use]
    pub fn new(user: &'a U) -> Self {
        Self { user }
    }

    /// Consumes `value` for the user.
    ///
    /// # Errors
    ///
    /// Fails with a validation error on `attribute` when the code isn't right, and when the
    /// database fails.
    pub async fn validate(&self, attribute: &str, value: &str, request: &Request) -> laravel::Result<()> {
        let result = self.user.consume_one_time_password(value, request).await?;
        if result.is_ok() {
            return Ok(());
        }

        Err(InvalidInput::new().with(attribute, result.validation_message()).into())
    }
}

type Shared<T> = Arc<T>;

/// The parts PHP binds in its container, for the user model `U`.
pub(crate) struct Services<U> {
    pub(crate) create_action: Shared<dyn CreateOneTimePasswordAction<U>>,
    pub(crate) consume_action: Shared<dyn ConsumeOneTimePasswordAction<U>>,
    pub(crate) origin_enforcer: Shared<dyn OriginEnforcer>,
    pub(crate) password_generator: Shared<dyn OneTimePasswordGenerator>,
}

pub(crate) async fn services<U: HasOneTimePasswords>() -> laravel::Result<laravel::container::Inject<Services<U>>> {
    laravel::resolve::<Services<U>>().await
}

pub(crate) fn config() -> OneTimePasswordsConfig {
    laravel::config().section::<OneTimePasswordsConfig>().clone()
}

/// Registers the `one_time_passwords` table, the config, the mail view and the
/// `one-time-passwords:prune` command for the user model `U`, and with
/// [`login_routes`](Self::login_routes) the login form.
pub struct OneTimePasswordsServiceProvider<U> {
    create_action: Shared<dyn CreateOneTimePasswordAction<U>>,
    consume_action: Shared<dyn ConsumeOneTimePasswordAction<U>>,
    origin_enforcer: Shared<dyn OriginEnforcer>,
    password_generator: Shared<dyn OneTimePasswordGenerator>,
    migrations: bool,
    login_routes: bool,
    user: PhantomData<fn() -> U>,
}

impl<U> std::fmt::Debug for OneTimePasswordsServiceProvider<U> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OneTimePasswordsServiceProvider")
            .field("migrations", &self.migrations)
            .field("login_routes", &self.login_routes)
            .finish_non_exhaustive()
    }
}

impl<U: HasOneTimePasswords> Default for OneTimePasswordsServiceProvider<U> {
    fn default() -> Self {
        Self {
            create_action: Arc::new(DefaultCreateOneTimePasswordAction),
            consume_action: Arc::new(DefaultConsumeOneTimePasswordAction),
            origin_enforcer: Arc::new(DefaultOriginEnforcer),
            password_generator: Arc::new(NumericOneTimePasswordGenerator),
            migrations: true,
            login_routes: false,
            user: PhantomData,
        }
    }
}

impl<U: HasOneTimePasswords> OneTimePasswordsServiceProvider<U> {
    /// The provider, with PHP's defaults and the migration, and without the login form's routes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the create action, PHP's `actions.create_one_time_password`.
    #[must_use]
    pub fn create_action(mut self, action: impl CreateOneTimePasswordAction<U>) -> Self {
        self.create_action = Arc::new(action);
        self
    }

    /// Replaces the consume action, PHP's `actions.consume_one_time_password`.
    #[must_use]
    pub fn consume_action(mut self, action: impl ConsumeOneTimePasswordAction<U>) -> Self {
        self.consume_action = Arc::new(action);
        self
    }

    /// Replaces the origin enforcer, PHP's `origin_enforcer`. [`DoNotEnforceOrigin`] turns the
    /// check off.
    #[must_use]
    pub fn origin_enforcer(mut self, enforcer: impl OriginEnforcer) -> Self {
        self.origin_enforcer = Arc::new(enforcer);
        self
    }

    /// Replaces the password generator, PHP's `password_generator`.
    #[must_use]
    pub fn password_generator(mut self, generator: impl OneTimePasswordGenerator) -> Self {
        self.password_generator = Arc::new(generator);
        self
    }

    /// Registers the login form, the port of PHP's Livewire component, under the `web` group for
    /// guests:
    ///
    /// | Method | Path | Handler |
    /// | --- | --- | --- |
    /// | `GET` | `/one-time-password` | [`http::show`] |
    /// | `POST` | `/one-time-password/email` | [`http::submit_email`] |
    /// | `POST` | `/one-time-password/resend` | [`http::resend_code`] |
    /// | `POST` | `/one-time-password/change-email` | [`http::display_email_form`] |
    /// | `POST` | `/one-time-password` | [`http::submit_one_time_password`] |
    ///
    /// The POST routes share a per-IP limit of
    /// [`throttle`](OneTimePasswordsConfig::throttle) requests a minute.
    #[must_use]
    pub fn login_routes(mut self) -> Self {
        self.login_routes = true;
        self
    }

    /// Skips the migration, for an application that creates the `one_time_passwords` table
    /// itself.
    #[must_use]
    pub fn ignore_migrations(mut self) -> Self {
        self.migrations = false;
        self
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");

impl<U: HasOneTimePasswords> ServiceProvider for OneTimePasswordsServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let enforce_same_origin = app.config().section::<OneTimePasswordsConfig>().enforce_same_origin;
        app.instance(Services::<U> {
            create_action: Arc::clone(&self.create_action),
            consume_action: Arc::clone(&self.consume_action),
            origin_enforcer: if enforce_same_origin {
                Arc::clone(&self.origin_enforcer)
            } else {
                Arc::new(DoNotEnforceOrigin)
            },
            password_generator: Arc::clone(&self.password_generator),
        });

        app.views()
            .namespace("one-time-passwords", laravel::embed!("resources/views"));
        app.commands().add::<Prune>();

        if self.migrations {
            app.migrations().add(migrations());
        }

        if self.login_routes {
            http::routes::<U>(app);
        }
    }

    /// Refuses a config the package can't work with, and a cache store the rate limits can't
    /// count in.
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        config.section::<OneTimePasswordsConfig>().validate()?;

        crate::check_store(config, &config.cache.default)
    }
}
