//! The actions that create and consume codes, as PHP's `CreateOneTimePasswordAction` and
//! `ConsumeOneTimePasswordAction`. Each method is a step PHP lets a subclass override: implement the
//! trait for your own type, override the steps you need, and register it with
//! [`OneTimePasswordsServiceProvider::create_action`](super::OneTimePasswordsServiceProvider::create_action)
//! or [`consume_action`](super::OneTimePasswordsServiceProvider::consume_action).
//!
//! ```ignore
//! struct LogCreated;
//!
//! impl CreateOneTimePasswordAction<User> for LogCreated {
//!     fn execute<'a>(&'a self, user: &'a User, minutes: Option<u32>, request: &'a Request)
//!         -> BoxFuture<'a, laravel::Result<OneTimePassword>> {
//!         Box::pin(async move {
//!             let one_time_password = DefaultCreateOneTimePasswordAction.execute(user, minutes, request).await?;
//!             tracing::info!(user = user.id, "one-time password created");
//!             Ok(one_time_password)
//!         })
//!     }
//! }
//! ```

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use laravel::http::Request;
use laravel::model::create;
use laravel::rate_limit::{self, Limit};
use laravel::time::{Dates, ToSpan};
use subtle::ConstantTimeEq;

use super::{
    ConsumeOneTimePasswordResult, FailedToConsumeOneTimePassword, HasOneTimePasswords, OneTimePassword,
    OneTimePasswordCode, OneTimePasswordSuccessfullyConsumed,
};

/// A boxed future, so the actions can be stored as trait objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How long a failed consume takes at least, so the time taken doesn't tell why it failed.
pub const FAILED_ATTEMPT_DURATION: Duration = Duration::from_millis(100);

/// Creates a code for a user, as PHP's `CreateOneTimePasswordAction`.
pub trait CreateOneTimePasswordAction<U: HasOneTimePasswords>: Send + Sync + 'static {
    /// Deletes the user's older codes when only one may be active, then creates a new one that
    /// lasts `expires_in_minutes`, or `default_expires_in_minutes`.
    fn execute<'a>(
        &'a self,
        user: &'a U,
        expires_in_minutes: Option<u32>,
        request: &'a Request,
    ) -> BoxFuture<'a, laravel::Result<OneTimePassword>> {
        Box::pin(async move {
            if super::config().only_one_active_one_time_password_per_user {
                self.delete_old_one_time_passwords(user).await?;
            }

            self.create_new_one_time_password(expires_in_minutes, user, request)
                .await
        })
    }

    /// Stores a new code with the request's origin properties.
    fn create_new_one_time_password<'a>(
        &'a self,
        expires_in_minutes: Option<u32>,
        user: &'a U,
        request: &'a Request,
    ) -> BoxFuture<'a, laravel::Result<OneTimePassword>> {
        Box::pin(async move {
            let config = super::config();
            let services = super::services::<U>().await?;
            let minutes = expires_in_minutes.unwrap_or(config.default_expires_in_minutes);
            let password = services.password_generator.generate(config.password_length)?;
            let origin_properties = serde_json::to_string(&services.origin_enforcer.gather_properties(request))
                .map_err(laravel::Error::from)?;

            create!(OneTimePassword {
                password: OneTimePasswordCode::from(password),
                origin_properties: Some(origin_properties),
                expires_at: laravel::now().plus(i64::from(minutes).minutes()).timestamp(),
                authenticatable_type: U::META.morph.to_owned(),
                authenticatable_id: user.auth_id(),
            })
            .await
        })
    }

    /// Deletes every code of the user.
    fn delete_old_one_time_passwords<'a>(&'a self, user: &'a U) -> BoxFuture<'a, laravel::Result<()>> {
        Box::pin(user.delete_all_one_time_passwords())
    }
}

/// The create action PHP ships.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultCreateOneTimePasswordAction;

impl<U: HasOneTimePasswords> CreateOneTimePasswordAction<U> for DefaultCreateOneTimePasswordAction {}

/// Consumes a user's code, as PHP's `ConsumeOneTimePasswordAction`.
pub trait ConsumeOneTimePasswordAction<U: HasOneTimePasswords>: Send + Sync + 'static {
    /// Consumes the code, taking at least [`FAILED_ATTEMPT_DURATION`] when it fails, as PHP's
    /// `Timebox` does.
    fn execute<'a>(
        &'a self,
        user: &'a U,
        password: &'a str,
        request: &'a Request,
    ) -> BoxFuture<'a, laravel::Result<ConsumeOneTimePasswordResult>> {
        Box::pin(async move {
            let started = Instant::now();
            let result = self.consume_one_time_password(user, password, request).await;

            if !matches!(result, Ok(ConsumeOneTimePasswordResult::Ok)) {
                tokio::time::sleep(FAILED_ATTEMPT_DURATION.saturating_sub(started.elapsed())).await;
            }

            result
        })
    }

    /// Checks, in PHP's order: the request's origin matches one of the user's codes, the rate
    /// limit, that the user has codes, that one is `password`, that it hasn't expired, and that it
    /// was requested from this origin.
    fn consume_one_time_password<'a>(
        &'a self,
        user: &'a U,
        password: &'a str,
        request: &'a Request,
    ) -> BoxFuture<'a, laravel::Result<ConsumeOneTimePasswordResult>> {
        Box::pin(async move {
            let services = super::services::<U>().await?;
            let one_time_passwords = self.get_all_one_time_passwords_for_user(user).await?;

            if !self
                .has_one_time_password_for_origin(&one_time_passwords, request)
                .await?
            {
                return self
                    .on_failed_to_validate(user, ConsumeOneTimePasswordResult::DifferentOrigin)
                    .await;
            }

            if !self.allowed_by_rate_limit(user).await? {
                return self
                    .on_failed_to_validate(user, ConsumeOneTimePasswordResult::RateLimitExceeded)
                    .await;
            }

            if one_time_passwords.is_empty() {
                return self
                    .on_failed_to_validate(user, ConsumeOneTimePasswordResult::NoOneTimePasswordsFound)
                    .await;
            }

            let Some(one_time_password) = matching(one_time_passwords, password) else {
                return self
                    .on_failed_to_validate(user, ConsumeOneTimePasswordResult::IncorrectOneTimePassword)
                    .await;
            };

            if one_time_password.is_expired() {
                return self
                    .on_failed_to_validate(user, ConsumeOneTimePasswordResult::OneTimePasswordExpired)
                    .await;
            }

            if !services.origin_enforcer.verify_properties(&one_time_password, request) {
                return self
                    .on_failed_to_validate(user, ConsumeOneTimePasswordResult::DifferentOrigin)
                    .await;
            }

            self.on_successfully_validated(user, one_time_password).await
        })
    }

    /// The user's codes.
    fn get_all_one_time_passwords_for_user<'a>(
        &'a self,
        user: &'a U,
    ) -> BoxFuture<'a, laravel::Result<Vec<OneTimePassword>>> {
        Box::pin(user.one_time_passwords())
    }

    /// Whether the request comes from where one of the codes was requested. With no codes, it
    /// does, so the result is `NoOneTimePasswordsFound`.
    fn has_one_time_password_for_origin<'a>(
        &'a self,
        one_time_passwords: &'a [OneTimePassword],
        request: &'a Request,
    ) -> BoxFuture<'a, laravel::Result<bool>> {
        Box::pin(async move {
            if one_time_passwords.is_empty() {
                return Ok(true);
            }

            let services = super::services::<U>().await?;

            Ok(one_time_passwords
                .iter()
                .any(|one_time_password| services.origin_enforcer.verify_properties(one_time_password, request)))
        })
    }

    /// Deletes the code, then dispatches [`OneTimePasswordSuccessfullyConsumed`]. When another
    /// request deleted it first, the code is no longer the user's, so this one fails with
    /// `IncorrectOneTimePassword`.
    fn on_successfully_validated<'a>(
        &'a self,
        user: &'a U,
        one_time_password: OneTimePassword,
    ) -> BoxFuture<'a, laravel::Result<ConsumeOneTimePasswordResult>> {
        Box::pin(async move {
            let deleted = OneTimePassword::query()
                .filter(OneTimePassword::id.eq(one_time_password.id))
                .delete()
                .await?;
            if deleted != 1 {
                return self
                    .on_failed_to_validate(user, ConsumeOneTimePasswordResult::IncorrectOneTimePassword)
                    .await;
            }

            OneTimePasswordSuccessfullyConsumed {
                user: user.clone(),
                one_time_password,
            }
            .dispatch()
            .await?;

            Ok(ConsumeOneTimePasswordResult::Ok)
        })
    }

    /// Dispatches [`FailedToConsumeOneTimePassword`] and returns the result.
    fn on_failed_to_validate<'a>(
        &'a self,
        user: &'a U,
        validation_result: ConsumeOneTimePasswordResult,
    ) -> BoxFuture<'a, laravel::Result<ConsumeOneTimePasswordResult>> {
        Box::pin(async move {
            FailedToConsumeOneTimePassword {
                user: user.clone(),
                validation_result,
            }
            .dispatch()
            .await?;

            Ok(validation_result)
        })
    }

    /// Counts the attempt against `max_attempts_per_user` per `time_window_in_seconds`.
    fn allowed_by_rate_limit<'a>(&'a self, user: &'a U) -> BoxFuture<'a, laravel::Result<bool>> {
        Box::pin(async move {
            let config = super::config();
            let limit = Limit::per(
                config.max_attempts_per_user,
                i64::from(config.time_window_in_seconds).seconds(),
            );
            let key = format!("consume-one-time-password-attempt:{}", user.auth_id());

            Ok(rate_limit::attempt(&key, limit).await?.is_ok())
        })
    }
}

/// The consume action PHP ships.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultConsumeOneTimePasswordAction;

impl<U: HasOneTimePasswords> ConsumeOneTimePasswordAction<U> for DefaultConsumeOneTimePasswordAction {}

/// The code that is `password`, compared in constant time so the time taken doesn't tell how
/// much of it matched.
fn matching(one_time_passwords: Vec<OneTimePassword>, password: &str) -> Option<OneTimePassword> {
    let mut found = None;

    for one_time_password in one_time_passwords {
        if bool::from(one_time_password.password.as_bytes().ct_eq(password.as_bytes())) && found.is_none() {
            found = Some(one_time_password);
        }
    }

    found
}
