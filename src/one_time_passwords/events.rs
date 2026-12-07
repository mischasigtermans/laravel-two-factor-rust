use laravel::event::Event;

use super::{ConsumeOneTimePasswordResult, OneTimePassword};

/// Dispatched after a user consumed a code, once it can't be used again.
#[derive(Clone, Debug, Event)]
pub struct OneTimePasswordSuccessfullyConsumed<U> {
    /// The user.
    pub user: U,
    /// The code they consumed.
    pub one_time_password: OneTimePassword,
}

/// Dispatched when a code fails to be consumed, with why.
#[derive(Clone, Debug, Event)]
pub struct FailedToConsumeOneTimePassword<U> {
    /// The user.
    pub user: U,
    /// Why it failed.
    pub validation_result: ConsumeOneTimePasswordResult,
}
