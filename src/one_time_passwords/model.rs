use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use laravel::console::{Console, clap};
use laravel::db;
use laravel::model::model;
use laravel::time::{Dates, Timestamp};
use serde::Serialize;
use serde_json::{Map, Value};

use super::HasOneTimePasswords;

/// A one-time password a user may log in with: a row of PHP's `one_time_passwords` table.
#[model]
pub struct OneTimePassword {
    /// The row ID.
    pub id: i64,
    /// The code, such as `042318`. Left out of JSON, views and debug output.
    #[serde(skip)]
    pub password: OneTimePasswordCode,
    /// Where the code was requested from, as JSON text: by default the IP address and user agent,
    /// as PHP stores them.
    pub origin_properties: Option<String>,
    /// When the code stops working.
    pub expires_at: Timestamp,
    /// The owner's morph name, such as `user`.
    pub authenticatable_type: String,
    /// The owner's key.
    pub authenticatable_id: i64,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

impl OneTimePassword {
    /// Whether the code has expired.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        !self.expires_at.is_future()
    }

    /// [`origin_properties`](Self::origin_properties) as a map, empty when there are none.
    #[must_use]
    pub fn parsed_origin_properties(&self) -> Map<String, Value> {
        self.origin_properties
            .as_deref()
            .and_then(|json| serde_json::from_str(json).ok())
            .unwrap_or_default()
    }

    /// The user the code belongs to, as PHP's `authenticatable` relation.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn authenticatable<U: HasOneTimePasswords>(&self) -> laravel::Result<Option<U>> {
        if self.authenticatable_type != U::META.morph {
            return Ok(None);
        }

        laravel::model::__query::<U>().find(self.authenticatable_id).await
    }

    /// Creates a code for the user that lasts `expires_in_minutes`, ten in PHP's `generateFor`,
    /// with the configured create action.
    ///
    /// # Errors
    ///
    /// Fails when the provider isn't registered or the database fails.
    pub async fn generate_for<U: HasOneTimePasswords>(
        user: &U,
        expires_in_minutes: u32,
        request: &laravel::http::Request,
    ) -> laravel::Result<Self> {
        let services = super::services::<U>().await?;

        services
            .create_action
            .execute(user, Some(expires_in_minutes), request)
            .await
    }

    /// Deletes every expired code, as PHP's `MassPrunable` model does with `model:prune`. Returns
    /// how many it deleted.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn prune() -> laravel::Result<u64> {
        Self::query()
            .filter(Self::expires_at.le(laravel::now().timestamp()))
            .delete()
            .await
    }
}

/// A one-time password's code, stored as text. Its debug output is
/// `OneTimePasswordCode([redacted])`, so logging a [`OneTimePassword`] or its notification doesn't
/// leak a live code; [`as_str`](Self::as_str) and `Deref` give the code itself.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct OneTimePasswordCode(String);

impl OneTimePasswordCode {
    /// The code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The code, owned.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Debug for OneTimePasswordCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OneTimePasswordCode([redacted])")
    }
}

impl Deref for OneTimePasswordCode {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for OneTimePasswordCode {
    fn from(code: String) -> Self {
        Self(code)
    }
}

impl From<&str> for OneTimePasswordCode {
    fn from(code: &str) -> Self {
        Self(code.to_owned())
    }
}

impl PartialEq<str> for OneTimePasswordCode {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for OneTimePasswordCode {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for OneTimePasswordCode {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

impl db::Nullable for OneTimePasswordCode {
    fn null() -> db::Value<'static> {
        db::Value::Text(None)
    }
}

impl From<OneTimePasswordCode> for db::Value<'_> {
    fn from(code: OneTimePasswordCode) -> Self {
        Self::Text(Some(Cow::Owned(code.0)))
    }
}

impl<'a> From<&'a OneTimePasswordCode> for db::Value<'a> {
    fn from(code: &'a OneTimePasswordCode) -> Self {
        Self::Text(Some(Cow::Borrowed(&code.0)))
    }
}

impl<'a> From<&&'a OneTimePasswordCode> for db::Value<'a> {
    fn from(code: &&'a OneTimePasswordCode) -> Self {
        (*code).into()
    }
}

impl db::Decode for OneTimePasswordCode {
    fn decode(row: &db::AnyRow, index: usize) -> laravel::Result<Self> {
        <String as db::Decode>::decode(row, index).map(Self)
    }
}

/// Delete every expired one-time password.
#[derive(Debug, clap::Parser)]
#[command(name = "one-time-passwords:prune")]
pub struct Prune;

#[laravel::console::command]
impl Prune {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let deleted = OneTimePassword::prune().await?;
        console.success(format!("{deleted} expired one-time passwords deleted."));

        Ok(())
    }
}
