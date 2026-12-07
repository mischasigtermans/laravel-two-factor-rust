use laravel::mail::{Address, Mailable, Message};
use laravel::notification::{Mail, Notification, ReceivesMail, ReceivesSms, Selected, Sms, ToMail, ToSms};
use laravel::sms::PhoneNumber;
use serde::Serialize;

use super::{Channel, HasOneTimePasswords, OneTimePassword, OneTimePasswordCode};

/// Where a user's code goes: their [`ReceivesMail`] address, and the number from
/// [`one_time_password_sms_number`](HasOneTimePasswords::one_time_password_sms_number). The user
/// needs no `ReceivesSms` of their own. In a test, assert on it with the notification fake:
/// `notifications.assert_sent_to::<OneTimePasswordNotification>(&OneTimePasswordRecipient(user))`.
#[derive(Clone, Debug)]
pub struct OneTimePasswordRecipient<U>(pub U);

impl<U: HasOneTimePasswords> ReceivesMail for OneTimePasswordRecipient<U> {
    fn mail_address(&self) -> Option<Address> {
        self.0.mail_address()
    }
}

impl<U: HasOneTimePasswords> ReceivesSms for OneTimePasswordRecipient<U> {
    fn sms_number(&self) -> Option<PhoneNumber> {
        self.0.one_time_password_sms_number()
    }
}

/// Sends a user their code, as PHP's `OneTimePasswordNotification`: by mail, and by SMS when
/// `ONE_TIME_PASSWORDS_CHANNELS` lists `sms`. Each channel is skipped for a user without an
/// address or number for it.
#[derive(Clone, Debug)]
pub struct OneTimePasswordNotification {
    /// The code to send.
    pub one_time_password: OneTimePassword,
}

impl OneTimePasswordNotification {
    /// The subject of the email, which is also the text message: `123456 is your one-time login
    /// code`.
    #[must_use]
    pub fn subject(&self) -> String {
        super::config().messages().subject(&self.one_time_password.password)
    }
}

impl<U: HasOneTimePasswords> Notification<OneTimePasswordRecipient<U>> for OneTimePasswordNotification {
    type Channels = (Mail, Sms);

    fn channels(
        &self,
        _user: &OneTimePasswordRecipient<U>,
        channels: &mut Selected<Self, OneTimePasswordRecipient<U>>,
    ) {
        for channel in super::config().channels().unwrap_or_default() {
            match channel {
                Channel::Mail => channels.add(Mail),
                Channel::Sms => channels.add(Sms),
            };
        }
    }
}

impl<U: HasOneTimePasswords> ToMail<OneTimePasswordRecipient<U>> for OneTimePasswordNotification {
    fn mail(&self, _user: &OneTimePasswordRecipient<U>) -> laravel::Result<impl Mailable> {
        let config = super::config();
        let messages = config.messages();

        Ok(OneTimePasswordMail {
            subject: self.subject(),
            title: messages.title.to_owned(),
            intro: messages.intro(&laravel::config().app.url),
            password: self.one_time_password.password.clone(),
            outro: messages.outro.to_owned(),
        })
    }
}

impl<U: HasOneTimePasswords> ToSms<OneTimePasswordRecipient<U>> for OneTimePasswordNotification {
    fn sms(&self, _user: &OneTimePasswordRecipient<U>) -> laravel::Result<impl Into<laravel::sms::Message>> {
        Ok(self.subject())
    }
}

/// The email with the code. It renders `one-time-passwords::mail`, which an application overrides
/// at `resources/views/vendor/one-time-passwords/mail.html`.
#[derive(Clone, Debug, Serialize)]
pub struct OneTimePasswordMail {
    /// The subject.
    pub subject: String,
    /// The heading.
    pub title: String,
    /// The line above the code, with `APP_URL` in it.
    pub intro: String,
    /// The code.
    pub password: OneTimePasswordCode,
    /// The line below the code.
    pub outro: String,
}

impl Mailable for OneTimePasswordMail {
    fn build(&self) -> laravel::Result<Message> {
        Ok(Message::new()
            .subject(&self.subject)
            .view(laravel::view("one-time-passwords::mail", self)))
    }
}
