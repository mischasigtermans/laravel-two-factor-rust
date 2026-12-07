//! The login form, the port of PHP's `OneTimePasswordComponent` Livewire component: a `MiniJinja`
//! page that asks for an email address, sends a code, and logs the user in with it. Register it
//! with [`login_routes`](super::OneTimePasswordsServiceProvider::login_routes), or mount these
//! handlers yourself.
//!
//! The component's state lives in the session: the email address the code went to, and where to
//! go after the login.

use std::time::Instant;

use laravel::auth::{Auth, RedirectIfAuthenticated};
use laravel::container::Registrar;
use laravel::db::col;
use laravel::http::middleware::Throttle;
use laravel::http::{MiddlewareGroup, Redirect, Request};
use laravel::rate_limit::{self, Limit};
use laravel::validation::{InvalidInput, ValidRequest};
use laravel::view::View;
use serde::Serialize;

use super::actions::FAILED_ATTEMPT_DURATION;
use super::{HasOneTimePasswords, OneTimePasswordRule};

const EMAIL: &str = "one_time_passwords.email";
const FIXED_EMAIL: &str = "one_time_passwords.fixed_email";
const REDIRECT_TO: &str = "one_time_passwords.redirect_to";
const PATH: &str = "/one-time-password";

/// PHP's message when no user has the address.
pub const USER_NOT_FOUND: &str = "We could not find a user with that email address.";

/// The codes one address may be sent each minute, as PHP's component allows.
pub const SENDS_PER_MINUTE: u32 = 10;

pub(crate) fn routes<U: HasOneTimePasswords>(app: &mut Registrar) {
    let max = app.config().section::<super::OneTimePasswordsConfig>().throttle;
    let throttle = if max == 0 {
        MiddlewareGroup::new()
    } else {
        MiddlewareGroup::new().with(Throttle::per_minute(max).bucket("one-time-passwords"))
    };

    app.routing().web(move |route| {
        route.middleware(RedirectIfAuthenticated).group(|route| {
            route.get(PATH, show::<U>);
            route.middleware(throttle).group(|route| {
                route.post(PATH, submit_one_time_password::<U>);
                route.post("/one-time-password/email", submit_email::<U>);
                route.post("/one-time-password/resend", resend_code::<U>);
                route.post("/one-time-password/change-email", display_email_form);
            });
        });
    });
}

/// The email form's input.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct EmailForm {
    #[validate(required, email)]
    email: String,
}

/// The code form's input.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct OneTimePasswordForm {
    #[validate(required)]
    one_time_password: String,
}

#[derive(Serialize)]
struct Page {
    email: Option<String>,
    is_fixed_email: bool,
    password_length: usize,
    messages: &'static super::Messages,
}

/// The parameters of the component's `mount()`, which a Blade view passes in PHP. The application
/// sets them in its own handler and calls [`mount`]; the visitor can't change them.
#[derive(Clone, Debug, Default)]
pub struct Mount {
    /// A fixed address: the form skips the email form without sending a code.
    pub email: Option<String>,
    /// Where the login goes, a path on this site. Without it, or when it isn't a local path,
    /// [`redirect_successful_authentication_to`](super::OneTimePasswordsConfig::redirect_successful_authentication_to).
    pub redirect_to: Option<String>,
}

/// `GET /one-time-password`: the email form, or the code form once a code was sent.
///
/// # Errors
///
/// Fails when the request has no session.
pub async fn show<U: HasOneTimePasswords>(request: Request) -> laravel::Result<View> {
    render(&request)
}

/// Renders the form with the application's [`Mount`] settings, as `<livewire:one-time-password
/// email="..." redirect-to="..." />` does, from a route the application registers itself. The
/// form's own routes from [`login_routes`](super::OneTimePasswordsServiceProvider::login_routes)
/// handle what the visitor submits.
///
/// # Errors
///
/// Fails when the request has no session.
pub fn mount(request: &Request, mount: Mount) -> laravel::Result<View> {
    let session = request.session()?;

    if let Some(email) = mount.email.filter(|email| !email.is_empty()) {
        session.put(EMAIL, &email);
        session.put(FIXED_EMAIL, true);
    }
    match mount.redirect_to.filter(|path| is_local_path(path)) {
        Some(path) => session.put(REDIRECT_TO, &path),
        None => session.forget(REDIRECT_TO),
    }

    render(request)
}

fn render(request: &Request) -> laravel::Result<View> {
    let session = request.session()?;
    let config = super::config();
    let email: Option<String> = session.get(EMAIL);
    let page = Page {
        is_fixed_email: session.get(FIXED_EMAIL).unwrap_or(false),
        email: email.clone(),
        password_length: config.password_length,
        messages: config.messages(),
    };
    let name = if email.is_some() {
        "one-time-passwords::one-time-password-form"
    } else {
        "one-time-passwords::email-form"
    };

    Ok(laravel::view(name, page))
}

/// `POST /one-time-password/email`: finds the user by `email` and sends them a code, as the
/// component's `submitEmail`.
///
/// # Errors
///
/// Fails with a validation error on `email` when it's missing, isn't an address, or no user has
/// it.
pub async fn submit_email<U: HasOneTimePasswords>(form: ValidRequest<EmailForm>) -> laravel::Result<Redirect> {
    let (form, request) = form.into_parts();
    let Some(user) = find_user::<U>(&form.email).await? else {
        return Err(InvalidInput::new().with("email", USER_NOT_FOUND).into());
    };

    send_code(&user, &form.email, &request).await?;
    request.session()?.put(EMAIL, &form.email);

    Ok(Redirect::to(PATH))
}

/// `POST /one-time-password/resend`: sends the user a new code, as the component's `resendCode`.
///
/// # Errors
///
/// Fails when the request has no session or the database fails.
pub async fn resend_code<U: HasOneTimePasswords>(request: Request) -> laravel::Result<Redirect> {
    let email: Option<String> = request.session()?.get(EMAIL);

    if let Some(email) = email
        && let Some(user) = find_user::<U>(&email).await?
    {
        send_code(&user, &email, &request).await?;
    }

    Ok(Redirect::to(PATH))
}

/// `POST /one-time-password/change-email`: back to the email form, as the component's
/// `displayEmailForm`.
///
/// # Errors
///
/// Fails when the request has no session.
pub async fn display_email_form(request: Request) -> laravel::Result<Redirect> {
    let session = request.session()?;
    session.forget(EMAIL);
    session.forget(FIXED_EMAIL);

    Ok(Redirect::to(PATH))
}

/// `POST /one-time-password`: consumes the code with [`OneTimePasswordRule`], logs the user in and
/// redirects, as the component's `submitOneTimePassword`.
///
/// # Errors
///
/// Fails with a validation error on `one_time_password` when the code is missing or isn't right.
/// An address no user has fails as a wrong code does. Every failure takes at least
/// [`FAILED_ATTEMPT_DURATION`], so the time taken doesn't tell whether the address exists.
pub async fn submit_one_time_password<U: HasOneTimePasswords>(
    auth: Auth<U>,
    form: ValidRequest<OneTimePasswordForm>,
) -> laravel::Result<Redirect> {
    let started = Instant::now();
    let result = log_in(auth, form).await;

    if result.is_err() {
        tokio::time::sleep(FAILED_ATTEMPT_DURATION.saturating_sub(started.elapsed())).await;
    }

    result
}

async fn log_in<U: HasOneTimePasswords>(
    auth: Auth<U>,
    form: ValidRequest<OneTimePasswordForm>,
) -> laravel::Result<Redirect> {
    let (form, request) = form.into_parts();
    let email: Option<String> = request.session()?.get(EMAIL);
    let user = match email {
        Some(email) => find_user::<U>(&email).await?,
        None => None,
    };
    let Some(user) = user else {
        let message = super::ConsumeOneTimePasswordResult::IncorrectOneTimePassword.validation_message();
        return Err(InvalidInput::new().with("one_time_password", message).into());
    };

    OneTimePasswordRule::new(&user)
        .validate("one_time_password", &form.one_time_password, &request)
        .await?;

    auth.login(&user).await?;

    let session = request.session()?;
    let redirect_to: Option<String> = session.pull(REDIRECT_TO);
    session.forget(EMAIL);
    session.forget(FIXED_EMAIL);

    Ok(Redirect::to(redirect_to.unwrap_or_else(|| {
        super::config().redirect_successful_authentication_to
    })))
}

/// Sends a code unless the address had [`SENDS_PER_MINUTE`] this minute, as the component's
/// `sendCode`; over the limit, nothing is sent and nothing fails. The limit counts the address
/// trimmed and lowercased, since a case-insensitive `email` column finds the user either way.
async fn send_code<U: HasOneTimePasswords>(user: &U, email: &str, request: &Request) -> laravel::Result<()> {
    let key = format!("one-time-password-component-send-code.{}", email.trim().to_lowercase());
    if rate_limit::attempt(&key, Limit::per_minute(SENDS_PER_MINUTE))
        .await?
        .is_err()
    {
        return Ok(());
    }

    user.send_one_time_password(request, None).await?;

    Ok(())
}

/// The user with the address, by the `email` column, as the component's `findUser`.
async fn find_user<U: HasOneTimePasswords>(email: &str) -> laravel::Result<Option<U>> {
    laravel::model::__query::<U>()
        .filter(col(format!("{}.email", U::META.table)).eq(email.to_owned()))
        .first()
        .await
}

/// A path on this site, so `redirect_to` can't send the user elsewhere. Browsers drop tabs and
/// newlines and read `\` as `/`, so `/\t/evil.test` means `//evil.test`: any of those refuses it.
fn is_local_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.bytes().any(|byte| byte.is_ascii_control() || byte == b'\\')
}
