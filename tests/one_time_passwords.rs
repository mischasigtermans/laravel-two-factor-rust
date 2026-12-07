//! The port of spatie/laravel-one-time-passwords, through HTTP routes, with faked notifications
//! and events. Each test mirrors one of PHP's tests where there is one.
#![cfg(feature = "one-time-passwords")]
#![allow(missing_docs)]

use laravel::auth::{Auth, Authenticatable, RememberToken};
use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::Request;
use laravel::mail::Address;
use laravel::model::{create, model, update};
use laravel::notification::{self, ReceivesMail};
use laravel::sms::PhoneNumber;
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use laravel::view::View;
use laravel_two_factor::one_time_passwords::http::{self, Mount};
use laravel_two_factor::one_time_passwords::{
    ConsumeOneTimePasswordResult, DoNotEnforceOrigin, FailedToConsumeOneTimePassword, HasOneTimePasswords,
    OneTimePassword, OneTimePasswordCode, OneTimePasswordGenerator, OneTimePasswordMail, OneTimePasswordNotification,
    OneTimePasswordRecipient, OneTimePasswordSuccessfullyConsumed, OneTimePasswordsServiceProvider,
};

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub phone: Option<String>,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ReceivesMail for User {
    fn mail_address(&self) -> Option<Address> {
        Some(Address::new(&self.email))
    }
}

impl HasOneTimePasswords for User {
    fn one_time_password_sms_number(&self) -> Option<PhoneNumber> {
        self.phone.as_deref().map(PhoneNumber::new)
    }
}

/// A user who only gets mail: no `ReceivesSms`, no SMS method.
#[model(table = "users")]
#[derive(Authenticatable)]
pub struct MailOnlyUser {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ReceivesMail for MailOnlyUser {
    fn mail_address(&self) -> Option<Address> {
        Some(Address::new(&self.email))
    }
}

impl HasOneTimePasswords for MailOnlyUser {}

fn recipient(user: &User) -> OneTimePasswordRecipient<User> {
    OneTimePasswordRecipient(user.clone())
}

laravel::db::migrations!(fn migrations = "tests/migrations");

const BROWSER: &str = "Mozilla/5.0 (Macintosh) Lab";

async fn user_from(request: &Request) -> laravel::Result<User> {
    let id: i64 = request.header("x-user").unwrap_or("1").parse().unwrap();
    Ok(User::find(id).await?.expect("the user exists"))
}

fn code(request: &Request) -> String {
    request.header("x-code").unwrap_or_default().to_owned()
}

/// `POST /create`: `$user->createOneTimePassword()`, answering with the code.
async fn create_code(request: Request) -> laravel::Result<String> {
    let minutes = request.header("x-minutes").map(|minutes| minutes.parse().unwrap());
    let user = user_from(&request).await?;

    Ok(user
        .create_one_time_password(&request, minutes)
        .await?
        .password
        .into_string())
}

/// `POST /send`: `$user->sendOneTimePassword()`.
async fn send_code(request: Request) -> laravel::Result<String> {
    let user = user_from(&request).await?;

    Ok(user
        .send_one_time_password(&request, None)
        .await?
        .password
        .into_string())
}

/// `POST /consume`: `$user->consumeOneTimePassword($code)`, answering with the result.
async fn consume(request: Request) -> laravel::Result<String> {
    let user = user_from(&request).await?;

    Ok(user
        .consume_one_time_password(&code(&request), &request)
        .await?
        .as_str()
        .to_owned())
}

/// `POST /attempt`: `$user->attemptLoginUsingOneTimePassword($code)`.
async fn attempt(auth: Auth<User>, request: Request) -> laravel::Result<String> {
    let user = user_from(&request).await?;
    let result = user
        .attempt_login_using_one_time_password(&auth, &code(&request), &request, false)
        .await?;

    Ok(result.validation_message().to_owned() + "|" + result.as_str())
}

const HOSTILE_REDIRECTS: [&str; 7] = [
    "//evil.test",
    "https://evil.test",
    "/\t/evil.test",
    "/\r/evil.test",
    "/\n/evil.test",
    "/\\evil.test",
    "/a\\..\\\\evil.test",
];

/// `GET /mounted`: the application's page with the form, as
/// `<livewire:one-time-password email="..." redirect-to="..." />`.
async fn mounted(request: Request) -> laravel::Result<View> {
    let redirect_to = match request.header("x-hostile-redirect") {
        Some(index) => Some(HOSTILE_REDIRECTS[index.parse::<usize>().unwrap()].to_owned()),
        None => request.header("x-redirect").map(str::to_owned),
    };
    let email = request.header("x-email").map(str::to_owned);

    http::mount(&request, Mount { email, redirect_to })
}

fn configure() -> ApplicationBuilder {
    configure_with(OneTimePasswordsServiceProvider::<User>::new().login_routes())
}

fn configure_with(provider: OneTimePasswordsServiceProvider<User>) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", "https://lab.test"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .with_migrations(migrations())
        .refresh_database()
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
        })
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/create", create_code);
                route.post("/send", send_code);
                route.post("/consume", consume);
                route.post("/attempt", attempt);
                route.get("/mounted", mounted);
            });
        })
}

fn create_app() -> Application {
    configure().create()
}

async fn user(email: &str) -> User {
    create!(User {
        email: email.to_string(),
        phone: None::<String>,
        password: PasswordHash::from("not-a-password"),
        remember_token: None::<RememberToken>,
    })
    .await
    .unwrap()
}

async fn new_code(app: &Application) -> String {
    app.post("/create")
        .header("user-agent", BROWSER)
        .await
        .assert_ok()
        .text()
}

async fn consume_as(app: &Application, code: &str) -> String {
    app.post("/consume")
        .header("user-agent", BROWSER)
        .header("x-code", code)
        .await
        .assert_ok()
        .text()
}

async fn rows(app: &Application) -> Vec<OneTimePassword> {
    app.scope(async || OneTimePassword::query().get().await).await.unwrap()
}

#[laravel::test(app = create_app)]
async fn it_creates_a_code(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    app.travel_to(Timestamp::from_second(1_800_000_000).unwrap());

    let code = new_code(&app).await;

    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|byte| byte.is_ascii_digit()), "{code}");
    let rows = rows(&app).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].password, code);
    assert_eq!(rows[0].authenticatable_type, "user");
    assert_eq!(rows[0].authenticatable_id, 1);
    assert_eq!(rows[0].expires_at, Timestamp::from_second(1_800_000_000 + 120).unwrap());
    let origin = rows[0].parsed_origin_properties();
    assert_eq!(origin["ip"], "127.0.0.1");
    assert_eq!(origin["userAgent"], BROWSER);
}

#[laravel::test]
async fn the_length_comes_from_the_config() {
    let app = configure()
        .with_envs([("ONE_TIME_PASSWORDS_PASSWORD_LENGTH", "8")])
        .create();
    app.scope(async || user("taylor@example.com").await).await;

    assert_eq!(new_code(&app).await.len(), 8);
}

#[laravel::test(app = create_app)]
async fn a_code_logs_in_once(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    assert_eq!(consume_as(&app, &code).await, "ok");
    assert!(rows(&app).await.is_empty());
    assert_eq!(consume_as(&app, &code).await, "noOneTimePasswordsFound");
}

#[laravel::test(app = create_app)]
async fn a_code_is_only_its_owners(app: Application) {
    app.scope(async || {
        user("taylor@example.com").await;
        user("abigail@example.com").await;
    })
    .await;
    let code = new_code(&app).await;

    let result = app
        .post("/consume")
        .header("user-agent", BROWSER)
        .header("x-user", "2")
        .header("x-code", &code)
        .await
        .text();

    assert_eq!(result, "noOneTimePasswordsFound");
}

#[laravel::test(app = create_app)]
async fn a_wrong_code_fails(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    new_code(&app).await;

    assert_eq!(consume_as(&app, "wrong-password").await, "incorrectOneTimePassword");
}

#[laravel::test(app = create_app)]
async fn a_code_expires_after_two_minutes(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;

    for (minutes, expected) in [(0, "ok"), (1, "ok"), (2, "oneTimePasswordExpired")] {
        app.travel_to(Timestamp::from_second(1_800_000_000).unwrap());
        let code = new_code(&app).await;
        app.travel(minutes.minutes());

        assert_eq!(consume_as(&app, &code).await, expected, "after {minutes} minutes");
    }
}

#[laravel::test(app = create_app)]
async fn a_new_code_replaces_the_old_one(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let old = new_code(&app).await;
    let new = new_code(&app).await;

    if old != new {
        assert_eq!(consume_as(&app, &old).await, "incorrectOneTimePassword");
    }
    assert_eq!(consume_as(&app, &new).await, "ok");
}

#[laravel::test]
async fn several_codes_live_when_configured() {
    let app = configure()
        .with_envs([("ONE_TIME_PASSWORDS_ONLY_ONE_ACTIVE_ONE_TIME_PASSWORD_PER_USER", "false")])
        .create();
    app.scope(async || user("taylor@example.com").await).await;
    new_code(&app).await;
    new_code(&app).await;

    assert_eq!(rows(&app).await.len(), 2);
}

#[laravel::test(app = create_app)]
async fn the_origin_is_enforced_by_default(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    let other_agent = app
        .post("/consume")
        .header("user-agent", "some-other-user-agent")
        .header("x-code", &code)
        .await
        .text();
    let other_ip = app
        .post("/consume")
        .with_ip([203, 0, 113, 10])
        .header("user-agent", BROWSER)
        .header("x-code", &code)
        .await
        .text();

    assert_eq!(other_agent, "differentOrigin");
    assert_eq!(other_ip, "differentOrigin");
    assert_eq!(consume_as(&app, &code).await, "ok");
}

#[laravel::test]
async fn the_origin_check_can_be_turned_off() {
    for app in [
        configure_with(OneTimePasswordsServiceProvider::new().origin_enforcer(DoNotEnforceOrigin)).create(),
        configure()
            .with_envs([("ONE_TIME_PASSWORDS_ENFORCE_SAME_ORIGIN", "false")])
            .create(),
    ] {
        app.scope(async || user("taylor@example.com").await).await;
        let code = new_code(&app).await;

        let result = app
            .post("/consume")
            .header("user-agent", "some-other-user-agent")
            .header("x-code", &code)
            .await
            .text();

        assert_eq!(result, "ok");
    }
}

#[laravel::test(app = create_app)]
async fn attempting_a_login_logs_the_user_in(app: Application) {
    let user = app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    app.post("/attempt")
        .header("user-agent", BROWSER)
        .header("x-code", "wrong-password")
        .await
        .assert_see("The given code is not correct|incorrectOneTimePassword")
        .assert_guest();

    app.post("/attempt")
        .header("user-agent", BROWSER)
        .header("x-code", &code)
        .await
        .assert_see("|ok")
        .assert_authenticated_as(&user);
}

#[laravel::test]
async fn wrong_codes_from_the_origin_are_rate_limited() {
    let app = configure()
        .with_envs([("ONE_TIME_PASSWORDS_MAX_ATTEMPTS_PER_USER", "3")])
        .create();
    app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    for _ in 0..3 {
        assert_eq!(consume_as(&app, "wrong-password").await, "incorrectOneTimePassword");
    }
    assert_eq!(consume_as(&app, &code).await, "rateLimitExceeded");

    app.travel(1.minutes());
    assert_eq!(consume_as(&app, &code).await, "ok");
}

#[laravel::test]
async fn other_origins_dont_use_up_the_rate_limit() {
    let app = configure()
        .with_envs([("ONE_TIME_PASSWORDS_MAX_ATTEMPTS_PER_USER", "3")])
        .create();
    app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    for attempt in [
        "wrong-password",
        "wrong-password",
        "wrong-password",
        "wrong-password",
        &code,
    ] {
        let result = app
            .post("/consume")
            .with_ip([203, 0, 113, 10])
            .header("user-agent", BROWSER)
            .header("x-code", attempt)
            .await
            .text();
        assert_eq!(result, "differentOrigin");
    }

    assert_eq!(consume_as(&app, &code).await, "ok");
}

#[laravel::test]
async fn without_origin_checks_every_attempt_counts() {
    let app = configure()
        .with_envs([
            ("ONE_TIME_PASSWORDS_ENFORCE_SAME_ORIGIN", "false"),
            ("ONE_TIME_PASSWORDS_MAX_ATTEMPTS_PER_USER", "1"),
        ])
        .create();
    app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    let result = app
        .post("/consume")
        .with_ip([203, 0, 113, 10])
        .header("x-code", "wrong-password")
        .await
        .text();

    assert_eq!(result, "incorrectOneTimePassword");
    assert_eq!(consume_as(&app, &code).await, "rateLimitExceeded");
}

#[laravel::test]
async fn the_submitted_codes_own_origin_is_checked() {
    let app = configure()
        .with_envs([("ONE_TIME_PASSWORDS_ONLY_ONE_ACTIVE_ONE_TIME_PASSWORD_PER_USER", "false")])
        .create();
    app.scope(async || user("taylor@example.com").await).await;
    new_code(&app).await;
    app.post("/create")
        .with_ip([203, 0, 113, 10])
        .header("user-agent", BROWSER)
        .await
        .assert_ok();
    app.scope(async || {
        let mut rows = OneTimePassword::query().order_by(OneTimePassword::id).get().await?;
        update!(rows[0] { password: OneTimePasswordCode::from("123456") }).await?;
        update!(rows[1] { password: OneTimePasswordCode::from("654321") }).await
    })
    .await
    .unwrap();
    let other_origin = |code: &'static str| {
        app.post("/consume")
            .with_ip([203, 0, 113, 10])
            .header("user-agent", BROWSER)
            .header("x-code", code)
    };

    assert_eq!(other_origin("123456").await.text(), "differentOrigin");
    assert_eq!(other_origin("654321").await.text(), "ok");
    assert_eq!(consume_as(&app, "123456").await, "ok");
}

#[laravel::test(app = create_app)]
async fn consuming_dispatches_events(app: Application) {
    let user = app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;
    let events = event::fake();

    consume_as(&app, "wrong-password").await;
    consume_as(&app, &code).await;

    events.assert_dispatched_where::<FailedToConsumeOneTimePassword<User>>(|event| {
        event.user.id == user.id && event.validation_result == ConsumeOneTimePasswordResult::IncorrectOneTimePassword
    });
    events.assert_dispatched_where::<OneTimePasswordSuccessfullyConsumed<User>>(|event| {
        event.user.id == user.id && event.one_time_password.password == code
    });
}

#[laravel::test(app = create_app)]
async fn a_failed_attempt_takes_at_least_100_milliseconds(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    let started = std::time::Instant::now();
    consume_as(&app, "wrong-password").await;
    assert!(started.elapsed() >= std::time::Duration::from_millis(100));

    let started = std::time::Instant::now();
    consume_as(&app, &code).await;
    assert!(started.elapsed() < std::time::Duration::from_millis(100));
}

#[laravel::test(app = create_app)]
async fn an_unknown_email_fails_like_a_wrong_code(app: Application) {
    let page = app.get("/mounted").header("x-email", "nobody@example.com").await;

    let started = std::time::Instant::now();
    let failed = app
        .post("/one-time-password")
        .from("/one-time-password")
        .with_cookies_from(&page)
        .form([("one_time_password", "123456")])
        .await;
    assert!(started.elapsed() >= std::time::Duration::from_millis(100));

    failed.assert_redirect_back_with_errors(&["one_time_password"]);
    app.get("/one-time-password")
        .with_cookies_from(&failed)
        .await
        .assert_see("The given code is not correct");
}

#[laravel::test(app = create_app)]
async fn the_code_is_mailed(app: Application) {
    let user = app.scope(async || user("taylor@example.com").await).await;
    let notifications = notification::fake();

    let code = app.post("/send").header("user-agent", BROWSER).await.assert_ok().text();

    notifications.assert_sent_to_where::<OneTimePasswordNotification>(&recipient(&user), |sent| {
        sent.notification().one_time_password.password == code
            && sent.sms().is_none()
            && sent.mail().is_some_and(|mail| {
                mail.subject() == format!("{code} is your one-time login code")
                    && mail.html().is_some_and(|html| {
                        html.contains(&format!("<strong>{code}</strong>"))
                            && html.contains("This is your one-time login code to use on https://lab.test:")
                    })
            })
    });
}

#[laravel::test(app = create_app)]
async fn debug_output_hides_the_code(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let notifications = notification::fake();

    let code = app.post("/send").header("user-agent", BROWSER).await.assert_ok().text();
    let row = rows(&app).await.remove(0);
    let sent = notifications.sent::<OneTimePasswordNotification>().remove(0);
    let mail = OneTimePasswordMail {
        subject: String::new(),
        title: String::new(),
        intro: String::new(),
        password: row.password.clone(),
        outro: String::new(),
    };

    for debug in [
        format!("{row:?}"),
        format!("{:?}", sent.notification()),
        format!("{mail:?}"),
    ] {
        assert!(!debug.contains(&code), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }
}

#[laravel::test]
async fn the_code_is_texted_when_sms_is_on() {
    let app = configure()
        .with_envs([("ONE_TIME_PASSWORDS_CHANNELS", "mail,sms")])
        .create();
    let user = app
        .scope(async || {
            let mut user = user("taylor@example.com").await;
            update!(user {
                phone: Some("+31612345678")
            })
            .await
            .unwrap();
            user
        })
        .await;
    let notifications = app.scope(async || notification::fake()).await;

    let code = app.post("/send").header("user-agent", BROWSER).await.assert_ok().text();

    notifications.assert_sent_to_where::<OneTimePasswordNotification>(&recipient(&user), |sent| {
        sent.mail().is_some()
            && sent
                .sms()
                .is_some_and(|sms| sms.text() == format!("{code} is your one-time login code"))
    });
}

#[laravel::test]
async fn the_messages_follow_the_locale() {
    let app = configure().with_envs([("ONE_TIME_PASSWORDS_LOCALE", "nl")]).create();
    let user = app.scope(async || user("taylor@example.com").await).await;
    let notifications = app.scope(async || notification::fake()).await;

    let code = app.post("/send").header("user-agent", BROWSER).await.text();
    let result = app
        .post("/attempt")
        .header("user-agent", BROWSER)
        .header("x-code", "nope")
        .await
        .text();

    assert_eq!(result, "De ingevoerde code is niet correct|incorrectOneTimePassword");
    notifications.assert_sent_to_where::<OneTimePasswordNotification>(&recipient(&user), |sent| {
        sent.mail()
            .is_some_and(|mail| mail.subject() == format!("{code} is jouw eenmalige inlogincode"))
    });
}

struct Letters;

impl OneTimePasswordGenerator for Letters {
    fn generate(&self, number_of_characters: usize) -> laravel::Result<String> {
        Ok("x".repeat(number_of_characters))
    }
}

#[laravel::test]
async fn the_generator_can_be_replaced() {
    let app = configure_with(OneTimePasswordsServiceProvider::new().password_generator(Letters)).create();
    app.scope(async || user("taylor@example.com").await).await;

    assert_eq!(new_code(&app).await, "xxxxxx");
}

#[laravel::test(app = create_app)]
async fn prune_deletes_expired_codes(app: Application) {
    app.scope(async || {
        user("taylor@example.com").await;
        user("abigail@example.com").await;
    })
    .await;
    new_code(&app).await;
    app.travel(5.minutes());
    app.post("/create").header("x-user", "2").await.assert_ok();

    app.command("one-time-passwords:prune").await.assert_successful();

    let rows = rows(&app).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].authenticatable_id, 2);
}

#[laravel::test]
async fn an_invalid_config_stops_the_boot() {
    for (env, expected) in [
        ("ONE_TIME_PASSWORDS_PASSWORD_LENGTH", "password_length"),
        ("ONE_TIME_PASSWORDS_CHANNELS", "isn't a one-time password channel"),
        ("ONE_TIME_PASSWORDS_LOCALE", "locale"),
    ] {
        let value = if env.ends_with("LENGTH") { "0" } else { "pigeon" };
        let error = configure()
            .with_envs([(env, value)])
            .create()
            .boot()
            .await
            .expect_err("booting should fail")
            .to_string();
        assert!(error.contains(expected), "{error}");
    }
}

// The login form, the port of the Livewire component.

#[laravel::test(app = create_app)]
async fn the_form_asks_for_an_email_address(app: Application) {
    app.get("/one-time-password")
        .await
        .assert_ok()
        .assert_view_is("one-time-passwords::email-form")
        .assert_see("Login with One-Time Login Code")
        .assert_see("Send one-time login code");
}

#[laravel::test(app = create_app)]
async fn the_form_validates_the_email_address(app: Application) {
    app.post("/one-time-password/email")
        .from("/one-time-password")
        .form([("email", "")])
        .await
        .assert_redirect_back_with_errors(&["email"]);

    app.post("/one-time-password/email")
        .from("/one-time-password")
        .form([("email", "not-an-email")])
        .await
        .assert_invalid(&["email"]);

    app.post("/one-time-password/email")
        .from("/one-time-password")
        .form([("email", "nobody@example.com")])
        .follow_redirects()
        .await
        .assert_see("We could not find a user with that email address.");
}

#[laravel::test(app = create_app)]
async fn the_form_logs_a_user_in_end_to_end(app: Application) {
    let user = app.scope(async || user("taylor@example.com").await).await;
    let notifications = notification::fake();

    let sent = app
        .post("/one-time-password/email")
        .header("user-agent", BROWSER)
        .form([("email", "taylor@example.com")])
        .await;
    sent.assert_redirect_to("/one-time-password");
    let code = notifications.sent::<OneTimePasswordNotification>()[0]
        .notification()
        .one_time_password
        .password
        .clone();

    app.get("/one-time-password")
        .with_cookies_from(&sent)
        .await
        .assert_view_is("one-time-passwords::one-time-password-form")
        .assert_see("Enter your login code");

    let wrong = app
        .post("/one-time-password")
        .from("/one-time-password")
        .with_cookies_from(&sent)
        .header("user-agent", BROWSER)
        .form([("one_time_password", "000000x")])
        .await;
    wrong
        .assert_redirect_back_with_errors(&["one_time_password"])
        .assert_guest();

    app.post("/one-time-password")
        .with_cookies_from(&sent)
        .header("user-agent", BROWSER)
        .form([("one_time_password", code.as_str())])
        .await
        .assert_redirect_to("/dashboard")
        .assert_authenticated_as(&user);
}

#[laravel::test(app = create_app)]
async fn the_form_takes_a_fixed_email_and_a_redirect(app: Application) {
    let user = app.scope(async || user("taylor@example.com").await).await;
    let code = app.post("/create").header("user-agent", BROWSER).await.text();

    let page = app
        .get("/mounted")
        .header("x-email", "taylor@example.com")
        .header("x-redirect", "/home")
        .await;
    page.assert_view_is("one-time-passwords::one-time-password-form")
        .assert_view_has("is_fixed_email", true);

    app.post("/one-time-password")
        .with_cookies_from(&page)
        .header("user-agent", BROWSER)
        .form([("one_time_password", code.as_str())])
        .await
        .assert_redirect_to("/home")
        .assert_authenticated_as(&user);
}

#[laravel::test(app = create_app)]
async fn the_query_string_sets_neither_the_email_nor_the_redirect(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let code = app.post("/create").header("user-agent", BROWSER).await.text();

    let page = app
        .get("/one-time-password?email=taylor%40example.com&redirect_to=%2Fhome")
        .await;
    page.assert_view_is("one-time-passwords::email-form");

    app.post("/one-time-password")
        .with_cookies_from(&page)
        .header("user-agent", BROWSER)
        .form([("one_time_password", code.as_str())])
        .await
        .assert_guest();
}

#[laravel::test(app = create_app)]
async fn the_form_refuses_a_redirect_to_another_site(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;

    for index in 0..HOSTILE_REDIRECTS.len() {
        app.travel(1.minutes());
        let code = app.post("/create").header("user-agent", BROWSER).await.text();
        let page = app
            .get("/mounted")
            .header("x-email", "taylor@example.com")
            .header("x-hostile-redirect", index.to_string())
            .await;

        app.post("/one-time-password")
            .with_cookies_from(&page)
            .header("user-agent", BROWSER)
            .form([("one_time_password", code.as_str())])
            .await
            .assert_redirect_to("/dashboard");
    }
}

#[laravel::test(app = create_app)]
async fn the_form_resends_and_limits_sends(app: Application) {
    let user = app.scope(async || user("taylor@example.com").await).await;
    let notifications = notification::fake();

    let sent = app
        .post("/one-time-password/email")
        .form([("email", "taylor@example.com")])
        .await;
    for _ in 0..12 {
        app.post("/one-time-password/resend")
            .with_cookies_from(&sent)
            .await
            .assert_redirect_to("/one-time-password");
    }

    notifications.assert_sent_to::<OneTimePasswordNotification>(&recipient(&user));
    assert_eq!(notifications.sent::<OneTimePasswordNotification>().len(), 10);
}

#[laravel::test(app = create_app)]
async fn changing_the_emails_case_doesnt_get_around_the_send_limit(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let notifications = notification::fake();

    for email in ["taylor@example.com", "Taylor@example.com", "TAYLOR@EXAMPLE.COM"] {
        for _ in 0..5 {
            app.post("/one-time-password/email")
                .form([("email", email)])
                .await
                .assert_redirect_to("/one-time-password");
        }
    }

    assert_eq!(notifications.sent::<OneTimePasswordNotification>().len(), 10);
}

#[laravel::test(app = create_app)]
async fn one_client_gets_twenty_form_posts_a_minute(app: Application) {
    for index in 0..20 {
        app.post("/one-time-password/email")
            .form([("email", format!("nobody{index}@example.com"))])
            .await
            .assert_redirect();
    }

    app.post("/one-time-password")
        .form([("one_time_password", "123456")])
        .await
        .assert_status(429);
    app.post("/one-time-password/email")
        .with_ip([203, 0, 113, 10])
        .form([("email", "nobody@example.com")])
        .await
        .assert_redirect();
    app.get("/one-time-password").await.assert_ok();
}

#[laravel::test]
async fn the_form_throttle_comes_from_the_config() {
    for (throttle, last) in [("2", 429), ("0", 302)] {
        let app = configure()
            .with_envs([("ONE_TIME_PASSWORDS_THROTTLE", throttle)])
            .create();
        for _ in 0..2 {
            app.post("/one-time-password/change-email").await.assert_redirect();
        }

        app.post("/one-time-password/change-email").await.assert_status(last);
    }
}

#[laravel::test(app = create_app)]
async fn the_form_goes_back_to_the_email_form(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let _notifications = notification::fake();
    let sent = app
        .post("/one-time-password/email")
        .form([("email", "taylor@example.com")])
        .await;

    let back = app
        .post("/one-time-password/change-email")
        .with_cookies_from(&sent)
        .await;

    app.get("/one-time-password")
        .with_cookies_from(&back)
        .await
        .assert_view_is("one-time-passwords::email-form");
}

#[laravel::test]
async fn a_mail_only_user_gets_mail_even_with_sms_on() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("ONE_TIME_PASSWORDS_CHANNELS", "mail,sms"),
        ])
        .with_migrations(migrations())
        .refresh_database()
        .with_providers(|providers| {
            providers.add(OneTimePasswordsServiceProvider::<MailOnlyUser>::new());
        })
        .create();
    let user = app.scope(async || user("taylor@example.com").await).await;
    let notifications = app.scope(async || notification::fake()).await;

    let code = app
        .scope(async || {
            let mail_only = MailOnlyUser::find(user.id).await?.expect("the user exists");
            let request = Request::from_http(laravel::axum::http::Request::new(laravel::axum::body::Body::empty()));
            let one_time_password = mail_only.create_one_time_password(&request, None).await?;
            mail_only.notify_one_time_password(one_time_password.clone()).await?;

            Ok::<_, laravel::Error>(one_time_password.password)
        })
        .await
        .unwrap();

    notifications.assert_sent_where::<OneTimePasswordNotification>(|sent| {
        sent.notification().one_time_password.password == code && sent.mail().is_some() && sent.sms().is_none()
    });
}

#[laravel::test(app = create_app)]
async fn one_code_sent_twice_at_once_logs_in_once(app: Application) {
    app.scope(async || user("taylor@example.com").await).await;
    let code = new_code(&app).await;

    let (one, two) = tokio::join!(consume_as(&app, &code), consume_as(&app, &code));
    let mut results = [one, two];
    results.sort();

    assert_eq!(results[1], "ok");
    assert_ne!(results[0], "ok");
}
