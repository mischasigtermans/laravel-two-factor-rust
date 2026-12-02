//! `TwoFactor` inside a Laravel for Rust application.

use laravel::Application;
use laravel::config::Env;
use laravel::testing::MakesHttpRequests;
use laravel::time::ToSpan;
use laravel_two_factor::{Secret, TwoFactor, TwoFactorConfig, TwoFactorServiceProvider};

const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn secret() -> Secret {
    SECRET.parse().unwrap()
}

async fn url(two_factor: TwoFactor) -> String {
    two_factor.url(&secret(), "taylor")
}

async fn login(two_factor: TwoFactor, body: String) -> laravel::Result<String> {
    let passed = two_factor.verify_once(&secret(), &body, "user-1").await?;

    Ok(if passed { "in" } else { "out" }.to_string())
}

async fn other_login(two_factor: TwoFactor, body: String) -> laravel::Result<String> {
    let passed = two_factor.verify_once(&secret(), &body, "user-2").await?;

    Ok(if passed { "in" } else { "out" }.to_string())
}

fn app(window: Option<u64>) -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_KEY", "01234567890123456789012345678901"),
            ("APP_ENV", "testing"),
            ("APP_NAME", "Lab"),
            ("SESSION_DRIVER", "memory"),
        ]))
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .with_config(move |config, _| {
            if let Some(window) = window {
                config.section_mut::<TwoFactorConfig>().window = window;
            }
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/url", url);
                route.post("/login", login);
                route.post("/other-login", other_login);
            });
        })
        .create()
}

#[laravel::test]
async fn the_issuer_defaults_to_the_app_name() {
    let response = app(None).get("/api/url").await;

    assert_eq!(
        response.text(),
        format!("otpauth://totp/Lab:taylor?secret={SECRET}&issuer=Lab&algorithm=SHA1&digits=6&period=30"),
    );
}

#[laravel::test]
async fn a_code_logs_in_once() {
    let app = app(None);
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let code = TwoFactor::default().code_at(&secret(), 1_111_111_111);
    let previous = TwoFactor::default().code_at(&secret(), 1_111_111_081);

    assert_eq!(app.post("/api/login").body(code.clone()).await.text(), "in");
    assert_eq!(app.post("/api/login").body(code.clone()).await.text(), "out");

    // An earlier code in the window fails too, once a later one passed.
    assert_eq!(app.post("/api/login").body(previous).await.text(), "out");

    // The next period's code passes, once.
    app.travel(30.seconds());
    let next = TwoFactor::default().code_at(&secret(), 1_111_111_141);
    assert_eq!(app.post("/api/login").body(next.clone()).await.text(), "in");
    assert_eq!(app.post("/api/login").body(next).await.text(), "out");

    // Minutes on, the old code has expired.
    app.travel(5.minutes());
    assert_eq!(app.post("/api/login").body(code).await.text(), "out");
}

#[laravel::test]
async fn each_key_logs_in_on_its_own() {
    let app = app(None);
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let code = TwoFactor::default().code_at(&secret(), 1_111_111_111);

    assert_eq!(app.post("/api/login").body(code.clone()).await.text(), "in");
    assert_eq!(app.post("/api/other-login").body(code).await.text(), "in");
}

#[test]
fn outside_an_application_the_defaults_apply() {
    let two_factor = TwoFactor::from_app().unwrap();

    assert_eq!(two_factor.config().issuer, None);
    assert_eq!(two_factor.config().digits, 6);
}

#[laravel::test]
async fn the_window_comes_from_the_config() {
    let app = app(Some(0));
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let previous = TwoFactor::default().code_at(&secret(), 1_111_111_081);

    assert_eq!(app.post("/api/login").body(previous).await.text(), "out");
}

#[laravel::test]
async fn the_config_reads_the_environment() {
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_KEY", "01234567890123456789012345678901"),
            ("APP_ENV", "testing"),
            ("APP_NAME", "Lab"),
            ("TWO_FACTOR_ISSUER", "Steddle"),
            ("TWO_FACTOR_DIGITS", "8"),
            ("TWO_FACTOR_ALGORITHM", "sha256"),
        ]))
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/url", url);
            });
        })
        .create();

    assert_eq!(
        app.get("/api/url").await.text(),
        format!("otpauth://totp/Steddle:taylor?secret={SECRET}&issuer=Steddle&algorithm=SHA256&digits=8&period=30"),
    );
}

#[laravel::test]
async fn a_config_no_app_can_show_stops_the_boot() {
    let error = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_KEY", "01234567890123456789012345678901"),
            ("APP_ENV", "testing"),
            ("TWO_FACTOR_DIGITS", "9"),
        ]))
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("digits must be 6, 7 or 8"), "{error}");
}

#[laravel::test]
async fn one_code_sent_twice_at_once_passes_once() {
    let app = app(None);
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let current = TwoFactor::default().code_at(&secret(), 1_111_111_111);
    let previous = current.clone();

    let (one, two) = tokio::join!(async { app.post("/api/login").body(current).await.text() }, async {
        app.post("/api/login").body(previous).await.text()
    },);
    let mut results = [one, two];
    results.sort();

    assert_eq!(results, ["in", "out"]);
}

#[laravel::test]
async fn the_discard_cache_store_stops_the_boot() {
    let error = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_KEY", "01234567890123456789012345678901"),
            ("APP_ENV", "testing"),
            ("CACHE_STORE", "discard"),
        ]))
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("`discard`"), "{error}");
}

#[laravel::test]
async fn an_app_name_with_a_colon_stops_the_boot() {
    let error = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_KEY", "01234567890123456789012345678901"),
            ("APP_ENV", "testing"),
            ("APP_NAME", "Acme: Billing"),
        ]))
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("colon"), "{error}");
}

/// A request that outlives its lock can write an older period over a newer one. A code that
/// passed must still fail after that.
#[laravel::test]
async fn a_stale_write_does_not_let_a_code_pass_again() {
    let app = app(None);
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let code = TwoFactor::default().code_at(&secret(), 1_111_111_111);
    let step = 1_111_111_111 / 30;

    assert_eq!(app.post("/api/login").body(code.clone()).await.text(), "in");

    app.scope(async || {
        laravel::cache::put("two-factor:user-1:last", step - 1, 5.minutes()).await?;
        laravel::cache::forget("two-factor:user-1:lock").await?;
        Ok::<(), laravel::Error>(())
    })
    .await
    .unwrap();

    assert_eq!(app.post("/api/login").body(code).await.text(), "out");
}
