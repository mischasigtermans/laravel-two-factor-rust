//! `TwoFactor` inside a Laravel for Rust application.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use laravel::Application;
use laravel::cache::{MemoryStore, Store};
use laravel::config::Env;
use laravel::config::cache::StoreConfig;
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

async fn try_code(two_factor: TwoFactor) -> laravel::Result<String> {
    Ok(match two_factor.attempt("user-1").await? {
        Ok(_) => "ok",
        Err(_) => "limited",
    }
    .to_string())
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
                route.post("/challenge", try_code);
                route.post("/recover", try_code);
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

async fn boot_error(env: &[(&'static str, &'static str)]) -> String {
    let mut variables = vec![("APP_KEY", "01234567890123456789012345678901"), ("APP_ENV", "testing")];
    variables.extend_from_slice(env);

    Application::configure()
        .replace_env(Env::from_iter(variables))
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string()
}

#[laravel::test]
async fn a_failover_cache_store_stops_the_boot() {
    let error = boot_error(&[("CACHE_STORE", "failover")]).await;
    assert!(error.contains("`failover` is a failover store"), "{error}");

    let error = boot_error(&[("TWO_FACTOR_CACHE_STORE", "failover")]).await;
    assert!(error.contains("`failover` is a failover store"), "{error}");
}

#[laravel::test]
async fn the_default_store_rate_limits_use_is_checked_at_boot() {
    let error = boot_error(&[("CACHE_STORE", "failover"), ("TWO_FACTOR_CACHE_STORE", "memory")]).await;
    assert!(error.contains("`failover` is a failover store"), "{error}");
}

/// Logins and recovery codes share one count: five tries a minute between them.
#[laravel::test]
async fn logins_and_recovery_codes_share_the_limit() {
    let app = app(None);

    for path in [
        "/api/challenge",
        "/api/recover",
        "/api/challenge",
        "/api/recover",
        "/api/challenge",
    ] {
        assert_eq!(app.post(path).await.text(), "ok", "{path}");
    }

    assert_eq!(app.post("/api/recover").await.text(), "limited");
    assert_eq!(app.post("/api/challenge").await.text(), "limited");
}

/// `new` and `default` don't go through boot, so the store is checked where it's used.
#[laravel::test]
async fn new_and_default_refuse_an_unsafe_store() {
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_KEY", "01234567890123456789012345678901"),
            ("APP_ENV", "testing"),
            ("CACHE_STORE", "failover"),
        ]))
        .create();
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let code = TwoFactor::default().code_at(&secret(), 1_111_111_111);

    let (verified, attempted, discarded) = app
        .scope(async || {
            let discard = TwoFactor::new(TwoFactorConfig {
                cache_store: Some("discard".into()),
                ..TwoFactorConfig::default()
            })
            .unwrap();

            (
                TwoFactor::default().verify_once(&secret(), &code, "user-1").await,
                TwoFactor::default().attempt("user-1").await,
                discard.verify_once(&secret(), &code, "user-1").await,
            )
        })
        .await;

    let error = verified.expect_err("the failover store should be refused").to_string();
    assert!(error.contains("`failover` is a failover store"), "{error}");
    let error = attempted.expect_err("the failover store should be refused").to_string();
    assert!(error.contains("`failover` is a failover store"), "{error}");
    let error = discarded.expect_err("the discard store should be refused").to_string();
    assert!(error.contains("`discard` is a discard store"), "{error}");
}

#[laravel::test]
async fn the_two_factor_cache_store_is_checked_at_boot() {
    let error = boot_error(&[("TWO_FACTOR_CACHE_STORE", "discard")]).await;
    assert!(error.contains("`discard` is a discard store"), "{error}");

    let error = boot_error(&[("TWO_FACTOR_CACHE_STORE", "nowhere")]).await;
    assert!(error.contains("`nowhere` isn't defined"), "{error}");
}

#[laravel::test]
async fn verify_once_keeps_its_marks_in_the_two_factor_cache_store() {
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_KEY", "01234567890123456789012345678901"),
            ("APP_ENV", "testing"),
            ("TWO_FACTOR_CACHE_STORE", "two-factor"),
        ]))
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .with_config(|config, _| {
            config.cache.add_store("two-factor", StoreConfig::Memory);
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.post("/login", login);
            });
        })
        .create();
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let code = TwoFactor::default().code_at(&secret(), 1_111_111_111);
    let mark = format!("two-factor:user-1:step:{}", 1_111_111_111 / 30);

    assert_eq!(app.post("/api/login").body(code.clone()).await.text(), "in");
    assert_eq!(app.post("/api/login").body(code).await.text(), "out");

    let (dedicated, default) = app
        .scope(async || {
            Ok::<_, laravel::Error>((
                laravel::cache::store("two-factor")?.has(&mark).await?,
                laravel::cache::has(&mark).await?,
            ))
        })
        .await
        .unwrap();
    assert_eq!((dedicated, default), (true, false));
}

/// A memory store whose first `add` takes so long the application's clock moves on 90 seconds.
struct SlowStore {
    app: Application,
    slow: Arc<AtomicBool>,
    memory: MemoryStore,
}

impl Store for SlowStore {
    async fn get(&self, key: &str) -> laravel::Result<Option<String>> {
        self.memory.get(key).await
    }

    async fn put(&self, key: &str, value: String, ttl: Duration) -> laravel::Result<()> {
        self.memory.put(key, value, ttl).await
    }

    async fn add(&self, key: &str, value: String, ttl: Duration) -> laravel::Result<bool> {
        if self.slow.swap(false, Ordering::SeqCst) {
            self.app.travel(90.seconds());
        }

        self.memory.add(key, value, ttl).await
    }

    async fn increment(&self, key: &str, by: i64) -> laravel::Result<Option<i64>> {
        self.memory.increment(key, by).await
    }

    async fn forget(&self, key: &str) -> laravel::Result<bool> {
        self.memory.forget(key).await
    }

    async fn flush(&self) -> laravel::Result<()> {
        self.memory.flush().await
    }
}

/// A code that expires while the cache marks it doesn't pass.
#[laravel::test]
async fn a_code_that_expires_during_the_check_fails() {
    let app = app(None);
    let slow = Arc::new(AtomicBool::new(false));
    let store = SlowStore {
        app: app.clone(),
        slow: Arc::clone(&slow),
        memory: MemoryStore::default(),
    };
    app.scope(async || laravel::cache::manager().add_store("memory", store))
        .await;
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_111).unwrap());
    let code = TwoFactor::default().code_at(&secret(), 1_111_111_111);
    let next = TwoFactor::default().code_at(&secret(), 1_111_111_141);

    slow.store(true, Ordering::SeqCst);
    assert_eq!(app.post("/api/login").body(code).await.text(), "out");

    // Without the slow store, the code of the period it's now passes.
    app.travel_to(laravel::time::Timestamp::from_second(1_111_111_141).unwrap());
    assert_eq!(app.post("/api/login").body(next).await.text(), "in");
}

/// Counters 37079356 and 37079357 both have the code 186519. It passes once, not once each.
#[laravel::test]
async fn digits_two_counters_share_pass_once() {
    let app = app(None);
    app.travel_to(laravel::time::Timestamp::from_second(37_079_357 * 30).unwrap());

    assert_eq!(app.post("/api/login").body("186519").await.text(), "in");

    app.travel(30.seconds());
    assert_eq!(app.post("/api/login").body("186519").await.text(), "out");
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
