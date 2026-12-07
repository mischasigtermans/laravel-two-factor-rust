use laravel::http::Request;
use serde_json::{Map, Value};

use super::OneTimePassword;

/// Binds a code to where it was requested, as PHP's `OriginEnforcer`: what to store when a code is
/// made, and whether a request may consume it.
pub trait OriginEnforcer: Send + Sync + 'static {
    /// The properties of the request the code is made for, stored as `origin_properties`.
    fn gather_properties(&self, request: &Request) -> Map<String, Value>;

    /// Whether `request` may consume the code.
    fn verify_properties(&self, one_time_password: &OneTimePassword, request: &Request) -> bool;
}

/// Lets a code be consumed only from the IP address and user agent it was requested from.
///
/// Behind a load balancer, [trust it as a proxy](https://laravel.com/rust/docs/middleware#trusting-proxies)
/// so the IP address is the client's.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultOriginEnforcer;

impl OriginEnforcer for DefaultOriginEnforcer {
    fn gather_properties(&self, request: &Request) -> Map<String, Value> {
        let mut properties = Map::new();
        properties.insert("ip".into(), ip(request));
        properties.insert("userAgent".into(), user_agent(request));
        properties
    }

    fn verify_properties(&self, one_time_password: &OneTimePassword, request: &Request) -> bool {
        let properties = one_time_password.parsed_origin_properties();

        properties.get("ip").unwrap_or(&Value::Null) == &ip(request)
            && properties.get("userAgent").unwrap_or(&Value::Null) == &user_agent(request)
    }
}

/// Lets a code be consumed from anywhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct DoNotEnforceOrigin;

impl OriginEnforcer for DoNotEnforceOrigin {
    fn gather_properties(&self, _request: &Request) -> Map<String, Value> {
        Map::new()
    }

    fn verify_properties(&self, _one_time_password: &OneTimePassword, _request: &Request) -> bool {
        true
    }
}

fn ip(request: &Request) -> Value {
    Value::String(request.ip().to_string())
}

fn user_agent(request: &Request) -> Value {
    request
        .header("user-agent")
        .map_or(Value::Null, |agent| Value::String(agent.to_owned()))
}
