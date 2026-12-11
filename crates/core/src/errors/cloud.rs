//! Sending reported errors to Laravel Cloud's error monitoring, which shows them on the
//! environment's Issues page.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::config::Config;
use crate::config::cloud::ErrorMonitoring;
use crate::context::{Context, Internals as _, RequestState};
use crate::error::{Error, Frame};
use crate::foundation::cloud::Socket;

/// Sends each reported error to Laravel Cloud as a `rust_error` event, one JSON line written to
/// Laravel Cloud's socket.
#[derive(Debug)]
pub struct CloudReporter {
    socket: Socket,
    settings: ErrorMonitoring,
    base_path: PathBuf,
}

impl CloudReporter {
    /// The reporter, when Laravel Cloud's error monitoring is on for the environment.
    pub fn new(config: &Config) -> Option<Self> {
        let settings = config.cloud.error_monitoring.clone()?;
        let base_path = std::path::absolute(&config.app.base_path).unwrap_or_else(|_| config.app.base_path.clone());

        Some(Self {
            socket: Socket::new(&config.cloud.socket),
            settings,
            base_path,
        })
    }

    /// Whether Laravel stops reporting an error once Laravel Cloud receives it, so it isn't also
    /// logged.
    pub const fn stops(&self) -> bool {
        self.settings.stop
    }

    /// Sends the error to Laravel Cloud, and returns whether the socket received it.
    pub fn report(&self, error: &Error, handled: bool) -> bool {
        let mut line = self.event(error, handled).to_string();
        line.push('\n');

        self.socket.send(line.as_bytes()).is_ok()
    }

    fn event(&self, error: &Error, handled: bool) -> Value {
        let context = Context::current();
        let request = context.as_ref().and_then(|context| context.request());

        // `_cloud_event` comes first: Laravel Cloud picks events out of the socket by that prefix...
        let mut event = json!({
            "_cloud_event": "rust_error",
            "id": crate::str::uuid7().to_string(),
            "timestamp": crate::clock::system_timestamp().strftime("%Y-%m-%d %H:%M:%S%.6f").to_string(),
            "laravel_context": context.as_ref().map(|context| context.values().logged.clone()).unwrap_or_default(),
        });
        if let Some(request) = request {
            event["trace_id"] = request.cloud_request_id().into();
            event["execution_type"] = "request".into();
            event["execution_context"] = self.request_context(request);
        }
        event["user_id"] = Value::Null;
        event["handled"] = handled.into();
        event["type"] = error.type_name().into();
        // Only the error's own message, since `causes` lists the messages of its causes...
        event["message"] = error.chain().next().map(ToString::to_string).unwrap_or_default().into();
        event["causes"] = error.chain().skip(1).map(|cause| cause.to_string()).collect();
        event["trace"] = error.frames().iter().map(|frame| self.frame(frame)).collect();

        event
    }

    fn request_context(&self, request: &RequestState) -> Value {
        let query = request.query();
        let url = if query.is_empty() {
            format!("{}{}", request.origin(), request.path())
        } else {
            format!("{}{}?{query}", request.origin(), request.path())
        };

        let mut context = json!({
            "method": request.method().as_str(),
            "url": url,
        });
        if let Some(parts) = request.boundary_snapshot() {
            context["headers"] = Value::Object(self.headers(&parts.headers));
        }
        if let Some(path) = request.route() {
            context["route"] = json!({ "path": path });
        }

        context
    }

    /// The request's headers as lists of values by lowercase name, with the values of the headers
    /// that reports redact replaced.
    fn headers(&self, headers: &http::HeaderMap) -> Map<String, Value> {
        let mut redacted = Map::new();
        for name in headers.keys() {
            let redacts = self
                .settings
                .redact_headers
                .iter()
                .any(|redact| redact.eq_ignore_ascii_case(name.as_str()));
            let values = headers
                .get_all(name)
                .iter()
                .map(|value| {
                    let value = String::from_utf8_lossy(value.as_bytes());
                    if !redacts {
                        return value.into_owned();
                    }

                    match name.as_str() {
                        "authorization" | "proxy-authorization" => redact_authorization(&value),
                        "cookie" => redact_cookies(&value),
                        _ => redact(&value),
                    }
                })
                .collect();
            redacted.insert(name.as_str().to_owned(), values);
        }

        redacted
    }

    /// A frame as Laravel Cloud stores it, with the file relative to the application's root and
    /// whether the frame is the application's own code.
    fn frame(&self, frame: &Frame) -> Value {
        let mut value = json!({});
        let mut in_app = false;
        if let Some(file) = &frame.file {
            let (file, app) = self.locate(file);
            value["file"] = file.into();
            in_app = app;
        }
        if let Some(line) = frame.line {
            value["line"] = line.into();
        }
        if let Some(column) = frame.column {
            value["column"] = column.into();
        }
        if let Some(function) = &frame.function {
            value["function"] = function.as_str().into();
        }
        value["in_app"] = in_app.into();

        value
    }

    /// The file as Laravel Cloud shows it, and whether it's the application's own: the
    /// application's files relative to its root, as `src/routes/api.rs`, and a dependency's files
    /// from its crate, as `laravel-rust-http-0.3.0/src/routing/handler.rs`.
    ///
    /// The compiler records the application's files relative to its root or as absolute paths
    /// under it, and every dependency's and the standard library's as absolute paths outside it.
    fn locate(&self, file: &str) -> (String, bool) {
        let path = Path::new(file);
        if path.is_relative() {
            return (file.to_owned(), true);
        }

        path.strip_prefix(&self.base_path).map_or_else(
            |_| (crate::error::source_path(file).to_owned(), false),
            |path| (path.to_string_lossy().into_owned(), true),
        )
    }
}

/// A redacted value, as `[12 bytes redacted]`.
fn redact(value: &str) -> String {
    match value.len() {
        1 => "[1 byte redacted]".to_owned(),
        length => format!("[{length} bytes redacted]"),
    }
}

/// An `Authorization` value redacted after its scheme, as `Bearer [40 bytes redacted]`.
fn redact_authorization(value: &str) -> String {
    const SCHEMES: [&str; 14] = [
        "basic",
        "bearer",
        "concealed",
        "digest",
        "dpop",
        "gnap",
        "hoba",
        "mutual",
        "negotiate",
        "oauth",
        "privatetoken",
        "scram-sha-1",
        "scram-sha-256",
        "vapid",
    ];

    match value.split_once(' ') {
        Some((scheme, credentials)) if SCHEMES.iter().any(|known| known.eq_ignore_ascii_case(scheme)) => {
            format!("{scheme} {}", redact(credentials))
        }
        _ => redact(value),
    }
}

/// A `Cookie` value with each cookie's value redacted, as `session=[40 bytes redacted]`.
fn redact_cookies(value: &str) -> String {
    let cookies: Option<Vec<String>> = value
        .split(';')
        .map(|cookie| {
            let (name, value) = cookie.split_once('=')?;
            Some(format!("{}={}", name.trim(), redact(value)))
        })
        .collect();

    cookies.map_or_else(|| redact(value), |cookies| cookies.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacting_keeps_an_authorization_scheme_and_cookie_names() {
        assert_eq!(redact("x"), "[1 byte redacted]");
        assert_eq!(redact_authorization("Bearer abc.def"), "Bearer [7 bytes redacted]");
        assert_eq!(redact_authorization("Custom abc"), "[10 bytes redacted]");
        assert_eq!(
            redact_cookies("session=abcd; theme=dark"),
            "session=[4 bytes redacted]; theme=[4 bytes redacted]"
        );
        assert_eq!(redact_cookies("no-equals-sign"), "[14 bytes redacted]");
    }
}
