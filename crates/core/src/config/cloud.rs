//! The `cloud` configuration section, which [Laravel Cloud](https://cloud.laravel.com) sets.

use std::str::FromStr;

use serde::Deserialize;

use super::Section;

/// Where the application sends Laravel Cloud its log lines and events, and how Laravel Cloud
/// monitors its errors.
///
/// Laravel Cloud sets these variables, so an application doesn't set them itself.
///
/// | Field | Variable | Default |
/// | --- | --- | --- |
/// | `socket` | `LARAVEL_CLOUD_LOG_SOCKET` | `unix:///tmp/cloud-init.sock` |
/// | `exceptions` | `LARAVEL_CLOUD_EXCEPTIONS` | `None` |
///
/// The [`laravel-cloud-socket`](super::logging::LogChannel::laravel_cloud_socket) log channel
/// writes JSON log lines to this socket.
#[derive(Debug, Clone, PartialEq, Eq, Section)]
pub struct Cloud {
    /// The socket where Laravel Cloud receives log lines and events, such as
    /// `unix:///tmp/cloud-init.sock` or `tcp://127.0.0.1:9000`.
    #[env("LARAVEL_CLOUD_LOG_SOCKET", default = "unix:///tmp/cloud-init.sock")]
    pub socket: String,
    /// Laravel Cloud's error monitoring settings, when the environment has error monitoring on.
    /// While it's on, new errors and panics record their stack traces for the error reporters.
    #[env("LARAVEL_CLOUD_EXCEPTIONS")]
    pub exceptions: Option<CloudExceptions>,
}

/// The error monitoring settings that Laravel Cloud sets as JSON in `LARAVEL_CLOUD_EXCEPTIONS`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct CloudExceptions {
    /// Whether a request's report includes the request's payload.
    #[serde(default)]
    pub capture_request_payload: bool,
    /// The request payload fields that reports redact.
    #[serde(default)]
    pub redact_request_payload_fields: Vec<String>,
    /// The request headers that reports redact.
    #[serde(default)]
    pub redact_headers: Vec<String>,
    /// The console command arguments and options that reports redact.
    #[serde(default)]
    pub redact_command_input_fields: Vec<String>,
}

impl FromStr for CloudExceptions {
    type Err = serde_json::Error;

    /// Parses Laravel Cloud's JSON error monitoring settings.
    fn from_str(json: &str) -> Result<Self, Self::Err> {
        serde_json::from_str(json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Env;

    #[test]
    fn socket_defaults_and_reads_from_the_environment() {
        assert_eq!(Cloud::from_env(&Env::default()).socket, "unix:///tmp/cloud-init.sock");

        let env = Env::from_iter([("LARAVEL_CLOUD_LOG_SOCKET", "tcp://127.0.0.1:9000")]);
        assert_eq!(Cloud::from_env(&env).socket, "tcp://127.0.0.1:9000");
    }

    #[test]
    fn error_monitoring_is_off_unless_laravel_cloud_sets_its_settings() {
        assert_eq!(Cloud::from_env(&Env::default()).exceptions, None);

        let env = Env::from_iter([(
            "LARAVEL_CLOUD_EXCEPTIONS",
            r#"{"stop":false,"capture_request_payload":true,"redact_request_payload_fields":["password"],"redact_headers":["authorization","cookie"],"redact_command_input_fields":[]}"#,
        )]);
        assert_eq!(
            Cloud::from_env(&env).exceptions,
            Some(CloudExceptions {
                capture_request_payload: true,
                redact_request_payload_fields: vec!["password".to_owned()],
                redact_headers: vec!["authorization".to_owned(), "cookie".to_owned()],
                redact_command_input_fields: Vec::new(),
            })
        );
        env.validate().unwrap();
    }
}
