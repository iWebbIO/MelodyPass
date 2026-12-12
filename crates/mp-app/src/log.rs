//! Logging initialization matching Xray-core `app/log`.

use mp_config::LogConfig;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

/// Convert an Xray log level string (`debug`, `info`, `warning`, `error`, `none`)
/// into a `tracing` `LevelFilter`.
pub fn parse_log_level(level: &str) -> LevelFilter {
    match level.trim().to_ascii_lowercase().as_str() {
        "debug" | "trace" => LevelFilter::DEBUG,
        "info" => LevelFilter::INFO,
        "warning" | "warn" => LevelFilter::WARN,
        "error" => LevelFilter::ERROR,
        "none" | "off" => LevelFilter::OFF,
        _ => LevelFilter::WARN,
    }
}

/// Initialize `tracing-subscriber` according to an Xray `LogConfig`.
///
/// Safe to call multiple times (e.g. across tests); subsequent calls are no-ops
/// if a global subscriber is already installed.
pub fn init_logging(cfg: &LogConfig) {
    let level = parse_log_level(&cfg.loglevel);
    let directive = match level {
        LevelFilter::OFF => "off",
        LevelFilter::ERROR => "error",
        LevelFilter::WARN => "warn",
        LevelFilter::INFO => "info",
        LevelFilter::DEBUG => "debug",
        LevelFilter::TRACE => "trace",
    };

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(directive));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_log_level() {
        assert_eq!(parse_log_level("debug"), LevelFilter::DEBUG);
        assert_eq!(parse_log_level("INFO"), LevelFilter::INFO);
        assert_eq!(parse_log_level("warning"), LevelFilter::WARN);
        assert_eq!(parse_log_level("warn"), LevelFilter::WARN);
        assert_eq!(parse_log_level("error"), LevelFilter::ERROR);
        assert_eq!(parse_log_level("none"), LevelFilter::OFF);
        assert_eq!(parse_log_level("unknown"), LevelFilter::WARN);
    }

    #[test]
    fn test_init_logging_idempotent() {
        let cfg = LogConfig {
            loglevel: "warning".to_string(),
            ..Default::default()
        };
        init_logging(&cfg);
        init_logging(&cfg);
    }
}
