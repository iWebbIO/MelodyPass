//! Background outbound health probing (`Observatory` and `BurstObservatory`,
//! matching Xray `app/observatory` and `app/observatory/burst`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use dashmap::DashMap;
use mp_common::{Address, Destination, OutboundHandler, Session};
use mp_config::{BurstObservatoryConfig, ObservatoryConfig};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;
use url::Url;

/// Health and latency snapshot for a single outbound handler.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundStatus {
    pub outbound_tag: String,
    pub alive: bool,
    pub delay_ms: i64,
    pub last_error_reason: String,
    pub last_seen_time: i64,
    pub last_try_time: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health_ping: Vec<i64>,
}

/// Parse an Xray/Go-style duration string (e.g. `"500ms"`, `"10s"`, `"1m"`, `"2m30s"`).
pub fn parse_duration_str(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let mut total_ms: u64 = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
        let val: u64 = s[start..i].parse().ok()?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ms = match unit {
            "ms" => 1,
            "s" | "" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            _ => return None,
        };
        total_ms = total_ms.saturating_add(val.saturating_mul(mult_ms));
    }
    Some(Duration::from_millis(total_ms))
}

fn parse_probe_target(url_str: &str) -> Option<(Destination, String, String)> {
    let url = Url::parse(url_str).ok()?;
    let host = url.host_str()?.to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let path = if let Some(q) = url.query() {
        format!("{}?{}", url.path(), q)
    } else {
        url.path().to_string()
    };
    let dst = Destination::tcp(Address::parse(&host), port);
    Some((dst, host, path))
}

async fn probe_outbound_once(
    handler: Arc<dyn OutboundHandler>,
    probe_url: &str,
    timeout: Duration,
) -> (bool, i64, Option<String>) {
    let Some((dst, host, path)) = parse_probe_target(probe_url) else {
        return (false, 0, Some(format!("invalid probe url: {probe_url}")));
    };

    let started = Instant::now();
    let (mut client, server) = tokio::io::duplex(4096);
    let session = Session::new("observatory", dst);

    let handle_fut = tokio::spawn(async move { handler.handle(&session, Box::new(server)).await });

    let req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: MelodyPass-Observatory\r\n\r\n"
    );

    let probe_res = tokio::time::timeout(timeout, async {
        client.write_all(req.as_bytes()).await?;
        client.flush().await?;
        let mut buf = [0u8; 64];
        let n = tokio::io::AsyncReadExt::read(&mut client, &mut buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "empty probe response",
            ));
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    let elapsed_ms = started.elapsed().as_millis() as i64;
    handle_fut.abort();

    match probe_res {
        Ok(Ok(())) => (true, elapsed_ms.max(1), None),
        Ok(Err(e)) => (false, elapsed_ms, Some(e.to_string())),
        Err(_) => (
            false,
            timeout.as_millis() as i64,
            Some("probe timeout".into()),
        ),
    }
}

/// Standard Xray Observatory: periodically probes selected outbounds and caches their status/RTT.
#[derive(Debug)]
pub struct Observatory {
    subject_selector: Vec<String>,
    probe_url: String,
    probe_interval: Duration,
    enable_concurrency: bool,
    statuses: DashMap<String, OutboundStatus>,
    shutdown: Arc<Notify>,
}

impl Default for Observatory {
    fn default() -> Self {
        Self::new()
    }
}

impl Observatory {
    pub fn new() -> Self {
        Self {
            subject_selector: Vec::new(),
            probe_url: "https://www.google.com/generate_204".to_string(),
            probe_interval: Duration::from_secs(60),
            enable_concurrency: false,
            statuses: DashMap::new(),
            shutdown: Arc::new(Notify::new()),
        }
    }

    pub fn from_config(cfg: &ObservatoryConfig) -> Self {
        let probe_url = cfg
            .probe_url
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://www.google.com/generate_204".to_string());
        let probe_interval = cfg
            .probe_interval
            .as_deref()
            .and_then(parse_duration_str)
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(60));
        Self {
            subject_selector: cfg.subject_selector.clone(),
            probe_url,
            probe_interval,
            enable_concurrency: cfg.enable_concurrency,
            statuses: DashMap::new(),
            shutdown: Arc::new(Notify::new()),
        }
    }

    /// Check whether an outbound tag matches this observatory's `subject_selector`.
    pub fn matches_subject(&self, tag: &str) -> bool {
        if self.subject_selector.is_empty() {
            return true;
        }
        self.subject_selector
            .iter()
            .any(|prefix| tag.starts_with(prefix))
    }

    /// Manually record or update the observed status for an outbound tag.
    pub fn record_status(
        &self,
        tag: impl Into<String>,
        alive: bool,
        delay_ms: i64,
        last_error: Option<String>,
    ) {
        let tag = tag.into();
        let now = Utc::now().timestamp();
        self.statuses
            .entry(tag.clone())
            .and_modify(|s| {
                s.alive = alive;
                s.delay_ms = delay_ms;
                s.last_try_time = now;
                if alive {
                    s.last_seen_time = now;
                    s.last_error_reason.clear();
                } else if let Some(ref err) = last_error {
                    s.last_error_reason = err.clone();
                }
                s.health_ping.push(delay_ms);
                if s.health_ping.len() > 16 {
                    s.health_ping.remove(0);
                }
            })
            .or_insert_with(|| OutboundStatus {
                outbound_tag: tag,
                alive,
                delay_ms,
                last_error_reason: last_error.unwrap_or_default(),
                last_seen_time: if alive { now } else { 0 },
                last_try_time: now,
                health_ping: vec![delay_ms],
            });
    }

    pub fn get_status(&self, tag: &str) -> Option<OutboundStatus> {
        self.statuses.get(tag).map(|s| s.value().clone())
    }

    pub fn all_statuses(&self) -> Vec<OutboundStatus> {
        self.statuses.iter().map(|e| e.value().clone()).collect()
    }

    pub fn probe_interval(&self) -> Duration {
        self.probe_interval
    }

    pub fn probe_url(&self) -> &str {
        &self.probe_url
    }

    pub fn enable_concurrency(&self) -> bool {
        self.enable_concurrency
    }

    /// Stop a running background probe loop.
    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }

    /// Start the background probing task against matching handlers in `outbounds`.
    pub fn start_probe_loop(
        self: Arc<Self>,
        outbounds: Arc<DashMap<String, Arc<dyn OutboundHandler>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let timeout = Duration::from_secs(5).min(self.probe_interval);
            loop {
                let targets: Vec<(String, Arc<dyn OutboundHandler>)> = outbounds
                    .iter()
                    .filter(|e| self.matches_subject(e.key()))
                    .map(|e| (e.key().clone(), e.value().clone()))
                    .collect();

                if self.enable_concurrency {
                    let mut handles = Vec::with_capacity(targets.len());
                    for (tag, handler) in targets {
                        let obs = self.clone();
                        let url = self.probe_url.clone();
                        handles.push(tokio::spawn(async move {
                            let (alive, delay, err) =
                                probe_outbound_once(handler, &url, timeout).await;
                            obs.record_status(tag, alive, delay, err);
                        }));
                    }
                    for h in handles {
                        let _ = h.await;
                    }
                } else {
                    for (tag, handler) in targets {
                        let (alive, delay, err) =
                            probe_outbound_once(handler, &self.probe_url, timeout).await;
                        self.record_status(tag, alive, delay, err);
                    }
                }

                tokio::select! {
                    _ = tokio::time::sleep(self.probe_interval) => {}
                    _ = self.shutdown.notified() => break,
                }
            }
        })
    }
}

/// Burst Observatory: maintains a rolling window of RTT samples per outbound
/// for `leastLoad` and `leastPing` balancing strategies.
#[derive(Debug)]
pub struct BurstObservatory {
    subject_selector: Vec<String>,
    destination: String,
    interval: Duration,
    timeout: Duration,
    sampling: usize,
    statuses: DashMap<String, OutboundStatus>,
    shutdown: Arc<Notify>,
}

impl Default for BurstObservatory {
    fn default() -> Self {
        Self::new()
    }
}

impl BurstObservatory {
    pub fn new() -> Self {
        Self {
            subject_selector: Vec::new(),
            destination: "https://www.google.com/generate_204".to_string(),
            interval: Duration::from_secs(60),
            timeout: Duration::from_secs(5),
            sampling: 3,
            statuses: DashMap::new(),
            shutdown: Arc::new(Notify::new()),
        }
    }

    pub fn from_config(cfg: &BurstObservatoryConfig) -> Self {
        let ping = cfg.ping_config.as_ref();
        let destination = ping
            .and_then(|p| p.destination.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://www.google.com/generate_204".to_string());
        let interval = ping
            .and_then(|p| p.interval.as_deref())
            .and_then(parse_duration_str)
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(60));
        let timeout = ping
            .and_then(|p| p.timeout.as_deref())
            .and_then(parse_duration_str)
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(5));
        let sampling = ping
            .and_then(|p| p.sampling)
            .map(|n| n.max(1) as usize)
            .unwrap_or(3);

        Self {
            subject_selector: cfg.subject_selector.clone(),
            destination,
            interval,
            timeout,
            sampling,
            statuses: DashMap::new(),
            shutdown: Arc::new(Notify::new()),
        }
    }

    pub fn matches_subject(&self, tag: &str) -> bool {
        if self.subject_selector.is_empty() {
            return true;
        }
        self.subject_selector
            .iter()
            .any(|prefix| tag.starts_with(prefix))
    }

    /// Record a probe RTT sample into the rolling window for `tag`.
    pub fn record_sample(
        &self,
        tag: impl Into<String>,
        alive: bool,
        delay_ms: i64,
        last_error: Option<String>,
    ) {
        let tag = tag.into();
        let now = Utc::now().timestamp();
        let max_samples = self.sampling.max(1);

        self.statuses
            .entry(tag.clone())
            .and_modify(|s| {
                s.alive = alive;
                s.last_try_time = now;
                if alive {
                    s.last_seen_time = now;
                    s.last_error_reason.clear();
                    s.health_ping.push(delay_ms);
                    while s.health_ping.len() > max_samples {
                        s.health_ping.remove(0);
                    }
                    let sum: i64 = s.health_ping.iter().sum();
                    s.delay_ms = sum / (s.health_ping.len() as i64).max(1);
                } else {
                    s.delay_ms = delay_ms;
                    if let Some(ref err) = last_error {
                        s.last_error_reason = err.clone();
                    }
                }
            })
            .or_insert_with(|| OutboundStatus {
                outbound_tag: tag,
                alive,
                delay_ms,
                last_error_reason: last_error.unwrap_or_default(),
                last_seen_time: if alive { now } else { 0 },
                last_try_time: now,
                health_ping: if alive { vec![delay_ms] } else { Vec::new() },
            });
    }

    pub fn get_status(&self, tag: &str) -> Option<OutboundStatus> {
        self.statuses.get(tag).map(|s| s.value().clone())
    }

    pub fn all_statuses(&self) -> Vec<OutboundStatus> {
        self.statuses.iter().map(|e| e.value().clone()).collect()
    }

    /// Compute average RTT in milliseconds for `tag`.
    pub fn average_rtt_ms(&self, tag: &str) -> Option<i64> {
        let status = self.statuses.get(tag)?;
        if !status.alive || status.health_ping.is_empty() {
            return None;
        }
        let sum: i64 = status.health_ping.iter().sum();
        Some(sum / status.health_ping.len() as i64)
    }

    /// Compute a `leastLoad` score (mean + standard deviation of RTT; lower is better).
    pub fn load_score(&self, tag: &str) -> Option<f64> {
        let status = self.statuses.get(tag)?;
        if !status.alive || status.health_ping.is_empty() {
            return None;
        }
        let n = status.health_ping.len() as f64;
        let mean = status.health_ping.iter().map(|&v| v as f64).sum::<f64>() / n;
        let variance = status
            .health_ping
            .iter()
            .map(|&v| {
                let d = v as f64 - mean;
                d * d
            })
            .sum::<f64>()
            / n;
        Some(mean + variance.sqrt())
    }

    pub fn stop(&self) {
        self.shutdown.notify_waiters();
    }

    pub fn start_probe_loop(
        self: Arc<Self>,
        outbounds: Arc<DashMap<String, Arc<dyn OutboundHandler>>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let targets: Vec<(String, Arc<dyn OutboundHandler>)> = outbounds
                    .iter()
                    .filter(|e| self.matches_subject(e.key()))
                    .map(|e| (e.key().clone(), e.value().clone()))
                    .collect();

                for (tag, handler) in targets {
                    let (alive, delay, err) =
                        probe_outbound_once(handler, &self.destination, self.timeout).await;
                    self.record_sample(tag, alive, delay, err);
                }

                tokio::select! {
                    _ = tokio::time::sleep(self.interval) => {}
                    _ = self.shutdown.notified() => break,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration_str() {
        assert_eq!(
            parse_duration_str("500ms"),
            Some(Duration::from_millis(500))
        );
        assert_eq!(parse_duration_str("10s"), Some(Duration::from_secs(10)));
        assert_eq!(parse_duration_str("2m30s"), Some(Duration::from_secs(150)));
        assert_eq!(parse_duration_str("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_duration_str("bad"), None);
    }

    #[test]
    fn test_observatory_and_burst_scoring() {
        let obs = Observatory::new();
        obs.record_status("proxy-a", true, 45, None);
        obs.record_status("proxy-b", false, 5000, Some("timeout".into()));

        let a = obs.get_status("proxy-a").unwrap();
        assert!(a.alive);
        assert_eq!(a.delay_ms, 45);

        let b = obs.get_status("proxy-b").unwrap();
        assert!(!b.alive);
        assert_eq!(b.last_error_reason, "timeout");

        let burst = BurstObservatory::new();
        burst.record_sample("node-1", true, 20, None);
        burst.record_sample("node-1", true, 22, None);
        burst.record_sample("node-1", true, 24, None);
        assert_eq!(burst.average_rtt_ms("node-1"), Some(22));
        let score = burst.load_score("node-1").unwrap();
        assert!(score > 22.0 && score < 25.0);
    }
}
