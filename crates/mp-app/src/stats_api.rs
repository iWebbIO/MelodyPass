//! Metrics HTTP server (`/metrics` Prometheus + `/debug/vars` Xray JSON)
//! and Commander management HTTP API (matches Xray `app/metrics` and `app/commander`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mp_common::{MpError, Result, StatsRegistry};
use mp_config::{ApiConfig, MetricsConfig, RoutingRule};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use crate::dispatcher::OutboundRegistry;
use crate::observatory::Observatory;
use crate::router::Router;

fn json_response(status: StatusCode, val: &Value) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn text_response(status: StatusCode, content_type: &str, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

// ============================================================================
// MetricsServer (/metrics + /debug/vars)
// ============================================================================

/// HTTP metrics server exposing Prometheus `/metrics` and Xray-compatible `/debug/vars`.
pub struct MetricsServer {
    listen: String,
    stats: Arc<StatsRegistry>,
    observatory: Option<Arc<Observatory>>,
    shutdown: Arc<Notify>,
}

impl MetricsServer {
    pub fn new(
        cfg: &MetricsConfig,
        stats: Arc<StatsRegistry>,
        observatory: Option<Arc<Observatory>>,
    ) -> Self {
        Self {
            listen: cfg
                .listen
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "127.0.0.1:0".to_string()),
            stats,
            observatory,
            shutdown: Arc::new(Notify::new()),
        }
    }

    /// Render all traffic counters and observatory statuses in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str(
            "# HELP xray_traffic_bytes_total Total traffic bytes counted by MelodyPass.\n",
        );
        out.push_str("# TYPE xray_traffic_bytes_total counter\n");

        let mut snapshot = self.stats.snapshot();
        snapshot.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, val) in snapshot {
            let parts: Vec<&str> = name.split(">>>").collect();
            if parts.len() >= 4 {
                let category = escape_prom_label(parts[0]);
                let entity = escape_prom_label(parts[1]);
                let direction = escape_prom_label(parts[3]);
                out.push_str(&format!(
                    "xray_traffic_bytes_total{{category=\"{category}\",name=\"{entity}\",direction=\"{direction}\"}} {val}\n"
                ));
            } else {
                let raw = escape_prom_label(&name);
                out.push_str(&format!(
                    "xray_traffic_bytes_total{{name=\"{raw}\"}} {val}\n"
                ));
            }
        }

        if let Some(ref obs) = self.observatory {
            let mut statuses = obs.all_statuses();
            statuses.sort_by(|a, b| a.outbound_tag.cmp(&b.outbound_tag));
            if !statuses.is_empty() {
                out.push_str("# HELP xray_observatory_alive Whether an outbound passed health check (1 or 0).\n");
                out.push_str("# TYPE xray_observatory_alive gauge\n");
                for st in &statuses {
                    let tag = escape_prom_label(&st.outbound_tag);
                    out.push_str(&format!(
                        "xray_observatory_alive{{outbound=\"{tag}\"}} {}\n",
                        if st.alive { 1 } else { 0 }
                    ));
                }
                out.push_str(
                    "# HELP xray_observatory_delay_ms Observed RTT delay in milliseconds.\n",
                );
                out.push_str("# TYPE xray_observatory_delay_ms gauge\n");
                for st in &statuses {
                    let tag = escape_prom_label(&st.outbound_tag);
                    out.push_str(&format!(
                        "xray_observatory_delay_ms{{outbound=\"{tag}\"}} {}\n",
                        st.delay_ms
                    ));
                }
            }
        }

        out
    }

    /// Render Xray-compatible `/debug/vars` JSON payload.
    pub fn render_debug_vars(&self) -> Value {
        let mut grouped: BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>> =
            BTreeMap::new();
        grouped.insert("inbound".into(), BTreeMap::new());
        grouped.insert("outbound".into(), BTreeMap::new());
        grouped.insert("user".into(), BTreeMap::new());

        for (name, val) in self.stats.snapshot() {
            let parts: Vec<&str> = name.split(">>>").collect();
            if parts.len() >= 4 {
                grouped
                    .entry(parts[0].to_string())
                    .or_default()
                    .entry(parts[1].to_string())
                    .or_default()
                    .insert(parts[3].to_string(), val);
            }
        }

        let obs_val = match &self.observatory {
            Some(obs) => {
                let mut map = serde_json::Map::new();
                for st in obs.all_statuses() {
                    map.insert(
                        st.outbound_tag.clone(),
                        serde_json::to_value(st).unwrap_or(Value::Null),
                    );
                }
                Value::Object(map)
            }
            None => Value::Null,
        };

        json!({
            "stats": grouped,
            "observatory": obs_val,
        })
    }

    /// Bind and start the metrics HTTP server, returning the bound `SocketAddr`.
    pub async fn start(self: Arc<Self>) -> Result<SocketAddr> {
        let listener = TcpListener::bind(&self.listen).await.map_err(|e| {
            MpError::Other(format!(
                "failed to bind metrics server '{}': {e}",
                self.listen
            ))
        })?;
        let local_addr = listener.local_addr()?;
        let server = self.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { break };
                        let srv = server.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let srv = srv.clone();
                                async move {
                                    let resp = match req.uri().path() {
                                        "/metrics" => text_response(
                                            StatusCode::OK,
                                            "text/plain; version=0.0.4; charset=utf-8",
                                            srv.render_prometheus(),
                                        ),
                                        "/debug/vars" => json_response(
                                            StatusCode::OK,
                                            &srv.render_debug_vars(),
                                        ),
                                        _ => text_response(
                                            StatusCode::NOT_FOUND,
                                            "text/plain; charset=utf-8",
                                            "not found\n".to_string(),
                                        ),
                                    };
                                    Ok::<_, std::convert::Infallible>(resp)
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                    _ = server.shutdown.notified() => break,
                }
            }
        });

        Ok(local_addr)
    }

    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }
}

fn escape_prom_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

// ============================================================================
// CommanderApi (Management HTTP API)
// ============================================================================

/// Management API server for querying/resetting stats and dynamically managing
/// routing rules and outbound handlers (matches Xray `app/commander`).
pub struct CommanderApi {
    listen: String,
    services: Vec<String>,
    stats: Arc<StatsRegistry>,
    router: Arc<Router>,
    outbounds: Arc<OutboundRegistry>,
    shutdown: Arc<Notify>,
}

impl CommanderApi {
    pub fn new(
        cfg: &ApiConfig,
        stats: Arc<StatsRegistry>,
        router: Arc<Router>,
        outbounds: Arc<OutboundRegistry>,
    ) -> Self {
        Self {
            listen: cfg
                .listen
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "127.0.0.1:0".to_string()),
            services: cfg.services.clone(),
            stats,
            router,
            outbounds,
            shutdown: Arc::new(Notify::new()),
        }
    }

    pub fn services(&self) -> &[String] {
        &self.services
    }

    async fn handle_request(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("").to_string();

        let reset = query
            .split('&')
            .any(|kv| kv.eq_ignore_ascii_case("reset=true") || kv == "reset=1");
        let pattern = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("pattern=").map(|v| v.to_string()));

        match (method, path.as_str()) {
            (Method::GET, "/stats") => {
                let mut entries = BTreeMap::new();
                for (name, val) in self.stats.snapshot() {
                    if let Some(ref pat) = pattern {
                        if !name.contains(pat.as_str()) {
                            continue;
                        }
                    }
                    let v = if reset {
                        self.stats.get_and_reset(&name).unwrap_or(val)
                    } else {
                        val
                    };
                    entries.insert(name, v);
                }
                json_response(StatusCode::OK, &json!({ "stats": entries }))
            }
            (Method::GET, p) if p.starts_with("/stats/") => {
                let name = &p["/stats/".len()..];
                let val = if reset {
                    self.stats.get_and_reset(name)
                } else {
                    self.stats.get(name)
                };
                match val {
                    Some(v) => json_response(StatusCode::OK, &json!({ "name": name, "value": v })),
                    None => json_response(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": format!("counter '{name}' not found") }),
                    ),
                }
            }
            (Method::POST, "/stats/reset") => {
                let mut count = 0usize;
                for (name, _) in self.stats.snapshot() {
                    if let Some(ref pat) = pattern {
                        if !name.contains(pat.as_str()) {
                            continue;
                        }
                    }
                    self.stats.get_and_reset(&name);
                    count += 1;
                }
                json_response(StatusCode::OK, &json!({ "reset": count }))
            }
            (Method::GET, "/routing/rules") => {
                let rules = self.router.list_rules();
                json_response(StatusCode::OK, &json!({ "rules": rules }))
            }
            (Method::POST, "/routing/rules") => {
                let append = query
                    .split('&')
                    .any(|kv| kv.eq_ignore_ascii_case("append=true") || kv == "append=1");
                let body = match req.into_body().collect().await {
                    Ok(b) => b.to_bytes(),
                    Err(e) => {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": format!("failed to read body: {e}") }),
                        );
                    }
                };
                match serde_json::from_slice::<RoutingRule>(&body) {
                    Ok(rule) => match self.router.add_rule(rule, append) {
                        Ok(()) => json_response(StatusCode::OK, &json!({ "status": "added" })),
                        Err(e) => json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": e.to_string() }),
                        ),
                    },
                    Err(e) => json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({ "error": format!("invalid routing rule JSON: {e}") }),
                    ),
                }
            }
            (Method::DELETE, p) if p.starts_with("/routing/rules/") => {
                let tag = &p["/routing/rules/".len()..];
                let removed = self.router.remove_rule(tag);
                if removed {
                    json_response(StatusCode::OK, &json!({ "removed": tag }))
                } else {
                    json_response(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": format!("ruleTag '{tag}' not found") }),
                    )
                }
            }
            (Method::GET, "/handlers/outbounds") => {
                let list: Vec<Value> = self
                    .outbounds
                    .list()
                    .into_iter()
                    .map(|(tag, protocol)| json!({ "tag": tag, "protocol": protocol }))
                    .collect();
                json_response(StatusCode::OK, &json!({ "outbounds": list }))
            }
            (Method::DELETE, p) if p.starts_with("/handlers/outbounds/") => {
                let tag = &p["/handlers/outbounds/".len()..];
                if self.outbounds.remove(tag).is_some() {
                    json_response(StatusCode::OK, &json!({ "removed": tag }))
                } else {
                    json_response(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": format!("outbound '{tag}' not found") }),
                    )
                }
            }
            _ => json_response(
                StatusCode::NOT_FOUND,
                &json!({ "error": "endpoint not found" }),
            ),
        }
    }

    /// Bind and start the Commander HTTP API server, returning the bound `SocketAddr`.
    pub async fn start(self: Arc<Self>) -> Result<SocketAddr> {
        let listener = TcpListener::bind(&self.listen).await.map_err(|e| {
            MpError::Other(format!(
                "failed to bind commander API '{}': {e}",
                self.listen
            ))
        })?;
        let local_addr = listener.local_addr()?;
        let api = self.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { break };
                        let api = api.clone();
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let api = api.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(api.handle_request(req).await)
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                    _ = api.shutdown.notified() => break,
                }
            }
        });

        Ok(local_addr)
    }

    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_get(addr: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[tokio::test]
    async fn test_metrics_server_http_endpoints() {
        let stats = Arc::new(StatsRegistry::new());
        stats.add("inbound>>>socks>>>traffic>>>uplink", 1024);
        stats.add("outbound>>>proxy>>>traffic>>>downlink", 4096);

        let obs = Arc::new(Observatory::new());
        obs.record_status("proxy", true, 42, None);

        let cfg = MetricsConfig {
            tag: "metrics".into(),
            listen: Some("127.0.0.1:0".into()),
        };
        let srv = Arc::new(MetricsServer::new(&cfg, stats, Some(obs)));
        let addr = srv.clone().start().await.unwrap();

        let prom = http_get(addr, "/metrics").await;
        assert!(prom.contains("200 OK"));
        assert!(prom.contains("xray_traffic_bytes_total{category=\"inbound\",name=\"socks\",direction=\"uplink\"} 1024"));
        assert!(prom.contains("xray_traffic_bytes_total{category=\"outbound\",name=\"proxy\",direction=\"downlink\"} 4096"));
        assert!(prom.contains("xray_observatory_alive{outbound=\"proxy\"} 1"));
        assert!(prom.contains("xray_observatory_delay_ms{outbound=\"proxy\"} 42"));

        let debug = http_get(addr, "/debug/vars").await;
        assert!(debug.contains("200 OK"));
        let (_, body) = debug.split_once("\r\n\r\n").unwrap();
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["stats"]["inbound"]["socks"]["uplink"], 1024);
        assert_eq!(v["stats"]["outbound"]["proxy"]["downlink"], 4096);
        assert_eq!(v["observatory"]["proxy"]["alive"], true);

        srv.shutdown();
    }

    #[tokio::test]
    async fn test_commander_api_stats_and_rules() {
        let stats = Arc::new(StatsRegistry::new());
        stats.add("user>>>alice>>>traffic>>>uplink", 500);
        let router = Arc::new(Router::new());
        let outbounds = Arc::new(OutboundRegistry::new());

        let cfg = ApiConfig {
            tag: "api".into(),
            listen: Some("127.0.0.1:0".into()),
            services: vec!["StatsService".into(), "RoutingService".into()],
        };
        let api = Arc::new(CommanderApi::new(
            &cfg,
            stats.clone(),
            router.clone(),
            outbounds,
        ));
        let addr = api.clone().start().await.unwrap();

        let resp = http_get(addr, "/stats?reset=true").await;
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("500"));
        assert_eq!(stats.get("user>>>alice>>>traffic>>>uplink"), Some(0));

        // Add rule via POST /routing/rules
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let rule_json = r#"{"ruleTag":"dyn-1","domain":["domain:test.io"],"outboundTag":"proxy"}"#;
        let post = format!(
            "POST /routing/rules HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            rule_json.len(),
            rule_json
        );
        stream.write_all(post.as_bytes()).await.unwrap();
        let mut post_resp = String::new();
        stream.read_to_string(&mut post_resp).await.unwrap();
        assert!(post_resp.contains("200 OK"));
        assert_eq!(router.list_rules().len(), 1);

        api.shutdown();
    }
}
