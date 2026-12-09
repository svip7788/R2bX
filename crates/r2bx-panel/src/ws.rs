use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};
use url::Url;

use r2bx_common::types::{de_null_default, UserInfo};

const WS_READ_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Deserialize)]
pub struct HandshakeResponse {
    pub websocket: WebsocketInfo,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebsocketInfo {
    #[serde(default, deserialize_with = "de_null_default")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub ws_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WSEvent {
    pub event: String,
    #[serde(default)]
    pub data: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSUsersData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: Vec<UserInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSUserDeltaData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub action: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: Vec<UserInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedLimitItem {
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_speed: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub limit_time: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedLimitData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: Vec<WSSpeedLimitItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedShareItem {
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub divisor: u64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub ttl: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSSpeedShareData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: Vec<WSSpeedShareItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WSDevicesData {
    #[serde(default, deserialize_with = "de_null_default")]
    pub users: HashMap<String, Vec<String>>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub excess: HashMap<i64, Vec<String>>,
}

#[derive(Clone)]
pub struct WSHandle {
    connected: Arc<AtomicBool>,
    is_machine: bool,
    out_tx: mpsc::Sender<String>,
    shutdown: Arc<r2bx_common::cancel::Cancel>,
}

impl WSHandle {
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn send_event<T: Serialize>(&self, event: &str, data: &T) {
        if let Ok(val) = serde_json::to_value(data) {
            let msg = WSEvent {
                event: event.to_string(),
                data: val,
                timestamp: None,
            };
            if let Ok(text) = serde_json::to_string(&msg) {
                let _ = self.out_tx.try_send(text);
            }
        }
    }

    /// Report online devices using exact Xboard-pro `report.devices` schema.
    pub fn send_device_report(&self, node_id: i64, devices: &HashMap<i64, Vec<String>>) {
        if self.is_machine {
            let payload = serde_json::json!({
                "node_id": node_id,
                "devices": devices,
            });
            self.send_event("report.devices", &payload);
        } else {
            self.send_event("report.devices", devices);
        }
    }

    pub fn close(&self) {
        self.shutdown.cancel();
    }
}

/// Connect to Xboard-pro WebSocket (either machine-level with `caps=multi` or node-level),
/// automatically reconnecting with jittered exponential backoff on disconnects.
pub fn spawn_ws_client(
    ws_url: String,
    token: String,
    machine_id: i64,
    node_id: i64,
) -> (WSHandle, mpsc::Receiver<WSEvent>) {
    let connected = Arc::new(AtomicBool::new(false));
    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
    let (evt_tx, evt_rx) = mpsc::channel::<WSEvent>(512);
    let shutdown = Arc::new(r2bx_common::cancel::Cancel::new());

    let handle = WSHandle {
        connected: connected.clone(),
        is_machine: machine_id > 0,
        out_tx,
        shutdown: shutdown.clone(),
    };

    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(2);
        let mut ever_connected = false;
        loop {
            match build_ws_request(&ws_url, &token, machine_id, node_id) {
                Ok(req) => match tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio_tungstenite::connect_async(req),
                )
                .await
                {
                    Ok(Ok((ws_stream, _))) => {
                        connected.store(true, Ordering::Relaxed);
                        backoff = Duration::from_secs(2);
                        info!(machine_id, node_id, "panel WebSocket connected");
                        if ever_connected {
                            let _ = evt_tx.try_send(WSEvent {
                                event: "sync.config".to_string(),
                                data: Value::Null,
                                timestamp: None,
                            });
                        }
                        ever_connected = true;
                        let (mut sink, mut stream) = ws_stream.split();

                        loop {
                            tokio::select! {
                                _ = shutdown.cancelled() => {
                                    let _ = sink.close().await;
                                    connected.store(false, Ordering::Relaxed);
                                    return;
                                }
                                Some(text) = out_rx.recv() => {
                                    if sink.send(Message::Text(text.into())).await.is_err() {
                                        break;
                                    }
                                }
                                next = tokio::time::timeout(WS_READ_TIMEOUT, stream.next()) => {
                                    match next {
                                        Ok(Some(Ok(Message::Text(txt)))) => {
                                            if let Ok(evt) = serde_json::from_str::<WSEvent>(&txt) {
                                                match evt.event.as_str() {
                                                    "ping" => {
                                                        let _ = sink.send(Message::Text(r#"{"event":"pong"}"#.into())).await;
                                                    }
                                                    "auth.success" => {
                                                        info!(machine_id, node_id, "panel WS auth success");
                                                    }
                                                    "error" => {
                                                        warn!(machine_id, node_id, data = %evt.data, "panel WS error event");
                                                    }
                                                    _ => {
                                                        let _ = evt_tx.try_send(evt);
                                                    }
                                                }
                                            }
                                        }
                                        Ok(Some(Ok(Message::Ping(p)))) => {
                                            let _ = sink.send(Message::Pong(p)).await;
                                        }
                                        Ok(Some(Ok(Message::Pong(_)))) => {}
                                        Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
                                        Ok(Some(Err(e))) => {
                                            warn!("panel WS read error: {e}");
                                            break;
                                        }
                                        Err(_) => {
                                            warn!("panel WS read timeout (half-open), reconnecting");
                                            break;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        connected.store(false, Ordering::Relaxed);
                    }
                    Ok(Err(e)) => {
                        warn!("panel WS dial failed: {e}");
                    }
                    Err(_) => {
                        warn!("panel WS dial timeout");
                    }
                },
                Err(e) => {
                    warn!("invalid panel WS url: {e}");
                }
            }

            // Add jitter (1x..2x backoff) to avoid thundering herd on panel restarts.
            let jitter_ms = rand::random::<u64>() % (backoff.as_millis() as u64).max(1);
            let wait = backoff + Duration::from_millis(jitter_ms);
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    });

    (handle, evt_rx)
}

fn build_ws_request(
    ws_url: &str,
    token: &str,
    machine_id: i64,
    node_id: i64,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut u = Url::parse(ws_url).context("parse ws url")?;
    match u.scheme() {
        "https" => {
            let _ = u.set_scheme("wss");
        }
        "http" => {
            let _ = u.set_scheme("ws");
        }
        _ => {}
    }
    {
        let mut pairs = u.query_pairs_mut();
        pairs.append_pair("token", token);
        if machine_id > 0 {
            pairs.append_pair("machine_id", &machine_id.to_string());
            pairs.append_pair("caps", "multi");
        } else {
            pairs.append_pair("node_id", &node_id.to_string());
        }
    }
    let mut req = u.as_str().into_client_request()?;
    req.headers_mut()
        .insert("User-Agent", HeaderValue::from_static(crate::USER_AGENT));
    Ok(req)
}
