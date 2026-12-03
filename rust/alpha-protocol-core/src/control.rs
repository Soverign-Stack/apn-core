//! Local control API for the software that runs next to the node (the
//! Dashboard on the same machine).
//!
//! Off unless `--control <addr>` / `APN_CONTROL_ADDR` is given. Every request
//! needs `Authorization: Bearer <token>`; the token is created once in
//! `control.token` (0600) in the data dir and shown by `apn_node control-token`.
//!
//! What the API can do is deliberately narrow:
//!   GET  /v1/node                   node id, public key, relay connected
//!   GET  /v1/peers                  paired nodes (id + label)
//!   POST /v1/link/send              {to, kind, body} -> {id}; `to` must be paired
//!   GET  /v1/link/inbox?after=N     received messages numbered from 1
//!
//! Pairing and unpairing are NOT exposed: adding a node that may talk to this
//! one stays an action taken on the node itself (`apn_node link add`).

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    identity::NodeIdentity,
    identity_storage,
    link::{self, LinkMessage, Opened},
    relay::NatsRelay,
};

pub const ENV_CONTROL_ADDR: &str = "APN_CONTROL_ADDR";
const TOKEN_FILE: &str = "control.token";
/// Largest number of inbox messages returned per call.
const INBOX_PAGE: usize = 200;

pub fn token_path() -> Result<PathBuf> {
    Ok(identity_storage::get_config_dir()?.join(TOKEN_FILE))
}

/// Load the control token, creating it on first use.
pub fn load_or_create_token() -> Result<String> {
    let path = token_path()?;
    if let Ok(t) = std::fs::read_to_string(&path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    identity_storage::write_private_file(&path, token.as_bytes())?;
    Ok(token)
}

#[derive(Clone)]
struct Ctl {
    identity: Arc<NodeIdentity>,
    relay: Arc<NatsRelay>,
    token_hash: [u8; 32],
}

/// Serve the control API on `addr` until the task is dropped.
pub async fn serve(addr: SocketAddr, identity: NodeIdentity, relay: NatsRelay) -> Result<()> {
    let token = load_or_create_token()?;
    let ctl = Ctl {
        identity: Arc::new(identity),
        relay: Arc::new(relay),
        token_hash: Sha256::digest(token.as_bytes()).into(),
    };
    let app = Router::new()
        .route("/v1/node", get(node_info))
        .route("/v1/peers", get(peers))
        .route("/v1/link/send", post(send))
        .route("/v1/link/inbox", get(inbox))
        .with_state(ctl);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("Cannot listen on {} for the control API", addr))?;
    tracing::info!("Control API listening on {}", addr);
    axum::serve(listener, app).await?;
    Ok(())
}

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (status, Json(serde_json::json!({ "error": msg.into() })))
}

/// Compare hashes of the presented and stored tokens in constant time.
fn authorize(ctl: &Ctl, headers: &HeaderMap) -> Result<(), ApiError> {
    let presented = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let h: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
    let diff = h.iter().zip(ctl.token_hash.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if presented.is_empty() || diff != 0 {
        return Err(err(StatusCode::UNAUTHORIZED, "missing or wrong control token"));
    }
    Ok(())
}

#[derive(Serialize)]
struct NodeInfo {
    node_id: String,
    public_key: String,
    relay_connected: bool,
    version: &'static str,
}

async fn node_info(State(ctl): State<Ctl>, headers: HeaderMap) -> Result<Json<NodeInfo>, ApiError> {
    authorize(&ctl, &headers)?;
    Ok(Json(NodeInfo {
        node_id: ctl.identity.short_id(),
        public_key: ctl.identity.public_key_hex(),
        relay_connected: ctl.relay.is_connected(),
        version: env!("CARGO_PKG_VERSION"),
    }))
}

#[derive(Serialize)]
struct PeerView {
    node_id: String,
    label: String,
}

async fn peers(State(ctl): State<Ctl>, headers: HeaderMap) -> Result<Json<Vec<PeerView>>, ApiError> {
    authorize(&ctl, &headers)?;
    let book = link::PeerBook::load().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(
        book.peers
            .into_iter()
            .map(|p| PeerView { node_id: p.node_id, label: p.label })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct SendRequest {
    to: String,
    kind: String,
    body: serde_json::Value,
}

async fn send(
    State(ctl): State<Ctl>,
    headers: HeaderMap,
    Json(req): Json<SendRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&ctl, &headers)?;
    let book = link::PeerBook::load().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let peer = book
        .get(&req.to)
        .ok_or_else(|| err(StatusCode::FORBIDDEN, format!("{} is not paired with this node", req.to)))?;
    if req.kind.is_empty() || req.kind.len() > 64 {
        return Err(err(StatusCode::BAD_REQUEST, "kind must be 1-64 characters"));
    }
    if !ctl.relay.is_connected() {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "relay not connected"));
    }
    let message = LinkMessage { kind: req.kind, body: req.body };
    let env = link::seal(&ctl.identity, peer, &message, chrono::Utc::now().timestamp())
        .map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let payload = serde_json::to_vec(&env).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    ctl.relay
        .publish(&link::inbox_subject(&peer.node_id), &payload)
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    ctl.relay
        .flush()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(serde_json::json!({ "id": env.id })))
}

#[derive(Deserialize)]
struct InboxQuery {
    #[serde(default)]
    after: usize,
}

#[derive(Serialize)]
struct Numbered {
    n: usize,
    #[serde(flatten)]
    message: Opened,
}

#[derive(Serialize)]
struct InboxPage {
    messages: Vec<Numbered>,
    /// Pass as `after` next time.
    next: usize,
}

async fn inbox(
    State(ctl): State<Ctl>,
    headers: HeaderMap,
    Query(q): Query<InboxQuery>,
) -> Result<Json<InboxPage>, ApiError> {
    authorize(&ctl, &headers)?;
    let path = link::inbox_path().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let text = match tokio::fs::read_to_string(&path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    };
    Ok(Json(page(&text, q.after)))
}

/// Messages numbered from 1 (line order), those after `after`, at most one page.
fn page(text: &str, after: usize) -> InboxPage {
    let mut messages = Vec::new();
    let mut next = after;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if n <= after {
            continue;
        }
        if messages.len() >= INBOX_PAGE {
            break;
        }
        next = n;
        if let Ok(message) = serde_json::from_str::<Opened>(line) {
            messages.push(Numbered { n, message });
        }
    }
    InboxPage { messages, next }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(id: &str) -> String {
        serde_json::to_string(&Opened {
            id: id.into(),
            from: "apn_x".into(),
            from_label: String::new(),
            ts: 1,
            received_at: 1,
            message: LinkMessage { kind: "text".into(), body: serde_json::json!("hi") },
        })
        .unwrap()
    }

    #[test]
    fn inbox_pages_by_line_number_and_skips_bad_lines() {
        let text = format!("{}\nnot json\n{}\n", line("a"), line("c"));
        let p = page(&text, 0);
        assert_eq!(p.messages.iter().map(|m| m.n).collect::<Vec<_>>(), vec![1, 3]);
        assert_eq!(p.next, 3);
        let p = page(&text, 1);
        assert_eq!(p.messages.len(), 1);
        assert_eq!(p.messages[0].message.id, "c");
        let p = page(&text, 3);
        assert!(p.messages.is_empty());
        assert_eq!(p.next, 3);
    }
}
