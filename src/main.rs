//! private-chat: RAM-only, zero-log, E2EE relay server.
//!
//! The server never sees plaintext or keys. It only relays opaque strings
//! between WebSocket clients that joined the same room.

use std::{env, sync::Arc, time::Duration};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
    Router,
};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use tokio::sync::broadcast::{self, error::RecvError};
use uuid::Uuid;

/// room_id -> broadcast channel. Nothing else is stored anywhere.
type Rooms = Arc<DashMap<String, broadcast::Sender<String>>>;

const INDEX_HTML: &str = include_str!("../static/index.html");
/// Max size of one relayed message (ciphertext + base64 overhead).
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// Per-room broadcast buffer.
const CHANNEL_CAPACITY: usize = 256;
/// How often the server pings each client.
const PING_INTERVAL: Duration = Duration::from_secs(10);
/// A client that sends nothing (not even a pong) for this long is dropped.
const IDLE_TIMEOUT: Duration = Duration::from_secs(25);

#[tokio::main]
async fn main() {
    let rooms: Rooms = Arc::new(DashMap::new());

    let app = Router::new()
        .route("/", get(lobby_page))
        .route("/new", get(new_room))
        .route("/room/:room_id", get(room_page))
        .route("/ws/:room_id", get(ws_handler))
        .with_state(rooms);

    // BIND_ADDR wins; otherwise PORT (set by Render and similar hosts) binds
    // on all interfaces; otherwise local-only default.
    let addr = env::var("BIND_ADDR").unwrap_or_else(|_| match env::var("PORT") {
        Ok(port) => format!("0.0.0.0:{port}"),
        Err(_) => "127.0.0.1:3000".to_string(),
    });
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("failed to bind {addr}: {e}"));

    // Only startup line; the server never logs rooms, clients or messages.
    println!("private-chat listening on http://{addr}");

    axum::serve(listener, app).await.expect("server error");
}

/// `/` -> lobby (create a room or join with an invite link).
async fn lobby_page() -> Response {
    html_page()
}

/// `/new` -> issue a fresh room id and redirect.
async fn new_room() -> Response {
    let mut res = Redirect::temporary(&format!("/room/{}", Uuid::new_v4())).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// `/room/{room_id}` -> same SPA; the client switches to chat mode.
async fn room_page(Path(room_id): Path<String>) -> Response {
    if Uuid::parse_str(&room_id).is_err() {
        return Redirect::temporary("/").into_response();
    }
    html_page()
}

/// Static SPA with hardened headers.
fn html_page() -> Response {
    let headers = [
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (HeaderName::from_static("x-frame-options"), "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
             connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ];
    (headers, Html(INDEX_HTML)).into_response()
}

/// Rejects cross-site WebSocket hijacking: if an Origin is sent, it must match Host.
fn origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true; // non-browser client
    };
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    let origin_host = origin
        .to_str()
        .ok()
        .and_then(|o| o.split_once("://"))
        .map(|(_, rest)| rest);
    matches!((host, origin_host), (Some(h), Some(o)) if h == o)
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    Path(room_id): Path<String>,
    headers: HeaderMap,
    State(rooms): State<Rooms>,
) -> Response {
    // Only valid UUIDs are accepted, so arbitrary strings can't bloat the map.
    let Ok(id) = Uuid::parse_str(&room_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !origin_allowed(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let room_id = id.to_string(); // normalized form
    ws.max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, room_id, rooms))
}

async fn handle_socket(socket: WebSocket, room_id: String, rooms: Rooms) {
    // Join atomically under the shard lock so a concurrent cleanup can't
    // delete the room between "get channel" and "subscribe".
    let (tx, mut rx) = {
        let entry = rooms
            .entry(room_id.clone())
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0);
        (entry.clone(), entry.subscribe())
    };
    let presence_tx = tx.clone();
    announce_presence(&presence_tx);

    let (mut sink, mut stream) = socket.split();

    // room -> this client
    let mut send_task = tokio::spawn(async move {
        // Periodic pings let us notice connections that vanished without a
        // close frame (refresh behind a proxy, sleeping phone, lost Wi-Fi).
        let mut ping = tokio::time::interval(PING_INTERVAL);
        loop {
            tokio::select! {
                res = rx.recv() => match res {
                    Ok(msg) => {
                        if sink.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                },
                _ = ping.tick() => {
                    if sink.send(Message::Ping(Vec::new())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // this client -> room (opaque relay, never inspected)
    let mut recv_task = tokio::spawn(async move {
        // Browsers answer pings automatically, so silence past the timeout
        // means the client is gone.
        while let Ok(Some(Ok(msg))) = tokio::time::timeout(IDLE_TIMEOUT, stream.next()).await {
            match msg {
                Message::Text(text) => {
                    let _ = tx.send(text);
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    // When one direction ends, stop the other and wait for it to finish so
    // our Receiver is really dropped. Never poll a finished JoinHandle again.
    tokio::select! {
        _ = &mut send_task => {
            recv_task.abort();
            let _ = recv_task.await;
        }
        _ = &mut recv_task => {
            send_task.abort();
            let _ = send_task.await;
        }
    }

    // Tell the others how many are left, then drop our last Sender handle.
    announce_presence(&presence_tx);
    drop(presence_tx);

    // Remove the room the moment nobody is listening. `remove_if` is atomic
    // with respect to joins, which subscribe while holding the entry lock.
    rooms.remove_if(&room_id, |_, sender| sender.receiver_count() == 0);
}

/// Broadcasts the current participant count. Chat payloads are Base64 and can
/// never start with `{`, so clients tell this JSON apart unambiguously.
/// It carries only a number, nothing about who joined.
fn announce_presence(tx: &broadcast::Sender<String>) {
    let count = tx.receiver_count();
    if count > 0 {
        let _ = tx.send(format!(r#"{{"type":"presence","count":{count}}}"#));
    }
}
