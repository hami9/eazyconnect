use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use cubehash_core::{DeliveryAck, DuplexCubeSession, EpochHop, HoneyProfile, MeshAuditStats, ReceiveOutcome, WirePacket};
use eazyconnect_core::protocol::CUBEHASH_RELAY_PROTOCOL;
use eazyconnect_core::{
    connect_tcp_keepalive, decode_app_payload, encode_app_payload, epoch_hop_sign_bytes,
    pair_accept_sign_bytes, pair_offer_sign_bytes, parse_endpoint_url,
    provision_duplex_from_ecdh, relay_auth_challenge_sign_bytes, ClientTlsConfig, EazyAppMessage,
    EazyMeshProfile, PairTranscriptParams, PeerIdentity, RelayFrame, FILE_CHUNK_BYTES,
    MAX_E2E_CHAT_FILE_BYTES,
};
use eazyconnect_hw::{
    collect_hardware_report, send_serial_command, DeviceIdentity, SerialTransport,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, error::ProtocolError,
    http::{header::SEC_WEBSOCKET_PROTOCOL, HeaderValue},
    Error as WsError, Message as WsMessage,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const WS_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const DELIVERY_RETRY_INTERVAL: Duration = Duration::from_secs(20);
const MAX_DELIVERY_RETRIES: u8 = 3;
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(65);

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> AsyncReadWrite for T {}
type BoxedStream = Pin<Box<dyn AsyncReadWrite>>;

#[derive(Debug, Clone)]
pub struct NodeConnectOptions {
    pub ws_url: String,
    pub tls_config: ClientTlsConfig,
    pub allow_insecure_ws: bool,
    pub allow_remote_serial_os_fallback: bool,
    pub allow_remote_hw_probe: bool,
    pub auto_reconnect: bool,
}

#[derive(Debug, Clone)]
pub enum NodeEvent {
    Registered {
        client_id: String,
        online_peers: Vec<PeerIdentity>,
    },
    PeerListUpdated {
        online_peers: Vec<PeerIdentity>,
    },
    IncomingPairOffer {
        pair_id: String,
        from: String,
        profile: EazyMeshProfile,
        has_psk: bool,
    },
    Paired {
        peer: String,
        safety_fingerprint: String,
        epoch: u64,
    },
    MessageReceived {
        from: String,
        msg_id: String,
        msg: EazyAppMessage,
        healed_bits: usize,
        epoch: u64,
    },
    DeliveryAcked {
        from: String,
        msg_id: String,
    },
    HoneyDecoyTriggered {
        from: String,
        msg_id: String,
        plausible_preview: String,
    },
    EpochHopped {
        peer: String,
        new_epoch: u64,
    },
    RelayError {
        code: String,
        detail: String,
        peer: Option<String>,
    },
    Reconnecting {
        reason: String,
        attempt: u32,
    },
    Reconnected,
    Disconnected {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedResult {
    pub peer: String,
    pub safety_fingerprint: String,
    pub epoch: u64,
}

struct OutboundOffer {
    peer_id: String,
    profile: EazyMeshProfile,
    psk: Vec<u8>,
    eph_secret: [u8; 32],
    eph_pub: [u8; 32],
    init_rx_secret: [u8; 32],
    init_rx_pub: [u8; 32],
}

impl Drop for OutboundOffer {
    fn drop(&mut self) {
        self.psk.zeroize();
        self.eph_secret.zeroize();
        self.init_rx_secret.zeroize();
    }
}

struct InboundOffer {
    from: String,
    pair_id: String,
    profile: EazyMeshProfile,
    peer_eph_pub: [u8; 32],
    peer_init_rx_pub: [u8; 32],
    peer_ed25519_pub: [u8; 32],
    has_psk: bool,
}

struct PendingAppSend {
    msg: EazyAppMessage,
    done_tx: oneshot::Sender<Result<String, String>>,
}

struct InflightAppSend {
    frame: RelayFrame,
    retries: u8,
    last_attempt: tokio::time::Instant,
    done_tx: oneshot::Sender<Result<String, String>>,
}

struct ReceivedPacket {
    msg_id: String,
    packet: WirePacket,
    ack: DeliveryAck,
}

struct PeerSessionEntry {
    peer_ed25519_pub: [u8; 32],
    safety_fingerprint: String,
    session: DuplexCubeSession,
    inflight: Option<InflightAppSend>,
    last_received: Option<ReceivedPacket>,
    outbound_queue: VecDeque<PendingAppSend>,
}

enum NodeCommand {
    SendPairOffer {
        peer_id: String,
        profile: EazyMeshProfile,
        psk: Vec<u8>,
        reply: oneshot::Sender<Result<String, String>>,
    },
    AcceptPairOffer {
        pair_id: String,
        psk: Vec<u8>,
        reply: oneshot::Sender<Result<PairedResult, String>>,
    },
    SendAppMessage {
        peer_id: String,
        msg: EazyAppMessage,
        reply: oneshot::Sender<Result<String, String>>,
    },
    SendTamperedProbe {
        peer_id: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    HopEpoch {
        peer_id: String,
        reply: oneshot::Sender<Result<u64, String>>,
    },
    GetOnlinePeers {
        reply: oneshot::Sender<Vec<PeerIdentity>>,
    },
    GetSessionAudit {
        peer_id: String,
        reply: oneshot::Sender<Result<(String, MeshAuditStats, MeshAuditStats), String>>,
    },
    AttachSerialBridge {
        port: String,
        transport: Arc<StdMutex<Box<dyn SerialTransport>>>,
    },
    Shutdown,
}

pub struct EazyNode {
    client_id: String,
    ed25519_pub: [u8; 32],
    cmd_tx: mpsc::UnboundedSender<NodeCommand>,
    events_tx: broadcast::Sender<NodeEvent>,
    task_handle: Option<JoinHandle<()>>,
}

async fn connect_and_register_ws(
    identity: &DeviceIdentity,
    opts: &NodeConnectOptions,
) -> Result<(tokio_tungstenite::WebSocketStream<BoxedStream>, Vec<PeerIdentity>), String> {
    let ws_url = normalize_ws_url(&opts.ws_url)?;
    let endpoint = parse_endpoint_url(&ws_url)?;
    if !endpoint.is_tls && !opts.allow_insecure_ws {
        return Err(format!(
            "refusing plaintext ws:// connection '{}' without allow_insecure_ws opt-in",
            endpoint.full_url
        ));
    }

    let tcp = connect_tcp_keepalive(&endpoint.tcp_addr, WS_CONNECT_TIMEOUT).await?;

    let stream: BoxedStream = if endpoint.is_tls {
        let connector = opts.tls_config.build_connector()?;
        let tls_stream = tokio::time::timeout(
            WS_CONNECT_TIMEOUT,
            connector.connect(endpoint.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| "WSS TLS handshake timed out".to_string())?
        .map_err(|e| format!("WSS TLS handshake failed: {e}"))?;
        Box::pin(tls_stream)
    } else {
        Box::pin(tcp)
    };

    let mut request = ws_url
        .as_str()
        .into_client_request()
        .map_err(|e| format!("Invalid WebSocket URL {ws_url}: {e}"))?;
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(CUBEHASH_RELAY_PROTOCOL),
    );
    let (mut ws_stream, _resp) = tokio::time::timeout(
        WS_CONNECT_TIMEOUT,
        tokio_tungstenite::client_async(request, stream),
    )
    .await
    .map_err(|_| format!("WebSocket upgrade timed out on {ws_url}"))?
    .map_err(|e| match e {
        WsError::Protocol(ProtocolError::SecWebSocketSubProtocolError(_)) => {
            "Update the master server to a build with CubeHash 1.0.3.".to_string()
        }
        _ => format!("WebSocket upgrade failed on {ws_url}: {e}"),
    })?;

    let challenge_nonce = loop {
        match tokio::time::timeout(WS_CONNECT_TIMEOUT, ws_stream.next()).await {
            Ok(Some(Ok(WsMessage::Text(txt)))) => {
                let frame: RelayFrame = serde_json::from_str(&txt)
                    .map_err(|e| format!("invalid relay frame during auth: {e}"))?;
                match frame {
                    RelayFrame::AuthChallenge { nonce } => break nonce,
                    RelayFrame::RelayError { code, detail, .. } => {
                        return Err(format!("relay error ({code}): {detail}"));
                    }
                    _ => {}
                }
            }
            Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) => {
                return Err("relay closed connection before auth challenge".to_string());
            }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(e))) => return Err(format!("WS error waiting for challenge: {e}")),
            Err(_) => return Err("timed out waiting for relay AuthChallenge".to_string()),
        }
    };

    let sig_msg = relay_auth_challenge_sign_bytes(&challenge_nonce, identity.client_id());
    let reg = RelayFrame::RegisterAuth {
        client_id: identity.client_id().to_string(),
        ed25519_pub: identity.ed25519_pub(),
        signature: identity.sign(&sig_msg),
    };
    let reg_txt = serde_json::to_string(&reg).map_err(|e| e.to_string())?;
    tokio::time::timeout(WS_WRITE_TIMEOUT, ws_stream.send(WsMessage::Text(reg_txt.into())))
        .await
        .map_err(|_| "timed out sending relay RegisterAuth".to_string())?
        .map_err(|e| format!("failed to send RegisterAuth: {e}"))?;

    let initial_peers = loop {
        match tokio::time::timeout(WS_CONNECT_TIMEOUT, ws_stream.next()).await {
            Ok(Some(Ok(WsMessage::Text(txt)))) => {
                let frame: RelayFrame = serde_json::from_str(&txt)
                    .map_err(|e| format!("invalid relay response: {e}"))?;
                match frame {
                    RelayFrame::Registered { online_peers, .. } => break online_peers,
                    RelayFrame::RelayError { code, detail, .. } => {
                        return Err(format!("relay registration rejected ({code}): {detail}"));
                    }
                    _ => {}
                }
            }
            Ok(Some(Ok(WsMessage::Close(_)))) | Ok(None) => {
                return Err("relay closed connection during registration".to_string());
            }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(e))) => return Err(format!("WS error during registration: {e}")),
            Err(_) => return Err("timed out waiting for relay Registered ack".to_string()),
        }
    };

    Ok((ws_stream, initial_peers))
}

impl EazyNode {
    pub async fn connect(
        identity: DeviceIdentity,
        opts: NodeConnectOptions,
    ) -> Result<Self, String> {
        let (ws_stream, initial_peers) = connect_and_register_ws(&identity, &opts).await?;

        let client_id = identity.client_id().to_string();
        let ed25519_pub = identity.ed25519_pub();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (events_tx, _) = broadcast::channel(256);

        let _ = events_tx.send(NodeEvent::Registered {
            client_id: client_id.clone(),
            online_peers: initial_peers.clone(),
        });

        let events_clone = events_tx.clone();
        let cmd_tx_actor = cmd_tx.clone();
        let task_handle = tokio::spawn(run_node_actor(
            identity,
            opts,
            ws_stream,
            initial_peers,
            cmd_rx,
            cmd_tx_actor,
            events_clone,
        ));

        Ok(Self {
            client_id,
            ed25519_pub,
            cmd_tx,
            events_tx,
            task_handle: Some(task_handle),
        })
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn ed25519_pub(&self) -> [u8; 32] {
        self.ed25519_pub
    }

    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.events_tx.subscribe()
    }

    pub async fn online_peers(&self) -> Result<Vec<PeerIdentity>, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::GetOnlinePeers { reply: tx })
            .map_err(|_| "node actor is closed".to_string())?;
        rx.await.map_err(|_| "node actor dropped reply".to_string())
    }

    pub async fn send_pair_offer(
        &self,
        peer_id: &str,
        profile: EazyMeshProfile,
        psk: &[u8],
    ) -> Result<String, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::SendPairOffer {
                peer_id: peer_id.to_string(),
                profile,
                psk: psk.to_vec(),
                reply: tx,
            })
            .map_err(|_| "node actor is closed".to_string())?;
        rx.await.map_err(|_| "node actor dropped reply".to_string())?
    }

    pub async fn accept_pair_offer(
        &self,
        pair_id: &str,
        psk: &[u8],
    ) -> Result<PairedResult, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::AcceptPairOffer {
                pair_id: pair_id.to_string(),
                psk: psk.to_vec(),
                reply: tx,
            })
            .map_err(|_| "node actor is closed".to_string())?;
        rx.await.map_err(|_| "node actor dropped reply".to_string())?
    }

    pub async fn send_app_message(
        &self,
        peer_id: &str,
        msg: EazyAppMessage,
    ) -> Result<String, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::SendAppMessage {
                peer_id: peer_id.to_string(),
                msg,
                reply: tx,
            })
            .map_err(|_| "node actor is closed".to_string())?;
        rx.await.map_err(|_| "node actor dropped reply".to_string())?
    }

    pub async fn send_chat_message(&self, peer_id: &str, text: &str) -> Result<String, String> {
        self.send_app_message(
            peer_id,
            EazyAppMessage::ChatText {
                text: text.to_string(),
            },
        )
        .await
    }

    pub async fn send_file_notice(
        &self,
        peer_id: &str,
        owner: &str,
        filename: &str,
        blake3_hex: &str,
        size_bytes: u64,
        e2e: bool,
    ) -> Result<String, String> {
        self.send_app_message(
            peer_id,
            EazyAppMessage::FileShared {
                owner: owner.to_string(),
                filename: filename.to_string(),
                blake3_hex: blake3_hex.to_string(),
                size_bytes,
                e2e,
            },
        )
        .await
    }

    /// Streams raw file bytes peer-to-peer strictly inside CubeHash E2E chunked packets
    /// (`FILE_CHUNK_BYTES` per packet, `DeliveryAck`-sequenced, `BLAKE3` verified).
    pub async fn send_e2e_file_bytes<F>(
        &self,
        peer_id: &str,
        filename: &str,
        bytes: &[u8],
        mut on_progress: F,
    ) -> Result<(String, String), String>
    where
        F: FnMut(u32, u32),
    {
        if bytes.len() > MAX_E2E_CHAT_FILE_BYTES {
            return Err(format!(
                "file too large ({} bytes); maximum direct CubeHash transfer is {} MiB",
                bytes.len(),
                MAX_E2E_CHAT_FILE_BYTES / (1024 * 1024)
            ));
        }

        let clean_name = std::path::Path::new(filename)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("attachment.bin")
            .to_string();

        let blake3_hex = blake3::hash(bytes).to_hex().to_string();
        let transfer_id = random_hex_16()?;
        let chunks: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[]]
        } else {
            bytes.chunks(FILE_CHUNK_BYTES).collect()
        };
        let total_chunks = chunks.len() as u32;
        let total_size = bytes.len() as u64;

        for (idx, chunk) in chunks.into_iter().enumerate() {
            self.send_app_message(
                peer_id,
                EazyAppMessage::FileChunk {
                    transfer_id: transfer_id.clone(),
                    filename: clean_name.clone(),
                    total_size,
                    blake3_hex: blake3_hex.clone(),
                    chunk_index: idx as u32,
                    total_chunks,
                    data: chunk.to_vec(),
                },
            )
            .await?;
            on_progress((idx + 1) as u32, total_chunks);
        }

        Ok((transfer_id, blake3_hex))
    }

    pub async fn send_serial_command_remote(
        &self,
        peer_id: &str,
        port: &str,
        baud_rate: u32,
        data: Vec<u8>,
    ) -> Result<String, String> {
        self.send_app_message(
            peer_id,
            EazyAppMessage::SerialCommand {
                port: port.to_string(),
                baud_rate,
                data,
            },
        )
        .await
    }

    pub async fn request_remote_hardware_probe(&self, peer_id: &str) -> Result<String, String> {
        self.send_app_message(peer_id, EazyAppMessage::HardwareProbeRequest)
            .await
    }

    pub async fn send_tampered_probe(&self, peer_id: &str) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::SendTamperedProbe {
                peer_id: peer_id.to_string(),
                reply: tx,
            })
            .map_err(|_| "node actor is closed".to_string())?;
        rx.await.map_err(|_| "node actor dropped reply".to_string())?
    }

    pub async fn hop_epoch(&self, peer_id: &str) -> Result<u64, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::HopEpoch {
                peer_id: peer_id.to_string(),
                reply: tx,
            })
            .map_err(|_| "node actor is closed".to_string())?;
        rx.await.map_err(|_| "node actor dropped reply".to_string())?
    }

    pub async fn session_audit(
        &self,
        peer_id: &str,
    ) -> Result<(String, MeshAuditStats, MeshAuditStats), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::GetSessionAudit {
                peer_id: peer_id.to_string(),
                reply: tx,
            })
            .map_err(|_| "node actor is closed".to_string())?;
        rx.await.map_err(|_| "node actor dropped reply".to_string())?
    }

    pub fn attach_serial_transport(
        &self,
        port: &str,
        transport: Box<dyn SerialTransport>,
    ) -> Result<(), String> {
        self.cmd_tx
            .send(NodeCommand::AttachSerialBridge {
                port: port.to_string(),
                transport: Arc::new(StdMutex::new(transport)),
            })
            .map_err(|_| "node actor is closed".to_string())
    }

    pub async fn shutdown(mut self) {
        let _ = self.cmd_tx.send(NodeCommand::Shutdown);
        if let Some(h) = self.task_handle.take() {
            let _ = h.await;
        }
    }
}

struct ActorState {
    identity: DeviceIdentity,
    online_peers: Vec<PeerIdentity>,
    outbound_offers: HashMap<String, OutboundOffer>,
    inbound_offers: HashMap<String, InboundOffer>,
    sessions: HashMap<String, PeerSessionEntry>,
    serial_bridges: HashMap<String, Arc<StdMutex<Box<dyn SerialTransport>>>>,
    allow_remote_serial_os_fallback: bool,
    allow_remote_hw_probe: bool,
    events_tx: broadcast::Sender<NodeEvent>,
    self_cmd_tx: mpsc::UnboundedSender<NodeCommand>,
}

fn reset_ambiguous_session(state: &mut ActorState, peer: &str, reason: &str) {
    let Some(mut session) = state.sessions.remove(peer) else { return };
    let detail = format!("delivery unconfirmed ({reason}); pair with '{peer}' again");
    if let Some(inflight) = session.inflight.take() {
        let _ = inflight.done_tx.send(Err(detail.clone()));
    }
    for queued in session.outbound_queue {
        let _ = queued.done_tx.send(Err(format!("message not sent; pair with '{peer}' again")));
    }
    let _ = state.events_tx.send(NodeEvent::RelayError {
        code: "session_reset".to_string(),
        detail,
        peer: Some(peer.to_string()),
    });
}

fn reset_disconnected_sends(state: &mut ActorState, reason: &str) {
    let peers: Vec<_> = state.sessions.iter()
        .filter(|(_, session)| session.inflight.is_some())
        .map(|(peer, _)| peer.clone())
        .collect();
    for peer in peers {
        reset_ambiguous_session(state, &peer, reason);
    }
}

async fn retry_inflight_sends(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    reconnected: bool,
) {
    let mut expired = Vec::new();
    for (peer, session) in &mut state.sessions {
        let Some(inflight) = &mut session.inflight else { continue };
        if !reconnected && inflight.last_attempt.elapsed() < DELIVERY_RETRY_INTERVAL {
            continue;
        }
        if inflight.retries >= MAX_DELIVERY_RETRIES {
            expired.push(peer.clone());
            continue;
        }
        // The receiver may already have committed. Only retransmit the exact original packet.
        inflight.retries += 1;
        inflight.last_attempt = tokio::time::Instant::now();
        if send_relay_frame(ws_sink, &inflight.frame).await.is_err() {
            break;
        }
    }
    for peer in expired {
        reset_ambiguous_session(state, &peer, "acknowledgment timeout");
    }
}

fn session_audit_snapshot(
    sessions: &HashMap<String, PeerSessionEntry>,
    peer_id: &str,
) -> Result<(String, MeshAuditStats, MeshAuditStats), String> {
    sessions
        .get(peer_id)
        .map(|entry| {
            (
                entry.safety_fingerprint.clone(),
                entry.session.tx.audit_stats(),
                entry.session.rx.audit_stats(),
            )
        })
        .ok_or_else(|| format!("no active session for '{peer_id}'"))
}

fn reject_offline_command(
    online_peers: &[PeerIdentity],
    sessions: &HashMap<String, PeerSessionEntry>,
    serial_bridges: &mut HashMap<String, Arc<StdMutex<Box<dyn SerialTransport>>>>,
    cmd: NodeCommand,
) -> bool {
    match cmd {
        NodeCommand::Shutdown => return true,
        NodeCommand::GetOnlinePeers { reply } => {
            let _ = reply.send(online_peers.to_vec());
        }
        NodeCommand::AttachSerialBridge { port, transport } => {
            serial_bridges.insert(port, transport);
        }
        NodeCommand::SendPairOffer { reply, .. }
        | NodeCommand::SendAppMessage { reply, .. } => {
            let _ = reply.send(Err("relay reconnecting".to_string()));
        }
        NodeCommand::AcceptPairOffer { reply, .. } => {
            let _ = reply.send(Err("relay reconnecting".to_string()));
        }
        NodeCommand::SendTamperedProbe { reply, .. } => {
            let _ = reply.send(Err("relay reconnecting".to_string()));
        }
        NodeCommand::HopEpoch { reply, .. } => {
            let _ = reply.send(Err("relay reconnecting".to_string()));
        }
        NodeCommand::GetSessionAudit { peer_id, reply } => {
            let _ = reply.send(session_audit_snapshot(sessions, &peer_id));
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn run_node_actor(
    identity: DeviceIdentity,
    opts: NodeConnectOptions,
    mut ws_stream: tokio_tungstenite::WebSocketStream<BoxedStream>,
    initial_peers: Vec<PeerIdentity>,
    mut cmd_rx: mpsc::UnboundedReceiver<NodeCommand>,
    self_cmd_tx: mpsc::UnboundedSender<NodeCommand>,
    events_tx: broadcast::Sender<NodeEvent>,
) {
    let mut state = ActorState {
        identity,
        online_peers: initial_peers,
        outbound_offers: HashMap::new(),
        inbound_offers: HashMap::new(),
        sessions: HashMap::new(),
        serial_bridges: HashMap::new(),
        allow_remote_serial_os_fallback: opts.allow_remote_serial_os_fallback,
        allow_remote_hw_probe: opts.allow_remote_hw_probe,
        events_tx,
        self_cmd_tx,
    };

    'outer: loop {
        let (ws_sink, mut ws_rx) = ws_stream.split();
        let mut ws_sink = RelayWriter::new(ws_sink);
        let mut heartbeat = tokio::time::interval(WS_HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        heartbeat.tick().await;
        let mut last_rx = tokio::time::Instant::now();

        retry_inflight_sends(&mut state, &mut ws_sink, true).await;
        let peer_ids: Vec<String> = state.sessions.keys().cloned().collect();
        for pid in peer_ids {
            if ws_sink.failed {
                break;
            }
            pump_outbound_for_peer(&mut state, &mut ws_sink, &pid).await;
        }

        let disconnect_reason = loop {
            if ws_sink.failed {
                break "relay WebSocket write failed".to_string();
            }
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break 'outer; };
                    if matches!(cmd, NodeCommand::Shutdown) {
                        let _ = ws_sink.send(WsMessage::Close(None), WS_WRITE_TIMEOUT).await;
                        break 'outer;
                    }
                    handle_command(&mut state, &mut ws_sink, cmd).await;
                }
                _ = heartbeat.tick() => {
                    if last_rx.elapsed() > WS_IDLE_TIMEOUT {
                        break "WebSocket keepalive expired".to_string();
                    }
                    retry_inflight_sends(&mut state, &mut ws_sink, false).await;
                    if ws_sink.send(WsMessage::Ping(Vec::new().into()), WS_WRITE_TIMEOUT).await.is_err() {
                        break "WebSocket ping send failed".to_string();
                    }
                }
                maybe_ws = ws_rx.next() => {
                    match maybe_ws {
                        Some(Ok(WsMessage::Text(txt))) => {
                            last_rx = tokio::time::Instant::now();
                            match serde_json::from_str::<RelayFrame>(&txt) {
                                Ok(frame) => handle_incoming_frame(&mut state, &mut ws_sink, frame).await,
                                Err(e) => {
                                    let _ = state.events_tx.send(NodeEvent::RelayError {
                                        code: "bad_frame".to_string(),
                                        detail: format!("invalid JSON from relay: {e}"),
                                        peer: None,
                                    });
                                }
                            }
                        }
                        Some(Ok(WsMessage::Ping(payload))) => {
                            last_rx = tokio::time::Instant::now();
                            let _ = ws_sink.send(WsMessage::Pong(payload), WS_WRITE_TIMEOUT).await;
                        }
                        Some(Ok(WsMessage::Pong(_))) => {
                            last_rx = tokio::time::Instant::now();
                        }
                        Some(Ok(WsMessage::Close(_))) => {
                            break "relay closed WebSocket".to_string();
                        }
                        Some(Ok(_)) => {
                            last_rx = tokio::time::Instant::now();
                        }
                        Some(Err(e)) => {
                            break format!("WebSocket read error: {e}");
                        }
                        None => {
                            break "WebSocket stream ended".to_string();
                        }
                    }
                }
            }
        };
        drop(ws_sink);
        drop(ws_rx);

        if !opts.auto_reconnect {
            reset_disconnected_sends(&mut state, &disconnect_reason);
            let _ = state.events_tx.send(NodeEvent::Disconnected {
                reason: disconnect_reason,
            });
            break;
        }

        let mut expiry = state.sessions.values().any(|session| session.inflight.is_some()).then(|| {
            tokio::time::Instant::now() + DELIVERY_RETRY_INTERVAL * u32::from(MAX_DELIVERY_RETRIES + 1)
        });
        let mut attempt: u32 = 1;
        loop {
            if expiry.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                reset_disconnected_sends(&mut state, "relay unavailable");
                expiry = None;
            }
            let _ = state.events_tx.send(NodeEvent::Reconnecting {
                reason: disconnect_reason.clone(),
                attempt,
            });
            let backoff = if attempt == 1 {
                Duration::from_millis(200)
            } else {
                Duration::from_secs(u64::from((attempt - 1).min(5)))
            };
            let sleep_until = tokio::time::sleep(backoff);
            tokio::pin!(sleep_until);
            loop {
                tokio::select! {
                    _ = &mut sleep_until => break,
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(cmd) => {
                                if reject_offline_command(
                                    &state.online_peers,
                                    &state.sessions,
                                    &mut state.serial_bridges,
                                    cmd,
                                ) {
                                    break 'outer;
                                }
                            }
                            None => break 'outer,
                        }
                    }
                }
            }

            let connect_fut = async {
                let connect = connect_and_register_ws(&state.identity, &opts);
                match expiry {
                    Some(deadline) => tokio::time::timeout_at(deadline, connect).await
                        .map_err(|_| "delivery recovery window expired".to_string())?,
                    None => connect.await,
                }
            };
            tokio::pin!(connect_fut);
            let res = loop {
                tokio::select! {
                    res = &mut connect_fut => break res,
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(cmd) => {
                                if reject_offline_command(
                                    &state.online_peers,
                                    &state.sessions,
                                    &mut state.serial_bridges,
                                    cmd,
                                ) {
                                    break 'outer;
                                }
                            }
                            None => break 'outer,
                        }
                    }
                }
            };

            match res {
                Ok((new_ws, new_peers)) => {
                    state.online_peers = new_peers.clone();
                    let _ = state.events_tx.send(NodeEvent::Reconnected);
                    let _ = state.events_tx.send(NodeEvent::PeerListUpdated {
                        online_peers: new_peers,
                    });
                    ws_stream = new_ws;
                    break;
                }
                Err(_) => {
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }
}

async fn handle_command(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    cmd: NodeCommand,
) {
    match cmd {
        NodeCommand::GetOnlinePeers { reply } => {
            let _ = reply.send(state.online_peers.clone());
        }
        NodeCommand::AttachSerialBridge { port, transport } => {
            state.serial_bridges.insert(port, transport);
        }
        NodeCommand::SendPairOffer {
            peer_id,
            profile,
            psk,
            reply,
        } => {
            let res = do_send_pair_offer(state, ws_sink, &peer_id, profile, psk).await;
            let _ = reply.send(res);
        }
        NodeCommand::AcceptPairOffer {
            pair_id,
            psk,
            reply,
        } => {
            let res = do_accept_pair_offer(state, ws_sink, &pair_id, psk).await;
            let _ = reply.send(res);
        }
        NodeCommand::SendAppMessage {
            peer_id,
            msg,
            reply,
        } => {
            if let Some(sess) = state.sessions.get_mut(&peer_id) {
                sess.outbound_queue.push_back(PendingAppSend { msg, done_tx: reply });
                pump_outbound_for_peer(state, ws_sink, &peer_id).await;
            } else {
                let _ = reply.send(Err(format!("no paired CubeHash session with '{peer_id}'")));
            }
        }
        NodeCommand::SendTamperedProbe { peer_id, reply } => {
            let res = do_send_tampered_probe(state, ws_sink, &peer_id).await;
            let _ = reply.send(res);
        }
        NodeCommand::HopEpoch { peer_id, reply } => {
            let res = do_hop_epoch(state, ws_sink, &peer_id).await;
            let _ = reply.send(res);
        }
        NodeCommand::GetSessionAudit { peer_id, reply } => {
            let _ = reply.send(session_audit_snapshot(&state.sessions, &peer_id));
        }
        NodeCommand::Shutdown => {}
    }
}

async fn do_send_pair_offer(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    peer_id: &str,
    profile: EazyMeshProfile,
    psk: Vec<u8>,
) -> Result<String, String> {
    let pair_id = random_hex_16()?;
    let (eph_secret, eph_pub) = gen_x25519_keypair()?;
    let (init_rx_secret, init_rx_pub) = gen_x25519_keypair()?;

    let from = state.identity.client_id().to_string();
    let sender_ed25519_pub = state.identity.ed25519_pub();
    let has_psk = !psk.is_empty();
    let sig_msg = pair_offer_sign_bytes(
        &from,
        peer_id,
        &pair_id,
        &eph_pub,
        &init_rx_pub,
        &sender_ed25519_pub,
        profile,
        has_psk,
    );
    let signature = state.identity.sign(&sig_msg);

    let frame = RelayFrame::PairOffer {
        from,
        to: peer_id.to_string(),
        pair_id: pair_id.clone(),
        eph_pub,
        init_rx_dh_pub: init_rx_pub,
        sender_ed25519_pub,
        profile,
        has_psk,
        signature,
    };

    state.outbound_offers.insert(
        pair_id.clone(),
        OutboundOffer {
            peer_id: peer_id.to_string(),
            profile,
            psk,
            eph_secret,
            eph_pub,
            init_rx_secret,
            init_rx_pub,
        },
    );

    if let Err(e) = send_relay_frame(ws_sink, &frame).await {
        state.outbound_offers.remove(&pair_id);
        return Err(e);
    }
    Ok(pair_id)
}

async fn do_accept_pair_offer(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    pair_id: &str,
    psk: Vec<u8>,
) -> Result<PairedResult, String> {
    let needs_psk = state
        .inbound_offers
        .get(pair_id)
        .ok_or_else(|| format!("unknown pair offer '{pair_id}'"))?
        .has_psk;
    if needs_psk && psk.is_empty() {
        return Err("peer required a pre-shared secret (--psk) for this pair offer".to_string());
    }
    let offer = state
        .inbound_offers
        .remove(pair_id)
        .ok_or_else(|| format!("unknown pair offer '{pair_id}'"))?;

    let (my_eph_secret, my_eph_pub) = gen_x25519_keypair()?;
    let (my_rx_secret, my_rx_pub) = gen_x25519_keypair()?;

    let shared_ecdh = x25519_dh(&my_eph_secret, &offer.peer_eph_pub)?;
    let my_ed = state.identity.ed25519_pub();
    let my_id = state.identity.client_id().to_string();

    let sig_msg = pair_accept_sign_bytes(
        &my_id,
        &offer.from,
        &offer.pair_id,
        &offer.peer_eph_pub,
        &my_eph_pub,
        &my_rx_pub,
        &my_ed,
    );
    let signature = state.identity.sign(&sig_msg);

    let derived = provision_duplex_from_ecdh(
        PairTranscriptParams {
            profile: offer.profile,
            shared_ecdh: &shared_ecdh,
            psk: &psk,
            pair_id: &offer.pair_id,
            offerer_id: &offer.from,
            accepter_id: &my_id,
            offerer_pub: &offer.peer_eph_pub,
            accepter_pub: &my_eph_pub,
            offerer_ed25519_pub: &offer.peer_ed25519_pub,
            accepter_ed25519_pub: &my_ed,
            my_rx_dh_secret: &my_rx_secret,
            my_rx_dh_pub: &my_rx_pub,
            peer_rx_dh_pub: &offer.peer_init_rx_pub,
            is_offerer: false,
        },
        state.identity.hardware_provider(),
    )
    .map_err(|e| e.to_string())?;

    let accept_frame = RelayFrame::PairAccept {
        from: my_id,
        to: offer.from.clone(),
        pair_id: offer.pair_id.clone(),
        eph_pub: my_eph_pub,
        init_rx_dh_pub: my_rx_pub,
        sender_ed25519_pub: my_ed,
        signature,
    };
    send_relay_frame(ws_sink, &accept_frame).await?;

    let epoch = derived.session.tx.epoch();
    let safety_fingerprint = derived.safety_fingerprint.clone();
    state.sessions.insert(
        offer.from.clone(),
        PeerSessionEntry {
            peer_ed25519_pub: offer.peer_ed25519_pub,
            safety_fingerprint: safety_fingerprint.clone(),
            session: derived.session,
            inflight: None,
            last_received: None,
            outbound_queue: VecDeque::new(),
        },
    );

    let _ = state.events_tx.send(NodeEvent::Paired {
        peer: offer.from.clone(),
        safety_fingerprint: safety_fingerprint.clone(),
        epoch,
    });

    Ok(PairedResult {
        peer: offer.from,
        safety_fingerprint,
        epoch,
    })
}

async fn pump_outbound_for_peer(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    peer_id: &str,
) {
    loop {
        let Some(sess) = state.sessions.get_mut(peer_id) else {
            return;
        };
        if sess.inflight.is_some() || sess.session.tx.has_pending_outbound() {
            return;
        }
        let Some(next_item) = sess.outbound_queue.pop_front() else {
            return;
        };

        let padded = match encode_app_payload(&next_item.msg) {
            Ok(p) => p,
            Err(e) => {
                let _ = next_item.done_tx.send(Err(e));
                continue;
            }
        };
        let packet = match sess
            .session
            .begin_send_message(state.identity.hardware_provider(), &padded)
        {
            Ok(pkt) => pkt,
            Err(e) => {
                let _ = next_item.done_tx.send(Err(e.to_string()));
                continue;
            }
        };
        let msg_id = match random_hex_16() {
            Ok(id) => id,
            Err(e) => {
                if sess.session.rollback_outbound().is_ok() {
                    sess.session.tx.discard_unresolved();
                }
                let _ = next_item.done_tx.send(Err(e));
                continue;
            }
        };

        let frame = RelayFrame::EncryptedPacket {
            from: state.identity.client_id().to_string(),
            to: peer_id.to_string(),
            msg_id,
            packet,
        };

        // A socket write error can occur after the peer received the bytes.
        let inflight = sess.inflight.insert(InflightAppSend {
            frame,
            retries: 0,
            last_attempt: tokio::time::Instant::now(),
            done_tx: next_item.done_tx,
        });
        let _ = send_relay_frame(ws_sink, &inflight.frame).await;
        return;
    }
}

async fn do_send_tampered_probe(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    peer_id: &str,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get_mut(peer_id)
        .ok_or_else(|| format!("no paired session for '{peer_id}'"))?;
    if sess.inflight.is_some() || sess.session.tx.has_pending_outbound() {
        return Err("cannot run probe while another TX message awaits DeliveryAck".to_string());
    }

    let padded = encode_app_payload(&EazyAppMessage::ChatText {
        text: "dummy probe".to_string(),
    })?;
    let mut forged = sess
        .session
        .begin_send_message(state.identity.hardware_provider(), &padded)
        .map_err(|e| e.to_string())?;
    // Immediately roll back sender TX so sender stays clean while the forged copy tests peer zero-oracle!
    sess.session.rollback_outbound().map_err(|e| e.to_string())?;
    sess.session.tx.discard_unresolved();
    forged.packet_mac[0] ^= 0x5A;

    let frame = RelayFrame::EncryptedPacket {
        from: state.identity.client_id().to_string(),
        to: peer_id.to_string(),
        msg_id: format!("probe-{}", random_hex_16()?),
        packet: forged,
    };
    send_relay_frame(ws_sink, &frame).await
}

async fn do_hop_epoch(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    peer_id: &str,
) -> Result<u64, String> {
    let sess = state
        .sessions
        .get_mut(peer_id)
        .ok_or_else(|| format!("no paired session for '{peer_id}'"))?;
    let EpochHop { epoch: new_epoch, eph_pub: epoch_eph_pub, hop_mac } = sess
        .session
        .hop_epoch_tx_ratchet(state.identity.hardware_provider())
        .map_err(|e| e.to_string())?;

    let from = state.identity.client_id().to_string();
    let sender_ed = state.identity.ed25519_pub();
    let sig_msg = epoch_hop_sign_bytes(&from, peer_id, new_epoch, &epoch_eph_pub, Some(&hop_mac), &sender_ed);
    let signature = state.identity.sign(&sig_msg);

    let frame = RelayFrame::EpochHopNotice {
        from,
        to: peer_id.to_string(),
        new_epoch,
        epoch_eph_pub,
        epoch_hop_mac: Some(hop_mac),
        sender_ed25519_pub: sender_ed,
        signature,
    };
    if let Err(error) = send_relay_frame(ws_sink, &frame).await {
        reset_ambiguous_session(state, peer_id, "epoch hop interrupted");
        return Err(error);
    }
    Ok(new_epoch)
}

async fn handle_incoming_frame(
    state: &mut ActorState,
    ws_sink: &mut RelayWriter,
    frame: RelayFrame,
) {
    match frame {
        RelayFrame::PeerList { online_peers } => {
            state.online_peers = online_peers.clone();
            let _ = state
                .events_tx
                .send(NodeEvent::PeerListUpdated { online_peers });
        }
        RelayFrame::PairOffer {
            from,
            to,
            pair_id,
            eph_pub,
            init_rx_dh_pub,
            sender_ed25519_pub,
            profile,
            has_psk,
            signature,
        } => {
            if to != state.identity.client_id() {
                return;
            }
            let sig_msg = pair_offer_sign_bytes(
                &from,
                &to,
                &pair_id,
                &eph_pub,
                &init_rx_dh_pub,
                &sender_ed25519_pub,
                profile,
                has_psk,
            );
            if !DeviceIdentity::verify_signature(&sender_ed25519_pub, &sig_msg, &signature) {
                let _ = state.events_tx.send(NodeEvent::RelayError {
                    code: "bad_signature".to_string(),
                    detail: format!("rejected PairOffer from '{from}' with invalid signature"),
                    peer: Some(from),
                });
                return;
            }
            if let Err(e) = state.identity.verify_or_pin_peer(&from, sender_ed25519_pub) {
                let _ = state.events_tx.send(NodeEvent::RelayError {
                    code: "identity_pin_mismatch".to_string(),
                    detail: e,
                    peer: Some(from),
                });
                return;
            }

            state.inbound_offers.insert(
                pair_id.clone(),
                InboundOffer {
                    from: from.clone(),
                    pair_id: pair_id.clone(),
                    profile,
                    peer_eph_pub: eph_pub,
                    peer_init_rx_pub: init_rx_dh_pub,
                    peer_ed25519_pub: sender_ed25519_pub,
                    has_psk,
                },
            );
            let _ = state.events_tx.send(NodeEvent::IncomingPairOffer {
                pair_id,
                from,
                profile,
                has_psk,
            });
        }
        RelayFrame::PairAccept {
            from,
            to,
            pair_id,
            eph_pub,
            init_rx_dh_pub,
            sender_ed25519_pub,
            signature,
        } => {
            if to != state.identity.client_id() {
                return;
            }
            let Some(offer) = state.outbound_offers.remove(&pair_id) else {
                return;
            };
            if offer.peer_id != from {
                return;
            }
            let sig_msg = pair_accept_sign_bytes(
                &from,
                &to,
                &pair_id,
                &offer.eph_pub,
                &eph_pub,
                &init_rx_dh_pub,
                &sender_ed25519_pub,
            );
            if !DeviceIdentity::verify_signature(&sender_ed25519_pub, &sig_msg, &signature) {
                let _ = state.events_tx.send(NodeEvent::RelayError {
                    code: "bad_signature".to_string(),
                    detail: format!("rejected PairAccept from '{from}' with invalid signature"),
                    peer: Some(from),
                });
                return;
            }
            if let Err(e) = state.identity.verify_or_pin_peer(&from, sender_ed25519_pub) {
                let _ = state.events_tx.send(NodeEvent::RelayError {
                    code: "identity_pin_mismatch".to_string(),
                    detail: e,
                    peer: Some(from),
                });
                return;
            }

            let shared_ecdh = match x25519_dh(&offer.eph_secret, &eph_pub) {
                Ok(shared) => shared,
                Err(detail) => {
                    let _ = state.events_tx.send(NodeEvent::RelayError {
                        code: "pair_derive_failed".to_string(),
                        detail,
                        peer: Some(from),
                    });
                    return;
                }
            };
            let my_id = state.identity.client_id().to_string();
            let my_ed = state.identity.ed25519_pub();

            let derived = provision_duplex_from_ecdh(
                PairTranscriptParams {
                    profile: offer.profile,
                    shared_ecdh: &shared_ecdh,
                    psk: &offer.psk,
                    pair_id: &pair_id,
                    offerer_id: &my_id,
                    accepter_id: &from,
                    offerer_pub: &offer.eph_pub,
                    accepter_pub: &eph_pub,
                    offerer_ed25519_pub: &my_ed,
                    accepter_ed25519_pub: &sender_ed25519_pub,
                    my_rx_dh_secret: &offer.init_rx_secret,
                    my_rx_dh_pub: &offer.init_rx_pub,
                    peer_rx_dh_pub: &init_rx_dh_pub,
                    is_offerer: true,
                },
                state.identity.hardware_provider(),
            );

            match derived {
                Ok(d) => {
                    let epoch = d.session.tx.epoch();
                    let fp = d.safety_fingerprint.clone();
                    state.sessions.insert(
                        from.clone(),
                        PeerSessionEntry {
                            peer_ed25519_pub: sender_ed25519_pub,
                            safety_fingerprint: fp.clone(),
                            session: d.session,
                            inflight: None,
                            last_received: None,
                            outbound_queue: VecDeque::new(),
                        },
                    );
                    let _ = state.events_tx.send(NodeEvent::Paired {
                        peer: from,
                        safety_fingerprint: fp,
                        epoch,
                    });
                }
                Err(e) => {
                    let _ = state.events_tx.send(NodeEvent::RelayError {
                        code: "pair_derive_failed".to_string(),
                        detail: e.to_string(),
                        peer: Some(from),
                    });
                }
            }
        }
        RelayFrame::EncryptedPacket {
            from,
            to,
            msg_id,
            packet,
        } => {
            if to != state.identity.client_id() {
                return;
            }
            let Some(sess) = state.sessions.get_mut(&from) else {
                return;
            };
            if let Some(previous) = &sess.last_received {
                if previous.msg_id == msg_id && previous.packet == packet {
                    let ack_frame = RelayFrame::AckFrame {
                        from: state.identity.client_id().to_string(),
                        to: from,
                        msg_id,
                        ack: previous.ack.clone(),
                    };
                    let _ = send_relay_frame(ws_sink, &ack_frame).await;
                    return;
                }
            }
            match sess.session.decrypt_zero_oracle(
                state.identity.hardware_provider(),
                &packet,
                HoneyProfile::ChatPlaintext,
            ) {
                ReceiveOutcome::Authentic {
                    plaintext,
                    ack,
                    healed_bits,
                } => {
                    sess.last_received = Some(ReceivedPacket {
                        msg_id: msg_id.clone(),
                        packet,
                        ack: ack.clone(),
                    });
                    let ack_frame = RelayFrame::AckFrame {
                        from: state.identity.client_id().to_string(),
                        to: from.clone(),
                        msg_id: msg_id.clone(),
                        ack,
                    };
                    let _ = send_relay_frame(ws_sink, &ack_frame).await;

                    if let Ok(app_msg) = decode_app_payload(&plaintext) {
                        let epoch = sess.session.rx.epoch();
                        maybe_dispatch_hardware_request(state, &from, &app_msg);
                        let _ = state.events_tx.send(NodeEvent::MessageReceived {
                            from,
                            msg_id,
                            msg: app_msg,
                            healed_bits,
                            epoch,
                        });
                    }
                }
                ReceiveOutcome::HoneyDeception {
                    plausible_output,
                    ..
                } => {
                    let preview = String::from_utf8_lossy(&plausible_output).into_owned();
                    let _ = state.events_tx.send(NodeEvent::HoneyDecoyTriggered {
                        from,
                        msg_id,
                        plausible_preview: preview,
                    });
                }
            }
        }
        RelayFrame::AckFrame {
            from,
            to,
            msg_id,
            ack,
        } => {
            if to != state.identity.client_id() {
                return;
            }
            if let Some(sess) = state.sessions.get_mut(&from) {
                if !matches!(sess.inflight.as_ref().map(|i| &i.frame),
                    Some(RelayFrame::EncryptedPacket {msg_id: pending_id, ..}) if pending_id == &msg_id)
                    || sess.session.commit_ack(state.identity.hardware_provider(), &ack).is_err()
                {
                    return;
                }
                if let Some(inflight) = sess.inflight.take() {
                    let _ = inflight.done_tx.send(Ok(msg_id.clone()));
                }
                let _ = state.events_tx.send(NodeEvent::DeliveryAcked { from: from.clone(), msg_id });
                pump_outbound_for_peer(state, ws_sink, &from).await;
            }
        }
        RelayFrame::EpochHopNotice {
            from,
            to,
            new_epoch,
            epoch_eph_pub,
            epoch_hop_mac,
            sender_ed25519_pub,
            signature,
        } => {
            if to != state.identity.client_id() {
                return;
            }
            let Some(sess) = state.sessions.get_mut(&from) else {
                return;
            };
            if sess.peer_ed25519_pub != sender_ed25519_pub {
                return;
            }
            let Some(hop_mac) = epoch_hop_mac else { return };
            let sig_msg = epoch_hop_sign_bytes(
                &from, &to, new_epoch, &epoch_eph_pub, Some(&hop_mac), &sender_ed25519_pub,
            );
            if !DeviceIdentity::verify_signature(&sender_ed25519_pub, &sig_msg, &signature) {
                return;
            }
            if sess
                .session
                .hop_epoch_rx_ratchet(
                    state.identity.hardware_provider(),
                    &EpochHop { epoch: new_epoch, eph_pub: epoch_eph_pub, hop_mac },
                )
                .is_ok()
            {
                let _ = state
                    .events_tx
                    .send(NodeEvent::EpochHopped { peer: from, new_epoch });
            }
        }
        RelayFrame::RelayError { code, detail, peer } => {
            if let Some(ref p) = peer {
                if code == "cubehash_version_mismatch" {
                    state.outbound_offers.retain(|_, offer| &offer.peer_id != p);
                }
                if state.sessions.get(p).is_some_and(|s| s.inflight.is_some()) {
                    reset_ambiguous_session(state, p, &detail);
                }
            }
            let _ = state
                .events_tx
                .send(NodeEvent::RelayError { code, detail, peer });
        }
        RelayFrame::AuthChallenge { .. }
        | RelayFrame::RegisterAuth { .. }
        | RelayFrame::Registered { .. } => {}
    }
}

fn maybe_dispatch_hardware_request(state: &ActorState, from: &str, msg: &EazyAppMessage) {
    match msg {
        EazyAppMessage::SerialCommand {
            port,
            baud_rate,
            data,
        } => {
            let bridge = state.serial_bridges.get(port).cloned();
            let allow_os = state.allow_remote_serial_os_fallback;
            let port_owned = port.clone();
            let port_reply = port.clone();
            let baud = *baud_rate;
            let payload = data.clone();
            let peer = from.to_string();
            let cmd_tx = state.self_cmd_tx.clone();

            tokio::spawn(async move {
                let outcome = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
                    if let Some(transport_arc) = bridge {
                        let mut guard = transport_arc
                            .lock()
                            .map_err(|_| "serial bridge lock poisoned".to_string())?;
                        guard.write_bytes(&payload)?;
                        std::thread::sleep(std::time::Duration::from_millis(15));
                        guard.read_available(4096)
                    } else if allow_os {
                        send_serial_command(&port_owned, baud, &payload, 200)
                    } else {
                        Err(format!("serial bridge for '{port_owned}' not attached"))
                    }
                })
                .await;

                if let Ok(Ok(resp)) = outcome {
                    let (done_tx, _done_rx) = oneshot::channel();
                    let _ = cmd_tx.send(NodeCommand::SendAppMessage {
                        peer_id: peer,
                        msg: EazyAppMessage::SerialData {
                            port: port_reply,
                            data: resp,
                        },
                        reply: done_tx,
                    });
                }
            });
        }
        EazyAppMessage::HardwareProbeRequest if state.allow_remote_hw_probe => {
            let peer = from.to_string();
            let cmd_tx = state.self_cmd_tx.clone();
            tokio::spawn(async move {
                if let Ok(report) = tokio::task::spawn_blocking(collect_hardware_report).await {
                    let (done_tx, _done_rx) = oneshot::channel();
                    let _ = cmd_tx.send(NodeCommand::SendAppMessage {
                        peer_id: peer,
                        msg: EazyAppMessage::HardwareProbeResponse { report },
                        reply: done_tx,
                    });
                }
            });
        }
        _ => {}
    }
}

type RelaySink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<BoxedStream>,
    WsMessage,
>;

struct RelayWriter {
    sink: RelaySink,
    failed: bool,
}

impl RelayWriter {
    fn new(sink: RelaySink) -> Self {
        Self { sink, failed: false }
    }

    async fn send(&mut self, msg: WsMessage, timeout: Duration) -> Result<(), String> {
        if self.failed {
            return Err("relay WebSocket write previously failed".into());
        }
        // An interrupted write may already have sent part of the frame.
        // Discard this socket after any failure so a retry uses a fresh relay connection.
        let result = tokio::time::timeout(timeout, self.sink.send(msg))
            .await
            .map_err(|_| "relay WebSocket write timed out".to_string())
            .and_then(|result| result.map_err(|err| format!("failed to send WS frame: {err}")));
        self.failed = result.is_err();
        result
    }
}

async fn send_relay_frame(ws_sink: &mut RelayWriter, frame: &RelayFrame) -> Result<(), String> {
    let txt = serde_json::to_string(frame).map_err(|e| e.to_string())?;
    ws_sink.send(WsMessage::Text(txt.into()), WS_WRITE_TIMEOUT).await
}

fn normalize_ws_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let converted = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_string()
    } else {
        return Err("master URL must start with https://, wss://, http://, or ws://".to_string());
    };
    if converted.ends_with("/ws") {
        Ok(converted)
    } else {
        Ok(format!("{converted}/ws"))
    }
}

fn random_hex_16() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    Ok(hex::encode(b))
}

fn gen_x25519_keypair() -> Result<([u8; 32], [u8; 32]), String> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|e| e.to_string())?;
    let secret = StaticSecret::from(raw);
    let pub_key = PublicKey::from(&secret);
    Ok((secret.to_bytes(), pub_key.to_bytes()))
}

fn x25519_dh(my_secret: &[u8; 32], peer_pub: &[u8; 32]) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let sec = StaticSecret::from(*my_secret);
    let pk = PublicKey::from(*peer_pub);
    let shared = sec.diffie_hellman(&pk);
    if !shared.was_contributory() {
        return Err("invalid peer X25519 key in pair handshake".to_string());
    }
    Ok(zeroize::Zeroizing::new(shared.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

    fn actor(id: &str) -> ActorState {
        ActorState {
            identity: DeviceIdentity::ephemeral_csprng(id).unwrap(),
            online_peers: vec![],
            outbound_offers: HashMap::new(),
            inbound_offers: HashMap::new(),
            sessions: HashMap::new(),
            serial_bridges: HashMap::new(),
            allow_remote_serial_os_fallback: false,
            allow_remote_hw_probe: false,
            events_tx: broadcast::channel(16).0,
            self_cmd_tx: mpsc::unbounded_channel().0,
        }
    }

    async fn next_frame(relay: &mut WebSocketStream<tokio::io::DuplexStream>) -> RelayFrame {
        let frame = tokio::time::timeout(Duration::from_secs(3), relay.next())
            .await.unwrap().unwrap().unwrap();
        serde_json::from_str(frame.to_text().unwrap()).unwrap()
    }

    async fn relay_connection() -> (
        RelayWriter,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (client, relay) = tokio::io::duplex(1024 * 1024);
        let client: BoxedStream = Box::pin(client);
        let sink = WebSocketStream::from_raw_socket(client, Role::Client, None).await.split().0;
        let relay = WebSocketStream::from_raw_socket(relay, Role::Server, None).await;
        (RelayWriter::new(sink), relay)
    }

    #[tokio::test]
    async fn backpressured_socket_times_out_and_is_not_reused() {
        let (client, _unread) = tokio::io::duplex(1);
        let client: BoxedStream = Box::pin(client);
        let sink = WebSocketStream::from_raw_socket(client, Role::Client, None).await.split().0;
        let mut writer = RelayWriter::new(sink);
        let msg = WsMessage::Ping(vec![1].into());
        assert_eq!(
            writer.send(msg.clone(), Duration::from_millis(10)).await.unwrap_err(),
            "relay WebSocket write timed out"
        );
        assert!(writer.failed);
        assert!(writer.send(msg, Duration::ZERO).await.unwrap_err().contains("previously failed"));
    }

    #[tokio::test]
    async fn retry_recovers_lost_ack_without_duplicate_delivery() {
        let (mut sink, mut relay) = relay_connection().await;
        let mut alice = actor("alice");
        let mut bob = actor("bob");
        let offer_id = do_send_pair_offer(&mut alice, &mut sink, "bob", EazyMeshProfile::Compact, vec![])
            .await.unwrap();
        handle_incoming_frame(&mut bob, &mut sink, next_frame(&mut relay).await).await;
        do_accept_pair_offer(&mut bob, &mut sink, &offer_id, vec![]).await.unwrap();
        handle_incoming_frame(&mut alice, &mut sink, next_frame(&mut relay).await).await;
        let mut bob_events = bob.events_tx.subscribe();
        let mut alice_events = alice.events_tx.subscribe();
        let mut receipts = Vec::new();
        for text in ["first", "second"] {
            let (reply, receipt) = oneshot::channel();
            receipts.push(receipt);
            handle_command(&mut alice, &mut sink, NodeCommand::SendAppMessage {
                peer_id: "bob".into(),
                msg: EazyAppMessage::ChatText { text: text.into() },
                reply,
            }).await;
        }
        let packet = next_frame(&mut relay).await;
        handle_incoming_frame(&mut bob, &mut sink, packet).await;
        assert!(matches!(bob_events.try_recv(), Ok(NodeEvent::MessageReceived { .. })));
        let ack = next_frame(&mut relay).await;

        let mut wrong_id = ack.clone();
        if let RelayFrame::AckFrame { msg_id, .. } = &mut wrong_id {
            msg_id.push('x');
        }
        handle_incoming_frame(&mut alice, &mut sink, wrong_id).await;
        let mut invalid = ack.clone();
        if let RelayFrame::AckFrame { ack, .. } = &mut invalid {
            ack.ack_mac[0] ^= 1;
        }
        handle_incoming_frame(&mut alice, &mut sink, invalid).await;
        assert!(matches!(alice_events.try_recv(), Err(broadcast::error::TryRecvError::Empty)));
        assert!(matches!(receipts[0].try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        assert!(do_hop_epoch(&mut alice, &mut sink, "bob").await.is_err());

        // Reconnect before the original ACK reaches Alice. Bob must repeat the ACK once
        // he sees the exact retransmission, without executing the application message again.
        drop(relay);
        drop(sink);
        let (mut sink, mut relay) = relay_connection().await;
        retry_inflight_sends(&mut alice, &mut sink, true).await;
        handle_incoming_frame(&mut bob, &mut sink, next_frame(&mut relay).await).await;
        let retry_ack = next_frame(&mut relay).await;
        assert_eq!(serde_json::to_value(&ack).unwrap(), serde_json::to_value(&retry_ack).unwrap());
        assert!(matches!(bob_events.try_recv(), Err(broadcast::error::TryRecvError::Empty)));
        handle_incoming_frame(&mut alice, &mut sink, retry_ack).await;
        let first_id = receipts[0].try_recv().unwrap().unwrap();
        assert!(matches!(alice_events.try_recv(), Ok(NodeEvent::DeliveryAcked { msg_id, .. }) if msg_id == first_id));
        handle_incoming_frame(&mut alice, &mut sink, ack).await;
        assert!(matches!(alice_events.try_recv(), Err(broadcast::error::TryRecvError::Empty)));

        handle_incoming_frame(&mut bob, &mut sink, next_frame(&mut relay).await).await;
        assert!(matches!(bob_events.try_recv(), Ok(NodeEvent::MessageReceived {
            msg: EazyAppMessage::ChatText {text}, .. }) if text == "second"));
        handle_incoming_frame(&mut alice, &mut sink, next_frame(&mut relay).await).await;
        assert!(receipts[1].try_recv().unwrap().is_ok());

        let (reply, receipt) = oneshot::channel();
        handle_command(&mut alice, &mut sink, NodeCommand::SendAppMessage {
            peer_id: "bob".into(),
            msg: EazyAppMessage::ChatText { text: "unconfirmed".into() },
            reply,
        }).await;
        for _ in 0..=MAX_DELIVERY_RETRIES {
            retry_inflight_sends(&mut alice, &mut sink, true).await;
        }
        assert!(receipt.await.unwrap().unwrap_err().contains("delivery unconfirmed"));
        assert!(!alice.sessions.contains_key("bob"));
    }

    #[test]
    fn pairing_rejects_noncontributory_x25519_keys() {
        let (a, a_pub) = gen_x25519_keypair().unwrap();
        let (b, b_pub) = gen_x25519_keypair().unwrap();
        assert_eq!(*x25519_dh(&a, &b_pub).unwrap(), *x25519_dh(&b, &a_pub).unwrap());
        let mut one = [0; 32];
        one[0] = 1;
        for weak in [[0; 32], one] {
            assert!(x25519_dh(&a, &weak).is_err());
        }
    }
}
