use crate::vault::{
    canonical_ed25519_pubkey, decode_ed25519_pubkey_bytes, now_unix_ms, now_unix_secs, VaultDeck,
    VaultDeckMember, VaultDeckMessage, VaultDeckReaction, VaultMailboxEnvelope, VaultState,
};
use arti_client::{DataStream, TorClient};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine as _};
use bytes::Bytes;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use futures::StreamExt;
use iroh::endpoint::{default_relay_mode, presets, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use rand::{rngs::OsRng, RngCore};
use safelog::DisplayRedacted;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex, RwLock};
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{HsNickname, RunningOnionService};
use tor_rtcompat::PreferredRuntime;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DECK_ALPN: &[u8] = b"nullpoint/deck/1";
pub const GHOST_DECK_PORT: u16 = 9877;
pub const VOICE_DATAGRAM_MAGIC: u8 = 0x56; // 'V'
const MAX_VOICE_DATAGRAM_BYTES: usize = 1200;
const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
const GHOST_JOIN_TIMEOUT: Duration = Duration::from_secs(60);
const GHOST_DIAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(25);
const GHOST_STREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateDeckResult {
    pub deck: VaultDeck,
    pub invite_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeckMembersEvent {
    pub deck_id: String,
    pub members: Vec<VaultDeckMember>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeckReactionEvent {
    pub deck_id: String,
    pub channel: String,
    pub message_id: String,
    pub reactions: Vec<VaultDeckReaction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeckMessageDeletedEvent {
    pub deck_id: String,
    pub channel: String,
    pub message_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum DeckFrame {
    AuthSubscribe {
        deck_id: String,
        invite_secret: String,
        sender_pubkey: String,
        sender_alias: String,
        since_timestamp: i64,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    SyncSnapshot {
        deck_id: String,
        name: String,
        #[serde(default)]
        description: String,
        host_endpoint_id: String,
        channels: Vec<String>,
        messages: Vec<VaultDeckMessage>,
        #[serde(default)]
        members: Vec<VaultDeckMember>,
        #[serde(default)]
        reactions: Vec<VaultDeckReaction>,
        #[serde(default)]
        transport_mode: Option<String>,
        #[serde(default)]
        mailbox_envelopes: Vec<VaultMailboxEnvelope>,
    },
    BroadcastMessage {
        message: VaultDeckMessage,
    },
    PostMessage {
        deck_id: String,
        invite_secret: String,
        message: VaultDeckMessage,
        #[serde(default)]
        sig: String,
    },
    AddChannel {
        deck_id: String,
        invite_secret: String,
        channel: String,
        #[serde(default)]
        actor_pubkey: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    ChannelList {
        deck_id: String,
        channels: Vec<String>,
    },
    SetRole {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        target_pubkey: String,
        role: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    ModAction {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        target_pubkey: String,
        action: String,
        duration_secs: Option<i64>,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    ModerationEvent {
        deck_id: String,
        action: String,
        target_pubkey: String,
        actor_pubkey: String,
        reason: String,
        #[serde(default)]
        host_pubkey: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    DeckMetadataUpdate {
        deck_id: String,
        name: String,
        description: String,
        channels: Vec<String>,
        #[serde(default)]
        host_pubkey: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    DeckDeleted {
        deck_id: String,
        #[serde(default)]
        host_pubkey: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    DeleteMessage {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        channel: String,
        message_id: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    ToggleReaction {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        channel: String,
        message_id: String,
        emoji: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    MemberSync {
        deck_id: String,
        members: Vec<VaultDeckMember>,
    },
    MessageDeleted {
        deck_id: String,
        channel: String,
        message_id: String,
    },
    ReactionUpdated {
        deck_id: String,
        channel: String,
        message_id: String,
        reactions: Vec<VaultDeckReaction>,
    },
    MailboxDrop {
        deck_id: String,
        invite_secret: String,
        envelope: VaultMailboxEnvelope,
        #[serde(default)]
        actor_pubkey: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    MailboxFetch {
        deck_id: String,
        invite_secret: String,
        recipient_pubkey: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    MailboxSync {
        envelopes: Vec<VaultMailboxEnvelope>,
    },
    MailboxReady {
        deck_id: String,
        recipient_pubkey: String,
    },
    VoiceStateUpdate {
        deck_id: String,
        invite_secret: String,
        channel: String,
        pubkey: String,
        alias: String,
        joined: bool,
        muted: bool,
        deafened: bool,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    VoiceRosterSync {
        deck_id: String,
        participants: Vec<VoiceParticipant>,
    },
    Ack,
    Error {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VoiceParticipant {
    pub pubkey: String,
    pub alias: String,
    pub channel: String,
    pub muted: bool,
    pub deafened: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceSessionInfo {
    pub deck_id: String,
    pub channel: String,
    pub muted: bool,
    pub deafened: bool,
    pub participants: Vec<VoiceParticipant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VoiceRosterEvent {
    pub deck_id: String,
    pub participants: Vec<VoiceParticipant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VoiceAudioFrameEvent {
    pub deck_id: String,
    pub channel: String,
    pub sender_pubkey: String,
    pub pcm_b64: String,
    pub level: u8,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ActiveVoiceSession {
    pub deck_id: String,
    pub channel: String,
    pub muted: bool,
    pub deafened: bool,
    pub is_host: bool,
    pub key: [u8; 32],
}

pub fn derive_voice_key(invite_secret: &str, deck_id: &str, channel: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("nullpoint-live-voice-v1");
    hasher.update(invite_secret.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(deck_id.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(channel.trim().to_ascii_lowercase().as_bytes());
    let mut key = [0u8; 32];
    hasher.finalize_xof().fill(&mut key);
    key
}

/// Wire layout:
/// `[0x56][deck_id_len:u8][deck_id][channel_len:u8][channel][nonce:12][chacha20poly1305 ciphertext]`
/// Plaintext:
/// `[pubkey_len:u8][sender_pubkey][level:u8][pcm_i16_le_bytes...]`
pub fn pack_voice_datagram(
    key: &[u8; 32],
    deck_id: &str,
    channel: &str,
    sender_pubkey: &str,
    level: u8,
    pcm_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let deck_b = deck_id.trim().as_bytes();
    let ch_b = channel.trim().as_bytes();
    let pk_b = sender_pubkey.trim().as_bytes();
    if deck_b.is_empty() || deck_b.len() > 120 || ch_b.is_empty() || ch_b.len() > 80 || pk_b.len() > 120 {
        return Err("Voice datagram header exceeds size limits.".to_string());
    }
    let mut plaintext = Vec::with_capacity(2 + pk_b.len() + pcm_bytes.len());
    plaintext.push(pk_b.len() as u8);
    plaintext.extend_from_slice(pk_b);
    plaintext.push(level);
    plaintext.extend_from_slice(pcm_bytes);

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext.as_slice())
        .map_err(|e| format!("Voice encryption error: {e}"))?;

    let total = 1 + 1 + deck_b.len() + 1 + ch_b.len() + 12 + ciphertext.len();
    if total > MAX_VOICE_DATAGRAM_BYTES {
        return Err(format!("Voice datagram too large ({total} > {MAX_VOICE_DATAGRAM_BYTES} bytes)."));
    }

    let mut out = Vec::with_capacity(total);
    out.push(VOICE_DATAGRAM_MAGIC);
    out.push(deck_b.len() as u8);
    out.extend_from_slice(deck_b);
    out.push(ch_b.len() as u8);
    out.extend_from_slice(ch_b);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn unpack_voice_datagram_header(raw: &[u8]) -> Option<(&str, &str, &[u8; 12], &[u8])> {
    if raw.len() < 16 || raw[0] != VOICE_DATAGRAM_MAGIC {
        return None;
    }
    let mut pos = 1usize;
    let dlen = *raw.get(pos)? as usize;
    pos += 1;
    let deck_id = std::str::from_utf8(raw.get(pos..pos + dlen)?).ok()?;
    pos += dlen;
    let clen = *raw.get(pos)? as usize;
    pos += 1;
    let channel = std::str::from_utf8(raw.get(pos..pos + clen)?).ok()?;
    pos += clen;
    let nonce: &[u8; 12] = raw.get(pos..pos + 12)?.try_into().ok()?;
    pos += 12;
    let ct = raw.get(pos..)?;
    if ct.len() < 16 {
        return None;
    }
    Some((deck_id, channel, nonce, ct))
}

pub fn decrypt_voice_datagram(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<(String, u8, Vec<u8>), String> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(&Nonce::from(*nonce), ciphertext)
        .map_err(|_| "Voice datagram decryption failed".to_string())?;
    if plain.len() < 2 {
        return Err("Malformed voice frame payload".to_string());
    }
    let pk_len = plain[0] as usize;
    if plain.len() < 2 + pk_len {
        return Err("Truncated voice sender pubkey".to_string());
    }
    let sender_pubkey = std::str::from_utf8(&plain[1..1 + pk_len])
        .map_err(|_| "Invalid voice sender UTF-8".to_string())?
        .to_string();
    let level = plain[1 + pk_len];
    let pcm = plain[2 + pk_len..].to_vec();
    Ok((sender_pubkey, level, pcm))
}

#[derive(Debug, Clone)]
pub enum DeckBroadcastEvent {
    Message(VaultDeckMessage),
    MemberSync {
        deck_id: String,
        members: Vec<VaultDeckMember>,
    },
    ModerationEvent {
        deck_id: String,
        action: String,
        target_pubkey: String,
        actor_pubkey: String,
        reason: String,
        host_pubkey: String,
        auth_ts: i64,
        sig: String,
    },
    DeckMetadataUpdate {
        deck_id: String,
        name: String,
        description: String,
        channels: Vec<String>,
        host_pubkey: String,
        auth_ts: i64,
        sig: String,
    },
    DeckDeleted {
        deck_id: String,
        host_pubkey: String,
        auth_ts: i64,
        sig: String,
    },
    MessageDeleted {
        deck_id: String,
        channel: String,
        message_id: String,
    },
    ReactionUpdated {
        deck_id: String,
        channel: String,
        message_id: String,
        reactions: Vec<VaultDeckReaction>,
    },
    MailboxReady {
        deck_id: String,
        recipient_pubkey: String,
    },
    VoiceRosterSync {
        deck_id: String,
        participants: Vec<VoiceParticipant>,
    },
}

pub struct DeckState {
    pub endpoint: RwLock<Option<Endpoint>>,
    pub endpoint_id: RwLock<Option<String>>,
    pub broadcasts: RwLock<HashMap<String, broadcast::Sender<DeckBroadcastEvent>>>,
    pub active_subscribers: AsyncMutex<HashSet<String>>,
    pub ghost_services: AsyncMutex<HashMap<String, String>>,
    pub ghost_tasks: AsyncMutex<HashMap<String, Vec<tokio::task::AbortHandle>>>,
    pub kicked_pubkeys: RwLock<HashMap<String, HashSet<String>>>,
    pub mailbox_sink: RwLock<Option<mpsc::UnboundedSender<Vec<VaultMailboxEnvelope>>>>,
    pub live_host_conns: RwLock<HashMap<String, Vec<(String, iroh::endpoint::Connection)>>>,
    pub live_client_conns: RwLock<HashMap<String, iroh::endpoint::Connection>>,
    pub voice_session: RwLock<Option<ActiveVoiceSession>>,
    pub voice_rosters: RwLock<HashMap<String, HashMap<String, VoiceParticipant>>>,
    pub started: AsyncMutex<bool>,
}

impl DeckState {
    pub fn new() -> Self {
        Self {
            endpoint: RwLock::new(None),
            endpoint_id: RwLock::new(None),
            broadcasts: RwLock::new(HashMap::new()),
            active_subscribers: AsyncMutex::new(HashSet::new()),
            ghost_services: AsyncMutex::new(HashMap::new()),
            ghost_tasks: AsyncMutex::new(HashMap::new()),
            kicked_pubkeys: RwLock::new(HashMap::new()),
            mailbox_sink: RwLock::new(None),
            live_host_conns: RwLock::new(HashMap::new()),
            live_client_conns: RwLock::new(HashMap::new()),
            voice_session: RwLock::new(None),
            voice_rosters: RwLock::new(HashMap::new()),
            started: AsyncMutex::new(false),
        }
    }

    pub async fn register_live_host_conn(
        &self,
        deck_id: &str,
        peer_pubkey: &str,
        conn: iroh::endpoint::Connection,
    ) {
        let canon = canonical_ed25519_pubkey(peer_pubkey);
        let stable_id = conn.stable_id();
        let mut guard = self.live_host_conns.write().await;
        let list = guard.entry(deck_id.to_string()).or_default();
        list.retain(|(_, c)| c.stable_id() != stable_id && c.close_reason().is_none());
        list.push((canon, conn));
    }

    pub async fn unregister_live_host_conn_id(&self, stable_id: usize) {
        let mut guard = self.live_host_conns.write().await;
        for list in guard.values_mut() {
            list.retain(|(_, c)| c.stable_id() != stable_id && c.close_reason().is_none());
        }
    }

    pub async fn set_live_client_conn(&self, deck_id: &str, conn: iroh::endpoint::Connection) {
        let mut guard = self.live_client_conns.write().await;
        guard.insert(deck_id.to_string(), conn);
    }

    pub async fn get_voice_roster(&self, deck_id: &str) -> Vec<VoiceParticipant> {
        let guard = self.voice_rosters.read().await;
        let mut list: Vec<VoiceParticipant> = guard
            .get(deck_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()));
        list
    }

    pub async fn update_voice_participant(
        &self,
        deck_id: &str,
        participant: VoiceParticipant,
        joined: bool,
    ) -> Vec<VoiceParticipant> {
        let canon = canonical_ed25519_pubkey(&participant.pubkey);
        let mut guard = self.voice_rosters.write().await;
        let map = guard.entry(deck_id.to_string()).or_default();
        if joined {
            map.insert(
                canon.clone(),
                VoiceParticipant {
                    pubkey: canon,
                    ..participant
                },
            );
        } else {
            map.remove(&canon);
        }
        let mut list: Vec<VoiceParticipant> = map.values().cloned().collect();
        list.sort_by(|a, b| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()));
        list
    }

    pub async fn replace_voice_roster(&self, deck_id: &str, participants: &[VoiceParticipant]) {
        let mut guard = self.voice_rosters.write().await;
        let mut map = HashMap::new();
        for p in participants {
            let canon = canonical_ed25519_pubkey(&p.pubkey);
            map.insert(
                canon.clone(),
                VoiceParticipant {
                    pubkey: canon,
                    ..p.clone()
                },
            );
        }
        guard.insert(deck_id.to_string(), map);
    }

    pub async fn mark_kicked(&self, deck_id: &str, pubkey: &str) {
        let canonical = canonical_ed25519_pubkey(pubkey);
        if canonical.is_empty() {
            return;
        }
        let mut guard = self.kicked_pubkeys.write().await;
        guard
            .entry(deck_id.to_string())
            .or_insert_with(HashSet::new)
            .insert(canonical);
    }

    pub async fn clear_kicked(&self, deck_id: &str, pubkey: &str) {
        let canonical = canonical_ed25519_pubkey(pubkey);
        let mut guard = self.kicked_pubkeys.write().await;
        if let Some(set) = guard.get_mut(deck_id) {
            set.remove(&canonical);
        }
    }

    pub async fn is_kicked(&self, deck_id: &str, pubkey: &str) -> bool {
        let canonical = canonical_ed25519_pubkey(pubkey);
        let guard = self.kicked_pubkeys.read().await;
        guard
            .get(deck_id)
            .map(|set| set.contains(&canonical))
            .unwrap_or(false)
    }

    pub async fn stop_deck_services(&self, deck_id: &str) {
        {
            let mut guard = self.ghost_tasks.lock().await;
            if let Some(aborts) = guard.remove(deck_id) {
                for abort in aborts {
                    abort.abort();
                }
            }
        }
        {
            let mut guard = self.ghost_services.lock().await;
            guard.remove(deck_id);
        }
        {
            let mut guard = self.broadcasts.write().await;
            guard.remove(deck_id);
        }
        {
            let mut guard = self.kicked_pubkeys.write().await;
            guard.remove(deck_id);
        }
        {
            let mut guard = self.active_subscribers.lock().await;
            guard.remove(deck_id);
        }
        {
            let mut guard = self.live_host_conns.write().await;
            guard.remove(deck_id);
        }
        {
            let mut guard = self.live_client_conns.write().await;
            guard.remove(deck_id);
        }
        {
            let mut guard = self.voice_rosters.write().await;
            guard.remove(deck_id);
        }
        {
            let mut guard = self.voice_session.write().await;
            if guard.as_ref().map(|s| s.deck_id == deck_id).unwrap_or(false) {
                *guard = None;
            }
        }
    }

    pub async fn set_mailbox_sink(&self, tx: mpsc::UnboundedSender<Vec<VaultMailboxEnvelope>>) {
        let mut guard = self.mailbox_sink.write().await;
        *guard = Some(tx);
    }

    pub async fn notify_mailbox(&self, envelopes: Vec<VaultMailboxEnvelope>) {
        if envelopes.is_empty() {
            return;
        }
        let guard = self.mailbox_sink.read().await;
        if let Some(ref tx) = *guard {
            let _ = tx.send(envelopes);
        }
    }

    pub async fn current_endpoint(&self) -> Option<Endpoint> {
        self.endpoint.read().await.clone()
    }

    pub async fn current_endpoint_id(&self) -> Option<String> {
        self.endpoint_id.read().await.clone()
    }

    pub async fn current_addr_ticket(&self) -> Option<String> {
        let ep = self.current_endpoint().await?;
        let addr = ep.addr();
        encode_endpoint_addr_ticket(&addr).ok()
    }

    pub async fn get_or_create_broadcast(
        &self,
        deck_id: &str,
    ) -> broadcast::Sender<DeckBroadcastEvent> {
        {
            let guard = self.broadcasts.read().await;
            if let Some(tx) = guard.get(deck_id) {
                return tx.clone();
            }
        }
        let mut guard = self.broadcasts.write().await;
        guard
            .entry(deck_id.to_string())
            .or_insert_with(|| broadcast::channel(256).0)
            .clone()
    }

    pub async fn broadcast_event(&self, deck_id: &str, event: DeckBroadcastEvent) {
        let tx = self.get_or_create_broadcast(deck_id).await;
        let _ = tx.send(event);
    }

    pub async fn broadcast_message(&self, deck_id: &str, msg: VaultDeckMessage) {
        self.broadcast_event(deck_id, DeckBroadcastEvent::Message(msg))
            .await;
    }
}

pub fn random_hex_token(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDeckInvite {
    pub transport_mode: String,
    pub deck_id: String,
    pub host_endpoint_id: String,
    pub invite_secret: String,
    pub host_addr_ticket: Option<String>,
    pub endpoint_addr: Option<EndpointAddr>,
}

pub fn encode_endpoint_addr_ticket(addr: &EndpointAddr) -> Result<String, String> {
    let json = serde_json::to_vec(addr)
        .map_err(|e| format!("Failed to serialize EndpointAddr: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

pub fn decode_endpoint_addr_ticket(ticket: &str) -> Result<EndpointAddr, String> {
    let raw = URL_SAFE_NO_PAD
        .decode(ticket.trim())
        .map_err(|e| format!("Invalid ?addr= ticket base64: {e}"))?;
    serde_json::from_slice::<EndpointAddr>(&raw)
        .map_err(|e| format!("Invalid ?addr= EndpointAddr JSON: {e}"))
}

pub fn is_valid_onion_host(raw: &str) -> bool {
    let host_only = raw.trim().split(':').next().unwrap_or("").to_ascii_lowercase();
    let Some(stem) = host_only.strip_suffix(".onion") else {
        return false;
    };
    stem.len() == 56
        && stem
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '2'..='7'))
}

pub fn format_deck_invite_uri(
    transport_mode: &str,
    deck_id: &str,
    endpoint_id: &str,
    invite_secret: &str,
    addr_ticket: Option<&str>,
) -> String {
    let mode = if transport_mode.eq_ignore_ascii_case("ghost") {
        "ghost"
    } else {
        "live"
    };
    if mode == "live" {
        if let Some(ticket) = addr_ticket.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return format!(
                "nullpoint-deck://live/{deck_id}@{endpoint_id}?addr={ticket}#{invite_secret}"
            );
        }
    }
    format!("nullpoint-deck://{mode}/{deck_id}@{endpoint_id}#{invite_secret}")
}

pub fn parse_deck_invite_uri(uri: &str) -> Result<ParsedDeckInvite, String> {
    let trimmed = uri.trim();
    let after_scheme = trimmed
        .strip_prefix("nullpoint-deck://")
        .ok_or_else(|| "Invalid Deck URI: must start with nullpoint-deck://".to_string())?;

    let (transport_mode, rest) = if let Some(r) = after_scheme.strip_prefix("ghost/") {
        ("ghost".to_string(), r)
    } else if let Some(r) = after_scheme.strip_prefix("live/") {
        ("live".to_string(), r)
    } else {
        // Legacy unprefixed Burst 3/4 invite URIs default to Live Deck (iroh QUIC)
        ("live".to_string(), after_scheme)
    };

    let (left, secret) = rest
        .split_once('#')
        .ok_or_else(|| "Invalid Deck URI: missing #<invite_secret>".to_string())?;
    let (deck_id, ep_and_query) = left
        .split_once('@')
        .ok_or_else(|| "Invalid Deck URI: missing <deck_id>@<endpoint_id>".to_string())?;

    let (ep_raw, query_opt) = match ep_and_query.split_once('?') {
        Some((ep, q)) => (ep, Some(q)),
        None => (ep_and_query, None),
    };

    let clean_deck = deck_id.trim();
    let clean_ep = ep_raw.trim();
    let clean_secret = secret.trim();

    if clean_deck.is_empty() || clean_ep.is_empty() || clean_secret.is_empty() {
        return Err("Invalid Deck URI: empty deck_id, endpoint_id, or invite_secret".to_string());
    }

    let mut host_addr_ticket = None;
    let mut endpoint_addr = None;

    if transport_mode == "ghost" {
        if !is_valid_onion_host(clean_ep) {
            return Err(
                "Invalid Ghost Deck URI: host must be a valid 56-character v3 .onion address"
                    .to_string(),
            );
        }
    } else {
        let parsed_id = EndpointId::from_str(clean_ep)
            .map_err(|e| format!("Invalid iroh EndpointId in Deck URI: {e}"))?;
        if let Some(q) = query_opt {
            for pair in q.split('&') {
                if let Some(raw_ticket) = pair.strip_prefix("addr=") {
                    let clean_ticket = raw_ticket.trim();
                    if !clean_ticket.is_empty() {
                        let decoded = decode_endpoint_addr_ticket(clean_ticket)?;
                        if decoded.id != parsed_id {
                            return Err(
                                "Deck URI ?addr= ticket EndpointId does not match URI host"
                                    .to_string(),
                            );
                        }
                        host_addr_ticket = Some(clean_ticket.to_string());
                        endpoint_addr = Some(decoded);
                    }
                }
            }
        }
    }

    Ok(ParsedDeckInvite {
        transport_mode,
        deck_id: clean_deck.to_string(),
        host_endpoint_id: clean_ep.to_string(),
        invite_secret: clean_secret.to_string(),
        host_addr_ticket,
        endpoint_addr,
    })
}

enum DeckRecv {
    Quic(RecvStream),
    Tor(ReadHalf<DataStream>),
}

impl DeckRecv {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        match self {
            DeckRecv::Quic(r) => r
                .read(buf)
                .await
                .map_err(|e| format!("QUIC read error: {e}")),
            DeckRecv::Tor(r) => {
                let n = r
                    .read(buf)
                    .await
                    .map_err(|e| format!("Tor stream read error: {e}"))?;
                Ok(if n == 0 { None } else { Some(n) })
            }
        }
    }

    async fn read_exact_bytes(&mut self, buf: &mut [u8]) -> Result<(), String> {
        match self {
            DeckRecv::Quic(r) => r
                .read_exact(buf)
                .await
                .map_err(|e| format!("QUIC read payload error: {e}")),
            DeckRecv::Tor(r) => r
                .read_exact(buf)
                .await
                .map(|_| ())
                .map_err(|e| format!("Tor stream read payload error: {e}")),
        }
    }
}

enum DeckSend {
    Quic(SendStream),
    Tor(WriteHalf<DataStream>),
}

impl DeckSend {
    async fn write_all_bytes(&mut self, buf: &[u8]) -> Result<(), String> {
        match self {
            DeckSend::Quic(w) => w
                .write_all(buf)
                .await
                .map_err(|e| format!("QUIC write error: {e}")),
            DeckSend::Tor(w) => w
                .write_all(buf)
                .await
                .map_err(|e| format!("Tor stream write error: {e}")),
        }
    }

    async fn flush_bytes(&mut self) -> Result<(), String> {
        match self {
            DeckSend::Quic(_) => Ok(()),
            DeckSend::Tor(w) => w
                .flush()
                .await
                .map_err(|e| format!("Tor stream flush error: {e}")),
        }
    }

    async fn finish_stream(&mut self) {
        match self {
            DeckSend::Quic(w) => {
                let _ = w.finish();
            }
            DeckSend::Tor(w) => {
                let _ = w.flush().await;
                let _ = w.shutdown().await;
            }
        }
    }
}

async fn write_frame(send: &mut DeckSend, msg: &DeckFrame) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("Frame serialize error: {e}"))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err("Frame exceeds maximum size".to_string());
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    send.write_all_bytes(&len_bytes).await?;
    send.write_all_bytes(&payload).await?;
    send.flush_bytes().await?;
    Ok(())
}

async fn read_frame(recv: &mut DeckRecv) -> Result<Option<DeckFrame>, String> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        let n = recv.read_chunk(&mut len_buf[read_so_far..]).await?;
        match n {
            None | Some(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err("Unexpected EOF while reading frame length".to_string());
            }
            Some(k) => read_so_far += k,
        }
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(format!("Invalid frame length: {len}"));
    }

    let mut payload = vec![0u8; len];
    recv.read_exact_bytes(&mut payload).await?;

    let msg = serde_json::from_slice::<DeckFrame>(&payload)
        .map_err(|e| format!("Frame deserialize error: {e}"))?;
    Ok(Some(msg))
}

async fn send_error_and_finish(send: &mut DeckSend, reason: impl Into<String>) {
    let _ = write_frame(
        send,
        &DeckFrame::Error {
            reason: reason.into(),
        },
    )
    .await;
    send.finish_stream().await;
}

#[derive(Debug, Clone, Serialize)]
pub struct DeckModerationEvent {
    pub deck_id: String,
    pub action: String,
    pub target_pubkey: String,
    pub actor_pubkey: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeckDeletedEvent {
    pub deck_id: String,
}

fn deck_action_sign_payload(kind: &str, fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"nullpoint-deck-v1\n");
    out.extend_from_slice(kind.as_bytes());
    out.push(b'\n');
    for f in fields {
        let len = f.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(f.as_bytes());
    }
    out
}

pub fn sign_deck_action(seed: &[u8; 32], kind: &str, fields: &[&str]) -> String {
    let signing_key = SigningKey::from_bytes(seed);
    let payload = deck_action_sign_payload(kind, fields);
    let sig: Signature = signing_key.sign(&payload);
    URL_SAFE_NO_PAD.encode(sig.to_bytes())
}

pub fn verify_deck_action(
    pubkey: &str,
    kind: &str,
    fields: &[&str],
    sig_b64: &str,
) -> Result<(), String> {
    if sig_b64.trim().is_empty() {
        return Err("DECK_UNAUTHORIZED: Missing Ed25519 signature".to_string());
    }
    let pk_bytes = decode_ed25519_pubkey_bytes(pubkey)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("DECK_UNAUTHORIZED: Invalid signer pubkey: {e}"))?;
    let sig_raw = URL_SAFE_NO_PAD
        .decode(sig_b64.trim())
        .map_err(|e| format!("DECK_UNAUTHORIZED: Invalid signature base64: {e}"))?;
    let sig = Signature::from_slice(&sig_raw)
        .map_err(|e| format!("DECK_UNAUTHORIZED: Invalid Ed25519 signature length: {e}"))?;
    let payload = deck_action_sign_payload(kind, fields);
    vk.verify(&payload, &sig)
        .map_err(|_| "DECK_UNAUTHORIZED: Invalid Ed25519 signature".to_string())
}

pub fn make_signed_moderation_event(
    vault: &VaultState,
    deck_id: &str,
    action: &str,
    target_pubkey: &str,
    actor_pubkey: &str,
    reason: &str,
) -> DeckBroadcastEvent {
    let (mut host_pubkey, _) = current_identity_pair(vault);
    if host_pubkey.is_empty() {
        host_pubkey = canonical_ed25519_pubkey(actor_pubkey);
    }
    let canon_target = canonical_ed25519_pubkey(target_pubkey);
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let canon_host = canonical_ed25519_pubkey(&host_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = vault
        .unlocked_seed_copy()
        .map(|mut seed| {
            let s = sign_deck_action(
                &seed,
                "moderation_event",
                &[
                    deck_id,
                    action,
                    &canon_target,
                    &canon_actor,
                    reason,
                    &canon_host,
                    &ts_str,
                ],
            );
            seed.zeroize();
            s
        })
        .unwrap_or_default();
    DeckBroadcastEvent::ModerationEvent {
        deck_id: deck_id.to_string(),
        action: action.to_string(),
        target_pubkey: canon_target,
        actor_pubkey: canon_actor,
        reason: reason.to_string(),
        host_pubkey: canon_host,
        auth_ts,
        sig,
    }
}

pub fn make_signed_metadata_update(vault: &VaultState, deck: &VaultDeck) -> DeckBroadcastEvent {
    let (host_pubkey, _) = current_identity_pair(vault);
    let canon_host = canonical_ed25519_pubkey(&host_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let channels_joined = deck.channels.join("\n");
    let sig = vault
        .unlocked_seed_copy()
        .map(|mut seed| {
            let s = sign_deck_action(
                &seed,
                "deck_metadata_update",
                &[
                    &deck.deck_id,
                    &deck.name,
                    &deck.description,
                    &channels_joined,
                    &canon_host,
                    &ts_str,
                ],
            );
            seed.zeroize();
            s
        })
        .unwrap_or_default();
    DeckBroadcastEvent::DeckMetadataUpdate {
        deck_id: deck.deck_id.clone(),
        name: deck.name.clone(),
        description: deck.description.clone(),
        channels: deck.channels.clone(),
        host_pubkey: canon_host,
        auth_ts,
        sig,
    }
}

pub fn make_signed_deck_deleted(vault: &VaultState, deck_id: &str) -> DeckBroadcastEvent {
    let (host_pubkey, _) = current_identity_pair(vault);
    let canon_host = canonical_ed25519_pubkey(&host_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = vault
        .unlocked_seed_copy()
        .map(|mut seed| {
            let s = sign_deck_action(&seed, "deck_deleted", &[deck_id, &canon_host, &ts_str]);
            seed.zeroize();
            s
        })
        .unwrap_or_default();
    DeckBroadcastEvent::DeckDeleted {
        deck_id: deck_id.to_string(),
        host_pubkey: canon_host,
        auth_ts,
        sig,
    }
}

pub fn emit_deck_moderation(
    app: &Option<AppHandle>,
    deck_id: &str,
    action: &str,
    target_pubkey: &str,
    actor_pubkey: &str,
    reason: &str,
) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "deck_moderation_event",
            DeckModerationEvent {
                deck_id: deck_id.to_string(),
                action: action.to_string(),
                target_pubkey: canonical_ed25519_pubkey(target_pubkey),
                actor_pubkey: canonical_ed25519_pubkey(actor_pubkey),
                reason: reason.to_string(),
            },
        );
    }
}

pub fn emit_deck_updated(app: &Option<AppHandle>, deck: &VaultDeck) {
    if let Some(handle) = app {
        let _ = handle.emit("deck_updated", deck);
    }
}

pub fn emit_deck_deleted(app: &Option<AppHandle>, deck_id: &str) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "deck_deleted",
            DeckDeletedEvent {
                deck_id: deck_id.to_string(),
            },
        );
    }
}

pub fn emit_deck_members(app: &Option<AppHandle>, deck_id: &str, members: &[VaultDeckMember]) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "deck_members_updated",
            DeckMembersEvent {
                deck_id: deck_id.to_string(),
                members: members.to_vec(),
            },
        );
    }
}

pub fn emit_deck_reaction(
    app: &Option<AppHandle>,
    deck_id: &str,
    channel: &str,
    message_id: &str,
    reactions: &[VaultDeckReaction],
) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "deck_reaction_updated",
            DeckReactionEvent {
                deck_id: deck_id.to_string(),
                channel: channel.to_string(),
                message_id: message_id.to_string(),
                reactions: reactions.to_vec(),
            },
        );
    }
}

pub fn emit_deck_message_deleted(
    app: &Option<AppHandle>,
    deck_id: &str,
    channel: &str,
    message_id: &str,
) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "deck_message_deleted",
            DeckMessageDeletedEvent {
                deck_id: deck_id.to_string(),
                channel: channel.to_string(),
                message_id: message_id.to_string(),
            },
        );
    }
}

pub type TorClientHolder = Arc<RwLock<Option<Arc<TorClient<PreferredRuntime>>>>>;

fn ghost_deck_nickname(deck_id: &str) -> HsNickname {
    let sanitized: String = deck_id
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    let suffix = if trimmed.is_empty() { "room" } else { trimmed };
    let mut combined = format!("nullpoint-deck-{suffix}");
    if combined.len() > 63 {
        combined.truncate(63);
    }
    let clean = combined.trim_end_matches('-');
    clean
        .parse::<HsNickname>()
        .unwrap_or_else(|_| "nullpoint-deck".parse::<HsNickname>().unwrap())
}

pub async fn start_ghost_deck_service(
    deck_id: &str,
    tor_client_holder: &TorClientHolder,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    app: Option<AppHandle>,
) -> Result<String, String> {
    {
        let guard = deck_state.ghost_services.lock().await;
        if let Some(existing_addr) = guard.get(deck_id) {
            return Ok(existing_addr.clone());
        }
    }

    let client = {
        let guard = tor_client_holder.read().await;
        guard.clone()
    }
    .ok_or_else(|| {
        "Tor circuit still bootstrapping; Ghost Deck onion service will start once Tor is ready."
            .to_string()
    })?;

    let nick = ghost_deck_nickname(deck_id);
    let cfg = OnionServiceConfigBuilder::default()
        .nickname(nick)
        .build()
        .map_err(|e| format!("Failed building Ghost Deck onion config: {e}"))?;

    let (service, mut rend_requests) = client
        .launch_onion_service(cfg)
        .map_err(|e| format!("Failed launching Ghost Deck onion service: {e}"))?
        .ok_or_else(|| "Ghost Deck onion service launched in dormant mode.".to_string())?;

    let onion_addr = service
        .onion_address()
        .map(|a| {
            let s = format!("{}", a.display_unredacted()).to_ascii_lowercase();
            if s.ends_with(".onion") {
                s
            } else {
                format!("{s}.onion")
            }
        })
        .ok_or_else(|| "Ghost Deck onion service has no onion address".to_string())?;

    {
        let mut guard = deck_state.ghost_services.lock().await;
        guard.insert(deck_id.to_string(), onion_addr.clone());
    }

    println!(
        "[GHOST DECK TOR V3] Deck '{}' listening at {}",
        deck_id, onion_addr
    );

    let mut status_events = service.status_events();
    let did_status = deck_id.to_string();
    let addr_status = onion_addr.clone();
    let app_status = app.clone();
    let status_handle = tokio::spawn(async move {
        let mut logged_running = false;
        while let Some(status) = status_events.next().await {
            let status_dbg = format!("{status:?}");
            println!(
                "[GHOST DECK TOR STATUS] Deck '{}' ({}) status: {}",
                did_status, addr_status, status_dbg
            );
            if !logged_running && crate::onion_status_is_published(&status_dbg) {
                logged_running = true;
                println!(
                    "[GHOST DECK TOR READY] Deck '{}' ipt_mgr and publisher reached Running at {}",
                    did_status, addr_status
                );
                if let Some(ref handle) = app_status {
                    let _ = handle.emit("ghost_deck_ready", &did_status);
                }
            }
        }
    });

    let accept_vault = vault.clone();
    let accept_state = deck_state.clone();
    let accept_app = app.clone();
    let owned_deck_id = deck_id.to_string();
    let accept_handle = tokio::spawn(async move {
        // Keep `Arc<RunningOnionService>` alive for the entire lifetime of this hosted Deck.
        let _service_guard: Arc<RunningOnionService> = service;
        while let Some(rend_req) = rend_requests.next().await {
            let v = accept_vault.clone();
            let ds = accept_state.clone();
            let a = accept_app.clone();
            let did = owned_deck_id.clone();
            tokio::spawn(async move {
                match rend_req.accept().await {
                    Ok(mut stream_requests) => {
                        while let Some(stream_req) = stream_requests.next().await {
                            let v_inner = v.clone();
                            let ds_inner = ds.clone();
                            let a_inner = a.clone();
                            let did_inner = did.clone();
                            tokio::spawn(async move {
                                match stream_req.accept(Connected::new_empty()).await {
                                    Ok(data_stream) => {
                                        let (recv_half, send_half) = tokio::io::split(data_stream);
                                        handle_deck_stream(
                                            DeckRecv::Tor(recv_half),
                                            DeckSend::Tor(send_half),
                                            "ghost",
                                            Some(&did_inner),
                                            None,
                                            v_inner,
                                            ds_inner,
                                            a_inner,
                                        )
                                        .await;
                                    }
                                    Err(e) => {
                                        eprintln!("[GHOST DECK STREAM ACCEPT ERROR] {}", e);
                                    }
                                }
                            });
                        }
                    }
                    Err(e) => {
                        eprintln!("[GHOST DECK REND ERROR] {}", e);
                    }
                }
            });
        }
    });

    {
        let mut tasks_guard = deck_state.ghost_tasks.lock().await;
        tasks_guard.insert(
            deck_id.to_string(),
            vec![accept_handle.abort_handle(), status_handle.abort_handle()],
        );
    }

    Ok(onion_addr)
}

pub async fn start_iroh_if_unlocked(
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    tor_client_holder: Option<TorClientHolder>,
    app: Option<AppHandle>,
) -> Result<String, String> {
    if let Some(ep_id) = deck_state.current_endpoint_id().await {
        return Ok(ep_id);
    }

    let mut started_guard = deck_state.started.lock().await;
    if *started_guard {
        if let Some(ep_id) = deck_state.current_endpoint_id().await {
            return Ok(ep_id);
        }
    }

    let mut seed = vault
        .unlocked_seed_copy()
        .ok_or_else(|| "Vault is locked; cannot initialize iroh identity.".to_string())?;
    let secret_key = SecretKey::from_bytes(&seed);
    seed.zeroize();

    let strict_no_dns = vault
        .get_privacy_settings()
        .map(|s| s.strict_no_dns_iroh)
        .unwrap_or(true);

    let builder = if strict_no_dns {
        println!("[IROH QUIC] Binding presets::Minimal + default relay (ZERO-DNS ticket mode)");
        Endpoint::builder(presets::Minimal).relay_mode(default_relay_mode())
    } else {
        println!("[IROH QUIC] Binding presets::N0 (DNS/Pkarr + Relay discovery enabled)");
        Endpoint::builder(presets::N0)
    };

    let endpoint = builder
        .secret_key(secret_key)
        .alpns(vec![DECK_ALPN.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("Failed to bind iroh QUIC endpoint: {e}"))?;

    // Wait briefly for the home relay URL and direct addresses to initialize
    let _ = tokio::time::timeout(Duration::from_secs(3), endpoint.online()).await;

    let ep_id = endpoint.id().to_string();
    {
        let mut ep_guard = deck_state.endpoint.write().await;
        *ep_guard = Some(endpoint.clone());
    }
    {
        let mut id_guard = deck_state.endpoint_id.write().await;
        *id_guard = Some(ep_id.clone());
    }
    *started_guard = true;
    drop(started_guard);

    println!("[IROH QUIC] Endpoint bound with ID: {}", ep_id);
    if let Some(ref handle) = app {
        let _ = handle.emit("iroh_ready", ep_id.clone());
    }

    let accept_ep = endpoint.clone();
    let accept_vault = vault.clone();
    let accept_state = deck_state.clone();
    let accept_app = app.clone();
    tokio::spawn(async move {
        println!("[IROH QUIC] Listening for Deck connections (ALPN nullpoint/deck/1)...");
        while let Some(incoming) = accept_ep.accept().await {
            let v = accept_vault.clone();
            let ds = accept_state.clone();
            let a = accept_app.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        handle_incoming_connection(conn, v, ds, a).await;
                    }
                    Err(e) => {
                        eprintln!("[IROH ACCEPT ERROR] {}", e);
                    }
                }
            });
        }
    });

    if let Ok(decks) = vault.load_decks() {
        for deck in decks
            .into_iter()
            .filter(|d| !d.is_host && d.transport_mode == "live")
        {
            ensure_deck_subscriber(
                deck,
                vault.clone(),
                deck_state.clone(),
                tor_client_holder.clone(),
                app.clone(),
            )
            .await;
        }
    }

    Ok(ep_id)
}

fn authorize_host_deck(
    vault: &VaultState,
    deck_id: &str,
    invite_secret: &str,
    transport_tag: &str,
    pinned_deck_id: Option<&str>,
) -> Result<VaultDeck, String> {
    if let Some(expected_id) = pinned_deck_id {
        if deck_id.trim() != expected_id {
            return Err("Cross-Deck access denied on dedicated Ghost onion service".to_string());
        }
    }
    match vault.get_deck(deck_id)? {
        Some(d) if d.is_host && d.invite_secret == invite_secret => {
            if d.transport_mode != transport_tag {
                return Err(format!(
                    "Cross-transport access rejected: Deck requires '{}' mode",
                    d.transport_mode
                ));
            }
            Ok(d)
        }
        Some(_) => Err("Invalid Deck invite secret or non-host node".to_string()),
        None => Err("Unknown Deck ID".to_string()),
    }
}

fn spawn_live_datagram_reader(
    conn: iroh::endpoint::Connection,
    is_host_conn: bool,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    app: Option<AppHandle>,
) {
    let stable_id = conn.stable_id();
    tokio::spawn(async move {
        while let Ok(data) = conn.read_datagram().await {
            let Some((deck_id, channel, nonce, ciphertext)) = unpack_voice_datagram_header(&data) else {
                continue;
            };
            let Ok(Some(deck)) = vault.get_deck(deck_id) else {
                continue;
            };
            if deck.transport_mode != "live" {
                continue;
            }
            if is_host_conn {
                // Relay opaque encrypted datagram to all other connected peers on this Live Deck.
                let targets: Vec<iroh::endpoint::Connection> = {
                    let guard = deck_state.live_host_conns.read().await;
                    guard
                        .get(deck_id)
                        .map(|list| {
                            list.iter()
                                .filter(|(_, c)| c.stable_id() != stable_id && c.close_reason().is_none())
                                .map(|(_, c)| c.clone())
                                .collect()
                        })
                        .unwrap_or_default()
                };
                for target in targets {
                    let _ = target.send_datagram(data.clone());
                }
            }
            // If local user is joined to this exact (deck_id, channel) and not deafened, decrypt & emit.
            let local_key_opt = {
                let guard = deck_state.voice_session.read().await;
                guard.as_ref().and_then(|s| {
                    if s.deck_id == deck_id && s.channel == channel && !s.deafened {
                        Some(s.key)
                    } else {
                        None
                    }
                })
            };
            if let Some(key) = local_key_opt {
                if let Ok((sender_pubkey, level, pcm)) = decrypt_voice_datagram(&key, nonce, ciphertext) {
                    if let Some(ref handle) = app {
                        let _ = handle.emit(
                            "voice_audio_frame",
                            VoiceAudioFrameEvent {
                                deck_id: deck_id.to_string(),
                                channel: channel.to_string(),
                                sender_pubkey,
                                pcm_b64: B64.encode(&pcm),
                                level,
                            },
                        );
                    }
                }
            }
        }
        if is_host_conn {
            deck_state.unregister_live_host_conn_id(stable_id).await;
        }
    });
}

async fn handle_incoming_connection(
    conn: iroh::endpoint::Connection,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    app: Option<AppHandle>,
) {
    spawn_live_datagram_reader(
        conn.clone(),
        true,
        vault.clone(),
        deck_state.clone(),
        app.clone(),
    );
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let v = vault.clone();
                let ds = deck_state.clone();
                let a = app.clone();
                let c = conn.clone();
                tokio::spawn(async move {
                    handle_deck_stream(
                        DeckRecv::Quic(recv),
                        DeckSend::Quic(send),
                        "live",
                        None,
                        Some(c),
                        v,
                        ds,
                        a,
                    )
                    .await;
                });
            }
            Err(_) => break,
        }
    }
    deck_state.unregister_live_host_conn_id(conn.stable_id()).await;
}

async fn handle_deck_stream(
    mut recv: DeckRecv,
    mut send: DeckSend,
    transport_tag: &str,
    pinned_deck_id: Option<&str>,
    live_conn: Option<iroh::endpoint::Connection>,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    app: Option<AppHandle>,
) {
    let first = match read_frame(&mut recv).await {
        Ok(Some(msg)) => msg,
        Ok(None) => return,
        Err(e) => {
            eprintln!("[DECK STREAM READ ERROR] {}", e);
            return;
        }
    };

    match first {
        DeckFrame::AuthSubscribe {
            deck_id,
            invite_secret,
            sender_pubkey,
            sender_alias,
            since_timestamp,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };

            let canon_sender = canonical_ed25519_pubkey(&sender_pubkey);
            let since_str = since_timestamp.to_string();
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_sender,
                "auth_subscribe",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &canon_sender,
                    &sender_alias,
                    &since_str,
                    &ts_str,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }

            if vault
                .is_pubkey_banned(&deck.deck_id, &canon_sender)
                .unwrap_or(false)
            {
                send_error_and_finish(
                    &mut send,
                    "DECK_BANNED: You are permanently banned from this Deck.".to_string(),
                )
                .await;
                return;
            }
            if let Ok(Some(existing)) = vault.get_deck_member(&deck.deck_id, &canon_sender) {
                if existing.banned {
                    send_error_and_finish(
                        &mut send,
                        "DECK_BANNED: You are permanently banned from this Deck.".to_string(),
                    )
                    .await;
                    return;
                }
            }

            deck_state.clear_kicked(&deck.deck_id, &canon_sender).await;
            let _ = vault.upsert_deck_member(
                &deck.deck_id,
                &canon_sender,
                &sender_alias,
                "member",
            );

            let sync_msgs = vault
                .load_deck_sync_messages(&deck.deck_id, since_timestamp, 500)
                .unwrap_or_default();
            let members = vault.load_deck_members(&deck.deck_id).unwrap_or_default();
            let reactions = vault
                .load_all_deck_reactions(&deck.deck_id)
                .unwrap_or_default();
            let mailbox_envelopes = vault
                .pickup_mailbox_envelopes(&deck.deck_id, &canon_sender)
                .unwrap_or_default();

            let snapshot = DeckFrame::SyncSnapshot {
                deck_id: deck.deck_id.clone(),
                name: deck.name.clone(),
                description: deck.description.clone(),
                host_endpoint_id: deck.host_endpoint_id.clone(),
                channels: deck.channels.clone(),
                messages: sync_msgs,
                members: members.clone(),
                reactions,
                transport_mode: Some(deck.transport_mode.clone()),
                mailbox_envelopes,
            };

            if write_frame(&mut send, &snapshot).await.is_err() {
                return;
            }

            if deck.transport_mode == "live" {
                if let Some(conn) = live_conn.clone() {
                    deck_state
                        .register_live_host_conn(&deck.deck_id, &canon_sender, conn)
                        .await;
                }
                let roster = deck_state.get_voice_roster(&deck.deck_id).await;
                if !roster.is_empty() {
                    let _ = write_frame(
                        &mut send,
                        &DeckFrame::VoiceRosterSync {
                            deck_id: deck.deck_id.clone(),
                            participants: roster,
                        },
                    )
                    .await;
                }
            }

            deck_state
                .broadcast_event(
                    &deck.deck_id,
                    DeckBroadcastEvent::MemberSync {
                        deck_id: deck.deck_id.clone(),
                        members: members.clone(),
                    },
                )
                .await;
            emit_deck_members(&app, &deck.deck_id, &members);

            let tx = deck_state.get_or_create_broadcast(&deck.deck_id).await;
            let mut rx = tx.subscribe();

            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let (frame, should_close_stream) = match ev {
                            DeckBroadcastEvent::Message(message) => {
                                (DeckFrame::BroadcastMessage { message }, false)
                            }
                            DeckBroadcastEvent::MemberSync { deck_id, members } => {
                                (DeckFrame::MemberSync { deck_id, members }, false)
                            }
                            DeckBroadcastEvent::ModerationEvent {
                                deck_id,
                                action,
                                target_pubkey,
                                actor_pubkey,
                                reason,
                                host_pubkey,
                                auth_ts,
                                sig,
                            } => {
                                let is_target = canonical_ed25519_pubkey(&target_pubkey)
                                    == canon_sender
                                    && (action == "kick" || action == "ban");
                                (
                                    DeckFrame::ModerationEvent {
                                        deck_id,
                                        action,
                                        target_pubkey,
                                        actor_pubkey,
                                        reason,
                                        host_pubkey,
                                        auth_ts,
                                        sig,
                                    },
                                    is_target,
                                )
                            }
                            DeckBroadcastEvent::DeckMetadataUpdate {
                                deck_id,
                                name,
                                description,
                                channels,
                                host_pubkey,
                                auth_ts,
                                sig,
                            } => (
                                DeckFrame::DeckMetadataUpdate {
                                    deck_id,
                                    name,
                                    description,
                                    channels,
                                    host_pubkey,
                                    auth_ts,
                                    sig,
                                },
                                false,
                            ),
                            DeckBroadcastEvent::DeckDeleted {
                                deck_id,
                                host_pubkey,
                                auth_ts,
                                sig,
                            } => (
                                DeckFrame::DeckDeleted {
                                    deck_id,
                                    host_pubkey,
                                    auth_ts,
                                    sig,
                                },
                                true,
                            ),
                            DeckBroadcastEvent::MessageDeleted {
                                deck_id,
                                channel,
                                message_id,
                            } => (
                                DeckFrame::MessageDeleted {
                                    deck_id,
                                    channel,
                                    message_id,
                                },
                                false,
                            ),
                            DeckBroadcastEvent::ReactionUpdated {
                                deck_id,
                                channel,
                                message_id,
                                reactions,
                            } => (
                                DeckFrame::ReactionUpdated {
                                    deck_id,
                                    channel,
                                    message_id,
                                    reactions,
                                },
                                false,
                            ),
                            DeckBroadcastEvent::MailboxReady {
                                deck_id,
                                recipient_pubkey,
                            } => {
                                if canonical_ed25519_pubkey(&recipient_pubkey) != canon_sender {
                                    continue;
                                }
                                (
                                    DeckFrame::MailboxReady {
                                        deck_id,
                                        recipient_pubkey,
                                    },
                                    false,
                                )
                            }
                            DeckBroadcastEvent::VoiceRosterSync {
                                deck_id,
                                participants,
                            } => (
                                DeckFrame::VoiceRosterSync {
                                    deck_id,
                                    participants,
                                },
                                false,
                            ),
                        };
                        if write_frame(&mut send, &frame).await.is_err() {
                            break;
                        }
                        if should_close_stream {
                            send.finish_stream().await;
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
        DeckFrame::PostMessage {
            deck_id,
            invite_secret,
            message,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };

            let canon_sender = canonical_ed25519_pubkey(&message.sender_pubkey);
            let ts_str = message.timestamp.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_sender,
                "post_message",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &message.id,
                    &message.channel,
                    &canon_sender,
                    &ts_str,
                    &message.content,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }

            if deck_state.is_kicked(&deck.deck_id, &canon_sender).await {
                send_error_and_finish(
                    &mut send,
                    "DECK_KICKED: You were kicked from this Deck.".to_string(),
                )
                .await;
                return;
            }

            if let Err(reason) =
                vault.ensure_member_can_post(&deck.deck_id, &canon_sender, now_unix_secs())
            {
                send_error_and_finish(&mut send, reason).await;
                return;
            }

            let mut sanitized = message;
            sanitized.deck_id = deck.deck_id.clone();
            sanitized.sender_pubkey = canon_sender;
            if sanitized.timestamp <= 0 {
                sanitized.timestamp = now_unix_ms();
            }

            match vault.save_deck_message(&sanitized) {
                Ok(saved) => {
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                    deck_state
                        .broadcast_message(&deck.deck_id, saved.clone())
                        .await;
                    if let Some(ref handle) = app {
                        let _ = handle.emit("deck_message", &saved);
                    }
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::AddChannel {
            deck_id,
            invite_secret,
            channel,
            actor_pubkey,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_actor,
                "add_channel",
                &[&deck.deck_id, &invite_secret, &canon_actor, &channel, &ts_str],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            if deck_state.is_kicked(&deck.deck_id, &canon_actor).await {
                send_error_and_finish(
                    &mut send,
                    "DECK_KICKED: You were kicked from this Deck.".to_string(),
                )
                .await;
                return;
            }
            if let Err(reason) =
                vault.ensure_member_can_post(&deck.deck_id, &canon_actor, now_unix_secs())
            {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            match vault.add_deck_channel(&deck.deck_id, &channel) {
                Ok(updated) => {
                    let _ = write_frame(
                        &mut send,
                        &DeckFrame::ChannelList {
                            deck_id: updated.deck_id.clone(),
                            channels: updated.channels.clone(),
                        },
                    )
                    .await;
                    send.finish_stream().await;
                    let ev = make_signed_metadata_update(&vault, &updated);
                    deck_state.broadcast_event(&deck.deck_id, ev).await;
                    emit_deck_updated(&app, &updated);
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::SetRole {
            deck_id,
            invite_secret,
            actor_pubkey,
            target_pubkey,
            role,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let canon_target = canonical_ed25519_pubkey(&target_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_actor,
                "set_role",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &canon_actor,
                    &canon_target,
                    &role,
                    &ts_str,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            match vault.set_member_role(&deck.deck_id, &canon_actor, &canon_target, &role) {
                Ok(members) => {
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                    deck_state
                        .broadcast_event(
                            &deck.deck_id,
                            DeckBroadcastEvent::MemberSync {
                                deck_id: deck.deck_id.clone(),
                                members: members.clone(),
                            },
                        )
                        .await;
                    emit_deck_members(&app, &deck.deck_id, &members);
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::ModAction {
            deck_id,
            invite_secret,
            actor_pubkey,
            target_pubkey,
            action,
            duration_secs,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let canon_target = canonical_ed25519_pubkey(&target_pubkey);
            let dur_str = duration_secs.unwrap_or(-1).to_string();
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_actor,
                "mod_action",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &canon_actor,
                    &canon_target,
                    &action,
                    &dur_str,
                    &ts_str,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            match vault.moderate_member(
                &deck.deck_id,
                &canon_actor,
                &canon_target,
                &action,
                duration_secs,
            ) {
                Ok(members) => {
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                    let norm_action = action.trim().to_ascii_lowercase();
                    if norm_action == "kick" {
                        deck_state.mark_kicked(&deck.deck_id, &canon_target).await;
                    } else if norm_action == "unban" {
                        deck_state.clear_kicked(&deck.deck_id, &canon_target).await;
                    }
                    deck_state
                        .broadcast_event(
                            &deck.deck_id,
                            DeckBroadcastEvent::MemberSync {
                                deck_id: deck.deck_id.clone(),
                                members: members.clone(),
                            },
                        )
                        .await;
                    emit_deck_members(&app, &deck.deck_id, &members);
                    if norm_action == "kick" || norm_action == "ban" {
                        let reason_msg = if norm_action == "ban" {
                            "DECK_BANNED: You were permanently banned from this Deck."
                        } else {
                            "DECK_KICKED: You were kicked from this Deck."
                        };
                        let ev = make_signed_moderation_event(
                            &vault,
                            &deck.deck_id,
                            &norm_action,
                            &canon_target,
                            &canon_actor,
                            reason_msg,
                        );
                        deck_state.broadcast_event(&deck.deck_id, ev).await;
                        emit_deck_moderation(
                            &app,
                            &deck.deck_id,
                            &norm_action,
                            &canon_target,
                            &canon_actor,
                            reason_msg,
                        );
                    }
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::DeleteMessage {
            deck_id,
            invite_secret,
            actor_pubkey,
            channel,
            message_id,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_actor,
                "delete_message",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &canon_actor,
                    &channel,
                    &message_id,
                    &ts_str,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            match vault.delete_deck_message(&deck.deck_id, &channel, &message_id, &canon_actor) {
                Ok(true) => {
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                    deck_state
                        .broadcast_event(
                            &deck.deck_id,
                            DeckBroadcastEvent::MessageDeleted {
                                deck_id: deck.deck_id.clone(),
                                channel: channel.clone(),
                                message_id: message_id.clone(),
                            },
                        )
                        .await;
                    emit_deck_message_deleted(&app, &deck.deck_id, &channel, &message_id);
                }
                Ok(false) => {
                    send_error_and_finish(&mut send, "Message not found").await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::ToggleReaction {
            deck_id,
            invite_secret,
            actor_pubkey,
            channel,
            message_id,
            emoji,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_actor,
                "toggle_reaction",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &canon_actor,
                    &channel,
                    &message_id,
                    &emoji,
                    &ts_str,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            if deck_state.is_kicked(&deck.deck_id, &canon_actor).await {
                send_error_and_finish(
                    &mut send,
                    "DECK_KICKED: You were kicked from this Deck.".to_string(),
                )
                .await;
                return;
            }
            if let Err(reason) =
                vault.ensure_member_can_post(&deck.deck_id, &canon_actor, now_unix_secs())
            {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            match vault.toggle_deck_reaction(
                &deck.deck_id,
                &channel,
                &message_id,
                &emoji,
                &canon_actor,
            ) {
                Ok(reactions) => {
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                    deck_state
                        .broadcast_event(
                            &deck.deck_id,
                            DeckBroadcastEvent::ReactionUpdated {
                                deck_id: deck.deck_id.clone(),
                                channel: channel.clone(),
                                message_id: message_id.clone(),
                                reactions: reactions.clone(),
                            },
                        )
                        .await;
                    emit_deck_reaction(&app, &deck.deck_id, &channel, &message_id, &reactions);
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::MailboxDrop {
            deck_id,
            invite_secret,
            mut envelope,
            actor_pubkey,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let canon_recipient = canonical_ed25519_pubkey(&envelope.recipient_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_actor,
                "mailbox_drop",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &canon_actor,
                    &envelope.id,
                    &canon_recipient,
                    &envelope.ephemeral_pubkey,
                    &envelope.nonce_b64,
                    &envelope.ciphertext_b64,
                    &ts_str,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            if deck_state.is_kicked(&deck.deck_id, &canon_actor).await {
                send_error_and_finish(
                    &mut send,
                    "DECK_KICKED: You were kicked from this Deck.".to_string(),
                )
                .await;
                return;
            }
            if let Err(reason) =
                vault.ensure_member_can_post(&deck.deck_id, &canon_actor, now_unix_secs())
            {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            envelope.deck_id = deck.deck_id.clone();
            match vault.save_mailbox_envelope(&envelope) {
                Ok(()) => {
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                    let (host_pubkey, _) = current_identity_pair(&vault);
                    if !host_pubkey.is_empty() && canon_recipient == host_pubkey {
                        if let Ok(picked) =
                            vault.pickup_mailbox_envelopes(&deck.deck_id, &host_pubkey)
                        {
                            deck_state.notify_mailbox(picked).await;
                        }
                    } else {
                        deck_state
                            .broadcast_event(
                                &deck.deck_id,
                                DeckBroadcastEvent::MailboxReady {
                                    deck_id: deck.deck_id.clone(),
                                    recipient_pubkey: canon_recipient,
                                },
                            )
                            .await;
                    }
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::VoiceStateUpdate {
            deck_id,
            invite_secret,
            channel,
            pubkey,
            alias,
            joined,
            muted,
            deafened,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            if deck.transport_mode != "live" {
                send_error_and_finish(
                    &mut send,
                    "Voice channels are disabled on Ghost Decks to preserve Tor IP anonymity.",
                )
                .await;
                return;
            }
            let canon_pk = canonical_ed25519_pubkey(&pubkey);
            let ts_str = auth_ts.to_string();
            let joined_str = if joined { "1" } else { "0" };
            let muted_str = if muted { "1" } else { "0" };
            let deaf_str = if deafened { "1" } else { "0" };
            if let Err(reason) = verify_deck_action(
                &canon_pk,
                "voice_state",
                &[
                    &deck.deck_id,
                    &invite_secret,
                    &channel,
                    &canon_pk,
                    joined_str,
                    muted_str,
                    deaf_str,
                    &ts_str,
                ],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            if vault
                .is_pubkey_banned(&deck.deck_id, &canon_pk)
                .unwrap_or(false)
            {
                send_error_and_finish(&mut send, "DECK_BANNED: Banned from this Deck.").await;
                return;
            }
            if let Some(conn) = live_conn.clone() {
                deck_state
                    .register_live_host_conn(&deck.deck_id, &canon_pk, conn)
                    .await;
            }
            let participants = deck_state
                .update_voice_participant(
                    &deck.deck_id,
                    VoiceParticipant {
                        pubkey: canon_pk,
                        alias,
                        channel,
                        muted,
                        deafened,
                    },
                    joined,
                )
                .await;
            emit_voice_roster(&app, &deck.deck_id, &participants);
            deck_state
                .broadcast_event(
                    &deck.deck_id,
                    DeckBroadcastEvent::VoiceRosterSync {
                        deck_id: deck.deck_id.clone(),
                        participants,
                    },
                )
                .await;
            let _ = write_frame(&mut send, &DeckFrame::Ack).await;
            send.finish_stream().await;
        }
        DeckFrame::MailboxFetch {
            deck_id,
            invite_secret,
            recipient_pubkey,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(
                &vault,
                &deck_id,
                &invite_secret,
                transport_tag,
                pinned_deck_id,
            ) {
                Ok(d) => d,
                Err(reason) => {
                    send_error_and_finish(&mut send, reason).await;
                    return;
                }
            };
            let canon_recipient = canonical_ed25519_pubkey(&recipient_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(
                &canon_recipient,
                "mailbox_fetch",
                &[&deck.deck_id, &invite_secret, &canon_recipient, &ts_str],
                &sig,
            ) {
                send_error_and_finish(&mut send, reason).await;
                return;
            }
            if vault
                .is_pubkey_banned(&deck.deck_id, &canon_recipient)
                .unwrap_or(false)
            {
                send_error_and_finish(
                    &mut send,
                    "DECK_BANNED: You are permanently banned from this Deck.".to_string(),
                )
                .await;
                return;
            }
            match vault.pickup_mailbox_envelopes(&deck.deck_id, &canon_recipient) {
                Ok(envelopes) => {
                    let _ = write_frame(&mut send, &DeckFrame::MailboxSync { envelopes }).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        _ => send_error_and_finish(&mut send, "Unexpected wire command").await,
    }
}

fn is_transient_tor_hs_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    [
        "obtainhscircuit",
        "descriptor",
        "hsdesc",
        "onionservice",
        "introduction",
        "rendezvous",
        "timed out",
        "timeout",
        "nocircuit",
        "circuit",
        "bootstrap",
        "dirnotavailable",
        "directory",
        "connection reset",
        "unexpected eof",
        "broken pipe",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn format_ghost_target_dest(host_endpoint_id: &str) -> String {
    let host_clean = host_endpoint_id.trim();
    if host_clean.contains(':') {
        host_clean.to_string()
    } else {
        format!("{host_clean}:{GHOST_DECK_PORT}")
    }
}

async fn connect_ghost_stream_once(
    tor_client: &TorClient<PreferredRuntime>,
    target_dest: &str,
    attempt_timeout: Duration,
) -> Result<(DeckSend, DeckRecv), (String, bool)> {
    let stream_res = tokio::time::timeout(attempt_timeout, tor_client.connect(target_dest)).await;
    match stream_res {
        Ok(Ok(stream)) => {
            let (recv_half, send_half) = tokio::io::split(stream);
            Ok((DeckSend::Tor(send_half), DeckRecv::Tor(recv_half)))
        }
        Ok(Err(e)) => {
            let detailed = format!("{e} ({e:?})");
            let transient = is_transient_tor_hs_error(&detailed);
            Err((
                format!("Failed connecting to Ghost Deck over Tor: {detailed}"),
                transient,
            ))
        }
        Err(_) => Err((
            format!(
                "Ghost Deck Tor circuit/descriptor lookup timed out after {}s",
                attempt_timeout.as_secs()
            ),
            true,
        )),
    }
}

fn emit_voice_roster(app: &Option<AppHandle>, deck_id: &str, participants: &[VoiceParticipant]) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "voice_roster_updated",
            VoiceRosterEvent {
                deck_id: deck_id.to_string(),
                participants: participants.to_vec(),
            },
        );
    }
}

async fn open_deck_bi_stream_with_opt_conn(
    transport_mode: &str,
    host_endpoint_id: &str,
    host_addr_ticket: Option<&str>,
    deck_id_for_live_cache: Option<&str>,
    vault: Option<&Arc<VaultState>>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
    app: Option<&AppHandle>,
) -> Result<(DeckSend, DeckRecv), String> {
    if transport_mode.eq_ignore_ascii_case("ghost") {
        let holder = tor_client_holder.ok_or_else(|| {
            "Tor circuit unavailable; Ghost Deck dial blocked to prevent DNS/IP leak.".to_string()
        })?;
        let tor_client = {
            let guard = holder.read().await;
            guard.clone()
        }
        .ok_or_else(|| {
            "Tor circuit still bootstrapping; Ghost Deck dial blocked to prevent DNS/IP leak."
                .to_string()
        })?;

        let target_dest = format_ghost_target_dest(host_endpoint_id);
        return connect_ghost_stream_once(&tor_client, &target_dest, GHOST_STREAM_DIAL_TIMEOUT)
            .await
            .map_err(|(msg, _)| msg);
    }

    let host_ep = EndpointId::from_str(host_endpoint_id.trim())
        .map_err(|e| format!("Invalid host EndpointId: {e}"))?;

    let target_addr: EndpointAddr = host_addr_ticket
        .and_then(|t| decode_endpoint_addr_ticket(t).ok())
        .filter(|a| a.id == host_ep)
        .unwrap_or_else(|| EndpointAddr::new(host_ep));

    let endpoint = deck_state
        .current_endpoint()
        .await
        .ok_or_else(|| "iroh endpoint is not running".to_string())?;

    let conn = endpoint
        .connect(target_addr, DECK_ALPN)
        .await
        .map_err(|e| format!("Failed connecting to Live Deck over iroh: {e}"))?;

    if let (Some(did), Some(v)) = (deck_id_for_live_cache, vault) {
        let prev_id = {
            let guard = deck_state.live_client_conns.read().await;
            guard.get(did).map(|c| c.stable_id())
        };
        if prev_id != Some(conn.stable_id()) {
            deck_state.set_live_client_conn(did, conn.clone()).await;
            spawn_live_datagram_reader(
                conn.clone(),
                false,
                v.clone(),
                deck_state.clone(),
                app.cloned(),
            );
        }
    }

    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("Failed opening iroh stream: {e}"))?;
    Ok((DeckSend::Quic(send), DeckRecv::Quic(recv)))
}

async fn open_deck_bi_stream(
    transport_mode: &str,
    host_endpoint_id: &str,
    host_addr_ticket: Option<&str>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(DeckSend, DeckRecv), String> {
    open_deck_bi_stream_with_opt_conn(
        transport_mode,
        host_endpoint_id,
        host_addr_ticket,
        None,
        None,
        deck_state,
        tor_client_holder,
        None,
    )
    .await
}

async fn ensure_live_endpoint_ready(
    transport_mode: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
    app: Option<AppHandle>,
) -> Result<(), String> {
    if !transport_mode.eq_ignore_ascii_case("ghost") && deck_state.current_endpoint().await.is_none()
    {
        start_iroh_if_unlocked(
            vault.clone(),
            deck_state.clone(),
            tor_client_holder.cloned(),
            app,
        )
        .await?;
    }
    Ok(())
}

pub async fn join_and_sync_deck(
    invite_uri: &str,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    tor_client_holder: Option<TorClientHolder>,
    app: Option<AppHandle>,
) -> Result<VaultDeck, String> {
    let parsed = parse_deck_invite_uri(invite_uri)?;
    ensure_live_endpoint_ready(
        &parsed.transport_mode,
        &vault,
        &deck_state,
        tor_client_holder.as_ref(),
        app.clone(),
    )
    .await?;

    let (mut my_pubkey, my_alias) = current_identity_pair(&vault);
    my_pubkey = canonical_ed25519_pubkey(&my_pubkey);

    let (send, recv, snapshot_frame) = if parsed.transport_mode.eq_ignore_ascii_case("ghost")
    {
        let holder = tor_client_holder.as_ref().ok_or_else(|| {
            "Tor circuit unavailable; Ghost Deck join blocked to prevent DNS/IP leak.".to_string()
        })?;
        let target_dest = format_ghost_target_dest(&parsed.host_endpoint_id);
        let deadline = tokio::time::Instant::now() + GHOST_JOIN_TIMEOUT;
        let mut attempt: u32 = 0;
        let mut last_err =
            "Tor circuit still bootstrapping; Ghost Deck join blocked to prevent DNS/IP leak."
                .to_string();

        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(format!(
                    "{last_err} (timed out after {}s waiting for Ghost Deck onion circuit/descriptor)",
                    GHOST_JOIN_TIMEOUT.as_secs()
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            attempt += 1;

            let tor_client_opt = {
                let guard = holder.read().await;
                guard.clone()
            };
            let Some(tor_client) = tor_client_opt else {
                last_err =
                    "Tor circuit still bootstrapping; Ghost Deck join blocked to prevent DNS/IP leak."
                        .to_string();
                let wait = remaining.min(Duration::from_secs(1));
                tokio::time::sleep(wait).await;
                continue;
            };

            let dial_budget = remaining.min(GHOST_DIAL_ATTEMPT_TIMEOUT);
            match connect_ghost_stream_once(&tor_client, &target_dest, dial_budget).await {
                Ok((mut send, mut recv)) => {
                    let auth_frame = build_signed_auth_subscribe(
                        &vault,
                        &parsed.deck_id,
                        &parsed.invite_secret,
                        &my_pubkey,
                        &my_alias,
                        0,
                    );
                    let io_budget = deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .min(GHOST_DIAL_ATTEMPT_TIMEOUT);
                    match tokio::time::timeout(io_budget, async {
                        write_frame(&mut send, &auth_frame).await?;
                        read_frame(&mut recv).await
                    })
                    .await
                    {
                        Ok(Ok(Some(DeckFrame::Error { reason }))) => {
                            return Err(format!("Deck host rejected invite: {reason}"));
                        }
                        Ok(Ok(Some(frame))) => break (send, recv, Some(frame)),
                        Ok(Ok(None)) => {
                            last_err = "Ghost Deck host closed stream before SyncSnapshot".to_string();
                        }
                        Ok(Err(e)) => {
                            if !is_transient_tor_hs_error(&e) {
                                return Err(e);
                            }
                            last_err = e;
                        }
                        Err(_) => {
                            last_err = format!(
                                "Ghost Deck handshake timed out after {}s",
                                io_budget.as_secs()
                            );
                        }
                    }
                }
                Err((msg, true)) => {
                    last_err = msg;
                }
                Err((msg, false)) => {
                    return Err(msg);
                }
            }

            let rem_after = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem_after.is_zero() {
                return Err(format!(
                    "{last_err} (timed out after {}s waiting for Ghost Deck onion circuit/descriptor)",
                    GHOST_JOIN_TIMEOUT.as_secs()
                ));
            }
            let backoff = Duration::from_secs((attempt.min(3) + 1) as u64).min(rem_after);
            eprintln!(
                "[GHOST DECK JOIN RETRY] Attempt #{attempt} for '{}' failed transiently ({last_err}); retrying in {}s...",
                target_dest,
                backoff.as_secs()
            );
            tokio::time::sleep(backoff).await;
        }
    } else {
        let (mut send, mut recv) = open_deck_bi_stream(
            &parsed.transport_mode,
            &parsed.host_endpoint_id,
            parsed.host_addr_ticket.as_deref(),
            &deck_state,
            tor_client_holder.as_ref(),
        )
        .await?;

        let auth_frame = build_signed_auth_subscribe(
            &vault,
            &parsed.deck_id,
            &parsed.invite_secret,
            &my_pubkey,
            &my_alias,
            0,
        );
        write_frame(&mut send, &auth_frame).await?;
        let frame = read_frame(&mut recv).await?;
        (send, recv, frame)
    };

    let _keep_send = send;
    let snapshot = match snapshot_frame {
        Some(DeckFrame::SyncSnapshot {
            deck_id,
            name,
            description,
            host_endpoint_id,
            channels,
            messages,
            members,
            reactions,
            transport_mode,
            mailbox_envelopes,
        }) => (
            deck_id,
            name,
            description,
            host_endpoint_id,
            channels,
            messages,
            members,
            reactions,
            transport_mode,
            mailbox_envelopes,
        ),
        Some(DeckFrame::Error { reason }) => {
            return Err(format!("Deck host rejected invite: {reason}"));
        }
        other => {
            return Err(format!("Unexpected response from Deck host: {other:?}"));
        }
    };

    let mode = snapshot
        .8
        .as_deref()
        .filter(|m| *m == "ghost" || *m == "live")
        .unwrap_or(&parsed.transport_mode);

    let saved_deck = vault.save_deck(
        &snapshot.0,
        &snapshot.1,
        &snapshot.3,
        &parsed.invite_secret,
        false,
        &snapshot.4,
        mode,
    )?;
    let saved_deck = if !snapshot.2.trim().is_empty() {
        vault
            .update_deck_metadata(&saved_deck.deck_id, &snapshot.1, &snapshot.2, &snapshot.4)
            .unwrap_or(saved_deck)
    } else {
        saved_deck
    };
    let saved_deck = if let Some(ref ticket) = parsed.host_addr_ticket {
        vault
            .update_deck_addr_ticket(&saved_deck.deck_id, Some(ticket))
            .unwrap_or(saved_deck)
    } else {
        saved_deck
    };

    for msg in snapshot.5 {
        let _ = vault.save_deck_message(&msg);
    }
    let _ = vault.replace_deck_members(&saved_deck.deck_id, &snapshot.6);
    let _ = vault.replace_all_deck_reactions(&saved_deck.deck_id, &snapshot.7);
    emit_deck_members(&app, &saved_deck.deck_id, &snapshot.6);
    deck_state.notify_mailbox(snapshot.9).await;

    spawn_deck_subscriber(
        saved_deck.clone(),
        Some(recv),
        vault.clone(),
        deck_state.clone(),
        tor_client_holder,
        app,
    )
    .await;

    Ok(saved_deck)
}

fn current_identity_pair(vault: &VaultState) -> (String, String) {
    let profile = vault.active_profile_snapshot();
    let my_pubkey = profile
        .as_ref()
        .map(|p| format!("ed25519_{}", p.public_key.trim_start_matches("ed25519_")))
        .unwrap_or_default();
    let my_alias = profile
        .as_ref()
        .map(|p| p.username.clone())
        .unwrap_or_else(|| "operator".to_string());
    (my_pubkey, my_alias)
}

fn sign_with_vault(vault: &VaultState, kind: &str, fields: &[&str]) -> Result<String, String> {
    let mut seed = vault
        .unlocked_seed_copy()
        .ok_or_else(|| "Vault must be unlocked to sign Deck actions.".to_string())?;
    let sig = sign_deck_action(&seed, kind, fields);
    seed.zeroize();
    Ok(sig)
}

fn build_signed_auth_subscribe(
    vault: &VaultState,
    deck_id: &str,
    invite_secret: &str,
    sender_pubkey: &str,
    sender_alias: &str,
    since_timestamp: i64,
) -> DeckFrame {
    let canon_sender = canonical_ed25519_pubkey(sender_pubkey);
    let auth_ts = now_unix_secs();
    let since_str = since_timestamp.to_string();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "auth_subscribe",
        &[
            deck_id,
            invite_secret,
            &canon_sender,
            sender_alias,
            &since_str,
            &ts_str,
        ],
    )
    .unwrap_or_default();
    DeckFrame::AuthSubscribe {
        deck_id: deck_id.to_string(),
        invite_secret: invite_secret.to_string(),
        sender_pubkey: canon_sender,
        sender_alias: sender_alias.to_string(),
        since_timestamp,
        auth_ts,
        sig,
    }
}

fn build_auth_subscribe(vault: &VaultState, deck: &VaultDeck) -> DeckFrame {
    let (my_pubkey, my_alias) = current_identity_pair(vault);
    build_signed_auth_subscribe(
        vault,
        &deck.deck_id,
        &deck.invite_secret,
        &my_pubkey,
        &my_alias,
        0,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamExit {
    Reconnect,
    RevokedOrDeleted,
}

fn verify_host_signed_frame(
    vault: &VaultState,
    deck_id: &str,
    host_pubkey: &str,
    kind: &str,
    fields: &[&str],
    sig: &str,
) -> Result<(), String> {
    let canon_host = canonical_ed25519_pubkey(host_pubkey);
    verify_deck_action(&canon_host, kind, fields, sig)?;
    if let Ok(members) = vault.load_deck_members(deck_id) {
        if let Some(owner) = members.into_iter().find(|m| m.role == "owner") {
            if canonical_ed25519_pubkey(&owner.pubkey) != canon_host {
                return Err("DECK_UNAUTHORIZED: Frame signer is not the Deck owner".to_string());
            }
        }
    }
    Ok(())
}

async fn apply_sync_and_stream(
    deck_id: &str,
    mut recv: DeckRecv,
    expect_snapshot: bool,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
    app: &Option<AppHandle>,
) -> StreamExit {
    let (my_pubkey, _) = current_identity_pair(vault);
    let canon_my = canonical_ed25519_pubkey(&my_pubkey);

    if expect_snapshot {
        match read_frame(&mut recv).await {
            Ok(Some(DeckFrame::SyncSnapshot {
                name,
                description,
                channels,
                messages,
                members,
                reactions,
                mailbox_envelopes,
                ..
            })) => {
                if let Ok(updated) =
                    vault.update_deck_metadata(deck_id, &name, &description, &channels)
                {
                    emit_deck_updated(app, &updated);
                } else {
                    for ch in &channels {
                        let _ = vault.add_deck_channel(deck_id, ch);
                    }
                }
                for msg in messages {
                    if let Ok(saved) = vault.save_deck_message(&msg) {
                        if let Some(handle) = app {
                            let _ = handle.emit("deck_message", &saved);
                        }
                    }
                }
                if !members.is_empty() {
                    let _ = vault.replace_deck_members(deck_id, &members);
                    emit_deck_members(app, deck_id, &members);
                }
                let _ = vault.replace_all_deck_reactions(deck_id, &reactions);
                deck_state.notify_mailbox(mailbox_envelopes).await;
            }
            Ok(Some(DeckFrame::Error { reason })) => {
                let upper = reason.to_ascii_uppercase();
                if upper.contains("DECK_BANNED") || upper.contains("BANNED") {
                    emit_deck_moderation(app, deck_id, "ban", &canon_my, "", &reason);
                    return StreamExit::RevokedOrDeleted;
                }
                if upper.contains("DECK_KICKED") || upper.contains("KICKED") {
                    emit_deck_moderation(app, deck_id, "kick", &canon_my, "", &reason);
                    return StreamExit::RevokedOrDeleted;
                }
                return StreamExit::Reconnect;
            }
            _ => return StreamExit::Reconnect,
        }
    }

    while let Ok(Some(frame)) = read_frame(&mut recv).await {
        match frame {
            DeckFrame::BroadcastMessage { message } => {
                if let Ok(saved) = vault.save_deck_message(&message) {
                    if let Some(handle) = app {
                        let _ = handle.emit("deck_message", &saved);
                    }
                }
            }
            DeckFrame::MemberSync { deck_id: did, members } => {
                let _ = vault.replace_deck_members(&did, &members);
                emit_deck_members(app, &did, &members);
            }
            DeckFrame::ModerationEvent {
                deck_id: did,
                action,
                target_pubkey,
                actor_pubkey,
                reason,
                host_pubkey,
                auth_ts,
                sig,
            } => {
                let canon_target = canonical_ed25519_pubkey(&target_pubkey);
                let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
                let canon_host = canonical_ed25519_pubkey(&host_pubkey);
                let ts_str = auth_ts.to_string();
                if verify_host_signed_frame(
                    vault,
                    &did,
                    &canon_host,
                    "moderation_event",
                    &[
                        &did,
                        &action,
                        &canon_target,
                        &canon_actor,
                        &reason,
                        &canon_host,
                        &ts_str,
                    ],
                    &sig,
                )
                .is_ok()
                {
                    emit_deck_moderation(
                        app,
                        &did,
                        &action,
                        &canon_target,
                        &canon_actor,
                        &reason,
                    );
                    if !canon_my.is_empty()
                        && canon_target == canon_my
                        && (action == "kick" || action == "ban")
                    {
                        return StreamExit::RevokedOrDeleted;
                    }
                }
            }
            DeckFrame::DeckMetadataUpdate {
                deck_id: did,
                name,
                description,
                channels,
                host_pubkey,
                auth_ts,
                sig,
            } => {
                let canon_host = canonical_ed25519_pubkey(&host_pubkey);
                let channels_joined = channels.join("\n");
                let ts_str = auth_ts.to_string();
                if verify_host_signed_frame(
                    vault,
                    &did,
                    &canon_host,
                    "deck_metadata_update",
                    &[
                        &did,
                        &name,
                        &description,
                        &channels_joined,
                        &canon_host,
                        &ts_str,
                    ],
                    &sig,
                )
                .is_ok()
                {
                    if let Ok(updated) =
                        vault.update_deck_metadata(&did, &name, &description, &channels)
                    {
                        emit_deck_updated(app, &updated);
                    }
                }
            }
            DeckFrame::DeckDeleted {
                deck_id: did,
                host_pubkey,
                auth_ts,
                sig,
            } => {
                let canon_host = canonical_ed25519_pubkey(&host_pubkey);
                let ts_str = auth_ts.to_string();
                if verify_host_signed_frame(
                    vault,
                    &did,
                    &canon_host,
                    "deck_deleted",
                    &[&did, &canon_host, &ts_str],
                    &sig,
                )
                .is_ok()
                {
                    let _ = vault.delete_deck_completely(&did);
                    deck_state.stop_deck_services(&did).await;
                    emit_deck_deleted(app, &did);
                    return StreamExit::RevokedOrDeleted;
                }
            }
            DeckFrame::MessageDeleted {
                deck_id: did,
                channel,
                message_id,
            } => {
                let _ = vault.force_delete_deck_message(&did, &message_id);
                emit_deck_message_deleted(app, &did, &channel, &message_id);
            }
            DeckFrame::ReactionUpdated {
                deck_id: did,
                channel,
                message_id,
                reactions,
            } => {
                let _ = vault.replace_message_reactions(&did, &message_id, &reactions);
                emit_deck_reaction(app, &did, &channel, &message_id, &reactions);
            }
            DeckFrame::MailboxSync { envelopes } => {
                deck_state.notify_mailbox(envelopes).await;
            }
            DeckFrame::MailboxReady {
                deck_id: did,
                recipient_pubkey,
            } => {
                if canonical_ed25519_pubkey(&recipient_pubkey) == canon_my {
                    if let Ok(Some(d)) = vault.get_deck(&did) {
                        let v_mb = vault.clone();
                        let ds_mb = deck_state.clone();
                        let tor_mb = tor_client_holder.cloned();
                        let my_pk_mb = canon_my.clone();
                        tokio::spawn(async move {
                            let auth_ts = now_unix_secs();
                            let ts_str = auth_ts.to_string();
                            let Ok(sig) = sign_with_vault(
                                &v_mb,
                                "mailbox_fetch",
                                &[&d.deck_id, &d.invite_secret, &my_pk_mb, &ts_str],
                            ) else {
                                return;
                            };
                            if let Ok((mut send, mut recv)) = open_deck_bi_stream(
                                &d.transport_mode,
                                &d.host_endpoint_id,
                                d.host_addr_ticket.as_deref(),
                                &ds_mb,
                                tor_mb.as_ref(),
                            )
                            .await
                            {
                                let req = DeckFrame::MailboxFetch {
                                    deck_id: d.deck_id.clone(),
                                    invite_secret: d.invite_secret.clone(),
                                    recipient_pubkey: my_pk_mb,
                                    auth_ts,
                                    sig,
                                };
                                if write_frame(&mut send, &req).await.is_ok() {
                                    send.finish_stream().await;
                                    if let Ok(Some(DeckFrame::MailboxSync { envelopes })) =
                                        read_frame(&mut recv).await
                                    {
                                        ds_mb.notify_mailbox(envelopes).await;
                                    }
                                }
                            }
                        });
                    }
                }
            }
            DeckFrame::VoiceRosterSync {
                deck_id: did,
                participants,
            } => {
                deck_state.replace_voice_roster(&did, &participants).await;
                emit_voice_roster(app, &did, &participants);
            }
            _ => {}
        }
    }
    StreamExit::Reconnect
}

pub async fn ensure_deck_subscriber(
    deck: VaultDeck,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    tor_client_holder: Option<TorClientHolder>,
    app: Option<AppHandle>,
) {
    spawn_deck_subscriber(deck, None, vault, deck_state, tor_client_holder, app).await;
}

async fn spawn_deck_subscriber(
    deck: VaultDeck,
    initial_recv: Option<DeckRecv>,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    tor_client_holder: Option<TorClientHolder>,
    app: Option<AppHandle>,
) {
    {
        let mut guard = deck_state.active_subscribers.lock().await;
        if !guard.insert(deck.deck_id.clone()) {
            return;
        }
    }

    tokio::spawn(async move {
        let mut pending_recv = initial_recv;

        loop {
            if let Some(recv) = pending_recv.take() {
                if apply_sync_and_stream(
                    &deck.deck_id,
                    recv,
                    false,
                    &vault,
                    &deck_state,
                    tor_client_holder.as_ref(),
                    &app,
                )
                    .await
                    == StreamExit::RevokedOrDeleted
                {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }

            let Ok(Some(latest_deck)) = vault.get_deck(&deck.deck_id) else {
                break;
            };

            if latest_deck.transport_mode == "ghost" {
                let Some(ref holder) = tor_client_holder else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                };
                if holder.read().await.is_none() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            } else if deck_state.current_endpoint().await.is_none() {
                break;
            }

            if let Ok((mut send, recv)) = open_deck_bi_stream_with_opt_conn(
                &latest_deck.transport_mode,
                &latest_deck.host_endpoint_id,
                latest_deck.host_addr_ticket.as_deref(),
                if latest_deck.transport_mode == "live" {
                    Some(&latest_deck.deck_id)
                } else {
                    None
                },
                Some(&vault),
                &deck_state,
                tor_client_holder.as_ref(),
                app.as_ref(),
            )
            .await
            {
                let auth = build_auth_subscribe(&vault, &latest_deck);
                if write_frame(&mut send, &auth).await.is_ok()
                    && apply_sync_and_stream(
                        &latest_deck.deck_id,
                        recv,
                        true,
                        &vault,
                        &deck_state,
                        tor_client_holder.as_ref(),
                        &app,
                    )
                    .await
                        == StreamExit::RevokedOrDeleted
                {
                    break;
                }
            }

            tokio::time::sleep(Duration::from_secs(5)).await;
        }

        let mut guard = deck_state.active_subscribers.lock().await;
        guard.remove(&deck.deck_id);
    });
}

async fn send_frame_to_host(
    deck: &VaultDeck,
    frame: DeckFrame,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<DeckFrame, String> {
    ensure_live_endpoint_ready(
        &deck.transport_mode,
        vault,
        deck_state,
        tor_client_holder,
        None,
    )
    .await?;
    let (mut send, mut recv) = open_deck_bi_stream(
        &deck.transport_mode,
        &deck.host_endpoint_id,
        deck.host_addr_ticket.as_deref(),
        deck_state,
        tor_client_holder,
    )
    .await?;

    write_frame(&mut send, &frame).await?;
    send.finish_stream().await;

    match read_frame(&mut recv).await? {
        Some(DeckFrame::Error { reason }) => Err(reason),
        Some(resp) => Ok(resp),
        None => Err("Deck host closed stream without response".to_string()),
    }
}

pub async fn post_message_to_remote_host(
    deck: &VaultDeck,
    message: &VaultDeckMessage,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_sender = canonical_ed25519_pubkey(&message.sender_pubkey);
    let ts_str = message.timestamp.to_string();
    let sig = sign_with_vault(
        vault,
        "post_message",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            &message.id,
            &message.channel,
            &canon_sender,
            &ts_str,
            &message.content,
        ],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::PostMessage {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            message: message.clone(),
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}
pub async fn add_channel_to_remote_host(
    deck: &VaultDeck,
    channel: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<Vec<String>, String> {
    let (my_pubkey, _) = current_identity_pair(vault);
    let canon_actor = canonical_ed25519_pubkey(&my_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "add_channel",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            &canon_actor,
            channel,
            &ts_str,
        ],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::AddChannel {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            channel: channel.to_string(),
            actor_pubkey: canon_actor,
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::ChannelList { channels, .. } => Ok(channels),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_set_role_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    target_pubkey: &str,
    role: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let canon_target = canonical_ed25519_pubkey(target_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "set_role",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            &canon_actor,
            &canon_target,
            role,
            &ts_str,
        ],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::SetRole {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            target_pubkey: canon_target,
            role: role.to_string(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}
pub async fn send_mod_action_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    target_pubkey: &str,
    action: &str,
    duration_secs: Option<i64>,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let canon_target = canonical_ed25519_pubkey(target_pubkey);
    let auth_ts = now_unix_secs();
    let dur_str = duration_secs.unwrap_or(-1).to_string();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "mod_action",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            &canon_actor,
            &canon_target,
            action,
            &dur_str,
            &ts_str,
        ],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::ModAction {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            target_pubkey: canon_target,
            action: action.to_string(),
            duration_secs,
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}
pub async fn send_delete_message_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    channel: &str,
    message_id: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "delete_message",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            &canon_actor,
            channel,
            message_id,
            &ts_str,
        ],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::DeleteMessage {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            channel: channel.to_string(),
            message_id: message_id.to_string(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}
pub async fn send_toggle_reaction_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    channel: &str,
    message_id: &str,
    emoji: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "toggle_reaction",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            &canon_actor,
            channel,
            message_id,
            emoji,
            &ts_str,
        ],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::ToggleReaction {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            channel: channel.to_string(),
            message_id: message_id.to_string(),
            emoji: emoji.to_string(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_mailbox_drop_to_host(
    deck: &VaultDeck,
    envelope: VaultMailboxEnvelope,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let (my_pubkey, _) = current_identity_pair(vault);
    let canon_actor = canonical_ed25519_pubkey(&my_pubkey);
    let canon_recipient = canonical_ed25519_pubkey(&envelope.recipient_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "mailbox_drop",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            &canon_actor,
            &envelope.id,
            &canon_recipient,
            &envelope.ephemeral_pubkey,
            &envelope.nonce_b64,
            &envelope.ciphertext_b64,
            &ts_str,
        ],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::MailboxDrop {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            envelope,
            actor_pubkey: canon_actor,
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn sync_mailbox_from_remote_host(
    deck: &VaultDeck,
    recipient_pubkey: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<Vec<VaultMailboxEnvelope>, String> {
    let canon_recipient = canonical_ed25519_pubkey(recipient_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(
        vault,
        "mailbox_fetch",
        &[&deck.deck_id, &deck.invite_secret, &canon_recipient, &ts_str],
    )?;
    match send_frame_to_host(
        deck,
        DeckFrame::MailboxFetch {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            recipient_pubkey: canon_recipient,
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    )
    .await?
    {
        DeckFrame::MailboxSync { envelopes } => Ok(envelopes),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

async fn send_voice_state_to_host(
    deck: &VaultDeck,
    channel: &str,
    joined: bool,
    muted: bool,
    deafened: bool,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
) -> Result<(), String> {
    let (raw_pk, alias) = current_identity_pair(vault);
    let canon_pk = canonical_ed25519_pubkey(&raw_pk);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let joined_str = if joined { "1" } else { "0" };
    let muted_str = if muted { "1" } else { "0" };
    let deaf_str = if deafened { "1" } else { "0" };
    let sig = sign_with_vault(
        vault,
        "voice_state",
        &[
            &deck.deck_id,
            &deck.invite_secret,
            channel,
            &canon_pk,
            joined_str,
            muted_str,
            deaf_str,
            &ts_str,
        ],
    )?;
    let _ = send_frame_to_host(
        deck,
        DeckFrame::VoiceStateUpdate {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            channel: channel.to_string(),
            pubkey: canon_pk,
            alias,
            joined,
            muted,
            deafened,
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        None,
    )
    .await?;
    Ok(())
}

pub async fn join_voice_channel_inner(
    deck_id: &str,
    channel: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
    app: Option<AppHandle>,
) -> Result<VoiceSessionInfo, String> {
    vault.require_unlocked()?;
    let clean_channel = channel.trim().to_ascii_lowercase();
    if clean_channel.is_empty() {
        return Err("Voice channel name cannot be empty.".to_string());
    }
    let deck = vault
        .get_deck(deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    if deck.transport_mode != "live" {
        return Err(
            "Voice channels are strictly disabled on Ghost Decks to preserve Tor IP anonymity."
                .to_string(),
        );
    }

    ensure_live_endpoint_ready(
        &deck.transport_mode,
        vault,
        deck_state,
        tor_client_holder,
        app.clone(),
    )
    .await?;

    // Leave any previous voice session cleanly
    let prev = {
        let mut guard = deck_state.voice_session.write().await;
        guard.take()
    };
    if let Some(old) = prev {
        if let Ok(Some(old_deck)) = vault.get_deck(&old.deck_id) {
            let (raw_pk, alias) = current_identity_pair(vault);
            let participants = deck_state
                .update_voice_participant(
                    &old_deck.deck_id,
                    VoiceParticipant {
                        pubkey: raw_pk,
                        alias,
                        channel: old.channel.clone(),
                        muted: true,
                        deafened: true,
                    },
                    false,
                )
                .await;
            emit_voice_roster(&app, &old_deck.deck_id, &participants);
            if old_deck.is_host {
                deck_state
                    .broadcast_event(
                        &old_deck.deck_id,
                        DeckBroadcastEvent::VoiceRosterSync {
                            deck_id: old_deck.deck_id.clone(),
                            participants,
                        },
                    )
                    .await;
            } else {
                let _ = send_voice_state_to_host(
                    &old_deck,
                    &old.channel,
                    false,
                    true,
                    true,
                    vault,
                    deck_state,
                )
                .await;
            }
        }
    }

    let key = derive_voice_key(&deck.invite_secret, &deck.deck_id, &clean_channel);
    {
        let mut guard = deck_state.voice_session.write().await;
        *guard = Some(ActiveVoiceSession {
            deck_id: deck.deck_id.clone(),
            channel: clean_channel.clone(),
            muted: false,
            deafened: false,
            is_host: deck.is_host,
            key,
        });
    }

    let (raw_pk, alias) = current_identity_pair(vault);
    let participants = deck_state
        .update_voice_participant(
            &deck.deck_id,
            VoiceParticipant {
                pubkey: raw_pk,
                alias,
                channel: clean_channel.clone(),
                muted: false,
                deafened: false,
            },
            true,
        )
        .await;
    emit_voice_roster(&app, &deck.deck_id, &participants);

    if deck.is_host {
        deck_state
            .broadcast_event(
                &deck.deck_id,
                DeckBroadcastEvent::VoiceRosterSync {
                    deck_id: deck.deck_id.clone(),
                    participants: participants.clone(),
                },
            )
            .await;
    } else {
        // Ensure client has an active Live QUIC connection cached for datagrams
        if let Ok((mut send, recv)) = open_deck_bi_stream_with_opt_conn(
            &deck.transport_mode,
            &deck.host_endpoint_id,
            deck.host_addr_ticket.as_deref(),
            Some(&deck.deck_id),
            Some(vault),
            deck_state,
            tor_client_holder,
            app.as_ref(),
        )
        .await
        {
            let auth = build_auth_subscribe(vault, &deck);
            let _ = write_frame(&mut send, &auth).await;
            drop(recv);
        }
        send_voice_state_to_host(&deck, &clean_channel, true, false, false, vault, deck_state)
            .await?;
    }

    Ok(VoiceSessionInfo {
        deck_id: deck.deck_id,
        channel: clean_channel,
        muted: false,
        deafened: false,
        participants,
    })
}

pub async fn leave_voice_channel_inner(
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    app: Option<AppHandle>,
) -> Result<(), String> {
    let Some(session) = ({
        let mut guard = deck_state.voice_session.write().await;
        guard.take()
    }) else {
        return Ok(());
    };
    let (raw_pk, alias) = current_identity_pair(vault);
    let participants = deck_state
        .update_voice_participant(
            &session.deck_id,
            VoiceParticipant {
                pubkey: raw_pk,
                alias,
                channel: session.channel.clone(),
                muted: session.muted,
                deafened: session.deafened,
            },
            false,
        )
        .await;
    emit_voice_roster(&app, &session.deck_id, &participants);

    if let Ok(Some(deck)) = vault.get_deck(&session.deck_id) {
        if deck.is_host {
            deck_state
                .broadcast_event(
                    &deck.deck_id,
                    DeckBroadcastEvent::VoiceRosterSync {
                        deck_id: deck.deck_id.clone(),
                        participants,
                    },
                )
                .await;
        } else {
            let _ = send_voice_state_to_host(
                &deck,
                &session.channel,
                false,
                session.muted,
                session.deafened,
                vault,
                deck_state,
            )
            .await;
        }
    }
    Ok(())
}

async fn update_voice_flags_inner(
    new_muted: Option<bool>,
    new_deafened: Option<bool>,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    app: Option<AppHandle>,
) -> Result<VoiceSessionInfo, String> {
    let (deck_id, channel, muted, deafened, is_host) = {
        let mut guard = deck_state.voice_session.write().await;
        let session = guard
            .as_mut()
            .ok_or_else(|| "Not currently connected to a voice channel.".to_string())?;
        if let Some(m) = new_muted {
            session.muted = m;
        }
        if let Some(d) = new_deafened {
            session.deafened = d;
            if d {
                session.muted = true;
            }
        }
        (
            session.deck_id.clone(),
            session.channel.clone(),
            session.muted,
            session.deafened,
            session.is_host,
        )
    };

    let (raw_pk, alias) = current_identity_pair(vault);
    let participants = deck_state
        .update_voice_participant(
            &deck_id,
            VoiceParticipant {
                pubkey: raw_pk,
                alias,
                channel: channel.clone(),
                muted,
                deafened,
            },
            true,
        )
        .await;
    emit_voice_roster(&app, &deck_id, &participants);

    if let Ok(Some(deck)) = vault.get_deck(&deck_id) {
        if is_host {
            deck_state
                .broadcast_event(
                    &deck.deck_id,
                    DeckBroadcastEvent::VoiceRosterSync {
                        deck_id: deck.deck_id.clone(),
                        participants: participants.clone(),
                    },
                )
                .await;
        } else {
            let _ =
                send_voice_state_to_host(&deck, &channel, true, muted, deafened, vault, deck_state)
                    .await;
        }
    }

    Ok(VoiceSessionInfo {
        deck_id,
        channel,
        muted,
        deafened,
        participants,
    })
}

pub async fn set_voice_mute_inner(
    muted: bool,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    app: Option<AppHandle>,
) -> Result<VoiceSessionInfo, String> {
    update_voice_flags_inner(Some(muted), None, vault, deck_state, app).await
}

pub async fn set_voice_deafen_inner(
    deafened: bool,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    app: Option<AppHandle>,
) -> Result<VoiceSessionInfo, String> {
    update_voice_flags_inner(None, Some(deafened), vault, deck_state, app).await
}

pub async fn send_voice_audio_frame_inner(
    pcm_b64: &str,
    level: u8,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
) -> Result<(), String> {
    let (deck_id, channel, key, is_host, muted, deafened) = {
        let guard = deck_state.voice_session.read().await;
        let Some(session) = guard.as_ref() else {
            return Ok(());
        };
        (
            session.deck_id.clone(),
            session.channel.clone(),
            session.key,
            session.is_host,
            session.muted,
            session.deafened,
        )
    };
    if muted || deafened {
        return Ok(());
    }
    let pcm_bytes = B64
        .decode(pcm_b64.trim())
        .map_err(|e| format!("Invalid PCM base64 frame: {e}"))?;
    let (raw_pk, _) = current_identity_pair(vault);
    let canon_pk = canonical_ed25519_pubkey(&raw_pk);
    let datagram = Bytes::from(pack_voice_datagram(
        &key,
        &deck_id,
        &channel,
        &canon_pk,
        level,
        &pcm_bytes,
    )?);

    if is_host {
        let targets: Vec<iroh::endpoint::Connection> = {
            let guard = deck_state.live_host_conns.read().await;
            guard
                .get(&deck_id)
                .map(|list| {
                    list.iter()
                        .filter(|(_, c)| c.close_reason().is_none())
                        .map(|(_, c)| c.clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        for target in targets {
            let _ = target.send_datagram(datagram.clone());
        }
    } else {
        let conn_opt = {
            let guard = deck_state.live_client_conns.read().await;
            guard.get(&deck_id).cloned()
        };
        if let Some(conn) = conn_opt {
            if conn.close_reason().is_none() {
                let _ = conn.send_datagram(datagram);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_deck_invite_uri_ghost_live_and_legacy() {
        let key = SecretKey::from_bytes(&[7u8; 32]);
        let ep_id = key.public().to_string();

        // Explicit Live URI without ticket
        let live_uri = format_deck_invite_uri("live", "deck_abc123", &ep_id, "sec_999", None);
        assert!(live_uri.starts_with("nullpoint-deck://live/"));
        let parsed_live = parse_deck_invite_uri(&live_uri).expect("valid live invite URI");
        assert_eq!(parsed_live.transport_mode, "live");
        assert_eq!(parsed_live.deck_id, "deck_abc123");
        assert_eq!(parsed_live.host_endpoint_id, ep_id);
        assert_eq!(parsed_live.invite_secret, "sec_999");
        assert!(parsed_live.endpoint_addr.is_none());

        // Explicit Live URI WITH serialized EndpointAddr (?addr=...)
        let sock: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let relay: iroh::RelayUrl = "https://use1-1.relay.n0.iroh-canary.iroh.link./"
            .parse()
            .unwrap();
        let sample_addr = EndpointAddr::new(key.public())
            .with_ip_addr(sock)
            .with_relay_url(relay.clone());
        let ticket = encode_endpoint_addr_ticket(&sample_addr).expect("encode ticket");
        let ticketed_uri =
            format_deck_invite_uri("live", "deck_ticket", &ep_id, "sec_t", Some(&ticket));
        assert!(ticketed_uri.contains("?addr="));
        let parsed_ticketed =
            parse_deck_invite_uri(&ticketed_uri).expect("valid ticketed live URI");
        assert_eq!(parsed_ticketed.deck_id, "deck_ticket");
        assert_eq!(parsed_ticketed.host_addr_ticket.as_deref(), Some(ticket.as_str()));
        let reconstructed = parsed_ticketed.endpoint_addr.expect("reconstructed EndpointAddr");
        assert_eq!(reconstructed.id, key.public());
        assert_eq!(reconstructed, sample_addr);

        // Legacy unprefixed Live URI
        let legacy_uri = format!("nullpoint-deck://deck_legacy@{ep_id}#sec_legacy");
        let parsed_legacy = parse_deck_invite_uri(&legacy_uri).expect("valid legacy invite URI");
        assert_eq!(parsed_legacy.transport_mode, "live");
        assert_eq!(parsed_legacy.deck_id, "deck_legacy");

        // Ghost Tor v3 URI
        let onion = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
        let ghost_uri = format_deck_invite_uri("ghost", "deck_ghost", onion, "sec_ghost", None);
        assert!(ghost_uri.starts_with("nullpoint-deck://ghost/"));
        let parsed_ghost = parse_deck_invite_uri(&ghost_uri).expect("valid ghost invite URI");
        assert_eq!(parsed_ghost.transport_mode, "ghost");
        assert_eq!(parsed_ghost.deck_id, "deck_ghost");
        assert_eq!(parsed_ghost.host_endpoint_id, onion);
        assert_eq!(parsed_ghost.invite_secret, "sec_ghost");

        // Reject malformed URIs across both modes
        assert!(parse_deck_invite_uri("nullpoint://invalid").is_err());
        assert!(parse_deck_invite_uri("nullpoint-deck://live/onlydeck@not_an_ep#sec").is_err());
        assert!(parse_deck_invite_uri("nullpoint-deck://ghost/deck@short.onion#sec").is_err());
        assert!(parse_deck_invite_uri(&format!("nullpoint-deck://ghost/deck@{ep_id}#sec")).is_err());
    }

    #[test]
    fn test_deck_frame_roundtrip_moderation_variants() {
        let frame = DeckFrame::SetRole {
            deck_id: "deck_1".to_string(),
            invite_secret: "sec".to_string(),
            actor_pubkey: "ed25519_owner".to_string(),
            target_pubkey: "ed25519_bob".to_string(),
            role: "mod".to_string(),
            auth_ts: 123456,
            sig: "test_sig".to_string(),
        };
        let bytes = serde_json::to_vec(&frame).expect("serialize");
        let parsed: DeckFrame = serde_json::from_slice(&bytes).expect("deserialize");
        match parsed {
            DeckFrame::SetRole { role, .. } => assert_eq!(role, "mod"),
            _ => panic!("unexpected variant"),
        }
    }

    #[test]
    fn test_deck_action_sign_verify_and_tamper_rejection() {
        let seed = [42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pubkey_b64 = base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
        let pubkey = format!("ed25519_{pubkey_b64}");

        let sig = sign_deck_action(&seed, "mod_action", &["deck_1", "sec", &pubkey, "bob", "ban", "-1", "100"]);
        verify_deck_action(
            &pubkey,
            "mod_action",
            &["deck_1", "sec", &pubkey, "bob", "ban", "-1", "100"],
            &sig,
        )
        .expect("valid signature");

        // Tampered action rejected
        assert!(verify_deck_action(
            &pubkey,
            "mod_action",
            &["deck_1", "sec", &pubkey, "bob", "kick", "-1", "100"],
            &sig,
        )
        .is_err());
        // Missing signature rejected
        assert!(verify_deck_action(
            &pubkey,
            "mod_action",
            &["deck_1", "sec", &pubkey, "bob", "ban", "-1", "100"],
            "",
        )
        .is_err());
    }

    #[test]
    fn test_is_transient_tor_hs_error_classification() {
        assert!(is_transient_tor_hs_error(
            "Failed to ObtainHsCircuit for foo.onion"
        ));
        assert!(is_transient_tor_hs_error(
            "OnionService descriptor lookup timed out"
        ));
        assert!(is_transient_tor_hs_error("HsDesc unavailable from HSDir"));
        assert!(!is_transient_tor_hs_error(
            "DECK_BANNED: You are permanently banned from this Deck."
        ));
        assert!(!is_transient_tor_hs_error("Invalid Deck invite secret"));
    }

    #[test]
    fn test_deck_frame_roundtrip_mailbox_variants() {
        let ready = DeckFrame::MailboxReady {
            deck_id: "deck_mb".to_string(),
            recipient_pubkey: "ed25519_bob".to_string(),
        };
        let bytes = serde_json::to_vec(&ready).expect("serialize ready");
        let parsed: DeckFrame = serde_json::from_slice(&bytes).expect("deserialize ready");
        match parsed {
            DeckFrame::MailboxReady {
                deck_id,
                recipient_pubkey,
            } => {
                assert_eq!(deck_id, "deck_mb");
                assert_eq!(recipient_pubkey, "ed25519_bob");
            }
            _ => panic!("unexpected variant"),
        }

        let drop_frame = DeckFrame::MailboxDrop {
            deck_id: "deck_mb".to_string(),
            invite_secret: "sec".to_string(),
            envelope: VaultMailboxEnvelope {
                id: "env_1".to_string(),
                deck_id: "deck_mb".to_string(),
                recipient_pubkey: "ed25519_bob".to_string(),
                ephemeral_pubkey: "eph".to_string(),
                nonce_b64: "nonce".to_string(),
                ciphertext_b64: "ct".to_string(),
                created_at: 1_800_000_000,
            },
            actor_pubkey: "ed25519_alice".to_string(),
            auth_ts: 1_800_000_000,
            sig: "sig".to_string(),
        };
        let dbytes = serde_json::to_vec(&drop_frame).expect("serialize drop");
        let dparsed: DeckFrame = serde_json::from_slice(&dbytes).expect("deserialize drop");
        assert!(matches!(dparsed, DeckFrame::MailboxDrop { .. }));
    }

    #[test]
    fn test_voice_datagram_encrypt_decrypt_roundtrip_and_tamper_reject() {
        let key = derive_voice_key("invite_secret_xyz", "deck_live_1", "general");
        let wrong_key = derive_voice_key("other_secret", "deck_live_1", "general");
        let pcm = vec![42u8; 640]; // 20ms @ 16kHz mono PCM16

        let dg = pack_voice_datagram(&key, "deck_live_1", "general", "ed25519_alice", 77, &pcm)
            .expect("pack datagram");
        assert!(dg.len() <= MAX_VOICE_DATAGRAM_BYTES);

        let (did, ch, nonce, ct) = unpack_voice_datagram_header(&dg).expect("unpack header");
        assert_eq!(did, "deck_live_1");
        assert_eq!(ch, "general");

        let (sender, level, out_pcm) = decrypt_voice_datagram(&key, nonce, ct).expect("decrypt");
        assert_eq!(sender, "ed25519_alice");
        assert_eq!(level, 77);
        assert_eq!(out_pcm, pcm);

        assert!(decrypt_voice_datagram(&wrong_key, nonce, ct).is_err());

        let mut tampered = dg.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xAA;
        let (_, _, t_nonce, t_ct) = unpack_voice_datagram_header(&tampered).expect("unpack tampered");
        assert!(decrypt_voice_datagram(&key, t_nonce, t_ct).is_err());
    }

    #[test]
    fn test_voice_channel_rejects_ghost_deck() {
        let path = std::env::temp_dir().join(format!(
            "nullpoint_voice_ghost_test_{}.db",
            rand::random::<u64>()
        ));
        let vault = Arc::new(VaultState::new(path.clone()).expect("init vault"));
        vault
            .create_account("alice".to_string(), "strong-password-123".to_string())
            .expect("create account");
        vault
            .save_deck(
                "deck_ghost_v",
                "Secret Ghost",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
                "sec_ghost",
                true,
                &["general".to_string()],
                "ghost",
            )
            .expect("save ghost deck");

        let ds = Arc::new(DeckState::new());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt
            .block_on(join_voice_channel_inner(
                "deck_ghost_v",
                "general",
                &vault,
                &ds,
                None,
                None,
            ))
            .expect_err("ghost deck must reject voice");
        assert!(err.contains("Ghost Decks"));
        let _ = std::fs::remove_file(path);
    }
}
