use crate::vault::{
    canonical_ed25519_pubkey, decode_ed25519_pubkey_bytes, now_unix_ms, now_unix_secs,
    DeckPermissions, DeckPermissionsSnapshot, DeviceSubkeyCert,
    MessageAttachment, VaultDeck, VaultDeckMember, VaultDeckMemberOverride, VaultDeckMemberRole,
    VaultDeckMessage, VaultDeckReaction, VaultDeckRole, VaultMailboxEnvelope, VaultState,
};

fn default_true_deck() -> bool {
    true
}
use arti_client::{DataStream, TorClient};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine as _};
use bytes::Bytes;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use futures::StreamExt;
use iroh::endpoint::{presets, RecvStream, RelayMode, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use rand::{rngs::OsRng, RngCore};
use safelog::DisplayRedacted;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};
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
pub const VIDEO_STREAM_MAGIC: u8 = 0x57; // 'W'
pub const MAX_VIDEO_FRAME_BYTES: usize = 512 * 1024;
pub const REMOTE_SPEAKING_EXPIRY_MS: u64 = 400;
pub const SPEAKING_MIN_EMIT_INTERVAL_MS: u64 = 200;
pub const REMOTE_SPEAKING_SILENCE_LEVEL: u8 = 2;
pub const MAX_FILE_TRANSFER_BYTES: u64 = 524_288_000; // 500 MB hard cap
pub const FILE_CHUNK_BYTES: usize = 512 * 1024; // 512 KB chunks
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
        #[serde(default = "default_true_deck")]
        allow_file_uploads: bool,
        #[serde(default)]
        voice_channels: Vec<String>,
        #[serde(default)]
        roles: Vec<VaultDeckRole>,
        #[serde(default)]
        member_roles: Vec<VaultDeckMemberRole>,
        #[serde(default)]
        member_overrides: Vec<VaultDeckMemberOverride>,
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
    Typing {
        deck_id: String,
        #[serde(default)]
        invite_secret: String,
        channel: String,
        sender_pubkey: String,
        sender_alias: String,
        is_typing: bool,
    },
    CreateRole {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        name: String,
        color: String,
        position: i64,
        permissions: DeckPermissions,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    UpdateRole {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        role_id: String,
        name: String,
        color: String,
        position: i64,
        permissions: DeckPermissions,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    DeleteRole {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        role_id: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    AssignMemberRole {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        target_pubkey: String,
        role_id: String,
        assigned: bool,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    SetMemberOverride {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        target_pubkey: String,
        allow: DeckPermissions,
        deny: DeckPermissions,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    UpdateDeckSettings {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        name: String,
        description: String,
        allow_file_uploads: bool,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    AddVoiceChannel {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        channel: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    DeleteVoiceChannel {
        deck_id: String,
        invite_secret: String,
        actor_pubkey: String,
        channel: String,
        #[serde(default)]
        auth_ts: i64,
        #[serde(default)]
        sig: String,
    },
    PermissionsSnapshot {
        snapshot: DeckPermissionsSnapshot,
    },
    FileOffer {
        deck_id: String,
        invite_secret: String,
        transfer_id: String,
        #[serde(default)]
        message_id: String,
        channel: String,
        file_name: String,
        size_bytes: u64,
        #[serde(default)]
        mime_type: String,
        sha256_hex: String,
        sender_pubkey: String,
        sender_alias: String,
    },
    FileChunk {
        transfer_id: String,
        seq: u64,
        data_b64: String,
    },
    FileComplete {
        transfer_id: String,
        #[serde(default)]
        message_id: String,
    },
    FileAck {
        transfer_id: String,
        #[serde(default)]
        message_id: String,
        ok: bool,
        #[serde(default)]
        saved_path: Option<String>,
        #[serde(default)]
        error: Option<String>,
    },
    DeviceRevoked {
        deck_id: String,
        invite_secret: String,
        cert: DeviceSubkeyCert,
    },
    Ack,
    Error {
        reason: String,
    },
}

/// RAII guard that removes an incomplete `.part` file unless `commit()` is called after
/// SHA-256 verification and atomic rename succeed.
pub struct PartFileGuard {
    path: Option<std::path::PathBuf>,
}

impl PartFileGuard {
    pub fn new(path: std::path::PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn commit(mut self) {
        self.path = None;
    }

    pub fn cleanup_now(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Buffered attachment metadata for out-of-order `FileOffer` / `FileComplete` arrival
/// before the owning `BroadcastMessage` or DM message is persisted.
#[derive(Debug, Clone, Default)]
pub struct PendingAttachmentPatch {
    pub transfer_id: String,
    pub file_name: Option<String>,
    pub size_bytes: Option<u64>,
    pub mime_type: Option<String>,
    pub sha256_hex: Option<String>,
    pub local_path: Option<String>,
}

pub fn merge_pending_attachments(
    attachments: &mut Vec<MessageAttachment>,
    patches: Vec<PendingAttachmentPatch>,
) -> bool {
    let mut changed = false;
    for patch in patches {
        if patch.transfer_id.trim().is_empty() {
            continue;
        }
        if let Some(existing) = attachments
            .iter_mut()
            .find(|a| a.transfer_id == patch.transfer_id)
        {
            if let Some(sha) = patch.sha256_hex.filter(|s| !s.trim().is_empty()) {
                existing.sha256_hex = sha;
                changed = true;
            }
            if let Some(lp) = patch.local_path.filter(|s| !s.trim().is_empty()) {
                existing.local_path = Some(lp);
                changed = true;
            }
            if existing.file_name.trim().is_empty() {
                if let Some(fn_) = patch.file_name.filter(|s| !s.trim().is_empty()) {
                    existing.file_name = fn_;
                    changed = true;
                }
            }
            if existing.size_bytes == 0 {
                if let Some(sz) = patch.size_bytes {
                    existing.size_bytes = sz;
                    changed = true;
                }
            }
        } else if let Some(fn_) = patch.file_name.filter(|s| !s.trim().is_empty()) {
            let mime = patch
                .mime_type
                .unwrap_or_else(|| infer_mime_type(&fn_, None));
            attachments.push(MessageAttachment {
                transfer_id: patch.transfer_id,
                file_name: fn_,
                size_bytes: patch.size_bytes.unwrap_or(0),
                mime_type: mime,
                sha256_hex: patch.sha256_hex.unwrap_or_default(),
                local_path: patch.local_path,
            });
            changed = true;
        }
    }
    changed
}

/// Pure-Rust EXIF/metadata stripper for outgoing JPEG and PNG images.
/// - JPEG: removes `APP1`–`APP15` (`0xE1`–`0xEF`) and `COM` (`0xFE`) segments.
/// - PNG: removes `eXIf`, `tEXt`, `iTXt`, `zTXt`, `tIME`, `iCCP`, and `pHYs` ancillary chunks.
pub fn strip_image_metadata(bytes: &[u8], mime_or_name: &str) -> Vec<u8> {
    let lower = mime_or_name.to_ascii_lowercase();
    let is_jpeg = bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8
        || lower.contains("jpeg")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg");
    if is_jpeg && bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(&bytes[..2]);
        let mut i = 2usize;
        while i + 1 < bytes.len() {
            if bytes[i] != 0xFF {
                out.extend_from_slice(&bytes[i..]);
                break;
            }
            // Skip fill bytes
            while i < bytes.len() && bytes[i] == 0xFF {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let marker = bytes[i];
            i += 1;
            // Start of Scan (0xDA) or EOI (0xD9): copy remainder verbatim
            if marker == 0xDA || marker == 0xD9 {
                out.push(0xFF);
                out.push(marker);
                out.extend_from_slice(&bytes[i..]);
                break;
            }
            // Standalone markers without length
            if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
                out.push(0xFF);
                out.push(marker);
                continue;
            }
            if i + 2 > bytes.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
            if seg_len < 2 || i + seg_len > bytes.len() {
                out.push(0xFF);
                out.push(marker);
                out.extend_from_slice(&bytes[i..]);
                break;
            }
            // Strip APP1..APP15 (EXIF/XMP/IPTC/ICC) and COM (comments)
            let strip = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
            if !strip {
                out.push(0xFF);
                out.push(marker);
                out.extend_from_slice(&bytes[i..i + seg_len]);
            }
            i += seg_len;
        }
        return out;
    }

    const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    let is_png = bytes.starts_with(&PNG_SIG) || lower.contains("png") || lower.ends_with(".png");
    if is_png && bytes.starts_with(&PNG_SIG) {
        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(&PNG_SIG);
        let mut i = 8usize;
        while i + 12 <= bytes.len() {
            let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
            let chunk_type = &bytes[i + 4..i + 8];
            let total = match 12usize.checked_add(len) {
                Some(t) if i + t <= bytes.len() => t,
                _ => {
                    out.extend_from_slice(&bytes[i..]);
                    break;
                }
            };
            let strip = matches!(
                chunk_type,
                b"eXIf" | b"tEXt" | b"iTXt" | b"zTXt" | b"tIME" | b"iCCP" | b"pHYs"
            );
            if !strip {
                out.extend_from_slice(&bytes[i..i + total]);
            }
            i += total;
            if chunk_type == b"IEND" {
                break;
            }
        }
        return out;
    }

    bytes.to_vec()
}

#[derive(Debug, Clone, Serialize)]
pub struct FileTransferProgressEvent {
    pub transfer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub direction: String, // "tx" | "rx"
    pub file_name: String,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub status: String, // "active" | "completed" | "error"
    pub saved_path: Option<String>,
    pub sha256_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_hex: Option<String>,
    pub error: Option<String>,
    pub target_id: String,
}

pub fn infer_mime_type(file_name: &str, provided: Option<&str>) -> String {
    if let Some(p) = provided {
        let trimmed = p.trim();
        if !trimmed.is_empty() && trimmed.contains('/') {
            return trimmed.to_ascii_lowercase();
        }
    }
    let ext = std::path::Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "avif" => "image/avif",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "flac" => "audio/flac",
        "m4a" => "audio/mp4",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" | "csv" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" => "application/gzip",
        "7z" => "application/x-7z-compressed",
        _ => "application/octet-stream",
    }
    .to_string()
}

pub fn sanitize_download_filename(raw: &str) -> String {
    let base = std::path::Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "nullpoint-file.bin".to_string();
    }
    let truncated: String = trimmed.chars().take(180).collect();
    let stem = truncated
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let is_win_reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    );
    if is_win_reserved {
        format!("_{truncated}")
    } else {
        truncated
    }
}

pub fn unique_download_path(dir: &std::path::Path, raw_name: &str) -> std::path::PathBuf {
    let safe = sanitize_download_filename(raw_name);
    let candidate = dir.join(&safe);
    if !candidate.exists() {
        return candidate;
    }
    let path = std::path::Path::new(&safe);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    for idx in 1..10_000u32 {
        let name = if ext.is_empty() {
            format!("{stem}_{idx}")
        } else {
            format!("{stem}_{idx}.{ext}")
        };
        let next = dir.join(name);
        if !next.exists() {
            return next;
        }
    }
    dir.join(format!("{stem}_{}", now_unix_ms()))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VoiceParticipant {
    pub pubkey: String,
    pub alias: String,
    pub channel: String,
    pub muted: bool,
    pub deafened: bool,
    #[serde(default)]
    pub camera_on: bool,
    #[serde(default)]
    pub screen_sharing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoFrameEvent {
    pub deck_id: String,
    pub channel: String,
    pub sender_pubkey: String,
    pub sender_alias: String,
    pub codec: String, // "jpeg" | "webm"
    pub kind: String,  // "camera" | "screen"
    pub width: u16,
    pub height: u16,
    pub seq: u32,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct LiveConnTelemetry {
    pub connected_peers: usize,
    pub peer_rtt_ms: Option<u64>,
    pub path_kind: String, // "direct" | "relay" | "none"
    pub relay_url: Option<String>,
}

pub fn derive_video_key(invite_secret: &str, deck_id: &str, channel: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("nullpoint-live-video-v1");
    hasher.update(invite_secret.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(deck_id.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(channel.trim().to_ascii_lowercase().as_bytes());
    let mut key = [0u8; 32];
    hasher.finalize_xof().fill(&mut key);
    key
}

pub fn encrypt_video_frame_wire(
    key: &[u8; 32],
    deck_id: &str,
    channel: &str,
    sender_pubkey: &str,
    codec: u8,
    kind: u8,
    width: u16,
    height: u16,
    seq: u32,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_VIDEO_FRAME_BYTES {
        return Err("Video frame exceeds maximum frame size.".to_string());
    }
    let pk_bytes = sender_pubkey.as_bytes();
    if pk_bytes.len() > 255 || deck_id.len() > 255 || channel.len() > 255 {
        return Err("Video frame header field too large.".to_string());
    }
    let mut plain = Vec::with_capacity(1 + pk_bytes.len() + payload.len());
    plain.push(pk_bytes.len() as u8);
    plain.extend_from_slice(pk_bytes);
    plain.extend_from_slice(payload);

    let mut aad = Vec::with_capacity(1 + 1 + deck_id.len() + 1 + channel.len() + 1 + 1 + 2 + 2 + 4);
    aad.push(VIDEO_STREAM_MAGIC);
    aad.push(deck_id.len() as u8);
    aad.extend_from_slice(deck_id.as_bytes());
    aad.push(channel.len() as u8);
    aad.extend_from_slice(channel.as_bytes());
    aad.push(codec);
    aad.push(kind);
    aad.extend_from_slice(&width.to_be_bytes());
    aad.extend_from_slice(&height.to_be_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());

    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce: Nonce = nonce_bytes.into();
    let ct = cipher
        .encrypt(
            &nonce,
            chacha20poly1305::aead::Payload {
                msg: plain.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| format!("Video encrypt error: {e}"))?;

    let mut wire = Vec::with_capacity(aad.len() + 12 + 4 + ct.len());
    wire.extend_from_slice(&aad);
    wire.extend_from_slice(&nonce_bytes);
    wire.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    wire.extend_from_slice(&ct);
    Ok(wire)
}

#[derive(Debug, Clone)]
pub struct DecodedVideoFrameHeader {
    pub deck_id: String,
    pub channel: String,
    pub codec: u8,
    pub kind: u8,
    pub width: u16,
    pub height: u16,
    pub seq: u32,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub fn parse_video_frame_wire(wire: &[u8]) -> Result<DecodedVideoFrameHeader, String> {
    if wire.first().copied() != Some(VIDEO_STREAM_MAGIC) {
        return Err("Invalid video frame magic byte.".to_string());
    }
    let mut pos = 1usize;
    let dlen = *wire.get(pos).ok_or("Truncated deck_id len")? as usize;
    pos += 1;
    let deck_id = std::str::from_utf8(wire.get(pos..pos + dlen).ok_or("Truncated deck_id")?)
        .map_err(|_| "Invalid UTF-8 deck_id")?
        .to_string();
    pos += dlen;
    let clen = *wire.get(pos).ok_or("Truncated channel len")? as usize;
    pos += 1;
    let channel = std::str::from_utf8(wire.get(pos..pos + clen).ok_or("Truncated channel")?)
        .map_err(|_| "Invalid UTF-8 channel")?
        .to_string();
    pos += clen;
    if pos + 26 > wire.len() {
        return Err("Truncated video frame header.".to_string());
    }
    let codec = wire[pos];
    let kind = wire[pos + 1];
    let width = u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]);
    let height = u16::from_be_bytes([wire[pos + 4], wire[pos + 5]]);
    let seq = u32::from_be_bytes([wire[pos + 6], wire[pos + 7], wire[pos + 8], wire[pos + 9]]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&wire[pos + 10..pos + 22]);
    let ct_len = u32::from_be_bytes([wire[pos + 22], wire[pos + 23], wire[pos + 24], wire[pos + 25]]) as usize;
    pos += 26;
    if ct_len > MAX_VIDEO_FRAME_BYTES + 1024 || pos + ct_len > wire.len() {
        return Err("Invalid video ciphertext length.".to_string());
    }
    Ok(DecodedVideoFrameHeader {
        deck_id,
        channel,
        codec,
        kind,
        width,
        height,
        seq,
        nonce,
        ciphertext: wire[pos..pos + ct_len].to_vec(),
    })
}

pub fn decrypt_video_frame_payload(
    key: &[u8; 32],
    header: &DecodedVideoFrameHeader,
) -> Result<(String, Vec<u8>), String> {
    let mut aad = Vec::with_capacity(1 + 1 + header.deck_id.len() + 1 + header.channel.len() + 1 + 1 + 2 + 2 + 4);
    aad.push(VIDEO_STREAM_MAGIC);
    aad.push(header.deck_id.len() as u8);
    aad.extend_from_slice(header.deck_id.as_bytes());
    aad.push(header.channel.len() as u8);
    aad.extend_from_slice(header.channel.as_bytes());
    aad.push(header.codec);
    aad.push(header.kind);
    aad.extend_from_slice(&header.width.to_be_bytes());
    aad.extend_from_slice(&header.height.to_be_bytes());
    aad.extend_from_slice(&header.seq.to_be_bytes());

    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce: Nonce = header.nonce.into();
    let plain = cipher
        .decrypt(
            &nonce,
            chacha20poly1305::aead::Payload {
                msg: header.ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "Video frame decryption failed.".to_string())?;
    let pk_len = *plain.first().ok_or("Empty video frame plaintext")? as usize;
    if 1 + pk_len > plain.len() {
        return Err("Truncated sender pubkey in video frame.".to_string());
    }
    let sender_pubkey = std::str::from_utf8(&plain[1..1 + pk_len])
        .map_err(|_| "Invalid sender pubkey UTF-8 in video frame.")?
        .to_string();
    Ok((sender_pubkey, plain[1 + pk_len..].to_vec()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceSessionInfo {
    pub deck_id: String,
    pub channel: String,
    pub muted: bool,
    pub deafened: bool,
    pub participants: Vec<VoiceParticipant>,
    #[serde(default)]
    pub native_capture_active: bool,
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

#[derive(Debug, Clone, Serialize)]
pub struct VoiceSpeakingEvent {
    pub deck_id: String,
    pub channel: String,
    pub pubkey: String,
    pub speaking: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypingUpdateEvent {
    pub scope: String, // "dm" | "deck"
    pub target_id: String,
    pub channel: Option<String>,
    pub sender_pubkey: String,
    pub sender_alias: String,
    pub is_typing: bool,
}

#[derive(Debug, Clone)]
pub struct RemoteSpeakingEntry {
    expires_at: Instant,
    last_emit: Instant,
}

#[derive(Debug, Default)]
pub struct RemoteSpeakingMap {
    entries: HashMap<(String, String, String), RemoteSpeakingEntry>,
}

impl RemoteSpeakingMap {
    pub fn record_frame(
        &mut self,
        deck_id: &str,
        channel: &str,
        pubkey: &str,
        level: u8,
        now: Instant,
    ) -> Option<bool> {
        if level < REMOTE_SPEAKING_SILENCE_LEVEL {
            return None;
        }
        let canon = canonical_ed25519_pubkey(pubkey);
        if canon.is_empty() {
            return None;
        }
        let key = (deck_id.to_string(), channel.to_string(), canon);
        let expiry = now + Duration::from_millis(REMOTE_SPEAKING_EXPIRY_MS);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.expires_at = expiry;
            return None;
        }
        self.entries.insert(
            key,
            RemoteSpeakingEntry {
                expires_at: expiry,
                last_emit: now,
            },
        );
        Some(true)
    }

    pub fn collect_expired(&mut self, now: Instant) -> Vec<(String, String, String)> {
        let min_interval = Duration::from_millis(SPEAKING_MIN_EMIT_INTERVAL_MS);
        let expired_keys: Vec<(String, String, String)> = self
            .entries
            .iter()
            .filter(|(_, e)| now >= e.expires_at && now.saturating_duration_since(e.last_emit) >= min_interval)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &expired_keys {
            self.entries.remove(k);
        }
        expired_keys
    }

    pub fn clear_peer(&mut self, deck_id: &str, pubkey: &str) -> Vec<(String, String, String)> {
        let canon = canonical_ed25519_pubkey(pubkey);
        let removed: Vec<(String, String, String)> = self
            .entries
            .keys()
            .filter(|(d, _, p)| d == deck_id && p == &canon)
            .cloned()
            .collect();
        for k in &removed {
            self.entries.remove(k);
        }
        removed
    }

    pub fn clear_all(&mut self) -> Vec<(String, String, String)> {
        self.entries.drain().map(|(k, _)| k).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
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

    let mut aad = Vec::with_capacity(1 + 1 + deck_b.len() + 1 + ch_b.len());
    aad.push(VOICE_DATAGRAM_MAGIC);
    aad.push(deck_b.len() as u8);
    aad.extend_from_slice(deck_b);
    aad.push(ch_b.len() as u8);
    aad.extend_from_slice(ch_b);

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            chacha20poly1305::aead::Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| format!("Voice encryption error: {e}"))?;

    let total = aad.len() + 12 + ciphertext.len();
    if total > MAX_VOICE_DATAGRAM_BYTES {
        return Err(format!("Voice datagram too large ({total} > {MAX_VOICE_DATAGRAM_BYTES} bytes)."));
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&aad);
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
    deck_id: &str,
    channel: &str,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<(String, u8, Vec<u8>), String> {
    let deck_b = deck_id.as_bytes();
    let ch_b = channel.as_bytes();
    let mut aad = Vec::with_capacity(1 + 1 + deck_b.len() + 1 + ch_b.len());
    aad.push(VOICE_DATAGRAM_MAGIC);
    aad.push(deck_b.len() as u8);
    aad.extend_from_slice(deck_b);
    aad.push(ch_b.len() as u8);
    aad.extend_from_slice(ch_b);
    let cipher = ChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(
            &Nonce::from(*nonce),
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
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
    Typing {
        deck_id: String,
        channel: String,
        sender_pubkey: String,
        sender_alias: String,
        is_typing: bool,
    },
    PermissionsSnapshot(DeckPermissionsSnapshot),
    FileOffer {
        deck_id: String,
        channel: String,
        transfer_id: String,
        message_id: String,
        file_name: String,
        size_bytes: u64,
        mime_type: String,
        sha256_hex: String,
        sender_pubkey: String,
        sender_alias: String,
    },
    FileChunk {
        transfer_id: String,
        seq: u64,
        data_b64: String,
    },
    FileComplete {
        transfer_id: String,
        message_id: String,
    },
    DeviceRevoked {
        deck_id: String,
        cert: DeviceSubkeyCert,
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
    pub remote_speaking: Arc<RwLock<RemoteSpeakingMap>>,
    pub speaking_reaper_running: Arc<AtomicBool>,
    pub pending_attachments: RwLock<HashMap<(String, String), Vec<PendingAttachmentPatch>>>,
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
            remote_speaking: Arc::new(RwLock::new(RemoteSpeakingMap::default())),
            speaking_reaper_running: Arc::new(AtomicBool::new(false)),
            pending_attachments: RwLock::new(HashMap::new()),
            started: AsyncMutex::new(false),
        }
    }

    pub async fn buffer_pending_attachment(
        &self,
        deck_id: &str,
        message_id: &str,
        patch: PendingAttachmentPatch,
    ) {
        if deck_id.trim().is_empty() || message_id.trim().is_empty() {
            return;
        }
        let mut guard = self.pending_attachments.write().await;
        if guard.len() >= 256 && !guard.contains_key(&(deck_id.to_string(), message_id.to_string())) {
            if let Some(k) = guard.keys().next().cloned() {
                guard.remove(&k);
            }
        }
        let list = guard
            .entry((deck_id.to_string(), message_id.to_string()))
            .or_default();
        if list.len() < 32 {
            list.push(patch);
        }
    }

    pub async fn take_pending_attachments(
        &self,
        deck_id: &str,
        message_id: &str,
    ) -> Vec<PendingAttachmentPatch> {
        let mut guard = self.pending_attachments.write().await;
        guard
            .remove(&(deck_id.to_string(), message_id.to_string()))
            .unwrap_or_default()
    }

    pub async fn get_live_connection_telemetry(&self, deck_id: Option<&str>) -> LiveConnTelemetry {
        let mut total_peers = 0usize;
        let mut best_rtt: Option<u64> = None;
        let mut path_kind = "none".to_string();
        let mut relay_url: Option<String> = None;

        let inspect_conn = |c: &iroh::endpoint::Connection| -> (Option<u64>, &'static str, Option<String>) {
            let paths = c.paths();
            let chosen = paths.iter().find(|p| p.is_selected()).or_else(|| paths.iter().next());
            if let Some(p) = chosen {
                let rtt_ms = p.rtt().as_millis() as u64;
                if p.is_ip() {
                    (Some(rtt_ms), "direct", None)
                } else if p.is_relay() {
                    let r_str = format!("{:?}", p.remote_addr());
                    (Some(rtt_ms), "relay", Some(r_str))
                } else {
                    (Some(rtt_ms), "direct", None)
                }
            } else {
                (None, "none", None)
            }
        };

        if let Some(did) = deck_id.filter(|s| !s.trim().is_empty()) {
            let client_conn = {
                let guard = self.live_client_conns.read().await;
                guard.get(did).cloned()
            };
            if let Some(c) = client_conn {
                total_peers = total_peers.saturating_add(1);
                let (rtt, kind, rurl) = inspect_conn(&c);
                best_rtt = rtt;
                path_kind = kind.to_string();
                relay_url = rurl;
            } else {
                let host_conns = {
                    let guard = self.live_host_conns.read().await;
                    guard.get(did).cloned().unwrap_or_default()
                };
                total_peers = host_conns.len();
                for (_, c) in host_conns {
                    let (rtt, kind, rurl) = inspect_conn(&c);
                    if let Some(ms) = rtt {
                        best_rtt = Some(best_rtt.map_or(ms, |prev| prev.min(ms)));
                    }
                    if path_kind == "none" || kind == "direct" {
                        path_kind = kind.to_string();
                        if rurl.is_some() {
                            relay_url = rurl;
                        }
                    }
                }
            }
        } else {
            let h = self.live_host_conns.read().await;
            let cl = self.live_client_conns.read().await;
            total_peers = h.values().map(|v| v.len()).sum::<usize>() + cl.len();
            if let Some(c) = cl.values().next() {
                let (rtt, kind, rurl) = inspect_conn(c);
                best_rtt = rtt;
                path_kind = kind.to_string();
                relay_url = rurl;
            }
        }

        LiveConnTelemetry {
            connected_peers: total_peers,
            peer_rtt_ms: best_rtt,
            path_kind,
            relay_url,
        }
    }

    pub async fn note_remote_speaking(
        &self,
        deck_id: &str,
        channel: &str,
        pubkey: &str,
        level: u8,
        app: &Option<AppHandle>,
    ) {
        let transitioned = {
            let mut guard = self.remote_speaking.write().await;
            guard.record_frame(deck_id, channel, pubkey, level, Instant::now())
        };
        if let Some(true) = transitioned {
            emit_voice_speaking(app, deck_id, channel, &canonical_ed25519_pubkey(pubkey), true);
            ensure_remote_speaking_reaper(
                self.remote_speaking.clone(),
                self.speaking_reaper_running.clone(),
                app.clone(),
            );
        }
    }

    pub async fn clear_remote_speaking_peer(
        &self,
        deck_id: &str,
        pubkey: &str,
        app: &Option<AppHandle>,
    ) {
        let removed = {
            let mut guard = self.remote_speaking.write().await;
            guard.clear_peer(deck_id, pubkey)
        };
        for (d, ch, pk) in removed {
            emit_voice_speaking(app, &d, &ch, &pk, false);
        }
    }

    pub async fn clear_all_remote_speaking(&self, app: &Option<AppHandle>) {
        let removed = {
            let mut guard = self.remote_speaking.write().await;
            guard.clear_all()
        };
        for (d, ch, pk) in removed {
            emit_voice_speaking(app, &d, &ch, &pk, false);
        }
    }

    pub async fn is_local_deck_host(&self, deck: &VaultDeck) -> bool {
        if deck.is_host {
            return true;
        }
        let target = deck.host_endpoint_id.trim();
        if target.is_empty() {
            return false;
        }
        if deck.transport_mode.eq_ignore_ascii_case("live") {
            let guard = self.endpoint_id.read().await;
            return guard
                .as_deref()
                .map(|local_id| local_id.trim().eq_ignore_ascii_case(target))
                .unwrap_or(false);
        }
        let norm_target = target
            .trim_start_matches("nullpoint://")
            .split('@')
            .last()
            .unwrap_or(target)
            .split(':')
            .next()
            .unwrap_or(target)
            .trim()
            .to_ascii_lowercase();
        let guard = self.ghost_services.lock().await;
        guard.values().any(|addr| {
            let norm_local = addr
                .split(':')
                .next()
                .unwrap_or(addr)
                .trim()
                .to_ascii_lowercase();
            !norm_local.is_empty() && norm_local == norm_target
        })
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

    pub async fn live_host_conns_in_channel(
        &self,
        deck_id: &str,
        channel: &str,
        exclude_pubkey: &str,
    ) -> Vec<iroh::endpoint::Connection> {
        let excluded = canonical_ed25519_pubkey(exclude_pubkey);
        let roster_pks: HashSet<String> = {
            let rg = self.voice_rosters.read().await;
            rg.get(deck_id)
                .map(|m| {
                    m.values()
                        .filter(|p| p.channel == channel && canonical_ed25519_pubkey(&p.pubkey) != excluded)
                        .map(|p| canonical_ed25519_pubkey(&p.pubkey))
                        .collect()
                })
                .unwrap_or_default()
        };
        let guard = self.live_host_conns.read().await;
        guard
            .get(deck_id)
            .map(|list| {
                list.iter()
                    .filter(|(pk, c)| roster_pks.contains(pk) && c.close_reason().is_none())
                    .map(|(_, c)| c.clone())
                    .collect()
            })
            .unwrap_or_default()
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
    vk.verify_strict(&payload, &sig)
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
        let stream_sem = Arc::new(tokio::sync::Semaphore::new(64));
        while let Some(rend_req) = rend_requests.next().await {
            let v = accept_vault.clone();
            let ds = accept_state.clone();
            let a = accept_app.clone();
            let did = owned_deck_id.clone();
            let sem = stream_sem.clone();
            tokio::spawn(async move {
                match rend_req.accept().await {
                    Ok(mut stream_requests) => {
                        while let Some(stream_req) = stream_requests.next().await {
                            let Ok(permit) = sem.clone().try_acquire_owned() else {
                                let _ = stream_req.reject(tor_cell::relaycell::msg::End::new_misc()).await;
                                continue;
                            };
                            let v_inner = v.clone();
                            let ds_inner = ds.clone();
                            let a_inner = a.clone();
                            let did_inner = did.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                match tokio::time::timeout(
                                    Duration::from_secs(15),
                                    stream_req.accept(Connected::new_empty()),
                                )
                                .await
                                {
                                    Ok(Ok(data_stream)) => {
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
                                    Ok(Err(e)) => {
                                        eprintln!("[GHOST DECK STREAM ACCEPT ERROR] {}", e);
                                    }
                                    Err(_) => {
                                        eprintln!("[GHOST DECK STREAM ACCEPT TIMEOUT]");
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
        println!("[IROH QUIC] Binding presets::Minimal + RelayMode::Disabled (strict zero-DNS mode)");
        Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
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
                // Scope relay strictly to peers joined to this exact (deck_id, channel)
                // and verify the sender has `speak_voice` permission.
                let sender_in_channel_pk: Option<String> = {
                    let conn_guard = deck_state.live_host_conns.read().await;
                    conn_guard.get(deck_id).and_then(|list| {
                        list.iter()
                            .find(|(_, c)| c.stable_id() == stable_id)
                            .map(|(pk, _)| pk.clone())
                    })
                };
                let Some(ref sender_pk) = sender_in_channel_pk else {
                    continue;
                };
                let can_speak = vault
                    .resolve_member_permissions(deck_id, sender_pk)
                    .map(|p| p.speak_voice)
                    .unwrap_or(false);
                if !can_speak {
                    continue;
                }
                let allowed_pubkeys: HashSet<String> = {
                    let roster_guard = deck_state.voice_rosters.read().await;
                    roster_guard
                        .get(deck_id)
                        .map(|map| {
                            map.iter()
                                .filter(|(_, p)| p.channel == channel && !p.deafened)
                                .map(|(pk, _)| canonical_ed25519_pubkey(pk))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let targets: Vec<iroh::endpoint::Connection> = {
                    let guard = deck_state.live_host_conns.read().await;
                    guard
                        .get(deck_id)
                        .map(|list| {
                            list.iter()
                                .filter(|(pk, c)| {
                                    c.stable_id() != stable_id
                                        && c.close_reason().is_none()
                                        && allowed_pubkeys.contains(&canonical_ed25519_pubkey(pk))
                                })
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
                if let Ok((sender_pubkey, level, pcm)) = decrypt_voice_datagram(&key, deck_id, channel, nonce, ciphertext) {
                    let canon_sender = canonical_ed25519_pubkey(&sender_pubkey);
                    deck_state
                        .note_remote_speaking(deck_id, channel, &canon_sender, level, &app)
                        .await;
                    if let Some(ref handle) = app {
                        let _ = handle.emit(
                            "voice_audio_frame",
                            VoiceAudioFrameEvent {
                                deck_id: deck_id.to_string(),
                                channel: channel.to_string(),
                                sender_pubkey: canon_sender,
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

fn spawn_live_video_uni_reader(
    conn: iroh::endpoint::Connection,
    is_host_conn: bool,
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    app: Option<AppHandle>,
) {
    tokio::spawn(async move {
        let uni_sem = Arc::new(tokio::sync::Semaphore::new(16));
        let seen_seq: Arc<tokio::sync::Mutex<HashMap<(String, String, String, u8), u32>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        while let Ok(mut recv) = conn.accept_uni().await {
            let Ok(permit) = uni_sem.clone().try_acquire_owned() else {
                continue;
            };
            let v = vault.clone();
            let ds = deck_state.clone();
            let a = app.clone();
            let c = conn.clone();
            let seq_map = seen_seq.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(Ok(wire)) = tokio::time::timeout(
                    Duration::from_secs(3),
                    recv.read_to_end(MAX_VIDEO_FRAME_BYTES + 2048),
                )
                .await
                else {
                    return;
                };
                let Ok(hdr) = parse_video_frame_wire(&wire) else {
                    return;
                };
                let Ok(Some(deck)) = v.get_deck(&hdr.deck_id) else {
                    return;
                };
                // Ghost Decks are strictly text-only — never relay or render video frames.
                if deck.transport_mode.eq_ignore_ascii_case("ghost") {
                    return;
                }
                let video_key = derive_video_key(&deck.invite_secret, &deck.deck_id, &hdr.channel);
                let Ok((sender_pubkey, payload)) = decrypt_video_frame_payload(&video_key, &hdr) else {
                    return;
                };
                let canon_sender = canonical_ed25519_pubkey(&sender_pubkey);
                if v.is_any_device_pubkey_revoked(&canon_sender) {
                    return;
                }
                // Reject replayed or out-of-order duplicate sequence numbers per stream.
                {
                    let mut guard = seq_map.lock().await;
                    let skey = (deck.deck_id.clone(), hdr.channel.clone(), canon_sender.clone(), hdr.kind);
                    if let Some(&last) = guard.get(&skey) {
                        if hdr.seq <= last && last.wrapping_sub(hdr.seq) < 10_000 {
                            return;
                        }
                    }
                    if guard.len() > 128 && !guard.contains_key(&skey) {
                        guard.clear();
                    }
                    guard.insert(skey, hdr.seq);
                }
                if is_host_conn {
                    let can_stream = v
                        .resolve_member_permissions(&deck.deck_id, &canon_sender)
                        .map(|p| p.stream_video)
                        .unwrap_or(false);
                    if !can_stream {
                        return;
                    }
                    // Relay over separate uni streams with short timeout so slow peers never block audio
                    let targets = ds
                        .live_host_conns_in_channel(&deck.deck_id, &hdr.channel, &canon_sender)
                        .await;
                    let relay_bytes = Arc::new(wire);
                    for peer_conn in targets {
                        if peer_conn.stable_id() == c.stable_id() {
                            continue;
                        }
                        let rb = relay_bytes.clone();
                        tokio::spawn(async move {
                            if let Ok(Ok(mut uni)) = tokio::time::timeout(
                                Duration::from_millis(250),
                                peer_conn.open_uni(),
                            )
                            .await
                            {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(400),
                                    uni.write_all(&rb),
                                )
                                .await;
                                let _ = uni.finish();
                            }
                        });
                    }
                }
                // Only emit locally if we're joined to this (deck_id, channel)
                let joined_here = {
                    let g = ds.voice_session.read().await;
                    g.as_ref()
                        .map(|s| s.deck_id == deck.deck_id && s.channel == hdr.channel)
                        .unwrap_or(false)
                };
                if !joined_here {
                    return;
                }
                let alias = {
                    let g = ds.voice_rosters.read().await;
                    g.get(&deck.deck_id)
                        .and_then(|m| m.get(&canon_sender))
                        .map(|p| p.alias.clone())
                        .unwrap_or_else(|| "peer".to_string())
                };
                if let Some(handle) = a {
                    let _ = handle.emit(
                        "video_frame_received",
                        VideoFrameEvent {
                            deck_id: deck.deck_id,
                            channel: hdr.channel,
                            sender_pubkey: canon_sender,
                            sender_alias: alias,
                            codec: if hdr.codec == 2 { "webm" } else { "jpeg" }.to_string(),
                            kind: if hdr.kind == 2 { "screen" } else { "camera" }.to_string(),
                            width: hdr.width,
                            height: hdr.height,
                            seq: hdr.seq,
                            data_b64: B64.encode(payload),
                        },
                    );
                }
            });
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
    spawn_live_video_uni_reader(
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

            let perm_snap = vault.load_permissions_snapshot(&deck.deck_id).ok();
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
                allow_file_uploads: perm_snap
                    .as_ref()
                    .map(|s| s.allow_file_uploads)
                    .unwrap_or(deck.allow_file_uploads),
                voice_channels: perm_snap
                    .as_ref()
                    .map(|s| s.voice_channels.clone())
                    .unwrap_or_else(|| deck.voice_channels.clone()),
                roles: perm_snap
                    .as_ref()
                    .map(|s| s.roles.clone())
                    .unwrap_or_default(),
                member_roles: perm_snap
                    .as_ref()
                    .map(|s| s.member_roles.clone())
                    .unwrap_or_default(),
                member_overrides: perm_snap
                    .as_ref()
                    .map(|s| s.overrides.clone())
                    .unwrap_or_default(),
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
                            DeckBroadcastEvent::Typing {
                                deck_id,
                                channel,
                                sender_pubkey,
                                sender_alias,
                                is_typing,
                            } => {
                                if canonical_ed25519_pubkey(&sender_pubkey) == canon_sender {
                                    continue;
                                }
                                (
                                    DeckFrame::Typing {
                                        deck_id,
                                        invite_secret: String::new(),
                                        channel,
                                        sender_pubkey,
                                        sender_alias,
                                        is_typing,
                                    },
                                    false,
                                )
                            }
                            DeckBroadcastEvent::PermissionsSnapshot(snapshot) => {
                                (DeckFrame::PermissionsSnapshot { snapshot }, false)
                            }
                            DeckBroadcastEvent::FileOffer {
                                deck_id,
                                channel,
                                transfer_id,
                                message_id,
                                file_name,
                                size_bytes,
                                mime_type,
                                sha256_hex,
                                sender_pubkey,
                                sender_alias,
                            } => (
                                DeckFrame::FileOffer {
                                    deck_id,
                                    invite_secret: String::new(),
                                    transfer_id,
                                    message_id,
                                    channel,
                                    file_name,
                                    size_bytes,
                                    mime_type,
                                    sha256_hex,
                                    sender_pubkey,
                                    sender_alias,
                                },
                                false,
                            ),
                            DeckBroadcastEvent::FileChunk {
                                transfer_id,
                                seq,
                                data_b64,
                            } => (
                                DeckFrame::FileChunk {
                                    transfer_id,
                                    seq,
                                    data_b64,
                                },
                                false,
                            ),
                            DeckBroadcastEvent::FileComplete {
                                transfer_id,
                                message_id,
                            } => (
                                DeckFrame::FileComplete {
                                    transfer_id,
                                    message_id,
                                },
                                false,
                            ),
                            DeckBroadcastEvent::DeviceRevoked { deck_id, cert } => (
                                DeckFrame::DeviceRevoked {
                                    deck_id,
                                    invite_secret: String::new(),
                                    cert,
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
            if vault.is_any_device_pubkey_revoked(&canon_sender) {
                send_error_and_finish(&mut send, "DECK_UNAUTHORIZED: Device subkey has been revoked.".to_string()).await;
                return;
            }
            let ts_str = message.timestamp.to_string();
            let atts_json = serde_json::to_string(&message.attachments).unwrap_or_else(|_| "[]".to_string());
            let exp_str = message.expires_at.map(|v| v.to_string()).unwrap_or_default();
            let embed_str = message.embed_json.as_deref().unwrap_or("");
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
                    &atts_json,
                    &exp_str,
                    embed_str,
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
            if !vault
                .resolve_member_permissions(&deck.deck_id, &canon_sender)
                .map(|p| p.send_messages)
                .unwrap_or(false)
            {
                send_error_and_finish(
                    &mut send,
                    "DECK_FORBIDDEN: Missing Send Messages permission.".to_string(),
                )
                .await;
                return;
            }
            if !message.attachments.is_empty() {
                if message.attachments.iter().any(|a| a.size_bytes > MAX_FILE_TRANSFER_BYTES) {
                    send_error_and_finish(
                        &mut send,
                        "File exceeds 500 MB hard size limit.".to_string(),
                    )
                    .await;
                    return;
                }
                let can_upload = vault
                    .resolve_member_permissions(&deck.deck_id, &canon_sender)
                    .map(|p| p.upload_files)
                    .unwrap_or(false);
                if !can_upload {
                    let msg = if !deck.allow_file_uploads {
                        "File uploads are disabled in this Deck.".to_string()
                    } else {
                        "DECK_FORBIDDEN: Missing Upload Files permission.".to_string()
                    };
                    send_error_and_finish(&mut send, msg).await;
                    return;
                }
            }

            let mut sanitized = message;
            sanitized.deck_id = deck.deck_id.clone();
            sanitized.sender_pubkey = canon_sender;
            if sanitized.timestamp <= 0 {
                sanitized.timestamp = now_unix_ms();
            }
            for att in &mut sanitized.attachments {
                att.file_name = sanitize_download_filename(&att.file_name);
                att.mime_type = infer_mime_type(&att.file_name, Some(&att.mime_type));
                att.local_path = None;
            }
            let pending_patches = deck_state
                .take_pending_attachments(&deck.deck_id, &sanitized.id)
                .await;
            if !pending_patches.is_empty() {
                merge_pending_attachments(&mut sanitized.attachments, pending_patches);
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
            if !vault
                .resolve_member_permissions(&deck.deck_id, &canon_actor)
                .map(|p| p.manage_channels)
                .unwrap_or(false)
            {
                send_error_and_finish(
                    &mut send,
                    "DECK_FORBIDDEN: Missing Manage Channels permission.".to_string(),
                )
                .await;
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
            let clean_voice_ch = VaultState::normalize_channel_slug(&channel);
            if joined {
                let can_connect = vault
                    .resolve_member_permissions(&deck.deck_id, &canon_pk)
                    .map(|p| p.connect_voice)
                    .unwrap_or(false);
                if !can_connect {
                    send_error_and_finish(
                        &mut send,
                        "DECK_FORBIDDEN: Missing Connect Voice permission.".to_string(),
                    )
                    .await;
                    return;
                }
                if !deck.voice_channels.is_empty() && !deck.voice_channels.contains(&clean_voice_ch) {
                    send_error_and_finish(
                        &mut send,
                        format!("Unknown voice channel: {clean_voice_ch}"),
                    )
                    .await;
                    return;
                }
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
                        channel: clean_voice_ch,
                        muted,
                        deafened,
                        camera_on: false,
                        screen_sharing: false,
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
        DeckFrame::Typing {
            deck_id,
            invite_secret,
            channel,
            sender_pubkey,
            sender_alias,
            is_typing,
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
            let canon_pk = canonical_ed25519_pubkey(&sender_pubkey);
            if canon_pk.is_empty()
                || vault
                    .is_pubkey_banned(&deck.deck_id, &canon_pk)
                    .unwrap_or(false)
            {
                let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                send.finish_stream().await;
                return;
            }
            let clean_channel = channel.trim().to_ascii_lowercase();
            if !clean_channel.is_empty() {
                emit_typing_update(
                    &app,
                    "deck",
                    &deck.deck_id,
                    Some(&clean_channel),
                    &canon_pk,
                    &sender_alias,
                    is_typing,
                );
                deck_state
                    .broadcast_event(
                        &deck.deck_id,
                        DeckBroadcastEvent::Typing {
                            deck_id: deck.deck_id.clone(),
                            channel: clean_channel,
                            sender_pubkey: canon_pk,
                            sender_alias,
                            is_typing,
                        },
                    )
                    .await;
            }
            let _ = write_frame(&mut send, &DeckFrame::Ack).await;
            send.finish_stream().await;
        }
        DeckFrame::CreateRole {
            deck_id,
            invite_secret,
            actor_pubkey,
            name,
            color,
            position,
            permissions,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            if vault.is_any_device_pubkey_revoked(&canon_actor) {
                send_error_and_finish(&mut send, "DECK_UNAUTHORIZED: Device subkey has been revoked.".to_string()).await; return;
            }
            let ts_str = auth_ts.to_string();
            let pos_str = position.to_string();
            let perms_json = serde_json::to_string(&permissions).unwrap_or_default();
            if let Err(reason) = verify_deck_action(&canon_actor, "create_role", &[&deck.deck_id, &invite_secret, &canon_actor, &name, &color, &pos_str, &perms_json, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            if !vault.resolve_member_permissions(&deck.deck_id, &canon_actor).map(|p| p.manage_roles).unwrap_or(false) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Missing Manage Roles permission.".to_string()).await; return;
            }
            match vault.create_deck_role(&deck.deck_id, &name, &color, position, &permissions) {
                Ok(_) => {
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &deck.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::UpdateRole {
            deck_id,
            invite_secret,
            actor_pubkey,
            role_id,
            name,
            color,
            position,
            permissions,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            if vault.is_any_device_pubkey_revoked(&canon_actor) {
                send_error_and_finish(&mut send, "DECK_UNAUTHORIZED: Device subkey has been revoked.".to_string()).await; return;
            }
            let ts_str = auth_ts.to_string();
            let pos_str = position.to_string();
            let perms_json = serde_json::to_string(&permissions).unwrap_or_default();
            if let Err(reason) = verify_deck_action(&canon_actor, "update_role", &[&deck.deck_id, &invite_secret, &canon_actor, &role_id, &name, &color, &pos_str, &perms_json, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            if !vault.resolve_member_permissions(&deck.deck_id, &canon_actor).map(|p| p.manage_roles).unwrap_or(false) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Missing Manage Roles permission.".to_string()).await; return;
            }
            match vault.update_deck_role(&deck.deck_id, &role_id, &name, &color, position, &permissions) {
                Ok(_) => {
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &deck.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::DeleteRole {
            deck_id,
            invite_secret,
            actor_pubkey,
            role_id,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(&canon_actor, "delete_role", &[&deck.deck_id, &invite_secret, &canon_actor, &role_id, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            if !vault.resolve_member_permissions(&deck.deck_id, &canon_actor).map(|p| p.manage_roles).unwrap_or(false) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Missing Manage Roles permission.".to_string()).await; return;
            }
            match vault.delete_deck_role(&deck.deck_id, &role_id) {
                Ok(()) => {
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &deck.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::AssignMemberRole {
            deck_id,
            invite_secret,
            actor_pubkey,
            target_pubkey,
            role_id,
            assigned,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let canon_target = canonical_ed25519_pubkey(&target_pubkey);
            let ts_str = auth_ts.to_string();
            let flag_str = if assigned { "1" } else { "0" };
            if let Err(reason) = verify_deck_action(&canon_actor, "assign_member_role", &[&deck.deck_id, &invite_secret, &canon_actor, &canon_target, &role_id, flag_str, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            if !vault.resolve_member_permissions(&deck.deck_id, &canon_actor).map(|p| p.manage_roles).unwrap_or(false) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Missing Manage Roles permission.".to_string()).await; return;
            }
            match vault.assign_member_role(&deck.deck_id, &canon_target, &role_id, assigned) {
                Ok(_) => {
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &deck.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::SetMemberOverride {
            deck_id,
            invite_secret,
            actor_pubkey,
            target_pubkey,
            allow,
            deny,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let canon_target = canonical_ed25519_pubkey(&target_pubkey);
            let ts_str = auth_ts.to_string();
            let allow_j = serde_json::to_string(&allow).unwrap_or_default();
            let deny_j = serde_json::to_string(&deny).unwrap_or_default();
            if let Err(reason) = verify_deck_action(&canon_actor, "set_member_override", &[&deck.deck_id, &invite_secret, &canon_actor, &canon_target, &allow_j, &deny_j, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            if !vault.resolve_member_permissions(&deck.deck_id, &canon_actor).map(|p| p.manage_roles).unwrap_or(false) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Missing Manage Roles permission.".to_string()).await; return;
            }
            match vault.set_member_override(&deck.deck_id, &canon_target, &allow, &deny) {
                Ok(_) => {
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &deck.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::UpdateDeckSettings {
            deck_id,
            invite_secret,
            actor_pubkey,
            name,
            description,
            allow_file_uploads,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let ts_str = auth_ts.to_string();
            let up_str = if allow_file_uploads { "1" } else { "0" };
            if let Err(reason) = verify_deck_action(&canon_actor, "update_deck_settings", &[&deck.deck_id, &invite_secret, &canon_actor, &name, &description, up_str, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            let perms = vault.resolve_member_permissions(&deck.deck_id, &canon_actor).unwrap_or_default();
            if !(perms.manage_roles || perms.manage_channels) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Insufficient permissions to update Deck settings.".to_string()).await; return;
            }
            match vault.update_deck_settings(&deck.deck_id, &name, &description, allow_file_uploads) {
                Ok(updated) => {
                    let ev = make_signed_metadata_update(&vault, &updated);
                    deck_state.broadcast_event(&updated.deck_id, ev).await;
                    emit_deck_updated(&app, &updated);
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &updated.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::AddVoiceChannel {
            deck_id,
            invite_secret,
            actor_pubkey,
            channel,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(&canon_actor, "add_voice_channel", &[&deck.deck_id, &invite_secret, &canon_actor, &channel, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            if !vault.resolve_member_permissions(&deck.deck_id, &canon_actor).map(|p| p.manage_channels).unwrap_or(false) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Missing Manage Channels permission.".to_string()).await; return;
            }
            match vault.add_deck_voice_channel(&deck.deck_id, &channel) {
                Ok(updated) => {
                    emit_deck_updated(&app, &updated);
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &updated.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
        }
        DeckFrame::DeleteVoiceChannel {
            deck_id,
            invite_secret,
            actor_pubkey,
            channel,
            auth_ts,
            sig,
        } => {
            let deck = match authorize_host_deck(&vault, &deck_id, &invite_secret, transport_tag, pinned_deck_id) {
                Ok(d) => d,
                Err(reason) => { send_error_and_finish(&mut send, reason).await; return; }
            };
            let canon_actor = canonical_ed25519_pubkey(&actor_pubkey);
            let ts_str = auth_ts.to_string();
            if let Err(reason) = verify_deck_action(&canon_actor, "delete_voice_channel", &[&deck.deck_id, &invite_secret, &canon_actor, &channel, &ts_str], &sig) {
                send_error_and_finish(&mut send, reason).await; return;
            }
            if !vault.resolve_member_permissions(&deck.deck_id, &canon_actor).map(|p| p.manage_channels).unwrap_or(false) {
                send_error_and_finish(&mut send, "DECK_FORBIDDEN: Missing Manage Channels permission.".to_string()).await; return;
            }
            match vault.delete_deck_voice_channel(&deck.deck_id, &channel) {
                Ok(updated) => {
                    remove_voice_channel_participants(&deck_state, &app, &updated.deck_id, &channel).await;
                    emit_deck_updated(&app, &updated);
                    broadcast_permissions_snapshot(&vault, &deck_state, &app, &updated.deck_id).await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
                    send.finish_stream().await;
                }
                Err(e) => send_error_and_finish(&mut send, e).await,
            }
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
        DeckFrame::FileOffer {
            deck_id,
            invite_secret,
            transfer_id,
            message_id,
            channel,
            file_name,
            size_bytes,
            mime_type,
            sha256_hex,
            sender_pubkey,
            sender_alias,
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
                    let _ = write_frame(
                        &mut send,
                        &DeckFrame::FileAck {
                            transfer_id,
                            message_id,
                            ok: false,
                            saved_path: None,
                            error: Some(reason),
                        },
                    )
                    .await;
                    send.finish_stream().await;
                    return;
                }
            };
            let canon_sender = canonical_ed25519_pubkey(&sender_pubkey);
            if !canon_sender.is_empty() {
                if let Err(reason) =
                    vault.ensure_member_can_post(&deck.deck_id, &canon_sender, now_unix_secs())
                {
                    let _ = write_frame(
                        &mut send,
                        &DeckFrame::FileAck {
                            transfer_id,
                            message_id,
                            ok: false,
                            saved_path: None,
                            error: Some(reason),
                        },
                    )
                    .await;
                    send.finish_stream().await;
                    return;
                }
            }
            let can_upload = if canon_sender.is_empty() {
                false
            } else {
                vault
                    .resolve_member_permissions(&deck.deck_id, &canon_sender)
                    .map(|p| p.upload_files)
                    .unwrap_or(false)
            };
            if !can_upload {
                let msg = if !deck.allow_file_uploads {
                    "File uploads are disabled in this Deck.".to_string()
                } else {
                    "DECK_FORBIDDEN: Missing Upload Files permission.".to_string()
                };
                let _ = write_frame(
                    &mut send,
                    &DeckFrame::FileAck {
                        transfer_id,
                        message_id,
                        ok: false,
                        saved_path: None,
                        error: Some(msg),
                    },
                )
                .await;
                send.finish_stream().await;
                return;
            }
            if size_bytes > MAX_FILE_TRANSFER_BYTES {
                let _ = write_frame(
                    &mut send,
                    &DeckFrame::FileAck {
                        transfer_id,
                        message_id,
                        ok: false,
                        saved_path: None,
                        error: Some("File exceeds 500 MB limit.".to_string()),
                    },
                )
                .await;
                send.finish_stream().await;
                return;
            }
            let dl_dir = app
                .as_ref()
                .and_then(|h| h.path().download_dir().ok())
                .unwrap_or_else(std::env::temp_dir);
            let _ = std::fs::create_dir_all(&dl_dir);
            let clean_name = sanitize_download_filename(&file_name);
            let resolved_mime = infer_mime_type(&clean_name, Some(&mime_type));
            let msg_id_opt = if message_id.trim().is_empty() {
                None
            } else {
                Some(message_id.clone())
            };
            let final_path = unique_download_path(&dl_dir, &clean_name);
            let part_path = final_path.with_extension(format!(
                "{}.part",
                final_path.extension().and_then(|e| e.to_str()).unwrap_or("np")
            ));
            let mut part_guard = PartFileGuard::new(part_path.clone());
            // Buffer offer metadata in case FileOffer arrives before PostMessage
            if !message_id.trim().is_empty() {
                deck_state
                    .buffer_pending_attachment(
                        &deck_id,
                        &message_id,
                        PendingAttachmentPatch {
                            transfer_id: transfer_id.clone(),
                            file_name: Some(clean_name.clone()),
                            size_bytes: Some(size_bytes),
                            mime_type: Some(resolved_mime.clone()),
                            sha256_hex: Some(sha256_hex.clone()),
                            local_path: None,
                        },
                    )
                    .await;
            }
            let mut file = match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part_path)
                .await
            {
                Ok(f) => f,
                Err(e) => {
                    let _ = write_frame(
                        &mut send,
                        &DeckFrame::FileAck {
                            transfer_id,
                            message_id,
                            ok: false,
                            saved_path: None,
                            error: Some(format!("Failed creating file: {e}")),
                        },
                    )
                    .await;
                    send.finish_stream().await;
                    return;
                }
            };

            let mut hasher = Sha256::new();
            let mut received: u64 = 0;
            let mut failed_err: Option<String> = None;

            loop {
                match read_frame(&mut recv).await {
                    Ok(Some(DeckFrame::FileChunk { data_b64, .. })) => {
                        let Ok(bytes) = B64.decode(data_b64.trim()) else {
                            failed_err = Some("Corrupt base64 file chunk.".to_string());
                            break;
                        };
                        if received + bytes.len() as u64 > MAX_FILE_TRANSFER_BYTES {
                            failed_err = Some("Incoming file exceeded 500 MB cap.".to_string());
                            break;
                        }
                        if let Err(e) = file.write_all(&bytes).await {
                            failed_err = Some(format!("Disk write error: {e}"));
                            break;
                        }
                        hasher.update(&bytes);
                        received += bytes.len() as u64;
                        if let Some(ref handle) = app {
                            let _ = handle.emit(
                                "file_transfer_progress",
                                FileTransferProgressEvent {
                                    transfer_id: transfer_id.clone(),
                                    message_id: msg_id_opt.clone(),
                                    direction: "rx".to_string(),
                                    file_name: clean_name.clone(),
                                    transferred_bytes: received,
                                    total_bytes: size_bytes,
                                    status: "active".to_string(),
                                    saved_path: None,
                                    sha256_verified: false,
                                    sha256_hex: None,
                                    error: None,
                                    target_id: deck_id.clone(),
                                },
                            );
                        }
                    }
                    Ok(Some(DeckFrame::FileComplete { .. })) => break,
                    Ok(None) => {
                        failed_err = Some("Stream closed before file completion.".to_string());
                        break;
                    }
                    Ok(Some(_)) => {
                        failed_err = Some("Unexpected frame during file transfer.".to_string());
                        break;
                    }
                    Err(e) => {
                        failed_err = Some(e);
                        break;
                    }
                }
            }

            let _ = file.flush().await;
            drop(file);

            let actual_hex = hex_lower(&hasher.finalize());
            if failed_err.is_none()
                && !sha256_hex.trim().is_empty()
                && actual_hex != sha256_hex.trim().to_ascii_lowercase()
            {
                failed_err = Some("SHA-256 checksum mismatch; discarded file.".to_string());
            }

            if let Some(err) = failed_err {
                part_guard.cleanup_now();
                if let Some(ref handle) = app {
                    let _ = handle.emit(
                        "file_transfer_progress",
                        FileTransferProgressEvent {
                            transfer_id: transfer_id.clone(),
                            message_id: msg_id_opt.clone(),
                            direction: "rx".to_string(),
                            file_name: clean_name,
                            transferred_bytes: received,
                            total_bytes: size_bytes,
                            status: "error".to_string(),
                            saved_path: None,
                            sha256_verified: false,
                            sha256_hex: None,
                            error: Some(err.clone()),
                            target_id: deck_id,
                        },
                    );
                }
                let _ = write_frame(
                    &mut send,
                    &DeckFrame::FileAck {
                        transfer_id,
                        message_id,
                        ok: false,
                        saved_path: None,
                        error: Some(err),
                    },
                )
                .await;
            } else if let Err(e) = tokio::fs::rename(&part_path, &final_path).await {
                let err = format!("Failed to finalize received file: {e}");
                let _ = write_frame(
                    &mut send,
                    &DeckFrame::FileAck {
                        transfer_id,
                        message_id,
                        ok: false,
                        saved_path: None,
                        error: Some(err),
                    },
                )
                .await;
            } else {
                part_guard.commit();
                let saved_str = final_path.to_string_lossy().to_string();
                if !message_id.trim().is_empty() {
                    let updated = vault
                        .update_deck_attachment_state(
                            &message_id,
                            &deck_id,
                            &transfer_id,
                            Some(&actual_hex),
                            Some(&saved_str),
                        )
                        .unwrap_or(false);
                    if !updated {
                        deck_state
                            .buffer_pending_attachment(
                                &deck_id,
                                &message_id,
                                PendingAttachmentPatch {
                                    transfer_id: transfer_id.clone(),
                                    file_name: Some(clean_name.clone()),
                                    size_bytes: Some(size_bytes),
                                    mime_type: Some(resolved_mime.clone()),
                                    sha256_hex: Some(actual_hex.clone()),
                                    local_path: Some(saved_str.clone()),
                                },
                            )
                            .await;
                    }
                }
                if let Some(ref handle) = app {
                    let ev = FileTransferProgressEvent {
                        transfer_id: transfer_id.clone(),
                        message_id: msg_id_opt.clone(),
                        direction: "rx".to_string(),
                        file_name: clean_name.clone(),
                        transferred_bytes: received,
                        total_bytes: size_bytes,
                        status: "completed".to_string(),
                        saved_path: Some(saved_str.clone()),
                        sha256_verified: !sha256_hex.trim().is_empty()
                            && actual_hex == sha256_hex.trim().to_ascii_lowercase(),
                        sha256_hex: Some(actual_hex.clone()),
                        error: None,
                        target_id: deck_id.clone(),
                    };
                    let _ = handle.emit("file_transfer_progress", &ev);
                    let _ = handle.emit("file_transfer_complete", &ev);
                }
                let _ = write_frame(
                    &mut send,
                    &DeckFrame::FileAck {
                        transfer_id: transfer_id.clone(),
                        message_id: message_id.clone(),
                        ok: true,
                        saved_path: Some(saved_str),
                        error: None,
                    },
                )
                .await;

                // Rebroadcast verified member upload to all subscribed Deck peers
                let bcast_state = deck_state.clone();
                let bcast_path = final_path.clone();
                let bcast_deck_id = deck_id.clone();
                let bcast_channel = channel.clone();
                let bcast_transfer_id = transfer_id.clone();
                let bcast_message_id = message_id.clone();
                let bcast_name = clean_name.clone();
                let bcast_mime = resolved_mime.clone();
                let bcast_sha = actual_hex.clone();
                let bcast_sender_pk = canon_sender.clone();
                let bcast_sender_alias = sender_alias.clone();
                tokio::spawn(async move {
                    if let Ok(mut rf) = tokio::fs::File::open(&bcast_path).await {
                        bcast_state
                            .broadcast_event(
                                &bcast_deck_id,
                                DeckBroadcastEvent::FileOffer {
                                    deck_id: bcast_deck_id.clone(),
                                    channel: bcast_channel,
                                    transfer_id: bcast_transfer_id.clone(),
                                    message_id: bcast_message_id.clone(),
                                    file_name: bcast_name,
                                    size_bytes: received,
                                    mime_type: bcast_mime,
                                    sha256_hex: bcast_sha,
                                    sender_pubkey: bcast_sender_pk,
                                    sender_alias: bcast_sender_alias,
                                },
                            )
                            .await;
                        let mut rbuf = vec![0u8; FILE_CHUNK_BYTES];
                        let mut seq: u64 = 0;
                        loop {
                            match rf.read(&mut rbuf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    bcast_state
                                        .broadcast_event(
                                            &bcast_deck_id,
                                            DeckBroadcastEvent::FileChunk {
                                                transfer_id: bcast_transfer_id.clone(),
                                                seq,
                                                data_b64: B64.encode(&rbuf[..n]),
                                            },
                                        )
                                        .await;
                                    seq += 1;
                                }
                            }
                        }
                        bcast_state
                            .broadcast_event(
                                &bcast_deck_id,
                                DeckBroadcastEvent::FileComplete {
                                    transfer_id: bcast_transfer_id,
                                    message_id: bcast_message_id,
                                },
                            )
                            .await;
                    }
                });
            }
            send.finish_stream().await;
        }
        DeckFrame::DeviceRevoked {
            deck_id,
            invite_secret,
            cert,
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
            match vault.record_remote_device_revocation(&cert) {
                Ok(_) => {
                    if let Some(ref handle) = app {
                        let _ = handle.emit("device_revoked", &cert);
                    }
                    deck_state
                        .broadcast_event(
                            &deck.deck_id,
                            DeckBroadcastEvent::DeviceRevoked {
                                deck_id: deck.deck_id.clone(),
                                cert,
                            },
                        )
                        .await;
                    let _ = write_frame(&mut send, &DeckFrame::Ack).await;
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

pub fn emit_deck_permissions(app: &Option<AppHandle>, snapshot: &DeckPermissionsSnapshot) {
    if let Some(handle) = app {
        let _ = handle.emit("deck_permissions_updated", snapshot);
    }
}

pub async fn broadcast_permissions_snapshot(
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    app: &Option<AppHandle>,
    deck_id: &str,
) {
    if let Ok(snapshot) = vault.load_permissions_snapshot(deck_id) {
        emit_deck_permissions(app, &snapshot);
        deck_state
            .broadcast_event(deck_id, DeckBroadcastEvent::PermissionsSnapshot(snapshot))
            .await;
    }
}

pub async fn remove_voice_channel_participants(
    deck_state: &Arc<DeckState>,
    app: &Option<AppHandle>,
    deck_id: &str,
    channel: &str,
) {
    let slug = VaultState::normalize_channel_slug(channel);
    let (removed_pks, participants) = {
        let mut guard = deck_state.voice_rosters.write().await;
        let map = guard.entry(deck_id.to_string()).or_default();
        let to_remove: Vec<String> = map
            .iter()
            .filter(|(_, p)| VaultState::normalize_channel_slug(&p.channel) == slug)
            .map(|(pk, _)| pk.clone())
            .collect();
        for pk in &to_remove {
            map.remove(pk);
        }
        let mut list: Vec<VoiceParticipant> = map.values().cloned().collect();
        list.sort_by(|a, b| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()));
        (to_remove, list)
    };
    for pk in removed_pks {
        deck_state.clear_remote_speaking_peer(deck_id, &pk, app).await;
    }
    emit_voice_roster(app, deck_id, &participants);
    deck_state
        .broadcast_event(
            deck_id,
            DeckBroadcastEvent::VoiceRosterSync {
                deck_id: deck_id.to_string(),
                participants,
            },
        )
        .await;
}

fn emit_voice_speaking(
    app: &Option<AppHandle>,
    deck_id: &str,
    channel: &str,
    pubkey: &str,
    speaking: bool,
) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "voice_speaking_update",
            VoiceSpeakingEvent {
                deck_id: deck_id.to_string(),
                channel: channel.to_string(),
                pubkey: canonical_ed25519_pubkey(pubkey),
                speaking,
            },
        );
    }
}

fn emit_typing_update(
    app: &Option<AppHandle>,
    scope: &str,
    target_id: &str,
    channel: Option<&str>,
    sender_pubkey: &str,
    sender_alias: &str,
    is_typing: bool,
) {
    if let Some(handle) = app {
        let _ = handle.emit(
            "typing_update",
            TypingUpdateEvent {
                scope: scope.to_string(),
                target_id: target_id.to_string(),
                channel: channel.map(|c| c.to_string()),
                sender_pubkey: canonical_ed25519_pubkey(sender_pubkey),
                sender_alias: sender_alias.to_string(),
                is_typing,
            },
        );
    }
}

fn ensure_remote_speaking_reaper(
    remote_speaking: Arc<RwLock<RemoteSpeakingMap>>,
    running: Arc<AtomicBool>,
    app: Option<AppHandle>,
) {
    if running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (expired, empty) = {
                let mut guard = remote_speaking.write().await;
                let exp = guard.collect_expired(Instant::now());
                (exp, guard.is_empty())
            };
            for (deck_id, channel, pubkey) in expired {
                emit_voice_speaking(&app, &deck_id, &channel, &pubkey, false);
            }
            if empty {
                running.store(false, Ordering::Release);
                // Re-check once in case a new entry arrived right before clearing `running`.
                let still_empty = remote_speaking.read().await.is_empty();
                if still_empty
                    || running
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                {
                    break;
                }
            }
        }
    });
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
            spawn_live_video_uni_reader(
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
            allow_file_uploads,
            voice_channels,
            roles,
            member_roles,
            member_overrides,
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
            allow_file_uploads,
            voice_channels,
            roles,
            member_roles,
            member_overrides,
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
    let perm_snap = DeckPermissionsSnapshot {
        deck_id: saved_deck.deck_id.clone(),
        roles: snapshot.12,
        member_roles: snapshot.13,
        overrides: snapshot.14,
        allow_file_uploads: snapshot.10,
        voice_channels: if mode == "ghost" {
            Vec::new()
        } else if snapshot.11.is_empty() {
            vec!["voice-1".to_string()]
        } else {
            snapshot.11
        },
    };
    let _ = vault.apply_permissions_snapshot(&perm_snap);
    let saved_deck = vault.get_deck(&saved_deck.deck_id).ok().flatten().unwrap_or(saved_deck);
    emit_deck_members(&app, &saved_deck.deck_id, &snapshot.6);
    emit_deck_permissions(&app, &perm_snap);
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
    if vault.is_any_device_pubkey_revoked(&canon_host) {
        return Err("DECK_UNAUTHORIZED: Host device subkey has been revoked".to_string());
    }
    verify_deck_action(&canon_host, kind, fields, sig)?;
    match vault.get_deck_owner_pubkey(deck_id) {
        Some(owner_pk) => {
            if canonical_ed25519_pubkey(&owner_pk) != canon_host {
                return Err("DECK_UNAUTHORIZED: Frame signer is not the Deck owner".to_string());
            }
        }
        None => {
            // Pin the first verified owner signer if not yet recorded (legacy upgraded Decks).
            vault.pin_deck_owner_pubkey(deck_id, &canon_host);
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
                allow_file_uploads,
                voice_channels,
                roles,
                member_roles,
                member_overrides,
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
                let perm_snap = DeckPermissionsSnapshot {
                    deck_id: deck_id.to_string(),
                    roles,
                    member_roles,
                    overrides: member_overrides,
                    allow_file_uploads,
                    voice_channels,
                };
                if vault.apply_permissions_snapshot(&perm_snap).is_ok() {
                    emit_deck_permissions(app, &perm_snap);
                    if let Ok(Some(refreshed)) = vault.get_deck(deck_id) {
                        emit_deck_updated(app, &refreshed);
                    }
                }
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

    struct PendingRxFile {
        file: tokio::fs::File,
        part_path: std::path::PathBuf,
        part_guard: PartFileGuard,
        final_path: std::path::PathBuf,
        hasher: Sha256,
        expected_sha: String,
        file_name: String,
        mime_type: String,
        size_bytes: u64,
        received: u64,
        deck_id: String,
        message_id: String,
    }
    let mut active_rx_files: HashMap<String, PendingRxFile> = HashMap::new();

    while let Ok(Some(frame)) = read_frame(&mut recv).await {
        match frame {
            DeckFrame::FileOffer {
                deck_id: f_deck_id,
                transfer_id,
                message_id,
                file_name,
                size_bytes,
                mime_type,
                sha256_hex,
                ..
            } => {
                if f_deck_id != deck_id || size_bytes > MAX_FILE_TRANSFER_BYTES || active_rx_files.len() >= 8 {
                    continue;
                }
                let clean_name = sanitize_download_filename(&file_name);
                let resolved_mime = infer_mime_type(&clean_name, Some(&mime_type));
                if !message_id.trim().is_empty() {
                    deck_state
                        .buffer_pending_attachment(
                            &f_deck_id,
                            &message_id,
                            PendingAttachmentPatch {
                                transfer_id: transfer_id.clone(),
                                file_name: Some(clean_name.clone()),
                                size_bytes: Some(size_bytes),
                                mime_type: Some(resolved_mime.clone()),
                                sha256_hex: Some(sha256_hex.trim().to_ascii_lowercase()),
                                local_path: None,
                            },
                        )
                        .await;
                }
                // Skip if we already hold a saved local copy for this attachment (e.g., sender receiving host rebroadcast)
                if !message_id.trim().is_empty()
                    && vault.has_deck_attachment_saved(&message_id, &f_deck_id, &transfer_id)
                {
                    continue;
                }
                let dl_dir = app
                    .as_ref()
                    .and_then(|h| h.path().download_dir().ok())
                    .unwrap_or_else(std::env::temp_dir);
                let _ = std::fs::create_dir_all(&dl_dir);
                let final_path = unique_download_path(&dl_dir, &clean_name);
                let part_path = final_path.with_extension(format!(
                    "{}.part",
                    final_path.extension().and_then(|e| e.to_str()).unwrap_or("np")
                ));
                if let Ok(file) = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&part_path)
                    .await
                {
                    let part_guard = PartFileGuard::new(part_path.clone());
                    active_rx_files.insert(
                        transfer_id,
                        PendingRxFile {
                            file,
                            part_path,
                            part_guard,
                            final_path,
                            hasher: Sha256::new(),
                            expected_sha: sha256_hex.trim().to_ascii_lowercase(),
                            file_name: clean_name,
                            mime_type: resolved_mime,
                            size_bytes,
                            received: 0,
                            deck_id: f_deck_id,
                            message_id,
                        },
                    );
                }
            }
            DeckFrame::FileChunk {
                transfer_id,
                data_b64,
                ..
            } => {
                if let Some(rx) = active_rx_files.get_mut(&transfer_id) {
                    if let Ok(bytes) = B64.decode(data_b64.trim()) {
                        rx.received += bytes.len() as u64;
                        if rx.received <= MAX_FILE_TRANSFER_BYTES && rx.file.write_all(&bytes).await.is_ok() {
                            rx.hasher.update(&bytes);
                            if let Some(handle) = app {
                                let msg_id_opt = if rx.message_id.trim().is_empty() {
                                    None
                                } else {
                                    Some(rx.message_id.clone())
                                };
                                let _ = handle.emit(
                                    "file_transfer_progress",
                                    FileTransferProgressEvent {
                                        transfer_id: transfer_id.clone(),
                                        message_id: msg_id_opt,
                                        direction: "rx".to_string(),
                                        file_name: rx.file_name.clone(),
                                        transferred_bytes: rx.received,
                                        total_bytes: rx.size_bytes,
                                        status: "active".to_string(),
                                        saved_path: None,
                                        sha256_verified: false,
                                        sha256_hex: None,
                                        error: None,
                                        target_id: rx.deck_id.clone(),
                                    },
                                );
                            }
                        } else {
                            let _ = tokio::fs::remove_file(&rx.part_path).await;
                            active_rx_files.remove(&transfer_id);
                        }
                    }
                }
            }
            DeckFrame::FileComplete {
                transfer_id,
                message_id: complete_msg_id,
            } => {
                if let Some(mut rx) = active_rx_files.remove(&transfer_id) {
                    let _ = rx.file.flush().await;
                    drop(rx.file);
                    let eff_msg_id = if rx.message_id.trim().is_empty() {
                        complete_msg_id
                    } else {
                        rx.message_id
                    };
                    let msg_id_opt = if eff_msg_id.trim().is_empty() {
                        None
                    } else {
                        Some(eff_msg_id.clone())
                    };
                    let actual_sha = hex_lower(&rx.hasher.finalize());
                    let verified = actual_sha == rx.expected_sha;
                    if verified && tokio::fs::rename(&rx.part_path, &rx.final_path).await.is_ok() {
                        rx.part_guard.commit();
                        let saved_str = rx.final_path.to_string_lossy().to_string();
                        if !eff_msg_id.trim().is_empty() {
                            let updated = vault
                                .update_deck_attachment_state(
                                    &eff_msg_id,
                                    &rx.deck_id,
                                    &transfer_id,
                                    Some(&actual_sha),
                                    Some(&saved_str),
                                )
                                .unwrap_or(false);
                            if !updated {
                                deck_state
                                    .buffer_pending_attachment(
                                        &rx.deck_id,
                                        &eff_msg_id,
                                        PendingAttachmentPatch {
                                            transfer_id: transfer_id.clone(),
                                            file_name: Some(rx.file_name.clone()),
                                            size_bytes: Some(rx.size_bytes),
                                            mime_type: Some(rx.mime_type.clone()),
                                            sha256_hex: Some(actual_sha.clone()),
                                            local_path: Some(saved_str.clone()),
                                        },
                                    )
                                    .await;
                            }
                        }
                        if let Some(handle) = app {
                            let ev = FileTransferProgressEvent {
                                transfer_id,
                                message_id: msg_id_opt,
                                direction: "rx".to_string(),
                                file_name: rx.file_name,
                                transferred_bytes: rx.received,
                                total_bytes: rx.size_bytes,
                                status: "completed".to_string(),
                                saved_path: Some(saved_str),
                                sha256_verified: !rx.expected_sha.is_empty()
                                    && actual_sha == rx.expected_sha,
                                sha256_hex: Some(actual_sha),
                                error: None,
                                target_id: rx.deck_id,
                            };
                            let _ = handle.emit("file_transfer_progress", &ev);
                            let _ = handle.emit("file_transfer_complete", &ev);
                        }
                    } else {
                        rx.part_guard.cleanup_now();
                        if let Some(handle) = app {
                            let _ = handle.emit(
                                "file_transfer_progress",
                                FileTransferProgressEvent {
                                    transfer_id,
                                    message_id: msg_id_opt,
                                    direction: "rx".to_string(),
                                    file_name: rx.file_name,
                                    transferred_bytes: rx.received,
                                    total_bytes: rx.size_bytes,
                                    status: "error".to_string(),
                                    saved_path: None,
                                    sha256_verified: false,
                                    sha256_hex: None,
                                    error: Some("SHA-256 verification failed on received Deck file.".to_string()),
                                    target_id: rx.deck_id,
                                },
                            );
                        }
                    }
                }
            }
            DeckFrame::BroadcastMessage { mut message } => {
                let pending = deck_state
                    .take_pending_attachments(&message.deck_id, &message.id)
                    .await;
                if !pending.is_empty() {
                    merge_pending_attachments(&mut message.attachments, pending);
                }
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
            DeckFrame::Typing {
                deck_id: did,
                channel,
                sender_pubkey,
                sender_alias,
                is_typing,
                ..
            } => {
                emit_typing_update(
                    app,
                    "deck",
                    &did,
                    Some(&channel),
                    &sender_pubkey,
                    &sender_alias,
                    is_typing,
                );
            }
            DeckFrame::PermissionsSnapshot { snapshot } => {
                if vault.apply_permissions_snapshot(&snapshot).is_ok() {
                    emit_deck_permissions(app, &snapshot);
                    if let Ok(Some(updated)) = vault.get_deck(&snapshot.deck_id) {
                        emit_deck_updated(app, &updated);
                    }
                }
            }
            DeckFrame::DeviceRevoked { cert, .. } => {
                if vault.record_remote_device_revocation(&cert).is_ok() {
                    if let Some(handle) = app {
                        let _ = handle.emit("device_revoked", &cert);
                    }
                }
            }
            _ => {}
        }
    }
    // Drain any unfinished RX transfers so PartFileGuard removes lingering `.part` files on disconnect
    for (_, mut rx) in active_rx_files.drain() {
        rx.part_guard.cleanup_now();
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
    let atts_json = serde_json::to_string(&message.attachments).unwrap_or_else(|_| "[]".to_string());
    let exp_str = message.expires_at.map(|v| v.to_string()).unwrap_or_default();
    let embed_str = message.embed_json.as_deref().unwrap_or("");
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
            &atts_json,
            &exp_str,
            embed_str,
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

pub async fn send_create_role_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    name: &str,
    color: &str,
    position: i64,
    permissions: &DeckPermissions,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let pos_str = position.to_string();
    let perms_json = serde_json::to_string(permissions).unwrap_or_default();
    let sig = sign_with_vault(vault, "create_role", &[&deck.deck_id, &deck.invite_secret, &canon_actor, name, color, &pos_str, &perms_json, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::CreateRole {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            name: name.to_string(),
            color: color.to_string(),
            position,
            permissions: permissions.clone(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_update_role_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    role_id: &str,
    name: &str,
    color: &str,
    position: i64,
    permissions: &DeckPermissions,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let pos_str = position.to_string();
    let perms_json = serde_json::to_string(permissions).unwrap_or_default();
    let sig = sign_with_vault(vault, "update_role", &[&deck.deck_id, &deck.invite_secret, &canon_actor, role_id, name, color, &pos_str, &perms_json, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::UpdateRole {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            role_id: role_id.to_string(),
            name: name.to_string(),
            color: color.to_string(),
            position,
            permissions: permissions.clone(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_delete_role_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    role_id: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(vault, "delete_role", &[&deck.deck_id, &deck.invite_secret, &canon_actor, role_id, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::DeleteRole {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            role_id: role_id.to_string(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_assign_member_role_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    target_pubkey: &str,
    role_id: &str,
    assigned: bool,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let canon_target = canonical_ed25519_pubkey(target_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let flag_str = if assigned { "1" } else { "0" };
    let sig = sign_with_vault(vault, "assign_member_role", &[&deck.deck_id, &deck.invite_secret, &canon_actor, &canon_target, role_id, flag_str, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::AssignMemberRole {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            target_pubkey: canon_target,
            role_id: role_id.to_string(),
            assigned,
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_set_member_override_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    target_pubkey: &str,
    allow: &DeckPermissions,
    deny: &DeckPermissions,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let canon_target = canonical_ed25519_pubkey(target_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let allow_j = serde_json::to_string(allow).unwrap_or_default();
    let deny_j = serde_json::to_string(deny).unwrap_or_default();
    let sig = sign_with_vault(vault, "set_member_override", &[&deck.deck_id, &deck.invite_secret, &canon_actor, &canon_target, &allow_j, &deny_j, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::SetMemberOverride {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            target_pubkey: canon_target,
            allow: allow.clone(),
            deny: deny.clone(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_update_deck_settings_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    name: &str,
    description: &str,
    allow_file_uploads: bool,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let up_str = if allow_file_uploads { "1" } else { "0" };
    let sig = sign_with_vault(vault, "update_deck_settings", &[&deck.deck_id, &deck.invite_secret, &canon_actor, name, description, up_str, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::UpdateDeckSettings {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            name: name.to_string(),
            description: description.to_string(),
            allow_file_uploads,
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_add_voice_channel_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    channel: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(vault, "add_voice_channel", &[&deck.deck_id, &deck.invite_secret, &canon_actor, channel, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::AddVoiceChannel {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            channel: channel.to_string(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_delete_voice_channel_to_host(
    deck: &VaultDeck,
    actor_pubkey: &str,
    channel: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    let canon_actor = canonical_ed25519_pubkey(actor_pubkey);
    let auth_ts = now_unix_secs();
    let ts_str = auth_ts.to_string();
    let sig = sign_with_vault(vault, "delete_voice_channel", &[&deck.deck_id, &deck.invite_secret, &canon_actor, channel, &ts_str])?;
    match send_frame_to_host(
        deck,
        DeckFrame::DeleteVoiceChannel {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            actor_pubkey: canon_actor,
            channel: channel.to_string(),
            auth_ts,
            sig,
        },
        vault,
        deck_state,
        tor_client_holder,
    ).await? {
        DeckFrame::Ack => Ok(()),
        other => Err(format!("Unexpected host response: {other:?}")),
    }
}

pub async fn send_typing_to_host(
    deck: &VaultDeck,
    channel: &str,
    sender_pubkey: &str,
    sender_alias: &str,
    is_typing: bool,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) {
    let timeout_dur = if deck.transport_mode.eq_ignore_ascii_case("ghost") {
        Duration::from_secs(8)
    } else {
        Duration::from_secs(3)
    };
    let clean_channel = channel.trim().to_ascii_lowercase();
    if clean_channel.is_empty() {
        return;
    }
    let frame = DeckFrame::Typing {
        deck_id: deck.deck_id.clone(),
        invite_secret: deck.invite_secret.clone(),
        channel: clean_channel,
        sender_pubkey: canonical_ed25519_pubkey(sender_pubkey),
        sender_alias: sender_alias.to_string(),
        is_typing,
    };
    let _ = tokio::time::timeout(timeout_dur, async {
        let Ok((mut send, mut recv)) = open_deck_bi_stream(
            &deck.transport_mode,
            &deck.host_endpoint_id,
            deck.host_addr_ticket.as_deref(),
            deck_state,
            tor_client_holder,
        )
        .await
        else {
            return;
        };
        if write_frame(&mut send, &frame).await.is_ok() {
            send.finish_stream().await;
            let _ = read_frame(&mut recv).await;
        }
    })
    .await;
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
    let (my_pk_check, _) = current_identity_pair(vault);
    if !my_pk_check.is_empty() {
        let can_connect = vault
            .resolve_member_permissions(&deck.deck_id, &my_pk_check)
            .map(|p| p.connect_voice)
            .unwrap_or(false);
        if !can_connect {
            return Err("DECK_FORBIDDEN: Missing Connect Voice permission.".to_string());
        }
    }
    if !deck.voice_channels.is_empty() && !deck.voice_channels.contains(&clean_channel) {
        return Err(format!("Unknown voice channel: {clean_channel}"));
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
        deck_state.clear_all_remote_speaking(&app).await;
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
                        camera_on: false,
                        screen_sharing: false,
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
                pubkey: raw_pk.clone(),
                alias,
                channel: clean_channel.clone(),
                muted: false,
                deafened: false,
                camera_on: false,
                screen_sharing: false,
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
        native_capture_active: false,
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
    deck_state.clear_all_remote_speaking(&app).await;
    let (raw_pk, alias) = current_identity_pair(vault);
    let participants = deck_state
        .update_voice_participant(
            &session.deck_id,
            VoiceParticipant {
                pubkey: raw_pk.clone(),
                alias,
                channel: session.channel.clone(),
                muted: session.muted,
                deafened: session.deafened,
                camera_on: false,
                screen_sharing: false,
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
                pubkey: raw_pk.clone(),
                alias,
                channel: channel.clone(),
                muted,
                deafened,
                camera_on: false,
                screen_sharing: false,
            },
            true,
        )
        .await;
    emit_voice_roster(&app, &deck_id, &participants);
    if deafened {
        deck_state.clear_all_remote_speaking(&app).await;
    } else if muted {
        deck_state
            .clear_remote_speaking_peer(&deck_id, &raw_pk, &app)
            .await;
    }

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
        native_capture_active: false,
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

pub async fn send_voice_pcm_bytes(
    pcm_bytes: &[u8],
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
    let (raw_pk, _) = current_identity_pair(vault);
    let canon_pk = canonical_ed25519_pubkey(&raw_pk);
    if !canon_pk.is_empty() {
        let can_speak = vault
            .resolve_member_permissions(&deck_id, &canon_pk)
            .map(|p| p.speak_voice)
            .unwrap_or(false);
        if !can_speak {
            return Ok(());
        }
    }
    let datagram = Bytes::from(pack_voice_datagram(
        &key,
        &deck_id,
        &channel,
        &canon_pk,
        level,
        pcm_bytes,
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

pub async fn send_voice_audio_frame_inner(
    pcm_b64: &str,
    level: u8,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
) -> Result<(), String> {
    let pcm_bytes = B64
        .decode(pcm_b64.trim())
        .map_err(|e| format!("Invalid PCM base64 frame: {e}"))?;
    send_voice_pcm_bytes(&pcm_bytes, level, vault, deck_state).await
}

pub async fn send_file_over_deck_inner(
    deck: &VaultDeck,
    channel: &str,
    file_path: &std::path::Path,
    display_name: &str,
    message_id: Option<&str>,
    transfer_id_override: Option<&str>,
    mime_type: Option<&str>,
    sender_local_path: Option<&str>,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
    app: &AppHandle,
) -> Result<String, String> {
    let clean_name = sanitize_download_filename(display_name);
    let resolved_mime = infer_mime_type(&clean_name, mime_type);
    let transfer_id = transfer_id_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("ft_{}_{}", now_unix_ms(), random_hex_token(4)));
    let message_id_str = message_id.unwrap_or("").trim().to_string();
    let msg_id_opt = if message_id_str.is_empty() {
        None
    } else {
        Some(message_id_str.clone())
    };

    let emit_tx_error = |err: &str, total_bytes: u64, sent_bytes: u64| {
        eprintln!(
            "[FILE TX ERROR] deck={} file={} transfer={} msg={} err={err}",
            deck.deck_id, clean_name, transfer_id, message_id_str
        );
        let _ = app.emit(
            "file_transfer_progress",
            FileTransferProgressEvent {
                transfer_id: transfer_id.clone(),
                message_id: msg_id_opt.clone(),
                direction: "tx".to_string(),
                file_name: clean_name.clone(),
                transferred_bytes: sent_bytes,
                total_bytes,
                status: "error".to_string(),
                saved_path: None,
                sha256_verified: false,
                sha256_hex: None,
                error: Some(err.to_string()),
                target_id: deck.deck_id.clone(),
            },
        );
    };

    let meta = tokio::fs::metadata(file_path).await.map_err(|e| {
        let msg = format!("Cannot read file: {e}");
        emit_tx_error(&msg, 0, 0);
        msg
    })?;
    let size_bytes = meta.len();
    if size_bytes > MAX_FILE_TRANSFER_BYTES {
        let msg = "File exceeds 500 MB hard size limit.".to_string();
        emit_tx_error(&msg, size_bytes, 0);
        return Err(msg);
    }

    // Check Deck-wide setting and member upload permissions BEFORE dialing or local staging
    let (sender_pubkey, sender_alias) = current_identity_pair(vault);
    if !sender_pubkey.is_empty() {
        let can_upload = vault
            .resolve_member_permissions(&deck.deck_id, &sender_pubkey)
            .map(|p| p.upload_files)
            .unwrap_or(false);
        if !can_upload {
            let msg = if !deck.allow_file_uploads {
                "File uploads are disabled in this Deck.".to_string()
            } else {
                "DECK_FORBIDDEN: Missing Upload Files permission.".to_string()
            };
            emit_tx_error(&msg, size_bytes, 0);
            return Err(msg);
        }
    } else if !deck.allow_file_uploads {
        let msg = "File uploads are disabled in this Deck.".to_string();
        emit_tx_error(&msg, size_bytes, 0);
        return Err(msg);
    }

    // Stream SHA-256 pre-hash without loading entire file into memory
    let mut pre_file = tokio::fs::File::open(file_path).await.map_err(|e| {
        let msg = format!("Failed opening file: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FILE_CHUNK_BYTES];
    loop {
        let n = pre_file.read(&mut buf).await.map_err(|e| {
            let msg = format!("File read error: {e}");
            emit_tx_error(&msg, size_bytes, 0);
            msg
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256_hex = hex_lower(&hasher.finalize());
    drop(pre_file);

    // Host-local Deck transfer: never dial our own iroh EndpointId or .onion address.
    // Save/verify locally, update DB attachment, emit progress + completion, and broadcast frames to peers.
    if deck_state.is_local_deck_host(deck).await {
        let dl_dir = app
            .path()
            .download_dir()
            .ok()
            .unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&dl_dir);
        let final_path = unique_download_path(&dl_dir, &clean_name);
        let part_path = final_path.with_extension(format!(
            "{}.part",
            final_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("np")
        ));
        let mut part_guard = PartFileGuard::new(part_path.clone());
        let mut out_file = tokio::fs::File::create(&part_path).await.map_err(|e| {
            let msg = format!("Failed creating local file copy: {e}");
            emit_tx_error(&msg, size_bytes, 0);
            msg
        })?;
        let mut tx_file = tokio::fs::File::open(file_path).await.map_err(|e| {
            part_guard.cleanup_now();
            let msg = format!("Failed reopening file: {e}");
            emit_tx_error(&msg, size_bytes, 0);
            msg
        })?;

        deck_state
            .broadcast_event(
                &deck.deck_id,
                DeckBroadcastEvent::FileOffer {
                    deck_id: deck.deck_id.clone(),
                    channel: channel.to_string(),
                    transfer_id: transfer_id.clone(),
                    message_id: message_id_str.clone(),
                    file_name: clean_name.clone(),
                    size_bytes,
                    mime_type: resolved_mime.clone(),
                    sha256_hex: sha256_hex.clone(),
                    sender_pubkey: sender_pubkey.clone(),
                    sender_alias: sender_alias.clone(),
                },
            )
            .await;

        let mut verify_hasher = Sha256::new();
        let mut sent: u64 = 0;
        let mut seq: u64 = 0;
        loop {
            let n = match tx_file.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = tokio::fs::remove_file(&part_path).await;
                    let msg = format!("File read error: {e}");
                    emit_tx_error(&msg, size_bytes, sent);
                    return Err(msg);
                }
            };
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            if let Err(e) = out_file.write_all(chunk).await {
                let _ = tokio::fs::remove_file(&part_path).await;
                let msg = format!("Local disk write error: {e}");
                emit_tx_error(&msg, size_bytes, sent);
                return Err(msg);
            }
            verify_hasher.update(chunk);
            deck_state
                .broadcast_event(
                    &deck.deck_id,
                    DeckBroadcastEvent::FileChunk {
                        transfer_id: transfer_id.clone(),
                        seq,
                        data_b64: B64.encode(chunk),
                    },
                )
                .await;
            seq += 1;
            sent += n as u64;
            let _ = app.emit(
                "file_transfer_progress",
                FileTransferProgressEvent {
                    transfer_id: transfer_id.clone(),
                    message_id: msg_id_opt.clone(),
                    direction: "tx".to_string(),
                    file_name: clean_name.clone(),
                    transferred_bytes: sent,
                    total_bytes: size_bytes,
                    status: "active".to_string(),
                    saved_path: None,
                    sha256_verified: false,
                    sha256_hex: None,
                    error: None,
                    target_id: deck.deck_id.clone(),
                },
            );
        }

        let _ = out_file.flush().await;
        drop(out_file);
        let actual_sha = hex_lower(&verify_hasher.finalize());
        if actual_sha != sha256_hex {
            let _ = tokio::fs::remove_file(&part_path).await;
            let msg = "SHA-256 verification failed on local host copy.".to_string();
            emit_tx_error(&msg, size_bytes, sent);
            return Err(msg);
        }
        tokio::fs::rename(&part_path, &final_path)
            .await
            .map_err(|e| {
                part_guard.cleanup_now();
                let msg = format!("Failed finalizing local file copy: {e}");
                emit_tx_error(&msg, size_bytes, sent);
                msg
            })?;
        part_guard.commit();

        deck_state
            .broadcast_event(
                &deck.deck_id,
                DeckBroadcastEvent::FileComplete {
                    transfer_id: transfer_id.clone(),
                    message_id: message_id_str.clone(),
                },
            )
            .await;

        let saved_str = final_path.to_string_lossy().to_string();
        if !message_id_str.is_empty() {
            let _ = vault.update_deck_attachment_state(
                &message_id_str,
                &deck.deck_id,
                &transfer_id,
                Some(&actual_sha),
                Some(&saved_str),
            );
        }
        let ev = FileTransferProgressEvent {
            transfer_id,
            message_id: msg_id_opt,
            direction: "tx".to_string(),
            file_name: clean_name,
            transferred_bytes: sent,
            total_bytes: size_bytes,
            status: "completed".to_string(),
            saved_path: Some(saved_str.clone()),
            sha256_verified: true,
            sha256_hex: Some(actual_sha),
            error: None,
            target_id: deck.deck_id.clone(),
        };
        let _ = app.emit("file_transfer_progress", &ev);
        let _ = app.emit("file_transfer_complete", &ev);
        return Ok(saved_str);
    }

    ensure_live_endpoint_ready(
        &deck.transport_mode,
        vault,
        deck_state,
        tor_client_holder,
        Some(app.clone()),
    )
    .await
    .map_err(|e| {
        let msg = format!("Endpoint initialization failed: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;

    let (mut send, mut recv) = open_deck_bi_stream(
        &deck.transport_mode,
        &deck.host_endpoint_id,
        deck.host_addr_ticket.as_deref(),
        deck_state,
        tor_client_holder,
    )
    .await
    .map_err(|e| {
        let msg = format!("Could not connect to Deck host: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;

    write_frame(
        &mut send,
        &DeckFrame::FileOffer {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            transfer_id: transfer_id.clone(),
            message_id: message_id_str.clone(),
            channel: channel.to_string(),
            file_name: clean_name.clone(),
            size_bytes,
            mime_type: resolved_mime,
            sha256_hex: sha256_hex.clone(),
            sender_pubkey,
            sender_alias,
        },
    )
    .await
    .map_err(|e| {
        let msg = format!("FileOffer send failed: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;

    let mut tx_file = tokio::fs::File::open(file_path).await.map_err(|e| {
        let msg = format!("Failed reopening file: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;
    let mut sent: u64 = 0;
    let mut seq: u64 = 0;
    loop {
        let n = tx_file.read(&mut buf).await.map_err(|e| {
            let msg = format!("File read error: {e}");
            emit_tx_error(&msg, size_bytes, sent);
            msg
        })?;
        if n == 0 {
            break;
        }
        write_frame(
            &mut send,
            &DeckFrame::FileChunk {
                transfer_id: transfer_id.clone(),
                seq,
                data_b64: B64.encode(&buf[..n]),
            },
        )
        .await
        .map_err(|e| {
            let msg = format!("FileChunk #{seq} send failed: {e}");
            emit_tx_error(&msg, size_bytes, sent);
            msg
        })?;
        seq += 1;
        sent += n as u64;
        let _ = app.emit(
            "file_transfer_progress",
            FileTransferProgressEvent {
                transfer_id: transfer_id.clone(),
                message_id: msg_id_opt.clone(),
                direction: "tx".to_string(),
                file_name: clean_name.clone(),
                transferred_bytes: sent,
                total_bytes: size_bytes,
                status: "active".to_string(),
                saved_path: None,
                sha256_verified: false,
                sha256_hex: None,
                error: None,
                target_id: deck.deck_id.clone(),
            },
        );
    }

    write_frame(
        &mut send,
        &DeckFrame::FileComplete {
            transfer_id: transfer_id.clone(),
            message_id: message_id_str.clone(),
        },
    )
    .await
    .map_err(|e| {
        let msg = format!("FileComplete send failed: {e}");
        emit_tx_error(&msg, size_bytes, sent);
        msg
    })?;
    send.finish_stream().await;

    match read_frame(&mut recv).await {
        Ok(Some(DeckFrame::FileAck {
            ok: true,
            saved_path,
            ..
        })) => {
            let effective_local = sender_local_path
                .map(str::to_string)
                .or_else(|| saved_path.clone());
            if !message_id_str.is_empty() {
                let _ = vault.update_deck_attachment_state(
                    &message_id_str,
                    &deck.deck_id,
                    &transfer_id,
                    Some(&sha256_hex),
                    effective_local.as_deref(),
                );
            }
            let ev = FileTransferProgressEvent {
                transfer_id,
                message_id: msg_id_opt,
                direction: "tx".to_string(),
                file_name: clean_name,
                transferred_bytes: sent,
                total_bytes: size_bytes,
                status: "completed".to_string(),
                saved_path: effective_local.clone(),
                sha256_verified: true,
                sha256_hex: Some(sha256_hex),
                error: None,
                target_id: deck.deck_id.clone(),
            };
            let _ = app.emit("file_transfer_progress", &ev);
            let _ = app.emit("file_transfer_complete", &ev);
            Ok(effective_local.unwrap_or_default())
        }
        Ok(Some(DeckFrame::FileAck { error, .. })) => {
            let msg = error.unwrap_or_else(|| "Peer rejected file transfer.".to_string());
            emit_tx_error(&msg, size_bytes, sent);
            Err(msg)
        }
        Ok(other) => {
            let msg = format!("Unexpected file ack response: {other:?}");
            emit_tx_error(&msg, size_bytes, sent);
            Err(msg)
        }
        Err(e) => {
            let msg = format!("Failed reading FileAck: {e}");
            emit_tx_error(&msg, size_bytes, sent);
            Err(msg)
        }
    }
}

pub async fn send_live_video_frame_inner(
    deck_id: &str,
    channel: &str,
    codec: &str,
    kind: &str,
    width: u16,
    height: u16,
    seq: u32,
    data_b64: &str,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
) -> Result<(), String> {
    let deck = vault
        .get_deck(deck_id)?
        .ok_or_else(|| "Deck not found.".to_string())?;
    if deck.transport_mode.eq_ignore_ascii_case("ghost") {
        return Err("Ghost Decks are strictly text-only; video/screen share is disabled.".to_string());
    }
    let (raw_pk, _) = current_identity_pair(vault);
    let can_stream = vault
        .resolve_member_permissions(&deck.deck_id, &raw_pk)
        .map(|p| p.stream_video)
        .unwrap_or(false);
    if !can_stream {
        return Err("DECK_FORBIDDEN: Missing Stream Video permission.".to_string());
    }
    let clean_channel = VaultState::normalize_channel_slug(channel);
    let payload = B64
        .decode(data_b64.trim())
        .map_err(|_| "Invalid video frame base64.".to_string())?;
    let codec_byte = if codec.eq_ignore_ascii_case("webm") { 2 } else { 1 };
    let kind_byte = if kind.eq_ignore_ascii_case("screen") { 2 } else { 1 };
    let key = derive_video_key(&deck.invite_secret, &deck.deck_id, &clean_channel);
    let wire = Arc::new(encrypt_video_frame_wire(
        &key,
        &deck.deck_id,
        &clean_channel,
        &raw_pk,
        codec_byte,
        kind_byte,
        width,
        height,
        seq,
        &payload,
    )?);

    let targets: Vec<iroh::endpoint::Connection> = if deck.is_host {
        deck_state
            .live_host_conns_in_channel(&deck.deck_id, &clean_channel, &raw_pk)
            .await
    } else {
        let g = deck_state.live_client_conns.read().await;
        g.get(&deck.deck_id).cloned().into_iter().collect()
    };
    for conn in targets {
        let rb = wire.clone();
        tokio::spawn(async move {
            if let Ok(Ok(mut uni)) =
                tokio::time::timeout(Duration::from_millis(200), conn.open_uni()).await
            {
                let _ = tokio::time::timeout(Duration::from_millis(350), uni.write_all(&rb)).await;
                let _ = uni.finish();
            }
        });
    }
    Ok(())
}

pub async fn update_voice_media_flags_inner(
    camera_on: bool,
    screen_sharing: bool,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    app: Option<AppHandle>,
) -> Result<(), String> {
    let (deck_id, channel, muted, deafened, is_host) = {
        let guard = deck_state.voice_session.read().await;
        let Some(session) = guard.as_ref() else {
            return Err("Not currently connected to a voice channel.".to_string());
        };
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
                channel,
                muted,
                deafened,
                camera_on,
                screen_sharing,
            },
            true,
        )
        .await;
    emit_voice_roster(&app, &deck_id, &participants);
    if is_host {
        deck_state
            .broadcast_event(
                &deck_id,
                DeckBroadcastEvent::VoiceRosterSync {
                    deck_id: deck_id.clone(),
                    participants,
                },
            )
            .await;
    }
    Ok(())
}

pub async fn broadcast_device_revocation_to_deck(
    deck: &VaultDeck,
    cert: &DeviceSubkeyCert,
    deck_state: &Arc<DeckState>,
    tor_client_holder: Option<&TorClientHolder>,
) -> Result<(), String> {
    if deck.is_host {
        deck_state
            .broadcast_event(
                &deck.deck_id,
                DeckBroadcastEvent::DeviceRevoked {
                    deck_id: deck.deck_id.clone(),
                    cert: cert.clone(),
                },
            )
            .await;
        return Ok(());
    }
    let (mut send, mut recv) = open_deck_bi_stream(
        &deck.transport_mode,
        &deck.host_endpoint_id,
        deck.host_addr_ticket.as_deref(),
        deck_state,
        tor_client_holder,
    )
    .await?;
    write_frame(
        &mut send,
        &DeckFrame::DeviceRevoked {
            deck_id: deck.deck_id.clone(),
            invite_secret: deck.invite_secret.clone(),
            cert: cert.clone(),
        },
    )
    .await?;
    send.finish_stream().await;
    let _ = read_frame(&mut recv).await;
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

        let (sender, level, out_pcm) = decrypt_voice_datagram(&key, did, ch, nonce, ct).expect("decrypt");
        assert_eq!(sender, "ed25519_alice");
        assert_eq!(level, 77);
        assert_eq!(out_pcm, pcm);

        assert!(decrypt_voice_datagram(&wrong_key, did, ch, nonce, ct).is_err());
        assert!(decrypt_voice_datagram(&key, "other_deck", ch, nonce, ct).is_err());

        let mut tampered = dg.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xAA;
        let (t_did, t_ch, t_nonce, t_ct) = unpack_voice_datagram_header(&tampered).expect("unpack tampered");
        assert!(decrypt_voice_datagram(&key, t_did, t_ch, t_nonce, t_ct).is_err());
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

    #[test]
    fn test_sanitize_download_filename_and_collision_path() {
        assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_download_filename("my:weird*file?.png"), "my_weird_file_.png");
        assert_eq!(sanitize_download_filename(""), "file.bin");

        let dir = std::env::temp_dir().join(format!("np_dl_test_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let p1 = unique_download_path(&dir, "photo.png");
        assert_eq!(p1.file_name().unwrap(), "photo.png");
        std::fs::write(&p1, b"x").unwrap();
        let p2 = unique_download_path(&dir, "photo.png");
        assert_eq!(p2.file_name().unwrap(), "photo_1.png");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_remote_speaking_map_transitions_and_expiry() {
        let mut map = RemoteSpeakingMap::default();
        let t0 = Instant::now();

        // Below silence threshold -> ignored
        assert_eq!(map.record_frame("d1", "voice", "abc123", 1, t0), None);
        assert!(map.is_empty());

        // Non-silent frame transitions false -> true once
        assert_eq!(map.record_frame("d1", "voice", "abc123", 12, t0), Some(true));
        // Subsequent frames extend expiry without re-emitting
        assert_eq!(
            map.record_frame("d1", "voice", "ed25519_abc123", 15, t0 + Duration::from_millis(200)),
            None
        );
        // Not expired yet at t0 + 400ms because expiry moved to t0 + 600ms
        assert!(map.collect_expired(t0 + Duration::from_millis(400)).is_empty());
        // Expired after t0 + 600ms
        let exp = map.collect_expired(t0 + Duration::from_millis(610));
        assert_eq!(
            exp,
            vec![("d1".to_string(), "voice".to_string(), "ed25519_abc123".to_string())]
        );
        assert!(map.is_empty());

        // clear_peer removes matching canonical key immediately
        assert_eq!(map.record_frame("d1", "voice", "xyz", 10, t0), Some(true));
        let cleared = map.clear_peer("d1", "ed25519_xyz");
        assert_eq!(cleared.len(), 1);
        assert!(map.is_empty());
    }

    #[test]
    fn test_deck_frame_typing_serde_roundtrip() {
        let frame = DeckFrame::Typing {
            deck_id: "deck_1".to_string(),
            invite_secret: "sec".to_string(),
            channel: "general".to_string(),
            sender_pubkey: "ed25519_abcd".to_string(),
            sender_alias: "alice".to_string(),
            is_typing: true,
        };
        let json = serde_json::to_string(&frame).expect("serialize Typing");
        assert!(json.contains("\"type\":\"Typing\""));
        let decoded: DeckFrame = serde_json::from_str(&json).expect("deserialize Typing");
        match decoded {
            DeckFrame::Typing {
                deck_id,
                invite_secret,
                channel,
                sender_pubkey,
                sender_alias,
                is_typing,
            } => {
                assert_eq!(deck_id, "deck_1");
                assert_eq!(invite_secret, "sec");
                assert_eq!(channel, "general");
                assert_eq!(sender_pubkey, "ed25519_abcd");
                assert_eq!(sender_alias, "alice");
                assert!(is_typing);
            }
            other => panic!("Unexpected frame: {other:?}"),
        }

        // invite_secret defaults cleanly when omitted by host broadcast
        let no_secret = r#"{"type":"Typing","deck_id":"d","channel":"c","sender_pubkey":"p","sender_alias":"a","is_typing":false}"#;
        match serde_json::from_str::<DeckFrame>(no_secret).expect("deserialize without secret") {
            DeckFrame::Typing {
                invite_secret,
                is_typing,
                ..
            } => {
                assert_eq!(invite_secret, "");
                assert!(!is_typing);
            }
            other => panic!("Unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn test_deck_frame_permissions_snapshot_roundtrip() {
        let snap = DeckPermissionsSnapshot {
            deck_id: "deck_p".to_string(),
            roles: vec![VaultDeckRole {
                deck_id: "deck_p".to_string(),
                role_id: "role_dj".to_string(),
                name: "DJ".to_string(),
                color: "#10b981".to_string(),
                position: 30,
                permissions: DeckPermissions {
                    connect_voice: true,
                    speak_voice: true,
                    ..DeckPermissions::default()
                },
            }],
            member_roles: vec![VaultDeckMemberRole {
                deck_id: "deck_p".to_string(),
                pubkey: "ed25519_bob".to_string(),
                role_id: "role_dj".to_string(),
            }],
            overrides: vec![],
            allow_file_uploads: false,
            voice_channels: vec!["voice-1".to_string(), "gaming".to_string()],
        };
        let frame = DeckFrame::PermissionsSnapshot { snapshot: snap.clone() };
        let json = serde_json::to_string(&frame).expect("serialize PermissionsSnapshot");
        assert!(json.contains("\"type\":\"PermissionsSnapshot\""));
        match serde_json::from_str::<DeckFrame>(&json).expect("deserialize") {
            DeckFrame::PermissionsSnapshot { snapshot } => assert_eq!(snapshot, snap),
            other => panic!("Unexpected frame: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_is_local_deck_host_detection() {
        let state = DeckState::new();
        *state.endpoint_id.write().await = Some("EP_LOCAL_123".to_string());
        state
            .ghost_services
            .lock()
            .await
            .insert("deck_g".to_string(), "abc123def.onion:9876".to_string());

        let base = VaultDeck {
            deck_id: "deck_t".to_string(),
            name: "Test".to_string(),
            host_endpoint_id: "ep_remote".to_string(),
            invite_secret: "sec".to_string(),
            is_host: false,
            channels: vec!["general".to_string()],
            created_at: 0,
            transport_mode: "live".to_string(),
            host_addr_ticket: None,
            description: String::new(),
            allow_file_uploads: true,
            voice_channels: vec!["voice-1".to_string()],
        };

        // Explicit is_host flag
        let mut host_deck = base.clone();
        host_deck.is_host = true;
        assert!(state.is_local_deck_host(&host_deck).await);

        // Live EndpointId match (case-insensitive)
        let mut self_live = base.clone();
        self_live.host_endpoint_id = "ep_local_123".to_string();
        assert!(state.is_local_deck_host(&self_live).await);

        // Live non-match
        assert!(!state.is_local_deck_host(&base).await);

        // Ghost .onion match (with scheme/port normalization)
        let mut self_ghost = base.clone();
        self_ghost.transport_mode = "ghost".to_string();
        self_ghost.host_endpoint_id = "nullpoint://alice@ABC123DEF.onion:9876".to_string();
        assert!(state.is_local_deck_host(&self_ghost).await);

        // Ghost non-match
        let mut remote_ghost = self_ghost;
        remote_ghost.host_endpoint_id = "other999.onion:9876".to_string();
        assert!(!state.is_local_deck_host(&remote_ghost).await);
    }

    #[test]
    fn test_infer_mime_type_and_file_frame_message_id_compat() {
        assert_eq!(infer_mime_type("photo.PNG", None), "image/png");
        assert_eq!(infer_mime_type("clip.mp4", None), "video/mp4");
        assert_eq!(infer_mime_type("report.pdf", None), "application/pdf");
        assert_eq!(infer_mime_type("notes.txt", None), "text/plain");
        assert_eq!(infer_mime_type("archive.bin", None), "application/octet-stream");
        assert_eq!(
            infer_mime_type("upload.bin", Some("image/webp")),
            "image/webp"
        );

        let offer = DeckFrame::FileOffer {
            deck_id: "d1".to_string(),
            invite_secret: "s1".to_string(),
            transfer_id: "ft_1".to_string(),
            message_id: "dmsg_1".to_string(),
            channel: "general".to_string(),
            file_name: "a.png".to_string(),
            size_bytes: 123,
            mime_type: "image/png".to_string(),
            sha256_hex: "deadbeef".to_string(),
            sender_pubkey: "ed25519_a".to_string(),
            sender_alias: "alice".to_string(),
        };
        let json = serde_json::to_string(&offer).expect("serialize FileOffer");
        match serde_json::from_str::<DeckFrame>(&json).expect("deserialize FileOffer") {
            DeckFrame::FileOffer {
                message_id,
                mime_type,
                ..
            } => {
                assert_eq!(message_id, "dmsg_1");
                assert_eq!(mime_type, "image/png");
            }
            other => panic!("Unexpected frame: {other:?}"),
        }

        // Legacy FileComplete / FileAck without message_id still deserialize
        let legacy_complete = r#"{"type":"FileComplete","transfer_id":"ft_old"}"#;
        match serde_json::from_str::<DeckFrame>(legacy_complete).expect("legacy complete") {
            DeckFrame::FileComplete {
                transfer_id,
                message_id,
            } => {
                assert_eq!(transfer_id, "ft_old");
                assert_eq!(message_id, "");
            }
            other => panic!("Unexpected frame: {other:?}"),
        }
        let legacy_ack = r#"{"type":"FileAck","transfer_id":"ft_old","ok":true}"#;
        match serde_json::from_str::<DeckFrame>(legacy_ack).expect("legacy ack") {
            DeckFrame::FileAck {
                transfer_id,
                message_id,
                ok,
                ..
            } => {
                assert_eq!(transfer_id, "ft_old");
                assert_eq!(message_id, "");
                assert!(ok);
            }
            other => panic!("Unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn test_strip_image_metadata_jpeg_and_png() {
        // Minimal synthetic JPEG: SOI + APP0(JFIF) + APP1(EXIF) + COM + SOF0 + EOI
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x04, b'J', b'F']); // APP0 keep
        jpeg.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0x00, 0x00]); // APP1 strip
        jpeg.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x05, b'G', b'P', b'S']); // COM strip
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02, 0x01, 0x02, 0xFF, 0xD9]); // SOS + EOI

        let cleaned_jpeg = strip_image_metadata(&jpeg, "image/jpeg");
        assert!(cleaned_jpeg.starts_with(&[0xFF, 0xD8]));
        assert!(cleaned_jpeg.ends_with(&[0xFF, 0xD9]));
        assert!(!cleaned_jpeg.windows(4).any(|w| w == b"Exif"));
        assert!(!cleaned_jpeg.windows(3).any(|w| w == b"GPS"));
        assert!(cleaned_jpeg.windows(2).any(|w| w == b"JF"));

        // Minimal synthetic PNG: sig + IHDR + eXIf + tEXt + IDAT + IEND
        let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
        let push_chunk = |buf: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]| {
            buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
            buf.extend_from_slice(ctype);
            buf.extend_from_slice(data);
            buf.extend_from_slice(&[0, 0, 0, 0]); // dummy CRC
        };
        push_chunk(&mut png, b"IHDR", &[0; 4]);
        push_chunk(&mut png, b"eXIf", b"SECRET_GPS");
        push_chunk(&mut png, b"tEXt", b"Author=Alice");
        push_chunk(&mut png, b"IDAT", b"PIXELS");
        push_chunk(&mut png, b"IEND", b"");

        let cleaned_png = strip_image_metadata(&png, "photo.png");
        assert!(!cleaned_png.windows(10).any(|w| w == b"SECRET_GPS"));
        assert!(!cleaned_png.windows(12).any(|w| w == b"Author=Alice"));
        assert!(cleaned_png.windows(6).any(|w| w == b"PIXELS"));
        assert!(cleaned_png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn test_part_file_guard_cleans_up_on_drop_and_keeps_on_commit() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let drop_path = dir.join(format!("np_part_drop_{pid}.part"));
        let keep_path = dir.join(format!("np_part_keep_{pid}.part"));
        std::fs::write(&drop_path, b"partial").unwrap();
        std::fs::write(&keep_path, b"complete").unwrap();

        {
            let _g = PartFileGuard::new(drop_path.clone());
        }
        assert!(!drop_path.exists(), ".part file must be removed when dropped");

        {
            let g = PartFileGuard::new(keep_path.clone());
            g.commit();
        }
        assert!(keep_path.exists(), "committed file must stay");
        let _ = std::fs::remove_file(&keep_path);
    }

    #[test]
    fn test_out_of_order_attachment_merge() {
        let mut atts = Vec::new();
        let patches = vec![
            PendingAttachmentPatch {
                transfer_id: "ft_ooo_1".into(),
                file_name: Some("diagram.png".into()),
                size_bytes: Some(2048),
                mime_type: Some("image/png".into()),
                sha256_hex: Some("abc".into()),
                local_path: None,
            },
            PendingAttachmentPatch {
                transfer_id: "ft_ooo_1".into(),
                file_name: None,
                size_bytes: None,
                mime_type: None,
                sha256_hex: Some("deadbeef".into()),
                local_path: Some("/tmp/diagram.png".into()),
            },
        ];
        assert!(merge_pending_attachments(&mut atts, patches));
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0].file_name, "diagram.png");
        assert_eq!(atts[0].sha256_hex, "deadbeef");
        assert_eq!(atts[0].local_path.as_deref(), Some("/tmp/diagram.png"));
    }

    #[test]
    fn test_live_video_frame_encrypt_decrypt_roundtrip() {
        let key = derive_video_key("sec123", "deck1", "voice-1");
        let payload = b"\xFF\xD8FAKE_JPEG_BYTES\xFF\xD9";
        let wire = encrypt_video_frame_wire(
            &key,
            "deck1",
            "voice-1",
            "ed25519_alice",
            1,
            2,
            1280,
            720,
            42,
            payload,
        )
        .unwrap();
        let hdr = parse_video_frame_wire(&wire).unwrap();
        assert_eq!(hdr.deck_id, "deck1");
        assert_eq!(hdr.channel, "voice-1");
        assert_eq!(hdr.codec, 1);
        assert_eq!(hdr.kind, 2);
        assert_eq!(hdr.width, 1280);
        assert_eq!(hdr.height, 720);
        assert_eq!(hdr.seq, 42);
        let (sender, dec) = decrypt_video_frame_payload(&key, &hdr).unwrap();
        assert_eq!(sender, "ed25519_alice");
        assert_eq!(dec, payload);

        let wrong_key = derive_video_key("other", "deck1", "voice-1");
        assert!(decrypt_video_frame_payload(&wrong_key, &hdr).is_err());
    }
}
