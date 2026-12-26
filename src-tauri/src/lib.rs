mod audio;
mod deck;
mod updater;
mod vault;
use audio::{
    list_audio_devices_inner, AudioDevicesInfo, AudioEngineState, VoiceCaptureParams,
    VoiceSpeakingContext,
};
use deck::{
    add_channel_to_remote_host, broadcast_device_revocation_to_deck, broadcast_permissions_snapshot,
    emit_deck_deleted, emit_deck_members, emit_deck_message_deleted, emit_deck_moderation,
    emit_deck_reaction, emit_deck_updated, ensure_deck_subscriber, format_deck_invite_uri,
    hex_lower, infer_mime_type, join_and_sync_deck, join_voice_channel_inner,
    leave_voice_channel_inner, make_signed_deck_deleted, make_signed_metadata_update,
    make_signed_moderation_event, merge_pending_attachments, post_message_to_remote_host,
    random_hex_token, remove_voice_channel_participants, sanitize_download_filename,
    send_add_voice_channel_to_host, send_assign_member_role_to_host, send_create_role_to_host,
    send_delete_message_to_host, send_delete_role_to_host, send_delete_voice_channel_to_host,
    send_file_over_deck_inner, send_live_video_frame_inner, send_mailbox_drop_to_host,
    send_mod_action_to_host, send_set_member_override_to_host, send_set_role_to_host,
    send_toggle_reaction_to_host, send_typing_to_host, send_update_deck_settings_to_host,
    send_update_role_to_host, send_voice_audio_frame_inner, send_voice_pcm_bytes,
    set_voice_deafen_inner, set_voice_mute_inner, start_ghost_deck_service,
    start_iroh_if_unlocked, strip_image_metadata, sync_mailbox_from_remote_host,
    unique_download_path, update_voice_media_flags_inner, CreateDeckResult, DeckBroadcastEvent,
    DeckState, FileTransferProgressEvent, PartFileGuard, PendingAttachmentPatch, TorClientHolder,
    TypingUpdateEvent, VoiceSessionInfo, FILE_CHUNK_BYTES, MAX_FILE_TRANSFER_BYTES,
};
use vault::{
    canonical_ed25519_pubkey, decode_ed25519_pubkey_bytes, decrypt_mailbox_payload,
    decrypt_pairing_payload, encrypt_mailbox_payload, encrypt_pairing_payload, now_unix_ms,
    now_unix_secs, verify_device_revocation,
    AccountProfile, CreatedAccountResult, DeckPermissions,
    DeckPermissionsSnapshot, DeviceSubkeyCert, HardwareUnlockStatus, MailboxRelayConfig,
    MessageAttachment, PairingRole, PairingSession, PairingStatus, PrivacySettings, VaultContact,
    VaultDeck, VaultDeckMember, VaultDeckMessage, VaultDeckReaction, VaultMailboxEnvelope,
    VaultMessage, VaultState, VaultTransferBundle,
};
#[cfg(feature = "yubikey")]
use vault::{unwrap_vault_key_with_hw_secret, wrap_vault_key_with_hw_secret};
#[cfg(feature = "yubikey")]
use rand::RngCore;
use safelog::DisplayRedacted;
use arti_client::config::TorClientConfigBuilder;
use arti_client::{TorClient, TorClientConfig};
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
    Engine,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State, Window};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_notification::NotificationExt;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify, RwLock};
use tor_hscrypto::pk::{HsIdKey, HsIdKeypair};
use tor_rtcompat::PreferredRuntime;
use zeroize::Zeroize;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MessageStatusEvent {
    pub id: String,
    pub peer_pubkey: String,
    pub status: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LinkPreview {
    pub url: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub site_name: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind")]
pub enum Packet {
    #[serde(rename = "dm")]
    DirectMessage {
        id: String,
        sender_pubkey: String,
        sender_alias: String,
        recipient_pubkey: String,
        text: String,
        timestamp: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        embed_json: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<MessageAttachment>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sig_b64: Option<String>,
    },
    #[serde(rename = "server")]
    ServerMessage {
        id: String,
        room_id: String,
        channel: String,
        sender_alias: String,
        text: String,
        timestamp: String,
    },
    #[serde(rename = "friend_request")]
    FriendRequest {
        id: String,
        sender_pubkey: String,
        sender_alias: String,
        sender_addr: String,
        recipient_pubkey: String,
        #[serde(default)]
        timestamp: i64,
        #[serde(default)]
        sig: String,
    },
    #[serde(rename = "friend_accept")]
    FriendAccept {
        id: String,
        sender_pubkey: String,
        sender_alias: String,
        sender_addr: String,
        recipient_pubkey: String,
        #[serde(default)]
        timestamp: i64,
        #[serde(default)]
        sig: String,
    },
    #[serde(rename = "mailbox_drop")]
    MailboxDrop {
        id: String,
        deck_id: String,
        envelope: VaultMailboxEnvelope,
    },
    #[serde(rename = "mailbox_sync")]
    MailboxSync {
        deck_id: String,
        envelopes: Vec<VaultMailboxEnvelope>,
    },
    #[serde(rename = "typing")]
    Typing {
        sender_pubkey: String,
        sender_alias: String,
        recipient_pubkey: String,
        is_typing: bool,
    },
    #[serde(rename = "device_revoked")]
    DeviceRevoked {
        cert: DeviceSubkeyCert,
    },
    #[serde(rename = "relay_mailbox_drop")]
    RelayMailboxDrop {
        envelope: VaultMailboxEnvelope,
    },
    #[serde(rename = "relay_mailbox_pull")]
    RelayMailboxPull {
        recipient_pubkey: String,
        timestamp: i64,
        sig_b64: String,
    },
    #[serde(rename = "relay_mailbox_sync")]
    RelayMailboxSync {
        envelopes: Vec<VaultMailboxEnvelope>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppSettings {
    pub close_to_tray: bool,
    pub autostart_enabled: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NodeIdentity {
    pub label: String,
    pub local_port: u16,
    pub target_port: u16,
    pub pubkey: String,
    pub shareable_invite: String,
    pub alias: String,
    pub target_alias: String,
    pub onion_address: Option<String>,
    pub app_version: String,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NotificationFilterSettings {
    #[serde(default)]
    pub user_status: String,
    #[serde(default)]
    pub blocked_pubkeys: HashSet<String>,
    #[serde(default)]
    pub muted_dm_pubkeys: HashSet<String>,
    #[serde(default)]
    pub muted_servers: HashSet<String>,
    #[serde(default)]
    pub muted_channels: HashSet<String>,
    #[serde(default = "default_true")]
    pub desktop_enabled: bool,
    #[serde(default = "default_true")]
    pub dm_enabled: bool,
    #[serde(default = "default_true")]
    pub friend_request_enabled: bool,
    #[serde(default = "default_true")]
    pub deck_mention_enabled: bool,
}

impl Default for NotificationFilterSettings {
    fn default() -> Self {
        Self {
            user_status: String::new(),
            blocked_pubkeys: HashSet::new(),
            muted_dm_pubkeys: HashSet::new(),
            muted_servers: HashSet::new(),
            muted_channels: HashSet::new(),
            desktop_enabled: true,
            dm_enabled: true,
            friend_request_enabled: true,
            deck_mention_enabled: true,
        }
    }
}

pub struct SocketsState {
    pub main_socket: Arc<UdpSocket>,
    pub peer_socket: Arc<UdpSocket>,
    pub filters: Arc<RwLock<NotificationFilterSettings>>,
    pub tor_client: Arc<RwLock<Option<Arc<TorClient<PreferredRuntime>>>>>,
    pub onion_address: Arc<RwLock<Option<String>>>,
    pub outbox_notify: Arc<Notify>,
    pub in_flight_outbox: Arc<AsyncMutex<HashSet<String>>>,
    pub dm_service_started: Arc<AsyncMutex<bool>>,
    pub pending_dm_attachments: Arc<RwLock<std::collections::HashMap<String, Vec<PendingAttachmentPatch>>>>,
}

#[tauri::command]
fn generate_new_identity() -> Result<serde_json::Value, String> {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let secret_bytes = signing_key.to_bytes();
    let pubkey_bytes = signing_key.verifying_key().to_bytes();

    Ok(serde_json::json!({
        "secret_key": B64.encode(secret_bytes),
        "pubkey": format!("ed25519_{}", B64.encode(pubkey_bytes))
    }))
}

#[tauri::command]
fn restore_identity_from_key(secret_b64: String) -> Result<serde_json::Value, String> {
    let secret_bytes = B64.decode(secret_b64.trim())
        .map_err(|e| format!("Invalid base64 key: {}", e))?;

    if secret_bytes.len() != 32 {
        return Err("Invalid secret key length (expected 32 bytes)".into());
    }

    let mut key_array = [0u8; 32];
    key_array.copy_from_slice(&secret_bytes);
    let signing_key = SigningKey::from_bytes(&key_array);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();

    Ok(serde_json::json!({
        "secret_key": B64.encode(secret_bytes),
        "pubkey": format!("ed25519_{}", B64.encode(pubkey_bytes))
    }))
}

#[tauri::command]
async fn update_notification_filters(
    settings: NotificationFilterSettings,
    state: State<'_, SocketsState>,
) -> Result<(), String> {
    let mut lock = state.filters.write().await;
    *lock = settings;
    Ok(())
}

#[tauri::command]
async fn init_node(
    window: Window,
    state: State<'_, SocketsState>,
) -> Result<NodeIdentity, String> {
    let label = window.label().to_string();
    let is_peer = label == "peer";

    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let pubkey_str = format!("ed25519_{}", B64.encode(pubkey_bytes));

    let actual_port = if is_peer {
        state
            .peer_socket
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(9877)
    } else {
        state
            .main_socket
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(9876)
    };

    let (local_port, target_port, alias, target_alias) = if is_peer {
        (actual_port, 0, "Peer Node", "")
    } else {
        (actual_port, 0, "mvoorhies", "")
    };

    let onion_lock = state.onion_address.read().await;
    let onion_addr = onion_lock.clone();

    let invite = match &onion_addr {
        Some(onion) => format!("nullpoint://{}@{}", pubkey_str, onion),
        None => format!("nullpoint://{}@127.0.0.1:{}", pubkey_str, local_port),
    };

    Ok(NodeIdentity {
        label,
        local_port,
        target_port,
        pubkey: pubkey_str,
        shareable_invite: invite,
        alias: alias.into(),
        target_alias: target_alias.into(),
        onion_address: onion_addr,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

async fn deliver_packet(
    tor_client: &Arc<RwLock<Option<Arc<TorClient<PreferredRuntime>>>>>,
    main_socket: &Arc<UdpSocket>,
    peer_socket: &Arc<UdpSocket>,
    window_label: &str,
    target_addr: &str,
    packet: &Packet,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;

    let serialized = serde_json::to_vec(packet).map_err(|e| e.to_string())?;

    if target_addr.contains(".onion") {
        let client_opt = {
            let tor_guard = tor_client.read().await;
            tor_guard.clone()
        };
        let tor_client = client_opt.ok_or_else(|| {
            "Tor client is still bootstrapping circuits. Please wait a moment.".to_string()
        })?;

        let onion_host = target_addr
            .trim_start_matches("nullpoint://")
            .split('@')
            .last()
            .unwrap_or(target_addr);

        let target_dest = if onion_host.contains(':') {
            onion_host.to_string()
        } else {
            format!("{}:9876", onion_host)
        };

        eprintln!("[TOR DIAL ATTEMPT] Connecting to raw target: {}", target_dest);
        let mut stream = tor_client
            .connect(&target_dest)
            .await
            .map_err(|e| {
                eprintln!("[TOR DIAL ERROR DETAILED] {:#?}", e);
                format!("Tor circuit connection failed: {}", e)
            })?;

        stream
            .write_all(&serialized)
            .await
            .map_err(|e| format!("Failed writing packet to Tor stream: {}", e))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("Failed flushing Tor stream: {}", e))?;
        let _ = stream.shutdown().await;
    } else {
        let socket = if window_label == "peer" {
            peer_socket.clone()
        } else {
            main_socket.clone()
        };

        let target = if target_addr.contains(':') {
            target_addr.to_string()
        } else {
            let default_port = if window_label == "peer" { 9876 } else { 9877 };
            format!("{}:{}", target_addr, default_port)
        };

        socket
            .send_to(&serialized, &target)
            .await
            .map_err(|e| format!("Send failed from {}: {}", window_label, e))?;
    }

    Ok(())
}

async fn attempt_outbox_delivery(
    app: &AppHandle,
    tor_client: &Arc<RwLock<Option<Arc<TorClient<PreferredRuntime>>>>>,
    main_socket: &Arc<UdpSocket>,
    peer_socket: &Arc<UdpSocket>,
    in_flight_outbox: &Arc<AsyncMutex<HashSet<String>>>,
    window_label: &str,
    target_addr: &str,
    peer_pubkey: &str,
    packet: &Packet,
) -> bool {
    let msg_id = match packet {
        Packet::DirectMessage { id, .. } => id.clone(),
        _ => return false,
    };

    {
        let mut guard = in_flight_outbox.lock().await;
        if !guard.insert(msg_id.clone()) {
            return false;
        }
    }

    let send_res = deliver_packet(
        tor_client,
        main_socket,
        peer_socket,
        window_label,
        target_addr,
        packet,
    )
    .await;

    {
        let mut guard = in_flight_outbox.lock().await;
        guard.remove(&msg_id);
    }

    match send_res {
        Ok(()) => {
            let vault = app.state::<Arc<VaultState>>();
            if let Err(e) = vault.update_message_status(&msg_id, "sent") {
                eprintln!("[OUTBOX STATUS UPDATE ERROR] {}: {}", msg_id, e);
            }
            let _ = vault.touch_contact_last_seen(peer_pubkey, now_unix_secs());
            let _ = app.emit(
                "message_status_updated",
                MessageStatusEvent {
                    id: msg_id,
                    peer_pubkey: peer_pubkey.to_string(),
                    status: "sent".to_string(),
                },
            );
            true
        }
        Err(err) => {
            eprintln!("[OUTBOX DEFER] {} queued for retry: {}", msg_id, err);
            false
        }
    }
}

#[tauri::command]
async fn send_packet(
    window: Window,
    target_addr: String,
    packet: Packet,
    state: State<'_, SocketsState>,
) -> Result<Packet, String> {
    deliver_packet(
        &state.tor_client,
        &state.main_socket,
        &state.peer_socket,
        window.label(),
        &target_addr,
        &packet,
    )
    .await?;
    Ok(packet)
}

async fn trigger_native_notification(
    handle: &AppHandle,
    pkt: &Packet,
    filters_lock: &Arc<RwLock<NotificationFilterSettings>>,
) {
    let filters = filters_lock.read().await;

    if filters.user_status == "dnd" || !filters.desktop_enabled {
        return;
    }

    match pkt {
        Packet::DirectMessage { sender_pubkey, sender_alias, text, .. } => {
            if !filters.dm_enabled
                || filters.blocked_pubkeys.contains(sender_pubkey)
                || filters.muted_dm_pubkeys.contains(sender_pubkey)
            {
                return;
            }

            let _ = handle
                .notification()
                .builder()
                .title(format!("NullPoint: DM from {}", sender_alias))
                .body(text)
                .show();
        }
        Packet::ServerMessage { room_id, channel, sender_alias, text, .. } => {
            let ch_key = format!("{}:{}", room_id, channel);
            if !filters.deck_mention_enabled
                || filters.muted_servers.contains(room_id)
                || filters.muted_channels.contains(&ch_key)
            {
                return;
            }

            let _ = handle
                .notification()
                .builder()
                .title(format!("NullPoint: #{}: {}", channel, sender_alias))
                .body(text)
                .show();
        }
        Packet::FriendRequest { sender_alias, .. } => {
            if !filters.friend_request_enabled {
                return;
            }
            let _ = handle
                .notification()
                .builder()
                .title(format!("Incoming Friend Request from {}", sender_alias))
                .body(format!("{} wants to establish an encrypted DM circuit", sender_alias))
                .show();
        }
        Packet::FriendAccept { sender_alias, .. } => {
            if !filters.friend_request_enabled {
                return;
            }
            let _ = handle
                .notification()
                .builder()
                .title("NullPoint: Request Accepted")
                .body(format!("{} accepted your friend request", sender_alias))
                .show();
        }
        Packet::MailboxDrop { .. }
        | Packet::MailboxSync { .. }
        | Packet::Typing { .. }
        | Packet::DeviceRevoked { .. }
        | Packet::RelayMailboxDrop { .. }
        | Packet::RelayMailboxPull { .. }
        | Packet::RelayMailboxSync { .. } => {}
    }
}

fn handshake_sign_payload(
    kind: &str,
    id: &str,
    sender_pubkey: &str,
    sender_alias: &str,
    sender_addr: &str,
    recipient_pubkey: &str,
    timestamp: i64,
) -> Vec<u8> {
    format!(
        "nullpoint:handshake:v1|{}|{}|{}|{}|{}|{}|{}",
        kind,
        id.trim(),
        canonical_ed25519_pubkey(sender_pubkey),
        sender_alias.trim(),
        sender_addr.trim(),
        canonical_ed25519_pubkey(recipient_pubkey),
        timestamp
    )
    .into_bytes()
}

pub fn sign_handshake_packet(
    seed: &[u8; 32],
    kind: &str,
    id: &str,
    sender_pubkey: &str,
    sender_alias: &str,
    sender_addr: &str,
    recipient_pubkey: &str,
    timestamp: i64,
) -> String {
    let signing_key = SigningKey::from_bytes(seed);
    let payload = handshake_sign_payload(
        kind,
        id,
        sender_pubkey,
        sender_alias,
        sender_addr,
        recipient_pubkey,
        timestamp,
    );
    let sig: Signature = signing_key.sign(&payload);
    B64.encode(sig.to_bytes())
}

pub fn verify_handshake_packet(
    kind: &str,
    id: &str,
    sender_pubkey: &str,
    sender_alias: &str,
    sender_addr: &str,
    recipient_pubkey: &str,
    timestamp: i64,
    sig_b64: &str,
) -> Result<(), String> {
    if sig_b64.trim().is_empty() {
        return Err("Missing handshake signature".to_string());
    }
    let pk_bytes = decode_ed25519_pubkey_bytes(sender_pubkey)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Invalid sender verifying key: {e}"))?;
    let sig_bytes = B64
        .decode(sig_b64.trim())
        .map_err(|e| format!("Invalid signature base64: {e}"))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| format!("Invalid Ed25519 signature bytes: {e}"))?;
    let payload = handshake_sign_payload(
        kind,
        id,
        sender_pubkey,
        sender_alias,
        sender_addr,
        recipient_pubkey,
        timestamp,
    );
    vk.verify_strict(&payload, &sig)
        .map_err(|e| format!("Handshake signature verification failed: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn dm_sign_payload(
    id: &str,
    sender_pubkey: &str,
    recipient_pubkey: &str,
    timestamp: &str,
    text: &str,
    reply_to_id: Option<&str>,
    embed_json: Option<&str>,
    attachments: &[MessageAttachment],
    expires_at: Option<i64>,
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"nullpoint-dm-v1\0");
    for field in [
        id,
        &canonical_ed25519_pubkey(sender_pubkey),
        &canonical_ed25519_pubkey(recipient_pubkey),
        timestamp.trim(),
        text,
        reply_to_id.unwrap_or(""),
        embed_json.unwrap_or(""),
    ] {
        h.update((field.len() as u32).to_be_bytes());
        h.update(field.as_bytes());
    }
    let exp_s = expires_at.map(|v| v.to_string()).unwrap_or_default();
    h.update((exp_s.len() as u32).to_be_bytes());
    h.update(exp_s.as_bytes());
    let atts_json = serde_json::to_string(
        &attachments
            .iter()
            .map(|a| (&a.transfer_id, &a.file_name, a.size_bytes, &a.sha256_hex))
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".to_string());
    h.update((atts_json.len() as u32).to_be_bytes());
    h.update(atts_json.as_bytes());
    h.finalize().to_vec()
}

#[allow(clippy::too_many_arguments)]
fn sign_dm_packet(
    vault: &VaultState,
    id: &str,
    sender_pubkey: &str,
    recipient_pubkey: &str,
    timestamp: &str,
    text: &str,
    reply_to_id: Option<&str>,
    embed_json: Option<&str>,
    attachments: &[MessageAttachment],
    expires_at: Option<i64>,
) -> Option<String> {
    let mut seed = vault.unlocked_seed_copy()?;
    let sk = SigningKey::from_bytes(&seed);
    seed.zeroize();
    let payload = dm_sign_payload(
        id,
        sender_pubkey,
        recipient_pubkey,
        timestamp,
        text,
        reply_to_id,
        embed_json,
        attachments,
        expires_at,
    );
    let sig: Signature = sk.sign(&payload);
    Some(B64.encode(sig.to_bytes()))
}

#[allow(clippy::too_many_arguments)]
fn verify_dm_packet(
    id: &str,
    sender_pubkey: &str,
    recipient_pubkey: &str,
    timestamp: &str,
    text: &str,
    reply_to_id: Option<&str>,
    embed_json: Option<&str>,
    attachments: &[MessageAttachment],
    expires_at: Option<i64>,
    sig_b64: Option<&str>,
) -> Result<(), String> {
    let sig_str = sig_b64
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing DM signature".to_string())?;
    let pk_bytes = decode_ed25519_pubkey_bytes(sender_pubkey)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Invalid sender verifying key: {e}"))?;
    let sig_bytes = B64
        .decode(sig_str)
        .map_err(|e| format!("Invalid DM signature base64: {e}"))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| format!("Invalid DM Ed25519 signature bytes: {e}"))?;
    let payload = dm_sign_payload(
        id,
        sender_pubkey,
        recipient_pubkey,
        timestamp,
        text,
        reply_to_id,
        embed_json,
        attachments,
        expires_at,
    );
    vk.verify_strict(&payload, &sig)
        .map_err(|_| "DM signature verification failed".to_string())
}

pub fn derive_deterministic_hsid_keypair(master_seed: &[u8; 32]) -> (HsIdKeypair, String) {
    let mut hs_seed: [u8; 32] = Sha256::new()
        .chain_update(b"nullpoint/tor-hs-v3/v1")
        .chain_update(master_seed)
        .finalize()
        .into();
    let kp = tor_llcrypto::pk::ed25519::Keypair::from_bytes(&hs_seed);
    hs_seed.zeroize();
    let expanded = tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&kp);
    let hsid_keypair = HsIdKeypair::from(expanded);
    let hsid = HsIdKey::from(&hsid_keypair).id();
    let full = format!("{}", hsid.display_unredacted()).to_ascii_lowercase();
    let onion = if full.ends_with(".onion") {
        full
    } else {
        format!("{full}.onion")
    };
    (hsid_keypair, onion)
}

async fn handle_inbound_packet(
    pkt: Packet,
    app: &AppHandle,
    vault: &Arc<VaultState>,
    filters: &Arc<RwLock<NotificationFilterSettings>>,
    notify: &Arc<Notify>,
) {
    match &pkt {
        Packet::Typing {
            sender_pubkey,
            sender_alias,
            is_typing,
            ..
        } => {
            let canon = canonical_ed25519_pubkey(sender_pubkey);
            if !canon.is_empty() {
                let _ = app.emit(
                    "typing_update",
                    TypingUpdateEvent {
                        scope: "dm".to_string(),
                        target_id: canon.clone(),
                        channel: None,
                        sender_pubkey: canon,
                        sender_alias: sender_alias.clone(),
                        is_typing: *is_typing,
                    },
                );
            }
            return;
        }
        Packet::DirectMessage {
            id,
            sender_pubkey,
            recipient_pubkey,
            text,
            timestamp,
            reply_to_id,
            embed_json,
            attachments,
            expires_at,
            sig_b64,
            ..
        } => {
            if vault.is_any_device_pubkey_revoked(sender_pubkey) {
                eprintln!("[DM REJECT] Sender device subkey has been revoked");
                return;
            }
            if let Err(e) = verify_dm_packet(
                id,
                sender_pubkey,
                recipient_pubkey,
                timestamp,
                text,
                reply_to_id.as_deref(),
                embed_json.as_deref(),
                attachments,
                *expires_at,
                sig_b64.as_deref(),
            ) {
                eprintln!("[DM REJECT] {e}");
                return;
            }
            if let Some(profile) = vault.active_profile_snapshot() {
                if !recipient_pubkey.trim().is_empty()
                    && canonical_ed25519_pubkey(recipient_pubkey)
                        != canonical_ed25519_pubkey(&profile.public_key)
                {
                    eprintln!("[DM REJECT] Recipient pubkey mismatch");
                    return;
                }
            }
            let ts = timestamp
                .trim()
                .parse::<i64>()
                .unwrap_or_else(|_| now_unix_ms());
            let mut sanitized_atts = attachments.clone();
            for att in &mut sanitized_atts {
                att.file_name = sanitize_download_filename(&att.file_name);
                att.mime_type = infer_mime_type(&att.file_name, Some(&att.mime_type));
                att.local_path = None;
            }
            if let Some(sockets) = app.try_state::<SocketsState>() {
                if let Ok(mut guard) = sockets.pending_dm_attachments.try_write() {
                    if let Some(patches) = guard.remove(id) {
                        merge_pending_attachments(&mut sanitized_atts, patches);
                    }
                }
            }
            if let Err(e) = vault.save_message_rich_with_expiry(
                id,
                sender_pubkey,
                sender_pubkey,
                text,
                ts,
                "received",
                reply_to_id.as_deref(),
                embed_json.as_deref(),
                &sanitized_atts,
                *expires_at,
            ) {
                eprintln!("[VAULT INBOUND SAVE ERROR] {}", e);
            }
            let _ = vault.touch_contact_last_seen(sender_pubkey, now_unix_secs());
            notify.notify_one();
        }
        Packet::DeviceRevoked { cert } => {
            if verify_device_revocation(cert) && vault.record_remote_device_revocation(cert).is_ok() {
                let _ = app.emit("device_revoked", cert);
            }
        }
        Packet::RelayMailboxDrop { envelope } => {
            if let Err(e) = vault.store_blind_envelope(envelope, now_unix_secs()) {
                eprintln!("[BLIND MAILBOX DROP REJECT] {e}");
            }
        }
        Packet::RelayMailboxSync { envelopes } => {
            if !envelopes.is_empty() {
                Box::pin(process_mailbox_envelopes(
                    envelopes.clone(),
                    app,
                    vault,
                    filters,
                    notify,
                ))
                .await;
            }
        }
        Packet::RelayMailboxPull { .. } => {}
        Packet::FriendRequest {
            id,
            sender_pubkey,
            sender_alias,
            sender_addr,
            recipient_pubkey,
            timestamp,
            sig,
        } => {
            if let Err(e) = verify_handshake_packet(
                "friend_request",
                id,
                sender_pubkey,
                sender_alias,
                sender_addr,
                recipient_pubkey,
                *timestamp,
                sig,
            ) {
                eprintln!("[HANDSHAKE REJECT] Invalid FriendRequest signature: {}", e);
                return;
            }
            let clean_pub = canonical_ed25519_pubkey(sender_pubkey);
            if vault.is_any_device_pubkey_revoked(&clean_pub) {
                eprintln!("[HANDSHAKE REJECT] Sender device subkey revoked");
                return;
            }
            if now_unix_secs().abs_diff(*timestamp) > 7 * 24 * 3600 {
                eprintln!("[HANDSHAKE REJECT] Stale FriendRequest timestamp");
                return;
            }
            if let Some(profile) = vault.active_profile_snapshot() {
                if canonical_ed25519_pubkey(recipient_pubkey)
                    != canonical_ed25519_pubkey(&profile.public_key)
                {
                    eprintln!("[HANDSHAKE REJECT] FriendRequest recipient mismatch");
                    return;
                }
            }
            if let Err(e) =
                vault.save_contact_with_status(&clean_pub, sender_addr, sender_alias, "incoming_request")
            {
                eprintln!("[VAULT HANDSHAKE SAVE ERROR] {}", e);
            }
            let _ = vault.touch_contact_last_seen(&clean_pub, now_unix_secs());
            notify.notify_one();
        }
        Packet::FriendAccept {
            id,
            sender_pubkey,
            sender_alias,
            sender_addr,
            recipient_pubkey,
            timestamp,
            sig,
        } => {
            if let Err(e) = verify_handshake_packet(
                "friend_accept",
                id,
                sender_pubkey,
                sender_alias,
                sender_addr,
                recipient_pubkey,
                *timestamp,
                sig,
            ) {
                eprintln!("[HANDSHAKE REJECT] Invalid FriendAccept signature: {}", e);
                return;
            }
            let clean_pub = canonical_ed25519_pubkey(sender_pubkey);
            if vault.is_any_device_pubkey_revoked(&clean_pub) {
                eprintln!("[HANDSHAKE REJECT] Sender device subkey revoked");
                return;
            }
            if now_unix_secs().abs_diff(*timestamp) > 7 * 24 * 3600 {
                eprintln!("[HANDSHAKE REJECT] Stale FriendAccept timestamp");
                return;
            }
            if let Some(profile) = vault.active_profile_snapshot() {
                if canonical_ed25519_pubkey(recipient_pubkey)
                    != canonical_ed25519_pubkey(&profile.public_key)
                {
                    eprintln!("[HANDSHAKE REJECT] FriendAccept recipient mismatch");
                    return;
                }
            }
            if !vault.is_contact_pending_outgoing(&clean_pub) {
                eprintln!("[HANDSHAKE REJECT] Unexpected FriendAccept without pending_outgoing request");
                return;
            }
            if let Err(e) =
                vault.save_contact_with_status(&clean_pub, sender_addr, sender_alias, "accepted")
            {
                eprintln!("[VAULT HANDSHAKE ACCEPT SAVE ERROR] {}", e);
            }
            let _ = vault.touch_contact_last_seen(&clean_pub, now_unix_secs());
            notify.notify_one();
        }
        Packet::ServerMessage { .. }
        | Packet::MailboxDrop { .. }
        | Packet::MailboxSync { .. } => {}
    }

    trigger_native_notification(app, &pkt, filters).await;
    let _ = app.emit("p2p_message", &pkt);
}

async fn process_mailbox_envelopes(
    envelopes: Vec<VaultMailboxEnvelope>,
    app: &AppHandle,
    vault: &Arc<VaultState>,
    filters: &Arc<RwLock<NotificationFilterSettings>>,
    notify: &Arc<Notify>,
) {
    if envelopes.is_empty() {
        return;
    }
    let Some(mut seed) = vault.unlocked_seed_copy() else {
        return;
    };
    for env in envelopes {
        match decrypt_mailbox_payload(
            &seed,
            &env.ephemeral_pubkey,
            &env.nonce_b64,
            &env.ciphertext_b64,
        ) {
            Ok(plain) => match serde_json::from_slice::<Packet>(&plain) {
                Ok(pkt) => {
                    println!(
                        "[DECK MAILBOX PICKUP] Decrypted envelope {} from Deck {}",
                        env.id, env.deck_id
                    );
                    handle_inbound_packet(pkt, app, vault, filters, notify).await;
                }
                Err(e) => eprintln!("[DECK MAILBOX JSON ERROR] {}", e),
            },
            Err(e) => eprintln!("[DECK MAILBOX DECRYPT ERROR] {}", e),
        }
    }
    seed.zeroize();
}

async fn drop_encrypted_packet_to_decks(
    recipient_pubkey: &str,
    packet: &Packet,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client_holder: &TorClientHolder,
) -> Result<usize, String> {
    let payload_bytes = serde_json::to_vec(packet).map_err(|e| format!("Serialize error: {e}"))?;
    let (eph_pub, nonce_b64, ciphertext_b64) =
        encrypt_mailbox_payload(recipient_pubkey, &payload_bytes)?;
    let canonical_recip = canonical_ed25519_pubkey(recipient_pubkey);
    let decks = vault.load_decks()?;
    let mut dropped = 0usize;

    for d in decks {
        let env = VaultMailboxEnvelope {
            id: format!("mbox_{}_{}", now_unix_ms(), random_hex_token(4)),
            deck_id: d.deck_id.clone(),
            recipient_pubkey: canonical_recip.clone(),
            ephemeral_pubkey: eph_pub.clone(),
            nonce_b64: nonce_b64.clone(),
            ciphertext_b64: ciphertext_b64.clone(),
            created_at: now_unix_secs(),
        };
        if d.is_host {
            if vault.save_mailbox_envelope(&env).is_ok() {
                dropped += 1;
            }
        } else if send_mailbox_drop_to_host(
            &d,
            env,
            vault,
            deck_state,
            Some(tor_client_holder),
        )
        .await
        .is_ok()
        {
            dropped += 1;
        }
    }

    Ok(dropped)
}



#[tauri::command]
fn set_keyring_remember(
    username: String,
    password: String,
    remember: bool,
    vault: State<'_, Arc<VaultState>>,
) -> Result<(), String> {
    if remember && vault.is_ephemeral_mode() {
        return Err("Refusing to write credentials to OS keyring during an ephemeral RAM-only session.".to_string());
    }
    let entry = keyring::Entry::new("nullpoint-vault", &username)
        .map_err(|e| format!("Keyring init failed: {e}"))?;
    if remember {
        entry
            .set_password(&password)
            .map_err(|e| format!("Failed to store in OS keyring: {e}"))?;
    } else {
        let _ = entry.delete_credential();
    }
    Ok(())
}

async fn activate_ghost_decks_if_ready(
    vault: Arc<VaultState>,
    deck_state: Arc<DeckState>,
    tor_client_holder: TorClientHolder,
    app: Option<AppHandle>,
) {
    if !vault.is_unlocked() {
        return;
    }
    if tor_client_holder.read().await.is_none() {
        return;
    }
    let Ok(decks) = vault.load_decks() else {
        return;
    };
    for deck in decks.into_iter().filter(|d| d.transport_mode == "ghost") {
        if deck.is_host {
            match start_ghost_deck_service(
                &deck.deck_id,
                &tor_client_holder,
                vault.clone(),
                deck_state.clone(),
                app.clone(),
            )
            .await
            {
                Ok(onion) => {
                    if onion != deck.host_endpoint_id {
                        if let Ok(updated) = vault.update_deck_host_endpoint(&deck.deck_id, &onion)
                        {
                            if let Some(ref handle) = app {
                                let _ = handle.emit("deck_updated", &updated);
                            }
                        }
                    }
                }
                Err(e) => eprintln!("[GHOST DECK SERVICE ERROR] {}", e),
            }
        } else {
            ensure_deck_subscriber(
                deck,
                vault.clone(),
                deck_state.clone(),
                Some(tor_client_holder.clone()),
                app.clone(),
            )
            .await;
        }
    }
}

async fn ensure_dm_onion_service_started(
    app: &AppHandle,
    vault: &Arc<VaultState>,
    sockets: &SocketsState,
) {
    let Some(mut seed) = vault.unlocked_seed_copy() else {
        return;
    };
    let Some(client_arc) = ({
        let guard = sockets.tor_client.read().await;
        guard.clone()
    }) else {
        seed.zeroize();
        return;
    };

    let mut started = sockets.dm_service_started.lock().await;
    if *started {
        seed.zeroize();
        return;
    }

    let (hsid_keypair, expected_onion) = derive_deterministic_hsid_keypair(&seed);
    seed.zeroize();

    let cfg = tor_hsservice::config::OnionServiceConfigBuilder::default()
        .nickname("nullpoint-svc".parse().unwrap())
        .build()
        .unwrap();

    type BoxedRendStream =
        std::pin::Pin<Box<dyn futures::Stream<Item = tor_hsservice::RendRequest> + Send>>;

    let launch_res: Result<
        Option<(Arc<tor_hsservice::RunningOnionService>, BoxedRendStream)>,
        arti_client::Error,
    > = match client_arc.launch_onion_service_with_hsid(cfg.clone(), hsid_keypair) {
        Ok(Some((svc, st))) => Ok(Some((svc, Box::pin(st)))),
        Ok(None) => Ok(None),
        Err(first_err) => {
            eprintln!(
                "[TOR/ARTI ONION] Deterministic key insertion skipped ({}); loading existing keystore identity for {}",
                first_err, expected_onion
            );
            client_arc
                .launch_onion_service(cfg)
                .map(|opt| opt.map(|(svc, st)| (svc, Box::pin(st) as BoxedRendStream)))
        }
    };

    match launch_res {
        Ok(None) => {
            eprintln!("[TOR/ARTI ONION] Service launched in dormant mode.");
        }
        Ok(Some((service, mut rend_requests))) => {
            *started = true;
            drop(started);

            let onion_addr_opt = service.onion_address();
            let mut status_events = service.status_events();

            let h_stream = app.clone();
            let v_stream = vault.clone();
            let f_stream = sockets.filters.clone();
            let notify_stream = sockets.outbox_notify.clone();
            tauri::async_runtime::spawn(async move {
                let _service_guard = service;
                use futures::io::AsyncReadExt;
                use futures::StreamExt;
                use tor_cell::relaycell::msg::Connected;

                println!("[TOR/ARTI INBOUND] Listening for incoming rendezvous requests...");
                let stream_sem = Arc::new(tokio::sync::Semaphore::new(64));
                let file_sem = Arc::new(tokio::sync::Semaphore::new(4));
                while let Some(rend_req) = rend_requests.next().await {
                    let h = h_stream.clone();
                    let v = v_stream.clone();
                    let f = f_stream.clone();
                    let n = notify_stream.clone();
                    let sem = stream_sem.clone();
                    let fsem = file_sem.clone();

                    tauri::async_runtime::spawn(async move {
                        match rend_req.accept().await {
                            Ok(mut stream_requests) => {
                                while let Some(stream_req) = stream_requests.next().await {
                                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                                        let _ = stream_req.reject(tor_cell::relaycell::msg::End::new_misc()).await;
                                        continue;
                                    };
                                    let h_inner = h.clone();
                                    let v_inner = v.clone();
                                    let f_inner = f.clone();
                                    let n_inner = n.clone();
                                    let fsem_inner = fsem.clone();

                                    tauri::async_runtime::spawn(async move {
                                        let _permit = permit;
                                        match tokio::time::timeout(
                                            Duration::from_secs(15),
                                            stream_req.accept(Connected::new_empty()),
                                        )
                                        .await
                                        {
                                            Ok(Ok(mut data_stream)) => {
                                                let mut first = [0u8; 1];
                                                match tokio::time::timeout(
                                                    Duration::from_secs(15),
                                                    data_stream.read(&mut first),
                                                )
                                                .await
                                                {
                                                    Ok(Ok(0)) => return,
                                                    Ok(Ok(_)) if first[0] == FILE_STREAM_MAGIC => {
                                                        let Ok(_fpermit) = fsem_inner.try_acquire_owned() else {
                                                            return;
                                                        };
                                                        handle_inbound_tor_file_stream(
                                                            data_stream,
                                                            h_inner,
                                                        )
                                                        .await;
                                                        return;
                                                    }
                                                    Ok(Ok(_)) => {}
                                                    Ok(Err(e)) => {
                                                        eprintln!("[TOR INBOUND READ ERROR] {}", e);
                                                        return;
                                                    }
                                                    Err(_) => return,
                                                }
                                                const MAX_DM_PACKET_BYTES: usize = 2 * 1024 * 1024;
                                                let mut buf = vec![first[0]];
                                                let mut chunk = [0u8; 4096];
                                                let mut exceeded_cap = false;
                                                loop {
                                                    match tokio::time::timeout(
                                                        Duration::from_secs(15),
                                                        data_stream.read(&mut chunk),
                                                    )
                                                    .await
                                                    {
                                                        Ok(Ok(0)) => break,
                                                        Ok(Ok(n)) => {
                                                            if buf.len().saturating_add(n) > MAX_DM_PACKET_BYTES {
                                                                exceeded_cap = true;
                                                                eprintln!("[TOR INBOUND] Dropping oversized DM packet (>{MAX_DM_PACKET_BYTES} bytes)");
                                                                break;
                                                            }
                                                            buf.extend_from_slice(&chunk[..n]);
                                                        }
                                                        Ok(Err(e)) => {
                                                            eprintln!("[TOR INBOUND READ ERROR] {}", e);
                                                            break;
                                                        }
                                                        Err(_) => {
                                                            eprintln!("[TOR INBOUND] Read timeout waiting for packet body");
                                                            break;
                                                        }
                                                    }
                                                }
                                                if exceeded_cap {
                                                    return;
                                                }
                                                if let Ok(pkt) = serde_json::from_slice::<Packet>(&buf) {
                                                    if let Packet::RelayMailboxPull {
                                                        recipient_pubkey,
                                                        timestamp,
                                                        sig_b64,
                                                    } = &pkt
                                                    {
                                                        let now_s = now_unix_secs();
                                                        if now_s.abs_diff(*timestamp) <= 300 {
                                                            if let (Ok(pk_bytes), Ok(sig_bytes)) = (
                                                                decode_ed25519_pubkey_bytes(recipient_pubkey),
                                                                B64.decode(sig_b64.trim()),
                                                            ) {
                                                                if let (Ok(vk), Ok(sig_arr)) = (
                                                                    ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes),
                                                                    <[u8; 64]>::try_from(sig_bytes.as_slice()),
                                                                ) {
                                                                    let payload = format!(
                                                                        "nullpoint-relay-pull-v1|{}|{}",
                                                                        canonical_ed25519_pubkey(recipient_pubkey),
                                                                        timestamp
                                                                    );
                                                                    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
                                                                    if vk.verify_strict(payload.as_bytes(), &sig).is_ok() {
                                                                        let envs = v_inner
                                                                            .pull_blind_envelopes(
                                                                                &canonical_ed25519_pubkey(recipient_pubkey),
                                                                                now_s,
                                                                            )
                                                                            .unwrap_or_default();
                                                                        let reply = Packet::RelayMailboxSync { envelopes: envs };
                                                                        if let Ok(bytes) = serde_json::to_vec(&reply) {
                                                                            use tokio::io::AsyncWriteExt as _;
                                                                            let _ = data_stream.write_all(&bytes).await;
                                                                            let _ = data_stream.flush().await;
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        return;
                                                    }
                                                    println!("[TOR INBOUND MSG] Successfully received packet over onion circuit");
                                                    handle_inbound_packet(
                                                        pkt, &h_inner, &v_inner, &f_inner, &n_inner,
                                                    )
                                                    .await;
                                                }
                                            }
                                            Ok(Err(e)) => eprintln!("[TOR STREAM ACCEPT ERROR] {}", e),
                                            Err(_) => eprintln!("[TOR STREAM ACCEPT TIMEOUT]"),
                                        }
                                    });
                                }
                            }
                            Err(e) => eprintln!("[TOR REND ACCEPTER ERROR] {}", e),
                        }
                    });
                }
            });

            if let Some(onion_addr) = onion_addr_opt {
                let full_str = format!("{}", onion_addr.display_unredacted()).to_lowercase();
                let addr = if full_str.ends_with(".onion") {
                    full_str
                } else {
                    format!("{}.onion", full_str)
                };
                println!("[TOR/ARTI ONION] Service active at: {}", addr);

                let h_status = app.clone();
                let addr_ready = addr.clone();
                let onion_writer = sockets.onion_address.clone();
                let notify_status = sockets.outbox_notify.clone();
                tauri::async_runtime::spawn(async move {
                    use futures::StreamExt;
                    while let Some(status) = status_events.next().await {
                        let status_dbg = format!("{:?}", status);
                        let overall_state = status.state();
                        println!(
                            "[TOR/ARTI STATUS] Onion service state={:?} ({})",
                            overall_state, status_dbg
                        );
                        if !overall_state.is_fully_reachable()
                            || !onion_status_is_published(&status_dbg)
                        {
                            continue;
                        }
                        {
                            let mut on_guard = onion_writer.write().await;
                            *on_guard = Some(addr_ready.clone());
                        }
                        let _ = h_status.emit("tor_onion_ready", addr_ready.clone());
                        notify_status.notify_one();
                        break;
                    }
                });
            }
        }
        Err(e) => eprintln!("[TOR/ARTI ONION ERROR] Failed to launch onion service: {}", e),
    }
}

async fn sync_all_deck_mailboxes_inner(
    app: &AppHandle,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client: &TorClientHolder,
    filters: &Arc<RwLock<NotificationFilterSettings>>,
    notify: &Arc<Notify>,
) {
    let (my_pubkey, _) = current_vault_actor(vault);
    if my_pubkey.is_empty() {
        return;
    }
    let Ok(decks) = vault.load_decks() else {
        return;
    };
    for d in decks {
        let picked = if d.is_host {
            vault
                .pickup_mailbox_envelopes(&d.deck_id, &my_pubkey)
                .unwrap_or_default()
        } else {
            sync_mailbox_from_remote_host(&d, &my_pubkey, vault, deck_state, Some(tor_client))
                .await
                .unwrap_or_default()
        };
        if !picked.is_empty() {
            process_mailbox_envelopes(picked, app, vault, filters, notify).await;
        }
    }
}

fn spawn_deck_transports_on_unlock(
    app: &AppHandle,
    vault: &Arc<VaultState>,
    deck_state: &Arc<DeckState>,
    tor_client: &TorClientHolder,
) {
    let v = vault.clone();
    let ds = deck_state.clone();
    let tor = tor_client.clone();
    let h = app.clone();
    tauri::async_runtime::spawn(async move {
        let decks = v.load_decks().unwrap_or_default();
        let has_live_deck = decks.iter().any(|d| d.transport_mode != "ghost");
        if has_live_deck {
            if let Err(e) = start_iroh_if_unlocked(
                v.clone(),
                ds.clone(),
                Some(tor.clone()),
                Some(h.clone()),
            )
            .await
            {
                eprintln!("[IROH STARTUP ERROR] {}", e);
            }
        }
        activate_ghost_decks_if_ready(v.clone(), ds.clone(), tor.clone(), Some(h.clone())).await;

        let sockets = h.state::<SocketsState>();
        ensure_dm_onion_service_started(&h, &v, sockets.inner()).await;
        sync_all_deck_mailboxes_inner(
            &h,
            &v,
            &ds,
            &tor,
            &sockets.filters,
            &sockets.outbox_notify,
        )
        .await;
        if !v.is_ephemeral_mode() {
            let _ = v.ensure_local_device_subkey(None);
        }
        let _ = sync_trusted_mailboxes_inner(
            &h,
            &v,
            &tor,
            &sockets.filters,
            &sockets.outbox_notify,
        )
        .await;
    });
}

#[tauri::command]
fn try_keyring_auto_unlock(
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<Option<AccountProfile>, String> {
    let Some(profile) = vault.has_account()? else {
        return Ok(None);
    };
    let Ok(entry) = keyring::Entry::new("nullpoint-vault", &profile.username) else {
        return Ok(None);
    };
    match entry.get_password() {
        Ok(mut saved_pw) => {
            let res = vault.unlock_account(saved_pw.clone());
            saved_pw.zeroize();
            match res {
                Ok(unlocked) => {
                    sockets.outbox_notify.notify_one();
                    spawn_deck_transports_on_unlock(
                        &app,
                        vault.inner(),
                        deck_state.inner(),
                        &sockets.tor_client,
                    );
                    Ok(Some(unlocked))
                }
                Err(_) => Ok(None),
            }
        }
        Err(_) => Ok(None),
    }
}

#[tauri::command]
fn lock_and_forget_keyring(vault: State<'_, Arc<VaultState>>) -> Result<(), String> {
    if let Some(profile) = vault.active_profile_snapshot() {
        if let Ok(entry) = keyring::Entry::new("nullpoint-vault", &profile.username) {
            let _ = entry.delete_credential();
        }
    }
    vault.lock_and_zeroize();
    Ok(())
}

#[tauri::command]
fn save_to_password_manager(
    username: String,
    account_tag: String,
    password: String,
    recovery_kit_uri: String,
    app: AppHandle,
) -> Result<String, String> {
    // 1. Try 1Password CLI (`op`) first via stdin JSON (never pass secrets in argv / proc cmdline)
    if let Ok(op_check) = std::process::Command::new("op").arg("--version").output() {
        if op_check.status.success() {
            use std::io::Write as _;
            let title = format!("NullPoint ({})", account_tag);
            let template = serde_json::json!({
                "title": title,
                "category": "LOGIN",
                "urls": [{ "primary": true, "href": "nullpoint://vault" }],
                "fields": [
                    { "id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": username },
                    { "id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": password },
                    { "id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": recovery_kit_uri }
                ]
            });
            if let Ok(mut template_bytes) = serde_json::to_vec(&template) {
                let spawn_res = std::process::Command::new("op")
                    .args(["item", "create", "-"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
                if let Ok(mut child) = spawn_res {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(&template_bytes);
                    }
                    template_bytes.zeroize();
                    if let Ok(status) = child.wait() {
                        if status.success() {
                            return Ok("1PASSWORD_DIRECT".to_string());
                        }
                    }
                } else {
                    template_bytes.zeroize();
                }
            }
        }
    }

    // 2. Fallback: write universal Bitwarden / 1Password / KeePassXC import CSV to Downloads (0o600 on Unix)
    let dl_dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().document_dir())
        .map_err(|e| format!("Could not locate Downloads folder: {e}"))?;
    std::fs::create_dir_all(&dl_dir).map_err(|e| e.to_string())?;
    let safe_name: String = username
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let csv_path = dl_dir.join(format!(
        "nullpoint-{}-password-manager-import.csv",
        if safe_name.is_empty() { "account" } else { &safe_name }
    ));
    let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let mut csv_body = format!(
        "name,url,username,password,notes\n{},{},{},{},{}\n",
        esc(&format!("NullPoint ({})", account_tag)),
        esc("nullpoint://vault"),
        esc(&username),
        esc(&password),
        esc(&recovery_kit_uri)
    );
    {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&csv_path)
            .map_err(|e| format!("Failed to create CSV: {e}"))?;
        f.write_all(csv_body.as_bytes())
            .map_err(|e| format!("Failed to write CSV: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&csv_path, std::fs::Permissions::from_mode(0o600));
        }
    }
    csv_body.zeroize();
    Ok(csv_path.to_string_lossy().to_string())
}

#[tauri::command]
fn check_local_account(vault: State<'_, Arc<VaultState>>) -> Result<Option<AccountProfile>, String> {
    vault.has_account()
}

#[tauri::command]
fn create_vault_account(
    app: AppHandle,
    username: String,
    password: String,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<CreatedAccountResult, String> {
    let res = vault.create_account(username, password)?;
    spawn_deck_transports_on_unlock(&app, vault.inner(), deck_state.inner(), &sockets.tor_client);
    Ok(res)
}

#[tauri::command]
fn unlock_vault_account(
    app: AppHandle,
    password: String,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<AccountProfile, String> {
    let profile = vault.unlock_account(password)?;
    sockets.outbox_notify.notify_one();
    spawn_deck_transports_on_unlock(&app, vault.inner(), deck_state.inner(), &sockets.tor_client);
    Ok(profile)
}

#[tauri::command]
fn recover_vault_account(
    app: AppHandle,
    recovery_input: String,
    recovery_password: String,
    new_local_password: String,
    override_username: Option<String>,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<AccountProfile, String> {
    let profile = vault.recover_account(
        recovery_input,
        recovery_password,
        new_local_password,
        override_username,
    )?;
    spawn_deck_transports_on_unlock(&app, vault.inner(), deck_state.inner(), &sockets.tor_client);
    Ok(profile)
}

#[tauri::command]
fn save_npkey_backup(
    username: String,
    recovery_kit_uri: String,
    app: AppHandle,
) -> Result<String, String> {
    let docs_dir = app
        .path()
        .document_dir()
        .or_else(|_| app.path().app_local_data_dir())
        .map_err(|e| format!("Failed to locate backup folder: {e}"))?;
    let backup_dir = docs_dir.join("NullPoint");
    std::fs::create_dir_all(&backup_dir).map_err(|e| format!("Failed to create backup dir: {e}"))?;
    let safe_name: String = username
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let file_path = backup_dir.join(format!("{}.npkey", if safe_name.is_empty() { "account" } else { &safe_name }));
    std::fs::write(&file_path, recovery_kit_uri).map_err(|e| format!("Failed to write .npkey file: {e}"))?;
    Ok(file_path.to_string_lossy().to_string())
}

#[tauri::command]
fn get_app_settings(app: AppHandle, vault: State<'_, Arc<VaultState>>) -> Result<AppSettings, String> {
    let close_to_tray = vault.get_close_to_tray()?;
    let autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);
    Ok(AppSettings {
        close_to_tray,
        autostart_enabled,
    })
}

#[tauri::command]
fn set_close_to_tray(
    close_to_tray: bool,
    vault: State<'_, Arc<VaultState>>,
    close_flag: State<'_, Arc<AtomicBool>>,
) -> Result<bool, String> {
    let saved = vault.set_close_to_tray(close_to_tray)?;
    close_flag.store(saved, Ordering::Relaxed);
    Ok(saved)
}

#[tauri::command]
fn set_autostart_enabled(enabled: bool, app: AppHandle) -> Result<bool, String> {
    let mgr = app.autolaunch();
    if enabled {
        mgr.enable()
            .map_err(|e| format!("Failed to enable login autostart: {e}"))?;
    } else {
        mgr.disable()
            .map_err(|e| format!("Failed to disable login autostart: {e}"))?;
    }
    Ok(mgr.is_enabled().unwrap_or(enabled))
}

// =========================================================================
// EPHEMERAL X25519 ECDH + 6-DIGIT SAS DEVICE LINKING
// =========================================================================

const MAX_PAIRING_FRAME_BYTES: usize = 32 * 1024 * 1024;
const PAIRING_VIRTUAL_PORT: u16 = 9876;

trait PairingIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> PairingIo for T {}
type BoxedPairingStream = Box<dyn PairingIo>;

struct ActivePairing {
    session: PairingSession,
    sender_stream: Option<BoxedPairingStream>,
    listener_abort: Option<tokio::task::AbortHandle>,
}

impl Drop for ActivePairing {
    fn drop(&mut self) {
        if let Some(handle) = self.listener_abort.take() {
            handle.abort();
        }
    }
}

#[derive(Clone, Default)]
pub struct PairingState(Arc<AsyncMutex<Option<ActivePairing>>>);

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind")]
enum PairingWireMsg {
    #[serde(rename = "hello")]
    Hello {
        session_id: String,
        pair_token: String,
        sender_pubkey_b64: String,
    },
    #[serde(rename = "hello_ack")]
    HelloAck {
        session_id: String,
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    },
    #[serde(rename = "bundle")]
    Bundle {
        session_id: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },
    #[serde(rename = "bundle_ack")]
    BundleAck {
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    },
    #[serde(rename = "cancel")]
    Cancel { session_id: String },
}

#[derive(Serialize, Clone, Debug)]
pub struct DeviceLinkReceiverInfo {
    pub session_id: String,
    pub link_uri: String,
    pub transport: String,
    pub expires_at_ms: i64,
}

#[derive(Serialize, Clone, Debug)]
pub struct DeviceLinkSasInfo {
    pub session_id: String,
    pub sas_code: String,
    pub peer_endpoint: String,
    pub transport: String,
    pub expires_at_ms: i64,
}

#[derive(Serialize, Clone, Debug)]
struct DeviceLinkSasEvent {
    session_id: String,
    sas_code: String,
    expires_at_ms: i64,
}

#[derive(Serialize, Clone, Debug)]
struct DeviceLinkBundleReceivedEvent {
    session_id: String,
    username: String,
    account_tag: String,
    contacts_count: usize,
    messages_count: usize,
    decks_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDeviceLinkUri {
    pub session_id: String,
    pub endpoint: String,
    pub transport: String, // "tor" | "loopback"
    pub receiver_pubkey: [u8; 32],
    pub pair_token: String,
    pub expires_at_ms: i64,
}

pub(crate) fn parse_device_link_uri(raw: &str) -> Result<ParsedDeviceLinkUri, String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("nullpoint-pair://")
        .ok_or_else(|| "Invalid link URI: must start with nullpoint-pair://".to_string())?;
    let (authority, query) = rest
        .split_once('?')
        .ok_or_else(|| "Invalid link URI: missing query parameters.".to_string())?;
    let (session_id, endpoint_raw) = authority
        .split_once('@')
        .ok_or_else(|| "Invalid link URI: missing session_id@endpoint.".to_string())?;
    let session_id = session_id.trim();
    let endpoint_raw = endpoint_raw.trim();
    if session_id.is_empty() || endpoint_raw.is_empty() {
        return Err("Invalid link URI: empty session id or endpoint.".to_string());
    }

    let (endpoint, transport) = if endpoint_raw.contains(".onion") {
        let host_only = endpoint_raw
            .split(':')
            .next()
            .unwrap_or(endpoint_raw)
            .to_ascii_lowercase();
        if !host_only.ends_with(".onion") || host_only.len() < 20 {
            return Err("Invalid Tor .onion endpoint in link URI.".to_string());
        }
        let target = if endpoint_raw.contains(':') {
            endpoint_raw.to_ascii_lowercase()
        } else {
            format!("{host_only}:{PAIRING_VIRTUAL_PORT}")
        };
        (target, "tor".to_string())
    } else {
        let sock: std::net::SocketAddr = endpoint_raw.parse().map_err(|_| {
            "Device link URI must use a Tor .onion address or local loopback (127.0.0.1)."
                .to_string()
        })?;
        if !sock.ip().is_loopback() {
            return Err(
                "Blocked non-loopback clearnet host in device link URI (Tor .onion or 127.0.0.1 only)."
                    .to_string(),
            );
        }
        (sock.to_string(), "loopback".to_string())
    };

    let mut pk_val = None;
    let mut tok_val = None;
    let mut exp_val = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k.trim() {
                "pk" => pk_val = Some(v.trim()),
                "tok" => tok_val = Some(v.trim()),
                "exp" => exp_val = Some(v.trim()),
                _ => {}
            }
        }
    }

    let pk_b64 = pk_val.ok_or_else(|| "Invalid link URI: missing pk parameter.".to_string())?;
    let pk_bytes = B64URL
        .decode(pk_b64)
        .map_err(|e| format!("Invalid link URI public key encoding: {e}"))?;
    let receiver_pubkey: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "Invalid link URI public key length (expected 32 bytes).".to_string())?;

    let pair_token = tok_val
        .filter(|s| s.len() >= 16)
        .ok_or_else(|| "Invalid link URI: missing or too-short pairing token.".to_string())?
        .to_string();

    let expires_at_ms: i64 = exp_val
        .ok_or_else(|| "Invalid link URI: missing exp parameter.".to_string())?
        .parse()
        .map_err(|_| "Invalid link URI: malformed exp timestamp.".to_string())?;

    if now_unix_ms() >= expires_at_ms {
        return Err("This device linking QR code has expired (90s limit). Generate a new one.".to_string());
    }

    Ok(ParsedDeviceLinkUri {
        session_id: session_id.to_string(),
        endpoint,
        transport,
        receiver_pubkey,
        pair_token,
        expires_at_ms,
    })
}

async fn write_pairing_msg<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    msg: &PairingWireMsg,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let bytes = serde_json::to_vec(msg).map_err(|e| format!("Pairing serialize error: {e}"))?;
    if bytes.len() > MAX_PAIRING_FRAME_BYTES {
        return Err("Pairing payload exceeds 32 MiB limit.".to_string());
    }
    let len_be = (bytes.len() as u32).to_be_bytes();
    stream
        .write_all(&len_be)
        .await
        .map_err(|e| format!("Pairing write header error: {e}"))?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| format!("Pairing write body error: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Pairing flush error: {e}"))?;
    Ok(())
}

async fn read_pairing_msg<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<PairingWireMsg, String> {
    use tokio::io::AsyncReadExt;
    let mut len_be = [0u8; 4];
    stream
        .read_exact(&mut len_be)
        .await
        .map_err(|e| format!("Pairing read header error: {e}"))?;
    let len = u32::from_be_bytes(len_be) as usize;
    if len == 0 || len > MAX_PAIRING_FRAME_BYTES {
        return Err(format!("Invalid pairing frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("Pairing read body error: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("Pairing JSON decode error: {e}"))
}

async fn handle_receiver_pairing_stream(
    mut stream: BoxedPairingStream,
    expected_session_id: String,
    app: AppHandle,
    pairing_state: PairingState,
) {
    let hello = match tokio::time::timeout(Duration::from_secs(90), read_pairing_msg(&mut stream)).await {
        Ok(Ok(msg)) => msg,
        _ => return,
    };

    let (sender_pub_bytes, sas_code, expires_at_ms) = match hello {
        PairingWireMsg::Hello {
            session_id,
            pair_token,
            sender_pubkey_b64,
        } => {
            if session_id != expected_session_id {
                let _ = write_pairing_msg(
                    &mut stream,
                    &PairingWireMsg::HelloAck {
                        session_id,
                        ok: false,
                        error: Some("Session ID mismatch.".to_string()),
                    },
                )
                .await;
                return;
            }
            let Ok(pk_vec) = B64URL.decode(sender_pubkey_b64.trim()) else {
                let _ = write_pairing_msg(
                    &mut stream,
                    &PairingWireMsg::HelloAck {
                        session_id,
                        ok: false,
                        error: Some("Invalid sender public key.".to_string()),
                    },
                )
                .await;
                return;
            };
            let Ok(sender_pub): Result<[u8; 32], _> = pk_vec.try_into() else {
                return;
            };

            let mut guard = pairing_state.0.lock().await;
            let Some(active) = guard.as_mut() else {
                return;
            };
            if active.session.session_id != expected_session_id
                || active.session.role != PairingRole::Receiver
                || active.session.pair_token != pair_token
            {
                let _ = write_pairing_msg(
                    &mut stream,
                    &PairingWireMsg::HelloAck {
                        session_id,
                        ok: false,
                        error: Some("Invalid pairing token or session state.".to_string()),
                    },
                )
                .await;
                return;
            }
            match active.session.derive_session(sender_pub) {
                Ok(sas) => {
                    active.session.status = PairingStatus::AwaitingBundle;
                    (sender_pub, sas, active.session.expires_at_ms)
                }
                Err(err) => {
                    let _ = write_pairing_msg(
                        &mut stream,
                        &PairingWireMsg::HelloAck {
                            session_id,
                            ok: false,
                            error: Some(err),
                        },
                    )
                    .await;
                    return;
                }
            }
        }
        _ => return,
    };
    let _ = sender_pub_bytes;

    if write_pairing_msg(
        &mut stream,
        &PairingWireMsg::HelloAck {
            session_id: expected_session_id.clone(),
            ok: true,
            error: None,
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let _ = app.emit(
        "device_link_sas_ready",
        DeviceLinkSasEvent {
            session_id: expected_session_id.clone(),
            sas_code,
            expires_at_ms,
        },
    );

    // Wait up to 90s for sender to visually verify SAS and transmit encrypted vault bundle
    let next_msg = match tokio::time::timeout(Duration::from_secs(90), read_pairing_msg(&mut stream)).await {
        Ok(Ok(m)) => m,
        _ => return,
    };

    match next_msg {
        PairingWireMsg::Bundle {
            session_id,
            nonce_b64,
            ciphertext_b64,
        } if session_id == expected_session_id => {
            let mut guard = pairing_state.0.lock().await;
            let Some(active) = guard.as_mut() else {
                let _ = write_pairing_msg(
                    &mut stream,
                    &PairingWireMsg::BundleAck {
                        ok: false,
                        error: Some("Pairing session no longer active.".to_string()),
                    },
                )
                .await;
                return;
            };
            if let Err(err) = active.session.ensure_active() {
                let _ = write_pairing_msg(
                    &mut stream,
                    &PairingWireMsg::BundleAck {
                        ok: false,
                        error: Some(err),
                    },
                )
                .await;
                return;
            }
            let Some(shared_key) = active.session.shared_key else {
                let _ = write_pairing_msg(
                    &mut stream,
                    &PairingWireMsg::BundleAck {
                        ok: false,
                        error: Some("Missing shared key.".to_string()),
                    },
                )
                .await;
                return;
            };
            let decrypted = match decrypt_pairing_payload(&shared_key, &nonce_b64, &ciphertext_b64) {
                Ok(bytes) => bytes,
                Err(err) => {
                    let _ = write_pairing_msg(
                        &mut stream,
                        &PairingWireMsg::BundleAck {
                            ok: false,
                            error: Some(err),
                        },
                    )
                    .await;
                    return;
                }
            };
            let summary = match serde_json::from_slice::<VaultTransferBundle>(&decrypted) {
                Ok(bundle) => {
                    let sk = SigningKey::from_bytes(&bundle.ed_seed);
                    let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
                    let fp: String = pk_b64
                        .chars()
                        .filter(|c| c.is_alphanumeric())
                        .take(4)
                        .collect();
                    let tag = format!("@{}#{}", bundle.username.trim(), fp.to_lowercase());
                    DeviceLinkBundleReceivedEvent {
                        session_id: expected_session_id.clone(),
                        username: bundle.username.clone(),
                        account_tag: tag,
                        contacts_count: bundle.contacts.len(),
                        messages_count: bundle.messages.len(),
                        decks_count: bundle.decks.len(),
                    }
                }
                Err(e) => {
                    let _ = write_pairing_msg(
                        &mut stream,
                        &PairingWireMsg::BundleAck {
                            ok: false,
                            error: Some(format!("Malformed transfer bundle: {e}")),
                        },
                    )
                    .await;
                    return;
                }
            };

            // Zeroize the transport key now that the encrypted bundle has been received.
            active.session.clear_shared_key();
            active.session.pending_bundle = Some(decrypted);
            active.session.status = PairingStatus::BundleReady;
            drop(guard);

            let _ = write_pairing_msg(
                &mut stream,
                &PairingWireMsg::BundleAck {
                    ok: true,
                    error: None,
                },
            )
            .await;
            let _ = app.emit("device_link_bundle_received", summary);
        }
        PairingWireMsg::Cancel { .. } => {
            let mut guard = pairing_state.0.lock().await;
            *guard = None;
        }
        _ => {}
    }
}

#[tauri::command]
async fn start_device_link_receiver(
    app: AppHandle,
    sockets: State<'_, SocketsState>,
    pairing_state: State<'_, PairingState>,
) -> Result<DeviceLinkReceiverInfo, String> {
    // Cancel and zeroize any previous session
    {
        let mut guard = pairing_state.0.lock().await;
        *guard = None;
    }

    let session = PairingSession::new_receiver();
    let session_id = session.session_id.clone();
    let pk_b64 = B64URL.encode(session.our_pubkey);
    let pair_token = session.pair_token.clone();
    let expires_at_ms = session.expires_at_ms;

    let tor_client_opt = {
        let g = sockets.tor_client.read().await;
        g.clone()
    };

    let (endpoint, transport, abort_handle) = if let Some(tor_client) = tor_client_opt {
        let nick_str = format!("nullpoint-pair-{}", random_hex_token(4));
        let nick = nick_str
            .parse()
            .map_err(|e| format!("Invalid pairing onion nickname: {e}"))?;
        let cfg = tor_hsservice::config::OnionServiceConfigBuilder::default()
            .nickname(nick)
            .build()
            .map_err(|e| format!("Pairing onion config error: {e}"))?;
        let (service, mut rend_requests) = tor_client
            .launch_onion_service(cfg)
            .map_err(|e| format!("Failed to launch ephemeral pairing onion service: {e}"))?
            .ok_or_else(|| "Ephemeral pairing onion service launched in dormant mode.".to_string())?;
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
            .ok_or_else(|| "Ephemeral pairing onion service has no address.".to_string())?;

        let app_task = app.clone();
        let ps_task = pairing_state.inner().clone();
        let sid_task = session_id.clone();
        let join = tauri::async_runtime::spawn(async move {
            use futures::StreamExt;
            use tor_cell::relaycell::msg::Connected;
            let _service_guard = service;
            let deadline = tokio::time::sleep(Duration::from_secs(90));
            tokio::pin!(deadline);
            tokio::select! {
                _ = &mut deadline => {}
                _ = async {
                    if let Some(rend_req) = rend_requests.next().await {
                        if let Ok(mut stream_reqs) = rend_req.accept().await {
                            if let Some(stream_req) = stream_reqs.next().await {
                                if let Ok(data_stream) = stream_req.accept(Connected::new_empty()).await {
                                    handle_receiver_pairing_stream(
                                        Box::new(data_stream),
                                        sid_task,
                                        app_task,
                                        ps_task,
                                    ).await;
                                }
                            }
                        }
                    }
                } => {}
            }
        });
        (
            format!("{onion_addr}:{PAIRING_VIRTUAL_PORT}"),
            "tor".to_string(),
            join.inner().abort_handle(),
        )
    } else {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("Failed to bind local loopback pairing socket: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("Failed to read local pairing address: {e}"))?;
        let app_task = app.clone();
        let ps_task = pairing_state.inner().clone();
        let sid_task = session_id.clone();
        let join = tauri::async_runtime::spawn(async move {
            if let Ok(Ok((tcp, _))) =
                tokio::time::timeout(Duration::from_secs(90), listener.accept()).await
            {
                handle_receiver_pairing_stream(Box::new(tcp), sid_task, app_task, ps_task).await;
            }
        });
        (
            local_addr.to_string(),
            "loopback".to_string(),
            join.inner().abort_handle(),
        )
    };

    let link_uri = format!(
        "nullpoint-pair://{session_id}@{endpoint}?pk={pk_b64}&tok={pair_token}&exp={expires_at_ms}"
    );

    {
        let mut guard = pairing_state.0.lock().await;
        *guard = Some(ActivePairing {
            session,
            sender_stream: None,
            listener_abort: Some(abort_handle),
        });
    }

    Ok(DeviceLinkReceiverInfo {
        session_id,
        link_uri,
        transport,
        expires_at_ms,
    })
}

#[tauri::command]
async fn initiate_device_link_sender(
    link_uri: String,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    pairing_state: State<'_, PairingState>,
) -> Result<DeviceLinkSasInfo, String> {
    vault.require_unlocked()?;
    let parsed = parse_device_link_uri(&link_uri)?;

    // Cancel any previous pairing session
    {
        let mut guard = pairing_state.0.lock().await;
        *guard = None;
    }

    let mut session = PairingSession::new_sender(
        parsed.session_id.clone(),
        parsed.pair_token.clone(),
        parsed.expires_at_ms,
    );
    let our_pub_b64 = B64URL.encode(session.our_pubkey);
    let sas_code = session.derive_session(parsed.receiver_pubkey)?;

    let mut stream: BoxedPairingStream = if parsed.transport == "tor" {
        let client_opt = {
            let g = sockets.tor_client.read().await;
            g.clone()
        };
        let tor_client = client_opt.ok_or_else(|| {
            "Tor client is still bootstrapping; wait a moment before linking over .onion."
                .to_string()
        })?;
        let tor_stream = tokio::time::timeout(
            Duration::from_secs(30),
            tor_client.connect(&parsed.endpoint),
        )
        .await
        .map_err(|_| "Timed out connecting to new device over Tor (30s).".to_string())?
        .map_err(|e| format!("Tor pairing connection failed: {e}"))?;
        Box::new(tor_stream)
    } else {
        let tcp = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(&parsed.endpoint),
        )
        .await
        .map_err(|_| "Timed out connecting to loopback pairing endpoint.".to_string())?
        .map_err(|e| format!("Loopback pairing connection failed: {e}"))?;
        Box::new(tcp)
    };

    write_pairing_msg(
        &mut stream,
        &PairingWireMsg::Hello {
            session_id: parsed.session_id.clone(),
            pair_token: parsed.pair_token,
            sender_pubkey_b64: our_pub_b64,
        },
    )
    .await?;

    let ack = tokio::time::timeout(Duration::from_secs(20), read_pairing_msg(&mut stream))
        .await
        .map_err(|_| "Timed out waiting for pairing handshake acknowledgement.".to_string())??;

    match ack {
        PairingWireMsg::HelloAck { ok: true, .. } => {}
        PairingWireMsg::HelloAck {
            ok: false, error, ..
        } => {
            return Err(error.unwrap_or_else(|| "Pairing rejected by receiver.".to_string()));
        }
        _ => return Err("Unexpected response during device pairing handshake.".to_string()),
    }

    let info = DeviceLinkSasInfo {
        session_id: parsed.session_id,
        sas_code,
        peer_endpoint: parsed.endpoint,
        transport: parsed.transport,
        expires_at_ms: parsed.expires_at_ms,
    };

    let mut guard = pairing_state.0.lock().await;
    *guard = Some(ActivePairing {
        session,
        sender_stream: Some(stream),
        listener_abort: None,
    });

    Ok(info)
}

#[tauri::command]
async fn confirm_device_link_transfer(
    vault: State<'_, Arc<VaultState>>,
    pairing_state: State<'_, PairingState>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    let mut active = {
        let mut guard = pairing_state.0.lock().await;
        guard
            .take()
            .ok_or_else(|| "No active device linking session.".to_string())?
    };

    if active.session.role != PairingRole::Sender {
        return Err("Active pairing session is not in sender role.".to_string());
    }
    active.session.ensure_active()?;
    let shared_key = active
        .session
        .shared_key
        .ok_or_else(|| "Pairing shared key missing.".to_string())?;
    let mut stream = active
        .sender_stream
        .take()
        .ok_or_else(|| "Pairing stream already closed.".to_string())?;

    let bundle = vault.export_transfer_bundle()?;
    let mut bundle_json = serde_json::to_vec(&bundle)
        .map_err(|e| format!("Failed to serialize transfer bundle: {e}"))?;
    let (nonce_b64, ciphertext_b64) = encrypt_pairing_payload(&shared_key, &bundle_json)?;
    bundle_json.zeroize();
    drop(bundle); // zeroizes ed_seed via ZeroizeOnDrop

    write_pairing_msg(
        &mut stream,
        &PairingWireMsg::Bundle {
            session_id: active.session.session_id.clone(),
            nonce_b64,
            ciphertext_b64,
        },
    )
    .await?;

    let ack = tokio::time::timeout(Duration::from_secs(30), read_pairing_msg(&mut stream))
        .await
        .map_err(|_| "Timed out waiting for receiver vault confirmation.".to_string())??;

    // `active` drops here, zeroizing session key material.
    match ack {
        PairingWireMsg::BundleAck { ok: true, .. } => Ok(()),
        PairingWireMsg::BundleAck {
            ok: false, error, ..
        } => Err(error.unwrap_or_else(|| "Receiver rejected transferred vault.".to_string())),
        _ => Err("Unexpected response after sending vault bundle.".to_string()),
    }
}

#[tauri::command]
async fn finalize_linked_vault(
    local_password: String,
    ephemeral_only: Option<bool>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
    pairing_state: State<'_, PairingState>,
) -> Result<AccountProfile, String> {
    if local_password.len() < 10 {
        return Err("Local master password must be at least 10 characters.".to_string());
    }

    let mut active = {
        let mut guard = pairing_state.0.lock().await;
        guard
            .take()
            .ok_or_else(|| "No pending linked vault session found.".to_string())?
    };

    if active.session.role != PairingRole::Receiver {
        return Err("Active pairing session is not in receiver role.".to_string());
    }
    active.session.ensure_active()?;
    let mut bundle_bytes = active
        .session
        .pending_bundle
        .take()
        .ok_or_else(|| "Vault bundle has not been received yet.".to_string())?;

    let bundle: VaultTransferBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| format!("Corrupt transferred vault bundle: {e}"))?;
    bundle_bytes.zeroize();

    let is_ephemeral = ephemeral_only.unwrap_or(false);
    let profile = if is_ephemeral {
        vault.activate_ephemeral_import(&bundle, &local_password)?
    } else {
        vault.import_transfer_bundle(&bundle, &local_password)?
    };
    drop(bundle); // zeroizes ed_seed
    drop(active); // zeroizes session

    if !is_ephemeral {
        let _ = vault.ensure_local_device_subkey(None);
    }

    sockets.outbox_notify.notify_one();
    spawn_deck_transports_on_unlock(&app, vault.inner(), deck_state.inner(), &sockets.tor_client);
    Ok(profile)
}

#[tauri::command]
async fn send_friend_request(
    peer_pubkey: String,
    peer_onion: String,
    alias: String,
    app: AppHandle,
    window: Window,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultContact, String> {
    vault.require_unlocked()?;
    let mut seed = vault
        .unlocked_seed_copy()
        .ok_or_else(|| "Vault seed unavailable".to_string())?;
    let clean_peer = canonical_ed25519_pubkey(&peer_pubkey);
    let saved = vault.save_contact_with_status(&clean_peer, &peer_onion, &alias, "pending_outgoing")?;

    let (my_pubkey, my_alias) = current_vault_actor(&vault);
    let my_addr = {
        let guard = sockets.onion_address.read().await;
        guard
            .clone()
            .unwrap_or_else(|| format!("127.0.0.1:{}", sockets.main_socket.local_addr().map(|a| a.port()).unwrap_or(9876)))
    };

    let req_id = format!("freq_{}_{}", now_unix_ms(), random_hex_token(4));
    let ts = now_unix_secs();
    let sig = sign_handshake_packet(
        &seed,
        "friend_request",
        &req_id,
        &my_pubkey,
        &my_alias,
        &my_addr,
        &clean_peer,
        ts,
    );
    seed.zeroize();

    let packet = Packet::FriendRequest {
        id: req_id,
        sender_pubkey: my_pubkey,
        sender_alias: my_alias,
        sender_addr: my_addr,
        recipient_pubkey: clean_peer.clone(),
        timestamp: ts,
        sig,
    };

    let tor_client = sockets.tor_client.clone();
    let main_sock = sockets.main_socket.clone();
    let peer_sock = sockets.peer_socket.clone();
    let label = window.label().to_string();
    let target_addr = peer_onion.trim().to_string();
    let v_clone = vault.inner().clone();
    let ds_clone = deck_state.inner().clone();
    let app_clone = app.clone();

    tauri::async_runtime::spawn(async move {
        let direct_res = deliver_packet(
            &tor_client,
            &main_sock,
            &peer_sock,
            &label,
            &target_addr,
            &packet,
        )
        .await;
        if let Err(err) = direct_res {
            eprintln!(
                "[HANDSHAKE] Direct friend_request delivery to {} failed ({}); dropping to Deck blind mailbox...",
                target_addr, err
            );
            match drop_encrypted_packet_to_decks(
                &clean_peer,
                &packet,
                &v_clone,
                &ds_clone,
                &tor_client,
            )
            .await
            {
                Ok(n) if n > 0 => {
                    println!("[HANDSHAKE] Dropped encrypted friend_request into {} Deck mailbox(es)", n);
                }
                Ok(_) => {}
                Err(e) => eprintln!("[DECK MAILBOX DROP ERROR] {}", e),
            }
        }
        let _ = app_clone.emit("contacts_updated", ());
    });

    Ok(saved)
}

#[tauri::command]
async fn accept_friend_request(
    sender_pubkey: String,
    app: AppHandle,
    window: Window,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultContact, String> {
    vault.require_unlocked()?;
    let mut seed = vault
        .unlocked_seed_copy()
        .ok_or_else(|| "Vault seed unavailable".to_string())?;
    let clean_peer = canonical_ed25519_pubkey(&sender_pubkey);
    let existing = vault
        .load_contacts()?
        .into_iter()
        .find(|c| canonical_ed25519_pubkey(&c.pubkey) == clean_peer)
        .ok_or_else(|| format!("Contact not found: {clean_peer}"))?;

    let accepted = vault.save_contact_with_status(
        &existing.pubkey,
        &existing.onion_address,
        &existing.alias,
        "accepted",
    )?;

    let (my_pubkey, my_alias) = current_vault_actor(&vault);
    let my_addr = {
        let guard = sockets.onion_address.read().await;
        guard
            .clone()
            .unwrap_or_else(|| format!("127.0.0.1:{}", sockets.main_socket.local_addr().map(|a| a.port()).unwrap_or(9876)))
    };
    let acc_id = format!("facc_{}_{}", now_unix_ms(), random_hex_token(4));
    let ts = now_unix_secs();
    let sig = sign_handshake_packet(
        &seed,
        "friend_accept",
        &acc_id,
        &my_pubkey,
        &my_alias,
        &my_addr,
        &clean_peer,
        ts,
    );
    seed.zeroize();

    let packet = Packet::FriendAccept {
        id: acc_id,
        sender_pubkey: my_pubkey,
        sender_alias: my_alias,
        sender_addr: my_addr,
        recipient_pubkey: clean_peer.clone(),
        timestamp: ts,
        sig,
    };

    let tor_client = sockets.tor_client.clone();
    let main_sock = sockets.main_socket.clone();
    let peer_sock = sockets.peer_socket.clone();
    let label = window.label().to_string();
    let target_addr = accepted.onion_address.clone();
    let v_clone = vault.inner().clone();
    let ds_clone = deck_state.inner().clone();
    let _app = app.clone();

    tauri::async_runtime::spawn(async move {
        if let Err(err) = deliver_packet(
            &tor_client,
            &main_sock,
            &peer_sock,
            &label,
            &target_addr,
            &packet,
        )
        .await
        {
            eprintln!(
                "[HANDSHAKE] Direct friend_accept delivery failed ({}); dropping to Deck blind mailbox...",
                err
            );
            let _ = drop_encrypted_packet_to_decks(
                &clean_peer,
                &packet,
                &v_clone,
                &ds_clone,
                &tor_client,
            )
            .await;
        }
    });

    Ok(accepted)
}

#[tauri::command]
fn deny_friend_request(
    sender_pubkey: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    let clean_peer = canonical_ed25519_pubkey(&sender_pubkey);
    let _ = vault.delete_contact(&sender_pubkey);
    vault.delete_contact(&clean_peer)
}

#[tauri::command]
async fn sync_deck_mailbox(
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    sync_all_deck_mailboxes_inner(
        &app,
        vault.inner(),
        deck_state.inner(),
        &sockets.tor_client,
        &sockets.filters,
        &sockets.outbox_notify,
    )
    .await;
    Ok(())
}

#[tauri::command]
fn save_contact(
    pubkey: String,
    onion_address: String,
    alias: String,
    status: Option<String>,
    vault: State<'_, Arc<VaultState>>,
) -> Result<VaultContact, String> {
    vault.require_unlocked()?;
    vault.save_contact_with_status(
        &pubkey,
        &onion_address,
        &alias,
        status.as_deref().unwrap_or("accepted"),
    )
}

#[tauri::command]
fn load_contacts(vault: State<'_, Arc<VaultState>>) -> Result<Vec<VaultContact>, String> {
    vault.require_unlocked()?;
    vault.load_contacts()
}

#[tauri::command]
fn delete_contact(pubkey: String, vault: State<'_, Arc<VaultState>>) -> Result<(), String> {
    vault.require_unlocked()?;
    vault.delete_contact(&pubkey)
}

#[tauri::command]
fn save_message(
    id: String,
    peer_pubkey: String,
    sender_pubkey: String,
    content: String,
    timestamp: i64,
    status: String,
    reply_to_id: Option<String>,
    embed_json: Option<String>,
    attachments: Option<Vec<MessageAttachment>>,
    vault: State<'_, Arc<VaultState>>,
) -> Result<VaultMessage, String> {
    vault.require_unlocked()?;
    let atts = attachments.unwrap_or_default();
    vault.save_message_rich(
        &id,
        &peer_pubkey,
        &sender_pubkey,
        &content,
        timestamp,
        &status,
        reply_to_id.as_deref(),
        embed_json.as_deref(),
        &atts,
    )
}

#[tauri::command]
fn load_messages(
    peer_pubkey: String,
    limit: Option<u32>,
    vault: State<'_, Arc<VaultState>>,
) -> Result<Vec<VaultMessage>, String> {
    vault.require_unlocked()?;
    vault.load_messages(&peer_pubkey, limit.unwrap_or(200))
}

#[tauri::command]
fn update_message_status(
    id: String,
    status: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<bool, String> {
    vault.require_unlocked()?;
    vault.update_message_status(&id, &status)
}

#[tauri::command]
async fn send_message(
    app: AppHandle,
    window: Window,
    id: Option<String>,
    peer_pubkey: String,
    target_addr: Option<String>,
    sender_pubkey: Option<String>,
    sender_alias: Option<String>,
    content: String,
    timestamp: Option<i64>,
    reply_to_id: Option<String>,
    embed_json: Option<String>,
    attachments: Option<Vec<MessageAttachment>>,
    expires_at: Option<i64>,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultMessage, String> {
    vault.require_unlocked()?;

    let ts = timestamp.unwrap_or_else(now_unix_ms);
    let msg_id = id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("pkt_{}_{}", ts, rand::random::<u32>()));

    let profile = vault.active_profile_snapshot();
    let resolved_sender_pubkey = sender_pubkey
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            profile
                .as_ref()
                .map(|p| {
                    if p.public_key.starts_with("ed25519_") {
                        p.public_key.clone()
                    } else {
                        format!("ed25519_{}", p.public_key)
                    }
                })
                .unwrap_or_default()
        });
    let resolved_sender_alias = sender_alias
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            profile
                .as_ref()
                .map(|p| p.username.clone())
                .unwrap_or_else(|| "operator".to_string())
        });

    let clean_reply = reply_to_id.filter(|s| !s.trim().is_empty());
    let clean_embed = embed_json.filter(|s| !s.trim().is_empty());
    let mut clean_attachments = attachments.unwrap_or_default();
    for att in &mut clean_attachments {
        att.file_name = sanitize_download_filename(&att.file_name);
        att.mime_type = infer_mime_type(&att.file_name, Some(&att.mime_type));
        validate_file_size(att.size_bytes)?;
    }

    let saved = vault.save_message_rich_with_expiry(
        &msg_id,
        &peer_pubkey,
        &resolved_sender_pubkey,
        &content,
        ts,
        "queued",
        clean_reply.as_deref(),
        clean_embed.as_deref(),
        &clean_attachments,
        expires_at,
    )?;

    let resolved_target = target_addr
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| vault.get_contact_onion(&peer_pubkey).ok().flatten())
        .unwrap_or_default();

    let mut wire_atts = clean_attachments;
    for att in &mut wire_atts {
        att.local_path = None;
    }
    let ts_str = ts.to_string();
    let dm_sig = sign_dm_packet(
        vault.inner(),
        &saved.id,
        &resolved_sender_pubkey,
        &peer_pubkey,
        &ts_str,
        &content,
        clean_reply.as_deref(),
        clean_embed.as_deref(),
        &wire_atts,
        expires_at,
    );
    let packet = Packet::DirectMessage {
        id: saved.id.clone(),
        sender_pubkey: resolved_sender_pubkey,
        sender_alias: resolved_sender_alias,
        recipient_pubkey: peer_pubkey.clone(),
        text: content,
        timestamp: ts_str,
        reply_to_id: clean_reply,
        embed_json: clean_embed,
        attachments: wire_atts,
        expires_at,
        sig_b64: dm_sig,
    };

    if !resolved_target.is_empty() {
        let app_clone = app.clone();
        let tor_client = sockets.tor_client.clone();
        let main_socket = sockets.main_socket.clone();
        let peer_socket = sockets.peer_socket.clone();
        let in_flight = sockets.in_flight_outbox.clone();
        let vault_clone = vault.inner().clone();
        let ds_clone = deck_state.inner().clone();
        let label = window.label().to_string();

        tauri::async_runtime::spawn(async move {
            let delivered = attempt_outbox_delivery(
                &app_clone,
                &tor_client,
                &main_socket,
                &peer_socket,
                &in_flight,
                &label,
                &resolved_target,
                &peer_pubkey,
                &packet,
            )
            .await;
            if !delivered {
                // Blind store-and-forward fallback to configured trusted relays & joined Decks
                let relays = vault_clone
                    .get_mailbox_relay_config()
                    .map(|c| c.trusted_relays)
                    .unwrap_or_default();
                if !relays.is_empty() {
                    let _ = drop_packet_to_trusted_relays(
                        &peer_pubkey,
                        &packet,
                        &relays,
                        &tor_client,
                        &main_socket,
                        &peer_socket,
                        &label,
                    )
                    .await;
                }
                let _ = drop_encrypted_packet_to_decks(
                    &peer_pubkey,
                    &packet,
                    &vault_clone,
                    &ds_clone,
                    &tor_client,
                )
                .await;
            }
        });
    }

    Ok(saved)
}

#[tauri::command]
async fn get_iroh_status(
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<Option<String>, String> {
    Ok(deck_state.current_endpoint_id().await)
}

fn current_vault_actor(vault: &VaultState) -> (String, String) {
    let profile = vault.active_profile_snapshot();
    let pubkey = profile
        .as_ref()
        .map(|p| {
            if p.public_key.starts_with("ed25519_") {
                p.public_key.clone()
            } else {
                format!("ed25519_{}", p.public_key)
            }
        })
        .unwrap_or_default();
    let alias = profile
        .as_ref()
        .map(|p| p.username.clone())
        .unwrap_or_else(|| "operator".to_string());
    (pubkey, alias)
}

#[tauri::command]
fn get_privacy_settings(vault: State<'_, Arc<VaultState>>) -> Result<PrivacySettings, String> {
    vault.get_privacy_settings()
}

#[tauri::command]
fn set_privacy_settings(
    strict_no_dns_iroh: bool,
    vault: State<'_, Arc<VaultState>>,
) -> Result<PrivacySettings, String> {
    vault.require_unlocked()?;
    vault.set_privacy_settings(strict_no_dns_iroh)
}

#[tauri::command]
async fn create_deck(
    name: String,
    channels: Option<Vec<String>>,
    transport_mode: Option<String>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<CreateDeckResult, String> {
    vault.require_unlocked()?;
    let mode = VaultState::normalize_transport_mode(
        transport_mode.as_deref().unwrap_or("ghost"),
    )?;
    let deck_id = format!("deck_{}", random_hex_token(8));
    let invite_secret = random_hex_token(16);
    let chs = channels.unwrap_or_else(|| vec!["general".to_string(), "lobby".to_string()]);

    let host_endpoint_id = if mode == "ghost" {
        start_ghost_deck_service(
            &deck_id,
            &sockets.tor_client,
            vault.inner().clone(),
            deck_state.inner().clone(),
            Some(app.clone()),
        )
        .await?
    } else {
        start_iroh_if_unlocked(
            vault.inner().clone(),
            deck_state.inner().clone(),
            Some(sockets.tor_client.clone()),
            Some(app.clone()),
        )
        .await?
    };

    let deck = vault.save_deck(
        &deck_id,
        &name,
        &host_endpoint_id,
        &invite_secret,
        true,
        &chs,
        mode,
    )?;

    let addr_ticket = if deck.transport_mode == "live" {
        deck_state.current_addr_ticket().await
    } else {
        None
    };
    let deck = if let Some(ref ticket) = addr_ticket {
        vault
            .update_deck_addr_ticket(&deck.deck_id, Some(ticket))
            .unwrap_or(deck)
    } else {
        deck
    };

    let (owner_pubkey, owner_alias) = current_vault_actor(&vault);
    if !owner_pubkey.is_empty() {
        let _ = vault.upsert_deck_member(&deck.deck_id, &owner_pubkey, &owner_alias, "owner");
        if let Ok(members) = vault.load_deck_members(&deck.deck_id) {
            emit_deck_members(&Some(app), &deck.deck_id, &members);
        }
    }

    let invite_uri = format_deck_invite_uri(
        &deck.transport_mode,
        &deck.deck_id,
        &host_endpoint_id,
        &deck.invite_secret,
        addr_ticket.as_deref(),
    );

    Ok(CreateDeckResult { deck, invite_uri })
}

#[tauri::command]
async fn get_deck_invite_uri(
    deck_id: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<String, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;

    let addr_ticket = if deck.transport_mode == "live" {
        if deck.is_host {
            if deck_state.current_endpoint().await.is_none() {
                let _ = start_iroh_if_unlocked(
                    vault.inner().clone(),
                    deck_state.inner().clone(),
                    Some(sockets.tor_client.clone()),
                    Some(app),
                )
                .await;
            }
            deck_state
                .current_addr_ticket()
                .await
                .or_else(|| deck.host_addr_ticket.clone())
        } else {
            deck.host_addr_ticket.clone()
        }
    } else {
        None
    };

    Ok(format_deck_invite_uri(
        &deck.transport_mode,
        &deck.deck_id,
        &deck.host_endpoint_id,
        &deck.invite_secret,
        addr_ticket.as_deref(),
    ))
}

#[tauri::command]
async fn join_deck(
    invite_uri: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultDeck, String> {
    vault.require_unlocked()?;
    join_and_sync_deck(
        &invite_uri,
        vault.inner().clone(),
        deck_state.inner().clone(),
        Some(sockets.tor_client.clone()),
        Some(app),
    )
    .await
}

#[tauri::command]
async fn send_deck_message(
    id: Option<String>,
    deck_id: String,
    channel: String,
    content: String,
    reply_to_id: Option<String>,
    embed_json: Option<String>,
    attachments: Option<Vec<MessageAttachment>>,
    expires_at: Option<i64>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultDeckMessage, String> {
    vault.require_unlocked()?;
    let mut clean_attachments = attachments.unwrap_or_default();
    if content.trim().is_empty() && clean_attachments.is_empty() {
        return Err("Message content cannot be empty.".to_string());
    }
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;

    let (sender_pubkey, sender_alias) = current_vault_actor(&vault);
    let clean_reply = reply_to_id.filter(|s| !s.trim().is_empty());
    let clean_embed = embed_json.filter(|s| !s.trim().is_empty());
    for att in &mut clean_attachments {
        att.file_name = sanitize_download_filename(&att.file_name);
        att.mime_type = infer_mime_type(&att.file_name, Some(&att.mime_type));
        validate_file_size(att.size_bytes)?;
    }

    if !clean_attachments.is_empty() {
        let can_upload = vault
            .resolve_member_permissions(&deck.deck_id, &sender_pubkey)
            .map(|p| p.upload_files)
            .unwrap_or(false);
        if !can_upload {
            return Err(if !deck.allow_file_uploads {
                "File uploads are disabled in this Deck.".to_string()
            } else {
                "DECK_FORBIDDEN: Missing Upload Files permission.".to_string()
            });
        }
    }

    let msg_id = id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("dmsg_{}_{}", now_unix_ms(), random_hex_token(4)));

    let msg = VaultDeckMessage {
        id: msg_id,
        deck_id: deck.deck_id.clone(),
        channel,
        sender_pubkey: sender_pubkey.clone(),
        sender_alias,
        content,
        timestamp: now_unix_ms(),
        reply_to_id: clean_reply,
        embed_json: clean_embed,
        attachments: clean_attachments,
        expires_at,
    };

    if deck.is_host {
        vault.ensure_member_can_post(&deck.deck_id, &sender_pubkey, now_unix_secs())?;
        let saved = vault.save_deck_message(&msg)?;
        deck_state
            .broadcast_message(&deck.deck_id, saved.clone())
            .await;
        let _ = app.emit("deck_message", &saved);
        Ok(saved)
    } else {
        let mut wire_msg = msg.clone();
        for att in &mut wire_msg.attachments {
            att.local_path = None;
        }
        if let Err(err) = post_message_to_remote_host(
            &deck,
            &wire_msg,
            vault.inner(),
            deck_state.inner(),
            Some(&sockets.tor_client),
        )
        .await
        {
            let upper = err.to_ascii_uppercase();
            if upper.contains("DECK_BANNED") {
                emit_deck_moderation(&Some(app), &deck.deck_id, "ban", &sender_pubkey, "", &err);
            } else if upper.contains("DECK_KICKED") {
                emit_deck_moderation(&Some(app), &deck.deck_id, "kick", &sender_pubkey, "", &err);
            }
            return Err(err);
        }
        let saved = vault.save_deck_message(&msg)?;
        let _ = app.emit("deck_message", &saved);
        Ok(saved)
    }
}

#[tauri::command]
async fn add_deck_channel(
    deck_id: String,
    channel: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultDeck, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;

    if !deck.is_host {
        let _ = add_channel_to_remote_host(
            &deck,
            &channel,
            vault.inner(),
            deck_state.inner(),
            Some(&sockets.tor_client),
        )
        .await?;
        vault.add_deck_channel(&deck_id, &channel)
    } else {
        let updated = vault.add_deck_channel(&deck_id, &channel)?;
        let ev = make_signed_metadata_update(&vault, &updated);
        deck_state.broadcast_event(&updated.deck_id, ev).await;
        emit_deck_updated(&Some(app), &updated);
        Ok(updated)
    }
}

#[tauri::command]
fn load_deck_banned_pubkeys(
    deck_id: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<Vec<String>, String> {
    vault.require_unlocked()?;
    vault.load_banned_pubkeys(&deck_id)
}

#[tauri::command]
fn load_decks(vault: State<'_, Arc<VaultState>>) -> Result<Vec<VaultDeck>, String> {
    vault.require_unlocked()?;
    vault.load_decks()
}

#[tauri::command]
fn load_deck_messages(
    deck_id: String,
    channel: String,
    limit: Option<u32>,
    vault: State<'_, Arc<VaultState>>,
) -> Result<Vec<VaultDeckMessage>, String> {
    vault.require_unlocked()?;
    vault.load_deck_messages(&deck_id, &channel, limit.unwrap_or(200))
}

#[tauri::command]
fn load_deck_members(
    deck_id: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<Vec<VaultDeckMember>, String> {
    vault.require_unlocked()?;
    vault.load_deck_members(&deck_id)
}

#[tauri::command]
fn load_deck_reactions(
    deck_id: String,
    channel: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<Vec<VaultDeckReaction>, String> {
    vault.require_unlocked()?;
    vault.load_deck_reactions(&deck_id, &channel)
}

#[tauri::command]
async fn set_member_role(
    deck_id: String,
    target_pubkey: String,
    role: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<Vec<VaultDeckMember>, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);

    if deck.is_host {
        let members = vault.set_member_role(&deck.deck_id, &actor_pubkey, &target_pubkey, &role)?;
        deck_state
            .broadcast_event(
                &deck.deck_id,
                DeckBroadcastEvent::MemberSync {
                    deck_id: deck.deck_id.clone(),
                    members: members.clone(),
                },
            )
            .await;
        emit_deck_members(&Some(app), &deck.deck_id, &members);
        Ok(members)
    } else {
        send_set_role_to_host(
            &deck,
            &actor_pubkey,
            &target_pubkey,
            &role,
            vault.inner(),
            deck_state.inner(),
            Some(&sockets.tor_client),
        )
        .await?;
        vault.load_deck_members(&deck.deck_id)
    }
}

#[tauri::command]
async fn moderate_member(
    deck_id: String,
    target_pubkey: String,
    action: String,
    duration_secs: Option<i64>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<Vec<VaultDeckMember>, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);

    if deck.is_host {
        let members = vault.moderate_member(
            &deck.deck_id,
            &actor_pubkey,
            &target_pubkey,
            &action,
            duration_secs,
        )?;
        deck_state
            .broadcast_event(
                &deck.deck_id,
                DeckBroadcastEvent::MemberSync {
                    deck_id: deck.deck_id.clone(),
                    members: members.clone(),
                },
            )
            .await;
        emit_deck_members(&Some(app.clone()), &deck.deck_id, &members);
        let norm_action = action.trim().to_ascii_lowercase();
        if norm_action == "kick" {
            deck_state.mark_kicked(&deck.deck_id, &target_pubkey).await;
        } else if norm_action == "unban" {
            deck_state.clear_kicked(&deck.deck_id, &target_pubkey).await;
        }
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
                &target_pubkey,
                &actor_pubkey,
                reason_msg,
            );
            deck_state.broadcast_event(&deck.deck_id, ev).await;
            emit_deck_moderation(
                &Some(app),
                &deck.deck_id,
                &norm_action,
                &target_pubkey,
                &actor_pubkey,
                reason_msg,
            );
        }
        Ok(members)
    } else {
        send_mod_action_to_host(
            &deck,
            &actor_pubkey,
            &target_pubkey,
            &action,
            duration_secs,
            vault.inner(),
            deck_state.inner(),
            Some(&sockets.tor_client),
        )
        .await?;
        vault.load_deck_members(&deck.deck_id)
    }
}

#[tauri::command]
async fn delete_deck_message(
    deck_id: String,
    channel: String,
    message_id: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<bool, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);

    if deck.is_host {
        let deleted =
            vault.delete_deck_message(&deck.deck_id, &channel, &message_id, &actor_pubkey)?;
        if deleted {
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
            emit_deck_message_deleted(&Some(app), &deck.deck_id, &channel, &message_id);
        }
        Ok(deleted)
    } else {
        send_delete_message_to_host(
            &deck,
            &actor_pubkey,
            &channel,
            &message_id,
            vault.inner(),
            deck_state.inner(),
            Some(&sockets.tor_client),
        )
        .await?;
        let _ = vault.force_delete_deck_message(&deck.deck_id, &message_id);
        emit_deck_message_deleted(&Some(app), &deck.deck_id, &channel, &message_id);
        Ok(true)
    }
}

#[tauri::command]
async fn toggle_deck_reaction(
    deck_id: String,
    channel: String,
    message_id: String,
    emoji: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<Vec<VaultDeckReaction>, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);

    if deck.is_host {
        let reactions = vault.toggle_deck_reaction(
            &deck.deck_id,
            &channel,
            &message_id,
            &emoji,
            &actor_pubkey,
        )?;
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
        emit_deck_reaction(&Some(app), &deck.deck_id, &channel, &message_id, &reactions);
        Ok(reactions)
    } else {
        if let Err(err) = send_toggle_reaction_to_host(
            &deck,
            &actor_pubkey,
            &channel,
            &message_id,
            &emoji,
            vault.inner(),
            deck_state.inner(),
            Some(&sockets.tor_client),
        )
        .await
        {
            let upper = err.to_ascii_uppercase();
            if upper.contains("DECK_BANNED") {
                emit_deck_moderation(&Some(app), &deck.deck_id, "ban", &actor_pubkey, "", &err);
            } else if upper.contains("DECK_KICKED") {
                emit_deck_moderation(&Some(app), &deck.deck_id, "kick", &actor_pubkey, "", &err);
            }
            return Err(err);
        }
        let reactions = vault.toggle_deck_reaction(
            &deck.deck_id,
            &channel,
            &message_id,
            &emoji,
            &actor_pubkey,
        )?;
        emit_deck_reaction(&Some(app), &deck.deck_id, &channel, &message_id, &reactions);
        Ok(reactions)
    }
}

#[tauri::command]
async fn update_deck_metadata(
    deck_id: String,
    name: String,
    description: String,
    channels: Vec<String>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultDeck, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    let can_edit = deck.is_host
        || vault
            .resolve_member_permissions(&deck.deck_id, &actor_pubkey)
            .map(|p| p.manage_channels)
            .unwrap_or(false);
    if !can_edit {
        return Err("Only the Deck host or members with Manage Channels can edit Deck settings.".to_string());
    }
    let updated = vault.update_deck_metadata(&deck.deck_id, &name, &description, &channels)?;
    let ev = make_signed_metadata_update(&vault, &updated);
    deck_state.broadcast_event(&updated.deck_id, ev).await;
    emit_deck_updated(&Some(app.clone()), &updated);
    broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &updated.deck_id).await;
    Ok(updated)
}

#[tauri::command]
fn load_deck_permissions_snapshot(
    deck_id: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<DeckPermissionsSnapshot, String> {
    vault.require_unlocked()?;
    vault.load_permissions_snapshot(&deck_id)
}

#[tauri::command]
fn resolve_deck_permissions(
    deck_id: String,
    pubkey: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<DeckPermissions, String> {
    vault.require_unlocked()?;
    vault.resolve_member_permissions(&deck_id, &pubkey)
}

#[tauri::command]
async fn create_deck_role(
    deck_id: String,
    name: String,
    color: String,
    position: i64,
    permissions: DeckPermissions,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<DeckPermissionsSnapshot, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !perms.manage_roles {
            return Err("Missing Manage Roles permission.".to_string());
        }
        vault.create_deck_role(&deck.deck_id, &name, &color, position, &permissions)?;
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &deck.deck_id).await;
    } else {
        send_create_role_to_host(&deck, &actor_pubkey, &name, &color, position, &permissions, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
    }
    vault.load_permissions_snapshot(&deck.deck_id)
}

#[tauri::command]
async fn update_deck_role(
    deck_id: String,
    role_id: String,
    name: String,
    color: String,
    position: i64,
    permissions: DeckPermissions,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<DeckPermissionsSnapshot, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !perms.manage_roles {
            return Err("Missing Manage Roles permission.".to_string());
        }
        vault.update_deck_role(&deck.deck_id, &role_id, &name, &color, position, &permissions)?;
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &deck.deck_id).await;
    } else {
        send_update_role_to_host(&deck, &actor_pubkey, &role_id, &name, &color, position, &permissions, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
    }
    vault.load_permissions_snapshot(&deck.deck_id)
}

#[tauri::command]
async fn delete_deck_role(
    deck_id: String,
    role_id: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<DeckPermissionsSnapshot, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !perms.manage_roles {
            return Err("Missing Manage Roles permission.".to_string());
        }
        vault.delete_deck_role(&deck.deck_id, &role_id)?;
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &deck.deck_id).await;
    } else {
        send_delete_role_to_host(&deck, &actor_pubkey, &role_id, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
    }
    vault.load_permissions_snapshot(&deck.deck_id)
}

#[tauri::command]
async fn assign_deck_member_role(
    deck_id: String,
    target_pubkey: String,
    role_id: String,
    assigned: bool,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<DeckPermissionsSnapshot, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !perms.manage_roles {
            return Err("Missing Manage Roles permission.".to_string());
        }
        vault.assign_member_role(&deck.deck_id, &target_pubkey, &role_id, assigned)?;
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &deck.deck_id).await;
    } else {
        send_assign_member_role_to_host(&deck, &actor_pubkey, &target_pubkey, &role_id, assigned, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
    }
    vault.load_permissions_snapshot(&deck.deck_id)
}

#[tauri::command]
async fn set_deck_member_override(
    deck_id: String,
    target_pubkey: String,
    allow: DeckPermissions,
    deny: DeckPermissions,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<DeckPermissionsSnapshot, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !perms.manage_roles {
            return Err("Missing Manage Roles permission.".to_string());
        }
        vault.set_member_override(&deck.deck_id, &target_pubkey, &allow, &deny)?;
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &deck.deck_id).await;
    } else {
        send_set_member_override_to_host(&deck, &actor_pubkey, &target_pubkey, &allow, &deny, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
    }
    vault.load_permissions_snapshot(&deck.deck_id)
}

#[tauri::command]
async fn update_deck_settings(
    deck_id: String,
    name: String,
    description: String,
    allow_file_uploads: bool,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultDeck, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !(perms.manage_roles || perms.manage_channels) {
            return Err("Insufficient permissions to update Deck settings.".to_string());
        }
        let updated = vault.update_deck_settings(&deck.deck_id, &name, &description, allow_file_uploads)?;
        let ev = make_signed_metadata_update(&vault, &updated);
        deck_state.broadcast_event(&updated.deck_id, ev).await;
        emit_deck_updated(&Some(app.clone()), &updated);
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &updated.deck_id).await;
        Ok(updated)
    } else {
        send_update_deck_settings_to_host(&deck, &actor_pubkey, &name, &description, allow_file_uploads, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
        vault.update_deck_settings(&deck.deck_id, &name, &description, allow_file_uploads)
    }
}

#[tauri::command]
async fn add_deck_voice_channel(
    deck_id: String,
    channel: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultDeck, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !perms.manage_channels {
            return Err("Missing Manage Channels permission.".to_string());
        }
        let updated = vault.add_deck_voice_channel(&deck.deck_id, &channel)?;
        emit_deck_updated(&Some(app.clone()), &updated);
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &updated.deck_id).await;
        Ok(updated)
    } else {
        send_add_voice_channel_to_host(&deck, &actor_pubkey, &channel, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
        vault.add_deck_voice_channel(&deck.deck_id, &channel)
    }
}

#[tauri::command]
async fn delete_deck_voice_channel(
    deck_id: String,
    channel: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<VaultDeck, String> {
    vault.require_unlocked()?;
    let deck = vault.get_deck(&deck_id)?.ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    let (actor_pubkey, _) = current_vault_actor(&vault);
    if deck.is_host {
        let perms = vault.resolve_member_permissions(&deck.deck_id, &actor_pubkey)?;
        if !perms.manage_channels {
            return Err("Missing Manage Channels permission.".to_string());
        }
        let updated = vault.delete_deck_voice_channel(&deck.deck_id, &channel)?;
        remove_voice_channel_participants(deck_state.inner(), &Some(app.clone()), &updated.deck_id, &channel).await;
        emit_deck_updated(&Some(app.clone()), &updated);
        broadcast_permissions_snapshot(vault.inner(), deck_state.inner(), &Some(app), &updated.deck_id).await;
        Ok(updated)
    } else {
        send_delete_voice_channel_to_host(&deck, &actor_pubkey, &channel, vault.inner(), deck_state.inner(), Some(&sockets.tor_client)).await?;
        vault.delete_deck_voice_channel(&deck.deck_id, &channel)
    }
}

#[tauri::command]
async fn delete_deck(
    deck_id: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    if !deck.is_host {
        return Err("Only the Deck host can delete a Deck; members can use Leave Deck.".to_string());
    }
    let ev = make_signed_deck_deleted(&vault, &deck.deck_id);
    deck_state.broadcast_event(&deck.deck_id, ev).await;
    tokio::time::sleep(Duration::from_millis(75)).await;
    deck_state.stop_deck_services(&deck.deck_id).await;
    vault.delete_deck_completely(&deck.deck_id)?;
    emit_deck_deleted(&Some(app), &deck.deck_id);
    Ok(())
}

#[tauri::command]
async fn leave_deck(
    deck_id: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
    if deck.is_host {
        return Err("Host cannot leave their own Deck; delete it instead.".to_string());
    }
    deck_state.stop_deck_services(&deck.deck_id).await;
    vault.delete_deck_completely(&deck.deck_id)?;
    emit_deck_deleted(&Some(app), &deck.deck_id);
    Ok(())
}

#[tauri::command]
async fn join_voice_channel(
    deck_id: String,
    channel: String,
    device_name: Option<String>,
    input_volume: Option<u8>,
    input_mode: Option<String>,
    vad_threshold: Option<u8>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
    audio_state: State<'_, Arc<AudioEngineState>>,
) -> Result<VoiceSessionInfo, String> {
    let mut info = join_voice_channel_inner(
        &deck_id,
        &channel,
        vault.inner(),
        deck_state.inner(),
        Some(&sockets.tor_client),
        Some(app.clone()),
    )
    .await?;

    // Start native Rust `cpal` capture; keep Web Audio strictly as fallback if this fails.
    let (my_pk, _) = current_vault_actor(&vault);
    let speaking_ctx = VoiceSpeakingContext {
        app: app.clone(),
        deck_id: info.deck_id.clone(),
        channel: info.channel.clone(),
        pubkey: canonical_ed25519_pubkey(&my_pk),
    };
    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, u8)>(32);
    let capture_res = audio_state.start_voice_capture(
        VoiceCaptureParams {
            device_name,
            input_volume: input_volume.unwrap_or(100),
            input_mode: input_mode.unwrap_or_else(|| "vad".to_string()),
            vad_threshold: vad_threshold.unwrap_or(6),
        },
        frame_tx,
        Some(speaking_ctx),
    );
    match capture_res {
        Ok(()) => {
            info.native_capture_active = true;
            let v_tx = vault.inner().clone();
            let ds_tx = deck_state.inner().clone();
            tauri::async_runtime::spawn(async move {
                while let Some((pcm, level)) = frame_rx.recv().await {
                    let _ = send_voice_pcm_bytes(&pcm, level, &v_tx, &ds_tx).await;
                }
            });
        }
        Err(e) => {
            eprintln!("[CPAL VOICE FALLBACK] {e}");
            info.native_capture_active = false;
        }
    }
    Ok(info)
}

#[tauri::command]
async fn leave_voice_channel(
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
    audio_state: State<'_, Arc<AudioEngineState>>,
    native_share: State<'_, NativeScreenShareState>,
) -> Result<(), String> {
    audio_state.stop_voice_capture();
    native_share.stop().await;
    leave_voice_channel_inner(vault.inner(), deck_state.inner(), Some(app)).await
}

#[tauri::command]
async fn set_voice_mute(
    muted: bool,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
    audio_state: State<'_, Arc<AudioEngineState>>,
) -> Result<VoiceSessionInfo, String> {
    audio_state.set_muted(muted);
    set_voice_mute_inner(muted, vault.inner(), deck_state.inner(), Some(app)).await
}

#[tauri::command]
async fn set_voice_deafen(
    deafened: bool,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
    audio_state: State<'_, Arc<AudioEngineState>>,
) -> Result<VoiceSessionInfo, String> {
    if deafened {
        audio_state.set_muted(true);
    }
    set_voice_deafen_inner(deafened, vault.inner(), deck_state.inner(), Some(app)).await
}

#[tauri::command]
async fn send_voice_audio_frame(
    pcm_b64: String,
    level: u8,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<(), String> {
    send_voice_audio_frame_inner(&pcm_b64, level, vault.inner(), deck_state.inner()).await
}

#[tauri::command]
fn list_audio_devices() -> Result<AudioDevicesInfo, String> {
    list_audio_devices_inner()
}

#[tauri::command]
fn start_mic_test(
    device_name: Option<String>,
    input_volume: Option<u8>,
    app: AppHandle,
    audio_state: State<'_, Arc<AudioEngineState>>,
) -> Result<(), String> {
    audio_state.start_mic_test(device_name, input_volume, app)
}

#[tauri::command]
fn stop_mic_test(audio_state: State<'_, Arc<AudioEngineState>>) -> Result<(), String> {
    audio_state.stop_mic_test()
}

#[tauri::command]
fn set_voice_ptt_active(
    active: bool,
    audio_state: State<'_, Arc<AudioEngineState>>,
) -> Result<(), String> {
    audio_state.set_ptt_active(active);
    Ok(())
}

#[tauri::command]
fn update_voice_capture_config(
    input_volume: u8,
    input_mode: String,
    vad_threshold: u8,
    audio_state: State<'_, Arc<AudioEngineState>>,
) -> Result<(), String> {
    audio_state.update_controls(input_volume, &input_mode, vad_threshold);
    Ok(())
}

#[tauri::command]
async fn send_typing_indicator(
    target_mode: String,
    target_id: String,
    channel: Option<String>,
    is_typing: bool,
    window: Window,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<(), String> {
    if vault.require_unlocked().is_err() {
        return Ok(());
    }
    let clean_target = target_id.trim();
    if clean_target.is_empty() {
        return Ok(());
    }
    let (raw_pk, sender_alias) = current_vault_actor(&vault);
    let sender_pubkey = canonical_ed25519_pubkey(&raw_pk);
    if sender_pubkey.is_empty() {
        return Ok(());
    }

    match target_mode.trim().to_ascii_lowercase().as_str() {
        "dm" => {
            let target_addr = vault
                .get_contact_onion(clean_target)
                .ok()
                .flatten()
                .unwrap_or_default();
            if target_addr.trim().is_empty() {
                return Ok(());
            }
            let packet = Packet::Typing {
                sender_pubkey,
                sender_alias,
                recipient_pubkey: canonical_ed25519_pubkey(clean_target),
                is_typing,
            };
            let tor_client = sockets.tor_client.clone();
            let main_socket = sockets.main_socket.clone();
            let peer_socket = sockets.peer_socket.clone();
            let label = window.label().to_string();
            let timeout_dur = if target_addr.contains(".onion") {
                std::time::Duration::from_secs(8)
            } else {
                std::time::Duration::from_secs(2)
            };
            // Ephemeral best-effort: never queued in outbox or persisted to vault.db.
            tauri::async_runtime::spawn(async move {
                let _ = tokio::time::timeout(
                    timeout_dur,
                    deliver_packet(
                        &tor_client,
                        &main_socket,
                        &peer_socket,
                        &label,
                        &target_addr,
                        &packet,
                    ),
                )
                .await;
            });
        }
        "deck" => {
            let Ok(Some(deck)) = vault.get_deck(clean_target) else {
                return Ok(());
            };
            let clean_channel = channel
                .unwrap_or_else(|| "general".to_string())
                .trim()
                .to_ascii_lowercase();
            if clean_channel.is_empty() {
                return Ok(());
            }
            if deck.is_host {
                deck_state
                    .broadcast_event(
                        &deck.deck_id,
                        DeckBroadcastEvent::Typing {
                            deck_id: deck.deck_id.clone(),
                            channel: clean_channel,
                            sender_pubkey,
                            sender_alias,
                            is_typing,
                        },
                    )
                    .await;
            } else {
                let ds = deck_state.inner().clone();
                let tor_client = sockets.tor_client.clone();
                tauri::async_runtime::spawn(async move {
                    send_typing_to_host(
                        &deck,
                        &clean_channel,
                        &sender_pubkey,
                        &sender_alias,
                        is_typing,
                        &ds,
                        Some(&tor_client),
                    )
                    .await;
                });
            }
        }
        _ => {}
    }
    Ok(())
}

// =========================================================================
// 500 MB CHUNKED P2P FILE SHARING (DIRECT TO DOWNLOADS, SHA-256 VERIFIED)
// =========================================================================

pub const FILE_STREAM_MAGIC: u8 = 0x46; // 'F'
const MAX_FILE_FRAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind")]
pub(crate) enum FileStreamFrame {
    #[serde(rename = "offer")]
    Offer {
        transfer_id: String,
        #[serde(default)]
        message_id: String,
        file_name: String,
        size_bytes: u64,
        #[serde(default)]
        mime_type: String,
        sha256_hex: String,
        sender_pubkey: String,
        sender_alias: String,
    },
    #[serde(rename = "chunk")]
    Chunk {
        transfer_id: String,
        seq: u64,
        data_b64: String,
    },
    #[serde(rename = "complete")]
    Complete {
        transfer_id: String,
        #[serde(default)]
        message_id: String,
    },
    #[serde(rename = "ack")]
    Ack {
        transfer_id: String,
        #[serde(default)]
        message_id: String,
        ok: bool,
        #[serde(default)]
        saved_path: Option<String>,
        #[serde(default)]
        error: Option<String>,
    },
}

fn validate_file_size(size_bytes: u64) -> Result<(), String> {
    if size_bytes > MAX_FILE_TRANSFER_BYTES {
        Err(format!(
            "File size ({size_bytes} bytes) exceeds 500 MB limit ({MAX_FILE_TRANSFER_BYTES} bytes)."
        ))
    } else {
        Ok(())
    }
}

async fn write_file_frame_tokio<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    frame: &FileStreamFrame,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let bytes = serde_json::to_vec(frame).map_err(|e| format!("File frame serialize error: {e}"))?;
    if bytes.len() > MAX_FILE_FRAME_BYTES {
        return Err("File frame exceeded 2 MiB limit.".to_string());
    }
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|e| format!("File frame write header error: {e}"))?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| format!("File frame write body error: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("File frame flush error: {e}"))?;
    Ok(())
}

async fn read_file_frame_tokio<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<FileStreamFrame, String> {
    use tokio::io::AsyncReadExt;
    let mut len_be = [0u8; 4];
    stream
        .read_exact(&mut len_be)
        .await
        .map_err(|e| format!("File frame read header error: {e}"))?;
    let len = u32::from_be_bytes(len_be) as usize;
    if len == 0 || len > MAX_FILE_FRAME_BYTES {
        return Err(format!("Invalid file frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("File frame read body error: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("File frame JSON error: {e}"))
}

async fn handle_inbound_tor_file_stream<S: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin>(
    mut stream: S,
    app: AppHandle,
) {
    use futures::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::io::AsyncWriteExt as _;

    let read_frame = async |s: &mut S| -> Result<FileStreamFrame, String> {
        let mut len_be = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut len_be))
            .await
            .map_err(|_| "Tor file header read timeout".to_string())?
            .map_err(|e| format!("Tor file header read error: {e}"))?;
        let len = u32::from_be_bytes(len_be) as usize;
        if len == 0 || len > MAX_FILE_FRAME_BYTES {
            return Err(format!("Invalid file frame length: {len}"));
        }
        let mut buf = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut buf))
            .await
            .map_err(|_| "Tor file body read timeout".to_string())?
            .map_err(|e| format!("Tor file body read error: {e}"))?;
        serde_json::from_slice(&buf).map_err(|e| format!("Tor file JSON error: {e}"))
    };

    let write_frame = async |s: &mut S, frame: &FileStreamFrame| -> Result<(), String> {
        let bytes = serde_json::to_vec(frame).map_err(|e| e.to_string())?;
        s.write_all(&(bytes.len() as u32).to_be_bytes())
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(&bytes).await.map_err(|e| e.to_string())?;
        s.flush().await.map_err(|e| e.to_string())
    };

    let Ok(FileStreamFrame::Offer {
        transfer_id,
        message_id,
        file_name,
        size_bytes,
        mime_type: _,
        sha256_hex,
        sender_pubkey,
        sender_alias: _,
    }) = read_frame(&mut stream).await
    else {
        return;
    };
    let msg_id_opt = if message_id.trim().is_empty() {
        None
    } else {
        Some(message_id.clone())
    };

    if sender_pubkey.trim().is_empty() {
        return;
    }
    if let Some(vault) = app.try_state::<Arc<VaultState>>() {
        if vault.is_any_device_pubkey_revoked(&sender_pubkey) {
            return;
        }
        if vault.is_unlocked() {
            let canon_sender = canonical_ed25519_pubkey(&sender_pubkey);
            let allowed_contact = vault
                .load_contacts()
                .map(|list| {
                    list.iter().any(|c| {
                        c.status == "accepted"
                            && canonical_ed25519_pubkey(&c.pubkey) == canon_sender
                    })
                })
                .unwrap_or(false);
            if !allowed_contact {
                let _ = write_frame(
                    &mut stream,
                    &FileStreamFrame::Ack {
                        transfer_id,
                        message_id,
                        ok: false,
                        saved_path: None,
                        error: Some("Sender is not an accepted contact.".to_string()),
                    },
                )
                .await;
                return;
            }
        }
    }

    if let Err(err) = validate_file_size(size_bytes) {
        let _ = write_frame(
            &mut stream,
            &FileStreamFrame::Ack {
                transfer_id,
                message_id,
                ok: false,
                saved_path: None,
                error: Some(err),
            },
        )
        .await;
        return;
    }

    let dl_dir = app
        .path()
        .download_dir()
        .unwrap_or_else(|_| std::env::temp_dir());
    let _ = std::fs::create_dir_all(&dl_dir);
    let clean_name = sanitize_download_filename(&file_name);
    let final_path = unique_download_path(&dl_dir, &clean_name);
    let part_path = final_path.with_extension(format!(
        "{}.part",
        final_path.extension().and_then(|e| e.to_str()).unwrap_or("np")
    ));
    let mut part_guard = PartFileGuard::new(part_path.clone());
    if !message_id.trim().is_empty() {
        if let Some(sockets) = app.try_state::<SocketsState>() {
            if let Ok(mut guard) = sockets.pending_dm_attachments.try_write() {
                if guard.len() >= 256 && !guard.contains_key(&message_id) {
                    if let Some(k) = guard.keys().next().cloned() {
                        guard.remove(&k);
                    }
                }
                let list = guard.entry(message_id.clone()).or_default();
                if list.len() < 32 {
                    list.push(PendingAttachmentPatch {
                        transfer_id: transfer_id.clone(),
                        file_name: Some(clean_name.clone()),
                        size_bytes: Some(size_bytes),
                        mime_type: Some(infer_mime_type(&clean_name, None)),
                        sha256_hex: Some(sha256_hex.trim().to_ascii_lowercase()),
                        local_path: None,
                    });
                }
            }
        }
    }
    let Ok(mut file) = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .await
    else {
        return;
    };

    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    let mut failed_err: Option<String> = None;

    loop {
        match read_frame(&mut stream).await {
            Ok(FileStreamFrame::Chunk { data_b64, .. }) => {
                let Ok(bytes) = B64.decode(data_b64.trim()) else {
                    failed_err = Some("Corrupt base64 file chunk.".to_string());
                    break;
                };
                if received.saturating_add(bytes.len() as u64) > MAX_FILE_TRANSFER_BYTES
                    || received.saturating_add(bytes.len() as u64) > size_bytes
                {
                    failed_err = Some("Incoming file exceeded declared size or 500 MB cap.".to_string());
                    break;
                }
                if let Err(e) = file.write_all(&bytes).await {
                    failed_err = Some(format!("Disk write error: {e}"));
                    break;
                }
                hasher.update(&bytes);
                received += bytes.len() as u64;
                let _ = app.emit(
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
                        target_id: sender_pubkey.clone(),
                    },
                );
            }
            Ok(FileStreamFrame::Complete { .. }) => break,
            Ok(_) => {
                failed_err = Some("Unexpected file stream frame.".to_string());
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
        let _ = app.emit(
            "file_transfer_progress",
            FileTransferProgressEvent {
                transfer_id: transfer_id.clone(),
                message_id: msg_id_opt,
                direction: "rx".to_string(),
                file_name: clean_name,
                transferred_bytes: received,
                total_bytes: size_bytes,
                status: "error".to_string(),
                saved_path: None,
                sha256_verified: false,
                sha256_hex: None,
                error: Some(err.clone()),
                target_id: sender_pubkey,
            },
        );
        let _ = write_frame(
            &mut stream,
            &FileStreamFrame::Ack {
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
        let ev = FileTransferProgressEvent {
            transfer_id: transfer_id.clone(),
            message_id: msg_id_opt,
            direction: "rx".to_string(),
            file_name: clean_name,
            transferred_bytes: received,
            total_bytes: size_bytes,
            status: "error".to_string(),
            saved_path: None,
            sha256_verified: false,
            sha256_hex: None,
            error: Some(err.clone()),
            target_id: sender_pubkey,
        };
        let _ = app.emit("file_transfer_progress", &ev);
        let _ = write_frame(
            &mut stream,
            &FileStreamFrame::Ack {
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
            let mut updated = false;
            if let Some(vault) = app.try_state::<Arc<VaultState>>() {
                updated = vault
                    .update_dm_attachment_state(
                        &message_id,
                        &transfer_id,
                        Some(&actual_hex),
                        Some(&saved_str),
                    )
                    .unwrap_or(false);
            }
            if !updated {
                if let Some(sockets) = app.try_state::<SocketsState>() {
                    if let Ok(mut guard) = sockets.pending_dm_attachments.try_write() {
                        if guard.len() >= 256 && !guard.contains_key(&message_id) {
                            if let Some(k) = guard.keys().next().cloned() {
                                guard.remove(&k);
                            }
                        }
                        let list = guard.entry(message_id.clone()).or_default();
                        if list.len() < 32 {
                            list.push(PendingAttachmentPatch {
                                transfer_id: transfer_id.clone(),
                                file_name: Some(clean_name.clone()),
                                size_bytes: Some(size_bytes),
                                mime_type: Some(infer_mime_type(&clean_name, None)),
                                sha256_hex: Some(actual_hex.clone()),
                                local_path: Some(saved_str.clone()),
                            });
                        }
                    }
                }
            }
        }
        let ev = FileTransferProgressEvent {
            transfer_id: transfer_id.clone(),
            message_id: msg_id_opt,
            direction: "rx".to_string(),
            file_name: clean_name,
            transferred_bytes: received,
            total_bytes: size_bytes,
            status: "completed".to_string(),
            saved_path: Some(saved_str.clone()),
            sha256_verified: !sha256_hex.trim().is_empty()
                && actual_hex == sha256_hex.trim().to_ascii_lowercase(),
            sha256_hex: Some(actual_hex),
            error: None,
            target_id: sender_pubkey,
        };
        let _ = app.emit("file_transfer_progress", &ev);
        let _ = app.emit("file_transfer_complete", &ev);
        let _ = write_frame(
            &mut stream,
            &FileStreamFrame::Ack {
                transfer_id,
                message_id,
                ok: true,
                saved_path: Some(saved_str),
                error: None,
            },
        )
        .await;
    }
}

fn normalize_onion_host(addr: &str) -> String {
    addr.trim()
        .trim_start_matches("nullpoint://")
        .split('@')
        .last()
        .unwrap_or(addr)
        .split(':')
        .next()
        .unwrap_or(addr)
        .trim()
        .to_ascii_lowercase()
}

async fn is_self_dm_target(
    target_pubkey: &str,
    target_onion: Option<&str>,
    vault: &Arc<VaultState>,
    sockets: &SocketsState,
) -> bool {
    let (my_pubkey, _) = current_vault_actor(vault);
    if !my_pubkey.is_empty()
        && canonical_ed25519_pubkey(target_pubkey) == canonical_ed25519_pubkey(&my_pubkey)
    {
        return true;
    }
    if let Some(onion) = target_onion {
        let norm_target = normalize_onion_host(onion);
        if !norm_target.is_empty() {
            let local_onion = sockets.onion_address.read().await.clone();
            if let Some(local) = local_onion {
                if normalize_onion_host(&local) == norm_target {
                    return true;
                }
            }
        }
    }
    false
}

async fn save_local_self_dm_file(
    peer_pubkey: &str,
    file_path: &std::path::Path,
    display_name: &str,
    message_id: Option<&str>,
    transfer_id_override: Option<&str>,
    app: &AppHandle,
    vault: &Arc<VaultState>,
) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let clean_name = sanitize_download_filename(display_name);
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
            "[FILE TX ERROR] dm-self={} file={} transfer={} msg={} err={err}",
            peer_pubkey, clean_name, transfer_id, message_id_str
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
                target_id: peer_pubkey.to_string(),
            },
        );
    };

    let meta = tokio::fs::metadata(file_path).await.map_err(|e| {
        let msg = format!("Cannot read file: {e}");
        emit_tx_error(&msg, 0, 0);
        msg
    })?;
    let size_bytes = meta.len();
    if let Err(msg) = validate_file_size(size_bytes) {
        emit_tx_error(&msg, size_bytes, 0);
        return Err(msg);
    }

    let mut pre_file = tokio::fs::File::open(file_path).await.map_err(|e| {
        let msg = format!("Failed opening file: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;
    let mut pre_hasher = Sha256::new();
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
        pre_hasher.update(&buf[..n]);
    }
    let expected_sha = hex_lower(&pre_hasher.finalize());
    drop(pre_file);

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
    let mut out_file = tokio::fs::File::create(&part_path).await.map_err(|e| {
        let msg = format!("Failed creating local file copy: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;
    let mut tx_file = tokio::fs::File::open(file_path).await.map_err(|e| {
        let _ = std::fs::remove_file(&part_path);
        let msg = format!("Failed reopening file: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;

    let mut verify_hasher = Sha256::new();
    let mut sent: u64 = 0;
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
                target_id: peer_pubkey.to_string(),
            },
        );
    }

    let _ = out_file.flush().await;
    drop(out_file);
    let actual_sha = hex_lower(&verify_hasher.finalize());
    if actual_sha != expected_sha {
        let _ = tokio::fs::remove_file(&part_path).await;
        let msg = "SHA-256 verification failed on local Saved Messages copy.".to_string();
        emit_tx_error(&msg, size_bytes, sent);
        return Err(msg);
    }
    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(|e| {
            let _ = std::fs::remove_file(&part_path);
            let msg = format!("Failed finalizing local file copy: {e}");
            emit_tx_error(&msg, size_bytes, sent);
            msg
        })?;

    let saved_str = final_path.to_string_lossy().to_string();
    if !message_id_str.is_empty() {
        let _ = vault.update_dm_attachment_state(
            &message_id_str,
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
        target_id: peer_pubkey.to_string(),
    };
    let _ = app.emit("file_transfer_progress", &ev);
    let _ = app.emit("file_transfer_complete", &ev);
    Ok(saved_str)
}

async fn send_file_over_tor_dm(
    peer_pubkey: &str,
    target_addr: &str,
    file_path: &std::path::Path,
    display_name: &str,
    message_id: Option<&str>,
    transfer_id_override: Option<&str>,
    mime_type: Option<&str>,
    sender_local_path: Option<&str>,
    app: &AppHandle,
    vault: &Arc<VaultState>,
    tor_client: &Arc<RwLock<Option<Arc<TorClient<PreferredRuntime>>>>>,
) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
            "[FILE TX ERROR] dm={} file={} transfer={} msg={} err={err}",
            peer_pubkey, clean_name, transfer_id, message_id_str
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
                target_id: peer_pubkey.to_string(),
            },
        );
    };

    let meta = tokio::fs::metadata(file_path).await.map_err(|e| {
        let msg = format!("Cannot read file: {e}");
        emit_tx_error(&msg, 0, 0);
        msg
    })?;
    let size_bytes = meta.len();
    if let Err(msg) = validate_file_size(size_bytes) {
        emit_tx_error(&msg, size_bytes, 0);
        return Err(msg);
    }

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

    let client = tor_client.read().await.clone().ok_or_else(|| {
        let msg = "Tor client is still bootstrapping; cannot send file over .onion.".to_string();
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;
    let host = target_addr
        .trim_start_matches("nullpoint://")
        .split('@')
        .last()
        .unwrap_or(target_addr);
    let target_dest = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:9876")
    };

    let mut stream = client.connect(&target_dest).await.map_err(|e| {
        let msg = format!("Tor file stream connect failed: {e}");
        emit_tx_error(&msg, size_bytes, 0);
        msg
    })?;
    stream
        .write_all(&[FILE_STREAM_MAGIC])
        .await
        .map_err(|e| {
            let msg = format!("Tor file magic write error: {e}");
            emit_tx_error(&msg, size_bytes, 0);
            msg
        })?;

    let (sender_pubkey, sender_alias) = current_vault_actor(vault);
    write_file_frame_tokio(
        &mut stream,
        &FileStreamFrame::Offer {
            transfer_id: transfer_id.clone(),
            message_id: message_id_str.clone(),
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
        let msg = format!("DM FileOffer send failed: {e}");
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
        write_file_frame_tokio(
            &mut stream,
            &FileStreamFrame::Chunk {
                transfer_id: transfer_id.clone(),
                seq,
                data_b64: B64.encode(&buf[..n]),
            },
        )
        .await
        .map_err(|e| {
            let msg = format!("DM FileChunk #{seq} send failed: {e}");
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
                target_id: peer_pubkey.to_string(),
            },
        );
    }

    write_file_frame_tokio(
        &mut stream,
        &FileStreamFrame::Complete {
            transfer_id: transfer_id.clone(),
            message_id: message_id_str.clone(),
        },
    )
    .await
    .map_err(|e| {
        let msg = format!("DM FileComplete send failed: {e}");
        emit_tx_error(&msg, size_bytes, sent);
        msg
    })?;
    let _ = stream.flush().await;

    match read_file_frame_tokio(&mut stream).await {
        Ok(FileStreamFrame::Ack {
            ok: true,
            saved_path,
            ..
        }) => {
            let effective_local = sender_local_path
                .map(str::to_string)
                .or_else(|| saved_path.clone());
            if !message_id_str.is_empty() {
                let _ = vault.update_dm_attachment_state(
                    &message_id_str,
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
                target_id: peer_pubkey.to_string(),
            };
            let _ = app.emit("file_transfer_progress", &ev);
            let _ = app.emit("file_transfer_complete", &ev);
            Ok(effective_local.unwrap_or_default())
        }
        Ok(FileStreamFrame::Ack { error, .. }) => {
            let msg = error.unwrap_or_else(|| "Peer rejected file transfer.".to_string());
            emit_tx_error(&msg, size_bytes, sent);
            Err(msg)
        }
        Ok(_) => {
            let msg = "Unexpected response after Tor DM file transfer.".to_string();
            emit_tx_error(&msg, size_bytes, sent);
            Err(msg)
        }
        Err(e) => {
            let msg = format!("Failed reading DM file ack: {e}");
            emit_tx_error(&msg, size_bytes, sent);
            Err(msg)
        }
    }
}

#[tauri::command]
async fn send_file_transfer(
    target_mode: String,
    target_id: String,
    channel: Option<String>,
    file_path: String,
    message_id: Option<String>,
    transfer_id: Option<String>,
    mime_type: Option<String>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<String, String> {
    vault.require_unlocked()?;
    let path = std::path::PathBuf::from(file_path.trim());
    let display_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin")
        .to_string();
    let local_str = path.to_string_lossy().to_string();

    if target_mode == "deck" {
        let deck = vault
            .get_deck(&target_id)?
            .ok_or_else(|| format!("Deck not found: {target_id}"))?;
        send_file_over_deck_inner(
            &deck,
            channel.as_deref().unwrap_or("general"),
            &path,
            &display_name,
            message_id.as_deref(),
            transfer_id.as_deref(),
            mime_type.as_deref(),
            Some(&local_str),
            vault.inner(),
            deck_state.inner(),
            Some(&sockets.tor_client),
            &app,
        )
        .await
    } else {
        let onion_opt = vault.get_contact_onion(&target_id)?;
        if is_self_dm_target(&target_id, onion_opt.as_deref(), vault.inner(), sockets.inner()).await {
            return save_local_self_dm_file(
                &target_id,
                &path,
                &display_name,
                message_id.as_deref(),
                transfer_id.as_deref(),
                &app,
                vault.inner(),
            )
            .await;
        }
        let onion = onion_opt
            .filter(|a| !a.trim().is_empty())
            .ok_or_else(|| "Peer has no reachable .onion address.".to_string())?;
        send_file_over_tor_dm(
            &target_id,
            &onion,
            &path,
            &display_name,
            message_id.as_deref(),
            transfer_id.as_deref(),
            mime_type.as_deref(),
            Some(&local_str),
            &app,
            vault.inner(),
            &sockets.tor_client,
        )
        .await
    }
}

#[tauri::command]
async fn send_file_bytes_transfer(
    target_mode: String,
    target_id: String,
    channel: Option<String>,
    file_name: String,
    bytes_b64: String,
    message_id: Option<String>,
    transfer_id: Option<String>,
    mime_type: Option<String>,
    strip_exif: Option<bool>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<String, String> {
    vault.require_unlocked()?;
    let trimmed_b64 = bytes_b64.trim();
    // Reject absurd base64 payloads before decoding into RAM (4/3 expansion + slack).
    let max_b64_len = (MAX_FILE_TRANSFER_BYTES / 3).saturating_mul(4).saturating_add(16);
    if trimmed_b64.len() as u64 > max_b64_len {
        return Err("File exceeds the 500 MB transfer limit.".to_string());
    }
    let decoded_raw = B64
        .decode(trimmed_b64)
        .map_err(|e| format!("Invalid attachment base64: {e}"))?;
    let clean_name = sanitize_download_filename(&file_name);
    let is_ghost_deck = target_mode == "deck"
        && vault
            .get_deck(&target_id)
            .ok()
            .flatten()
            .map(|d| d.transport_mode == "ghost")
            .unwrap_or(false);
    let do_strip = is_ghost_deck || strip_exif.unwrap_or(false);
    let decoded = if do_strip {
        strip_image_metadata(&decoded_raw, mime_type.as_deref().unwrap_or(&clean_name))
    } else {
        decoded_raw
    };
    if let Err(msg) = validate_file_size(decoded.len() as u64) {
        eprintln!(
            "[FILE TX ERROR] target={target_mode}:{target_id} file={file_name} err={msg}"
        );
        return Err(msg);
    }
    let sent_dir = app
        .path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("sent_attachments");
    let _ = std::fs::create_dir_all(&sent_dir);
    let staged_path = unique_download_path(&sent_dir, &clean_name);
    tokio::fs::write(&staged_path, &decoded)
        .await
        .map_err(|e| format!("Failed staging attachment: {e}"))?;
    drop(decoded);
    let staged_str = staged_path.to_string_lossy().to_string();

    let mut is_local_copy = false;
    let res = if target_mode == "deck" {
        match vault.get_deck(&target_id)? {
            Some(deck) => {
                is_local_copy = deck_state.is_local_deck_host(&deck).await;
                send_file_over_deck_inner(
                    &deck,
                    channel.as_deref().unwrap_or("general"),
                    &staged_path,
                    &clean_name,
                    message_id.as_deref(),
                    transfer_id.as_deref(),
                    mime_type.as_deref(),
                    if is_local_copy { None } else { Some(&staged_str) },
                    vault.inner(),
                    deck_state.inner(),
                    Some(&sockets.tor_client),
                    &app,
                )
                .await
            }
            None => Err(format!("Deck not found: {target_id}")),
        }
    } else {
        let onion_opt = vault.get_contact_onion(&target_id)?;
        if is_self_dm_target(&target_id, onion_opt.as_deref(), vault.inner(), sockets.inner()).await {
            is_local_copy = true;
            save_local_self_dm_file(
                &target_id,
                &staged_path,
                &clean_name,
                message_id.as_deref(),
                transfer_id.as_deref(),
                &app,
                vault.inner(),
            )
            .await
        } else {
            match onion_opt {
                Some(onion) if !onion.trim().is_empty() => {
                    send_file_over_tor_dm(
                        &target_id,
                        &onion,
                        &staged_path,
                        &clean_name,
                        message_id.as_deref(),
                        transfer_id.as_deref(),
                        mime_type.as_deref(),
                        Some(&staged_str),
                        &app,
                        vault.inner(),
                        &sockets.tor_client,
                    )
                    .await
                }
                _ => {
                    let msg = "Peer has no reachable .onion address.".to_string();
                    eprintln!(
                        "[FILE TX ERROR] dm={target_id} file={clean_name} err={msg}"
                    );
                    Err(msg)
                }
            }
        }
    };
    // Remove staged copy if host-local/self-DM saved its own copy in Downloads
    if is_local_copy {
        let _ = tokio::fs::remove_file(&staged_path).await;
    } else if res.is_ok() {
        // Persist sender copy path immediately on message even if caller didn't wait for event
        if let (Some(mid), Some(tid)) = (message_id.as_deref(), transfer_id.as_deref()) {
            if !mid.trim().is_empty() && !tid.trim().is_empty() {
                if target_mode == "deck" {
                    let _ = vault.update_deck_attachment_state(mid, &target_id, tid, None, Some(&staged_str));
                } else {
                    let _ = vault.update_dm_attachment_state(mid, tid, None, Some(&staged_str));
                }
            }
        }
    }
    res
}

#[tauri::command]
async fn begin_chunked_file_upload(
    file_name: String,
    total_bytes: u64,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
) -> Result<String, String> {
    vault.require_unlocked()?;
    validate_file_size(total_bytes)?;
    let clean_name = sanitize_download_filename(&file_name);
    let sent_dir = app
        .path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("sent_attachments");
    std::fs::create_dir_all(&sent_dir).map_err(|e| format!("Failed creating staging dir: {e}"))?;
    let staged_path = unique_download_path(&sent_dir, &clean_name);
    tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged_path)
        .await
        .map_err(|e| format!("Failed creating staged upload: {e}"))?;
    Ok(staged_path.to_string_lossy().to_string())
}

#[tauri::command]
async fn append_chunked_file_upload(
    staged_path: String,
    chunk_b64: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
) -> Result<u64, String> {
    vault.require_unlocked()?;
    let path = validate_allowed_attachment_path(&app, &staged_path)?;
    let trimmed = chunk_b64.trim();
    if trimmed.len() > 8 * 1024 * 1024 {
        return Err("Upload chunk exceeds 6 MB raw limit.".to_string());
    }
    let decoded = B64
        .decode(trimmed)
        .map_err(|e| format!("Invalid chunk base64: {e}"))?;
    let cur_len = tokio::fs::metadata(&path)
        .await
        .map_err(|e| format!("Failed inspecting staged upload: {e}"))?
        .len();
    let new_len = cur_len.saturating_add(decoded.len() as u64);
    validate_file_size(new_len)?;
    let mut f = tokio::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .await
        .map_err(|e| format!("Failed opening staged upload: {e}"))?;
    use tokio::io::AsyncWriteExt as _;
    f.write_all(&decoded)
        .await
        .map_err(|e| format!("Failed writing upload chunk: {e}"))?;
    Ok(new_len)
}

#[tauri::command]
async fn abort_chunked_file_upload(
    staged_path: String,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    if let Ok(path) = validate_allowed_attachment_path(&app, &staged_path) {
        let _ = tokio::fs::remove_file(&path).await;
    }
    Ok(())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn commit_chunked_file_upload(
    staged_path: String,
    target_mode: String,
    target_id: String,
    channel: Option<String>,
    file_name: String,
    message_id: Option<String>,
    transfer_id: Option<String>,
    mime_type: Option<String>,
    strip_exif: Option<bool>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<String, String> {
    vault.require_unlocked()?;
    let path = validate_allowed_attachment_path(&app, &staged_path)?;
    let clean_name = sanitize_download_filename(&file_name);
    let is_ghost_deck = target_mode == "deck"
        && vault
            .get_deck(&target_id)
            .ok()
            .flatten()
            .map(|d| d.transport_mode == "ghost")
            .unwrap_or(false);
    let do_strip = is_ghost_deck || strip_exif.unwrap_or(false);
    let size_now = tokio::fs::metadata(&path)
        .await
        .map_err(|e| format!("Failed reading staged upload: {e}"))?
        .len();
    validate_file_size(size_now)?;
    if do_strip && size_now <= 64 * 1024 * 1024 {
        let hint = mime_type.as_deref().unwrap_or(&clean_name);
        let lower_hint = hint.to_ascii_lowercase();
        if lower_hint.contains("jpeg")
            || lower_hint.contains("jpg")
            || lower_hint.contains("png")
            || clean_name.to_ascii_lowercase().ends_with(".jpg")
            || clean_name.to_ascii_lowercase().ends_with(".jpeg")
            || clean_name.to_ascii_lowercase().ends_with(".png")
        {
            let raw = tokio::fs::read(&path)
                .await
                .map_err(|e| format!("Failed reading image for EXIF strip: {e}"))?;
            let stripped = strip_image_metadata(&raw, hint);
            tokio::fs::write(&path, &stripped)
                .await
                .map_err(|e| format!("Failed saving stripped image: {e}"))?;
        }
    }
    let staged_str = path.to_string_lossy().to_string();
    let mut is_local_copy = false;
    let res = if target_mode == "deck" {
        match vault.get_deck(&target_id)? {
            Some(deck) => {
                is_local_copy = deck_state.is_local_deck_host(&deck).await;
                send_file_over_deck_inner(
                    &deck,
                    channel.as_deref().unwrap_or("general"),
                    &path,
                    &clean_name,
                    message_id.as_deref(),
                    transfer_id.as_deref(),
                    mime_type.as_deref(),
                    if is_local_copy { None } else { Some(&staged_str) },
                    vault.inner(),
                    deck_state.inner(),
                    Some(&sockets.tor_client),
                    &app,
                )
                .await
            }
            None => Err(format!("Deck not found: {target_id}")),
        }
    } else {
        let onion_opt = vault.get_contact_onion(&target_id)?;
        if is_self_dm_target(&target_id, onion_opt.as_deref(), vault.inner(), sockets.inner()).await {
            is_local_copy = true;
            save_local_self_dm_file(
                &target_id,
                &path,
                &clean_name,
                message_id.as_deref(),
                transfer_id.as_deref(),
                &app,
                vault.inner(),
            )
            .await
        } else if let Some(onion) = onion_opt.filter(|a| !a.trim().is_empty()) {
            send_file_over_tor_dm(
                &target_id,
                &onion,
                &path,
                &clean_name,
                message_id.as_deref(),
                transfer_id.as_deref(),
                mime_type.as_deref(),
                Some(&staged_str),
                &app,
                vault.inner(),
                &sockets.tor_client,
            )
            .await
        } else {
            Err("Peer has no reachable .onion address.".to_string())
        }
    };
    if is_local_copy {
        let _ = tokio::fs::remove_file(&path).await;
    } else if res.is_ok() {
        if let (Some(mid), Some(tid)) = (message_id.as_deref(), transfer_id.as_deref()) {
            if !mid.trim().is_empty() && !tid.trim().is_empty() {
                if target_mode == "deck" {
                    let _ = vault.update_deck_attachment_state(mid, &target_id, tid, None, Some(&staged_str));
                } else {
                    let _ = vault.update_dm_attachment_state(mid, tid, None, Some(&staged_str));
                }
            }
        }
    }
    res
}

fn validate_allowed_attachment_path(app: &AppHandle, raw_path: &str) -> Result<std::path::PathBuf, String> {
    let p = std::path::PathBuf::from(raw_path.trim());
    let canon = std::fs::canonicalize(&p)
        .map_err(|_| "Attachment path no longer exists on disk.".to_string())?;
    let mut allowed_roots: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(dl) = app.path().download_dir() {
        if let Ok(c) = std::fs::canonicalize(&dl) {
            allowed_roots.push(c);
        }
    }
    if let Ok(ad) = app.path().app_data_dir() {
        let sent = ad.join("sent_attachments");
        if let Ok(c) = std::fs::canonicalize(&sent) {
            allowed_roots.push(c);
        }
    }
    if allowed_roots.iter().any(|root| canon.starts_with(root)) {
        Ok(canon)
    } else {
        Err("Access denied: path is outside NullPoint attachment directories.".to_string())
    }
}

#[tauri::command]
fn open_attachment_file(app: AppHandle, path: String) -> Result<(), String> {
    let p = validate_allowed_attachment_path(&app, &path)?;
    if !p.is_file() {
        return Err("Attachment file no longer exists on disk.".to_string());
    }
    #[cfg(target_os = "linux")]
    let status = std::process::Command::new("xdg-open").arg(&p).spawn();
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(&p).spawn();
    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("explorer").arg(&p).spawn();
    status
        .map(|_| ())
        .map_err(|e| format!("Failed opening file: {e}"))
}

#[tauri::command]
fn reveal_attachment_in_folder(app: AppHandle, path: String) -> Result<(), String> {
    let p = validate_allowed_attachment_path(&app, &path)?;
    #[cfg(target_os = "linux")]
    let status = {
        let dir = p.parent().unwrap_or(&p);
        std::process::Command::new("xdg-open").arg(dir).spawn()
    };
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open")
        .arg("-R")
        .arg(&p)
        .spawn();
    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("explorer")
        .arg(format!("/select,{}", p.display()))
        .spawn();
    status
        .map(|_| ())
        .map_err(|e| format!("Failed revealing file in folder: {e}"))
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_this_net = octets[0] == 0;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || is_cgnat
                || is_this_net
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
        }
    }
}

pub fn validate_preview_url(parsed: &url::Url) -> Result<(String, u16), String> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Only http:// and https:// URLs are supported.".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?
        .trim()
        .trim_matches(&['[', ']'][..])
        .to_lowercase();

    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
        || host.ends_with(".onion")
    {
        return Err("Blocked private/local/onion host for link preview.".to_string());
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err("Blocked private/loopback IP address.".to_string());
        }
    }

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "Missing port".to_string())?;
    Ok((host, port))
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .trim()
        .to_string()
}

fn extract_tag_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle_dq = format!("{attr_name}=\"");
    if let Some(pos) = lower.find(&needle_dq) {
        let start = pos + needle_dq.len();
        if let Some(end) = tag[start..].find('"') {
            return Some(decode_html_entities(&tag[start..start + end]));
        }
    }
    let needle_sq = format!("{attr_name}='");
    if let Some(pos) = lower.find(&needle_sq) {
        let start = pos + needle_sq.len();
        if let Some(end) = tag[start..].find('\'') {
            return Some(decode_html_entities(&tag[start..start + end]));
        }
    }
    None
}

pub fn extract_opengraph_metadata(url: &str, html: &str) -> LinkPreview {
    let mut og_title: Option<String> = None;
    let mut tw_title: Option<String> = None;
    let mut og_desc: Option<String> = None;
    let mut meta_desc: Option<String> = None;
    let mut og_site: Option<String> = None;

    let lower = html.to_ascii_lowercase();
    let mut idx = 0usize;
    while let Some(rel_start) = lower[idx..].find("<meta") {
        let start = idx + rel_start;
        let Some(rel_end) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + rel_end + 1];
        idx = start + rel_end + 1;

        let prop = extract_tag_attr(tag, "property")
            .or_else(|| extract_tag_attr(tag, "name"))
            .map(|s| s.to_ascii_lowercase());
        let content = extract_tag_attr(tag, "content").filter(|s| !s.is_empty());

        if let (Some(key), Some(val)) = (prop, content) {
            match key.as_str() {
                "og:title" if og_title.is_none() => og_title = Some(val),
                "twitter:title" if tw_title.is_none() => tw_title = Some(val),
                "og:description" if og_desc.is_none() => og_desc = Some(val),
                "description" | "twitter:description" if meta_desc.is_none() => {
                    meta_desc = Some(val)
                }
                "og:site_name" if og_site.is_none() => og_site = Some(val),
                _ => {}
            }
        }
    }

    let fallback_title = if og_title.is_none() && tw_title.is_none() {
        lower.find("<title>").and_then(|t_start| {
            let body_start = t_start + "<title>".len();
            lower[body_start..]
                .find("</title>")
                .map(|rel_end| decode_html_entities(&html[body_start..body_start + rel_end]))
                .filter(|s| !s.is_empty())
        })
    } else {
        None
    };

    LinkPreview {
        url: url.to_string(),
        title: og_title.or(tw_title).or(fallback_title),
        description: og_desc.or(meta_desc),
        site_name: og_site,
    }
}

async fn send_http_and_read<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    req_bytes: &[u8],
    max_total_bytes: usize,
) -> Result<Vec<u8>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(req_bytes)
        .await
        .map_err(|e| format!("Tor HTTP write error: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Tor HTTP flush error: {e}"))?;

    let mut raw = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 8192];
    while raw.len() < max_total_bytes {
        let remaining = max_total_bytes - raw.len();
        let read_len = remaining.min(chunk.len());
        match stream.read(&mut chunk[..read_len]).await {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) => {
                // If TLS close_notify wasn't sent after receiving headers/body, break if we already have headers
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                return Err(format!("Tor HTTP read error: {e}"));
            }
        }
    }
    Ok(raw)
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len().min(max_bytes));
    let mut pos = 0usize;
    while pos < raw.len() && out.len() < max_bytes {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            return raw[..raw.len().min(max_bytes)].to_vec();
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let available = raw.len().saturating_sub(pos);
        let take = chunk_len.min(available).min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&raw[pos..pos + take]);
        pos += chunk_len.min(available);
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else {
            break;
        }
    }
    out
}

pub async fn fetch_link_preview_with_client(
    url: &str,
    tor_client: Option<Arc<TorClient<PreferredRuntime>>>,
) -> Result<LinkPreview, String> {
    let client = tor_client.ok_or_else(|| {
        "Tor circuit still bootstrapping; link preview blocked to prevent DNS/IP leak".to_string()
    })?;

    let mut current_url = url::Url::parse(url.trim())
        .map_err(|e| format!("Invalid URL: {e}"))?;

    let fetch_future = async {
        const MAX_BODY_BYTES: usize = 512 * 1024;
        const MAX_HEADER_ALLOWANCE: usize = 16 * 1024;

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );

        for _hop in 0..=3 {
            let (host, port) = validate_preview_url(&current_url)?;
            let tor_stream = client
                .connect((host.as_str(), port))
                .await
                .map_err(|e| format!("Tor link preview connect error: {e}"))?;

            let mut path_and_query = current_url.path().to_string();
            if path_and_query.is_empty() {
                path_and_query = "/".to_string();
            }
            if let Some(q) = current_url.query() {
                path_and_query.push('?');
                path_and_query.push_str(q);
            }
            let host_header = if current_url.port().is_some() {
                format!("{host}:{port}")
            } else {
                host.clone()
            };

            let req = format!(
                "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: NullPoint-Preview/0.2\r\nAccept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            );

            let raw_resp = if current_url.scheme() == "https" {
                let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                    .map_err(|e| format!("Invalid TLS server name '{host}': {e}"))?;
                let connector = tokio_rustls::TlsConnector::from(tls_cfg.clone());
                let tls_stream = connector
                    .connect(server_name, tor_stream)
                    .await
                    .map_err(|e| format!("Tor TLS handshake failed: {e}"))?;
                send_http_and_read(tls_stream, req.as_bytes(), MAX_BODY_BYTES + MAX_HEADER_ALLOWANCE).await?
            } else {
                send_http_and_read(tor_stream, req.as_bytes(), MAX_BODY_BYTES + MAX_HEADER_ALLOWANCE).await?
            };

            let (hdr_end, sep_len) = if let Some(p) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") {
                (p, 4)
            } else if let Some(p) = raw_resp.windows(2).position(|w| w == b"\n\n") {
                (p, 2)
            } else {
                return Err("Malformed HTTP response from server".to_string());
            };

            let headers_str = String::from_utf8_lossy(&raw_resp[..hdr_end]);
            let mut lines = headers_str.lines();
            let status_line = lines.next().unwrap_or("");
            let status_code: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| "Invalid HTTP status line".to_string())?;

            let mut location: Option<String> = None;
            let mut is_chunked = false;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    if key.eq_ignore_ascii_case("location") {
                        location = Some(val.to_string());
                    } else if key.eq_ignore_ascii_case("transfer-encoding")
                        && val.to_ascii_lowercase().contains("chunked")
                    {
                        is_chunked = true;
                    }
                }
            }

            if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
                let loc = location
                    .ok_or_else(|| "Redirect response missing Location header".to_string())?;
                current_url = current_url
                    .join(&loc)
                    .map_err(|e| format!("Invalid redirect URL: {e}"))?;
                continue;
            }

            if !(200..300).contains(&status_code) {
                return Err(format!("HTTP error {status_code}"));
            }

            let raw_body = &raw_resp[hdr_end + sep_len..];
            let body_bytes = if is_chunked {
                decode_chunked_body(raw_body, MAX_BODY_BYTES)
            } else {
                raw_body[..raw_body.len().min(MAX_BODY_BYTES)].to_vec()
            };
            let html = String::from_utf8_lossy(&body_bytes);
            return Ok(extract_opengraph_metadata(current_url.as_str(), &html));
        }

        Err("Too many redirects while fetching link preview".to_string())
    };

    tokio::time::timeout(Duration::from_secs(3), fetch_future)
        .await
        .map_err(|_| "Link preview timed out over Tor (3s limit)".to_string())?
}

#[tauri::command]
async fn fetch_link_preview(
    url: String,
    sockets: State<'_, SocketsState>,
) -> Result<LinkPreview, String> {
    let client_opt = {
        let guard = sockets.tor_client.read().await;
        guard.clone()
    };
    fetch_link_preview_with_client(&url, client_opt).await
}

fn resolve_app_data_dir(app: &AppHandle) -> std::path::PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return std::path::PathBuf::from(xdg).join("com.nullpoint.desktop");
        }
    }
    app.path()
        .app_data_dir()
        .or_else(|_| app.path().app_local_data_dir())
        .unwrap_or_else(|_| std::path::PathBuf::from(".nullpoint"))
}

fn resolve_app_cache_dir(app: &AppHandle, fallback_data_dir: &std::path::Path) -> std::path::PathBuf {
    if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME") {
        if !xdg_cache.trim().is_empty() {
            return std::path::PathBuf::from(xdg_cache).join("com.nullpoint.desktop");
        }
    }
    if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
        if !xdg_data.trim().is_empty() {
            return std::path::PathBuf::from(xdg_data)
                .join("com.nullpoint.desktop")
                .join("cache");
        }
    }
    app.path()
        .app_cache_dir()
        .unwrap_or_else(|_| fallback_data_dir.join("cache"))
}

fn build_tor_client_config(
    data_dir: &std::path::Path,
    cache_dir: &std::path::Path,
) -> TorClientConfig {
    let state_dir = data_dir.join("arti_state");
    let cache_subdir = cache_dir.join("arti_cache");
    let _ = std::fs::create_dir_all(&state_dir);
    let _ = std::fs::create_dir_all(&cache_subdir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [data_dir, &state_dir, cache_dir, &cache_subdir] {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }

    TorClientConfigBuilder::from_directories(state_dir, cache_subdir)
        .build()
        .unwrap_or_else(|e| {
            eprintln!("[TOR/ARTI CONFIG WARN] Falling back to default config: {}", e);
            TorClientConfig::default()
        })
}

pub(crate) fn onion_status_is_published(status_debug: &str) -> bool {
    let Some(pub_idx) = status_debug.find("publisher:") else {
        return false;
    };
    let pub_slice = &status_debug[pub_idx..];
    let end_idx = pub_slice.find('}').map(|i| i + 1).unwrap_or(pub_slice.len());
    let publisher = &pub_slice[..end_idx];

    let publisher_ok = (publisher.contains("Running") || publisher.contains("DegradedReachable"))
        && !publisher.contains("Shutdown")
        && !publisher.contains("Bootstrapping")
        && !publisher.contains("Recovering")
        && !publisher.contains("DegradedUnreachable")
        && !publisher.contains("Broken");

    let ipt_not_down = !status_debug.contains("ipt_mgr: ComponentStatus { state: Shutdown")
        && !status_debug.contains("ipt_mgr: ComponentStatus { state: Bootstrapping")
        && !status_debug.contains("ipt_mgr: ComponentStatus { state: Recovering")
        && !status_debug.contains("ipt_mgr: ComponentStatus { state: DegradedUnreachable")
        && !status_debug.contains("ipt_mgr: ComponentStatus { state: Broken");

    publisher_ok && ipt_not_down
}

async fn bind_udp_with_fallback(preferred_port: u16) -> Result<UdpSocket, std::io::Error> {
    match UdpSocket::bind(("0.0.0.0", preferred_port)).await {
        Ok(sock) => Ok(sock),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            eprintln!(
                "[UDP BIND] Port {} already in use; falling back to ephemeral port",
                preferred_port
            );
            UdpSocket::bind("0.0.0.0:0").await
        }
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "linux")]
fn sync_linux_desktop_icons(xdg_data_dir: &std::path::Path) {
    let icon_sizes: &[(&str, &[u8])] = &[
        ("32x32", include_bytes!("../icons/32x32.png")),
        ("64x64", include_bytes!("../icons/64x64.png")),
        ("128x128", include_bytes!("../icons/128x128.png")),
        ("256x256", include_bytes!("../icons/128x128@2x.png")),
        ("256x256@2", include_bytes!("../icons/128x128@2x.png")),
        ("512x512", include_bytes!("../icons/icon.png")),
    ];

    let hicolor_dir = xdg_data_dir.join("icons").join("hicolor");
    let mut updated_any_icon = false;

    for (size_dir, bytes) in icon_sizes {
        let apps_dir = hicolor_dir.join(size_dir).join("apps");
        if std::fs::create_dir_all(&apps_dir).is_ok() {
            for icon_name in ["nullpoint.png", "com.nullpoint.desktop.png"] {
                let path = apps_dir.join(icon_name);
                let needs_write = std::fs::read(&path)
                    .map(|existing| existing != *bytes)
                    .unwrap_or(true);
                if needs_write && std::fs::write(&path, bytes).is_ok() {
                    updated_any_icon = true;
                }
            }
        }
    }

    if updated_any_icon {
        let _ = std::fs::remove_file(hicolor_dir.join("icon-theme.cache"));
    }

    let desktop_dir = xdg_data_dir.join("applications");
    if std::fs::create_dir_all(&desktop_dir).is_ok() {
        let wm_fallback = desktop_dir.join("com.nullpoint.desktop.desktop");
        if !wm_fallback.exists() {
            let content = "[Desktop Entry]\nType=Application\nName=NullPoint\nExec=nullpoint\nIcon=nullpoint\nStartupWMClass=com.nullpoint.desktop\nNoDisplay=true\n";
            let _ = std::fs::write(wm_fallback, content);
        }
    }
}

fn show_and_focus_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
#[derive(Serialize)]
struct MailboxRelayStatus {
    config: MailboxRelayConfig,
    stored_count: usize,
    stored_bytes: u64,
}

#[derive(Serialize)]
struct CircuitTelemetry {
    tor_online: bool,
    tor_onion: Option<String>,
    tor_hops: u8,
    iroh_online: bool,
    iroh_endpoint_id: Option<String>,
    iroh_relay_url: Option<String>,
    active_transport: String, // "tor-v3" | "ghost-tor-v3" | "iroh-quic" | "offline"
    peer_rtt_ms: Option<u64>,
    path_kind: String, // "tor-3hop" | "direct" | "relay" | "none"
    connected_peers: usize,
    strict_no_dns: bool,
    ephemeral_session: bool,
}

async fn drop_packet_to_trusted_relays(
    recipient_pubkey: &str,
    packet: &Packet,
    relays: &[String],
    tor_client: &TorClientHolder,
    main_socket: &Arc<UdpSocket>,
    peer_socket: &Arc<UdpSocket>,
    window_label: &str,
) -> usize {
    let Ok(payload) = serde_json::to_vec(packet) else {
        return 0;
    };
    let Ok((ephemeral_pubkey, nonce_b64, ciphertext_b64)) =
        encrypt_mailbox_payload(recipient_pubkey, &payload)
    else {
        return 0;
    };
    let env = VaultMailboxEnvelope {
        id: format!("mbx_{}_{}", now_unix_ms(), random_hex_token(6)),
        deck_id: "__relay__".to_string(),
        recipient_pubkey: canonical_ed25519_pubkey(recipient_pubkey),
        ephemeral_pubkey,
        nonce_b64,
        ciphertext_b64,
        created_at: now_unix_secs(),
    };
    let drop_pkt = Packet::RelayMailboxDrop { envelope: env };
    let mut dropped = 0usize;
    for relay in relays {
        let target = relay.trim().trim_start_matches("nullpoint-mailbox://").trim_start_matches("nullpoint://");
        if target.is_empty() || !target.contains(".onion") {
            continue;
        }
        if deliver_packet(tor_client, main_socket, peer_socket, window_label, target, &drop_pkt)
            .await
            .is_ok()
        {
            dropped += 1;
        }
    }
    dropped
}

async fn sync_trusted_mailboxes_inner(
    app: &AppHandle,
    vault: &Arc<VaultState>,
    tor_client: &TorClientHolder,
    filters: &Arc<RwLock<NotificationFilterSettings>>,
    notify: &Arc<Notify>,
) -> Result<usize, String> {
    let cfg = vault.get_mailbox_relay_config()?;
    let Some(profile) = vault.active_profile_snapshot() else {
        return Ok(0);
    };
    let Some(mut seed) = vault.unlocked_seed_copy() else {
        return Ok(0);
    };
    let my_pk = canonical_ed25519_pubkey(&profile.public_key);
    let mut pulled_total = 0usize;

    // Local self-relay pickup if hosting
    if let Ok(local_envs) = vault.pull_blind_envelopes(&my_pk, now_unix_secs()) {
        pulled_total += local_envs.len();
        if !local_envs.is_empty() {
            process_mailbox_envelopes(local_envs, app, vault, filters, notify).await;
        }
    }

    if cfg.trusted_relays.is_empty() {
        seed.zeroize();
        return Ok(pulled_total);
    }

    let tor_opt = tor_client.read().await.clone();
    let Some(tor) = tor_opt else {
        seed.zeroize();
        return Ok(pulled_total);
    };

    let ts = now_unix_secs();
    let sign_payload = format!("nullpoint-relay-pull-v1|{}|{}", my_pk, ts);
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let sig_b64 = B64.encode(sk.sign(sign_payload.as_bytes()).to_bytes());
    seed.zeroize();

    let pull_pkt = Packet::RelayMailboxPull {
        recipient_pubkey: my_pk,
        timestamp: ts,
        sig_b64,
    };
    let Ok(req_bytes) = serde_json::to_vec(&pull_pkt) else {
        return Ok(pulled_total);
    };

    for relay in cfg.trusted_relays {
        let host = normalize_onion_host(&relay);
        if !host.contains(".onion") {
            continue;
        }
        let target = if host.contains(':') {
            host
        } else {
            format!("{host}:9876")
        };
        if let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_secs(20), tor.connect(target.as_str())).await
        {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            if stream.write_all(&req_bytes).await.is_ok() && stream.flush().await.is_ok() {
                const MAX_MAILBOX_SYNC_BYTES: u64 = 4 * 1024 * 1024;
                let mut resp = Vec::new();
                let _ = tokio::time::timeout(
                    Duration::from_secs(12),
                    stream.take(MAX_MAILBOX_SYNC_BYTES).read_to_end(&mut resp),
                )
                .await;
                if let Ok(Packet::RelayMailboxSync { envelopes }) = serde_json::from_slice::<Packet>(&resp) {
                    pulled_total += envelopes.len();
                    if !envelopes.is_empty() {
                        process_mailbox_envelopes(envelopes, app, vault, filters, notify).await;
                    }
                }
            }
        }
    }
    Ok(pulled_total)
}

#[tauri::command]
async fn send_live_video_frame(
    deck_id: String,
    channel: String,
    codec: String,
    kind: String,
    width: u16,
    height: u16,
    seq: u32,
    data_b64: String,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    send_live_video_frame_inner(
        &deck_id,
        &channel,
        &codec,
        &kind,
        width,
        height,
        seq,
        &data_b64,
        vault.inner(),
        deck_state.inner(),
    )
    .await
}

#[derive(Clone, Default)]
struct NativeScreenShareState {
    stop_flag: Arc<AtomicBool>,
    task: Arc<AsyncMutex<Option<tauri::async_runtime::JoinHandle<()>>>>,
}

impl NativeScreenShareState {
    fn stop_now(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.task.try_lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }

    async fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let mut guard = self.task.lock().await;
        if let Some(handle) = guard.take() {
            handle.abort();
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_cmd_exists(bin: &str) -> bool {
    std::process::Command::new("which")
        .arg(bin)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
const NATIVE_MAX_JPEG_BYTES: usize = 480 * 1024;

#[cfg(target_os = "linux")]
fn is_jpeg_bytes(bytes: &[u8]) -> bool {
    bytes.len() > 4 && bytes[0] == 0xFF && bytes[1] == 0xD8
}

#[cfg(target_os = "linux")]
fn transcode_file_to_jpeg_under_limit(
    input_path: &std::path::Path,
    width: u16,
    height: u16,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let input_str = input_path.to_string_lossy().to_string();
    let tiers: [(u16, u16, &str); 3] = [
        (width, height, "10"),
        (width.min(960), height.min(540), "14"),
        (width.min(640), height.min(360), "16"),
    ];
    for (w, h, q) in tiers {
        let out = std::process::Command::new("ffmpeg")
            .args([
                "-loglevel",
                "error",
                "-i",
                &input_str,
                "-frames:v",
                "1",
                "-vf",
                &format!("scale='min({w},iw)':'min({h},ih)':force_original_aspect_ratio=decrease"),
                "-q:v",
                q,
                "-f",
                "image2",
                "-vcodec",
                "mjpeg",
                "pipe:1",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        if out.status.success() && is_jpeg_bytes(&out.stdout) && out.stdout.len() <= max_bytes {
            return Some(out.stdout);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn downscale_jpeg_with_ffmpeg(input_bytes: &[u8], width: u16, height: u16) -> Option<Vec<u8>> {
    let tmp = std::env::temp_dir().join(format!(
        "nullpoint_ff_{}_{}.img",
        std::process::id(),
        random_hex_token(6)
    ));
    std::fs::write(&tmp, input_bytes).ok()?;
    let res = transcode_file_to_jpeg_under_limit(&tmp, width, height, NATIVE_MAX_JPEG_BYTES);
    let _ = std::fs::remove_file(&tmp);
    res
}

#[cfg(target_os = "linux")]
fn capture_one_frame_grim(width: u16, height: u16, has_ffmpeg: bool) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("grim")
        .args(["-t", "jpeg", "-q", "55", "-"])
        .output()
        .map_err(|e| format!("Failed launching grim: {e}"))?;
    if !out.status.success() || out.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            format!("grim exited with {} and returned {} bytes.", out.status, out.stdout.len())
        } else {
            format!("grim exited with {} (bytes={}): {}", out.status, out.stdout.len(), stderr)
        };
        eprintln!("[NATIVE SCREEN] {msg}");
        return Err(msg);
    }
    if (!is_jpeg_bytes(&out.stdout) || out.stdout.len() > NATIVE_MAX_JPEG_BYTES) && has_ffmpeg {
        if let Some(small) = downscale_jpeg_with_ffmpeg(&out.stdout, width, height) {
            return Ok(small);
        }
    }
    if !is_jpeg_bytes(&out.stdout) {
        return Err("grim output was not valid JPEG.".to_string());
    }
    Ok(out.stdout)
}

#[cfg(target_os = "linux")]
fn capture_one_frame_spectacle(width: u16, height: u16, has_ffmpeg: bool) -> Result<Vec<u8>, String> {
    let ext = if has_ffmpeg { "png" } else { "jpg" };
    let tmp = std::env::temp_dir().join(format!(
        "nullpoint_screen_{}_{}.{}",
        std::process::id(),
        random_hex_token(6),
        ext
    ));
    struct TmpCleanup(std::path::PathBuf);
    impl Drop for TmpCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = TmpCleanup(tmp.clone());
    let tmp_str = tmp.to_string_lossy().to_string();
    let out = std::process::Command::new("spectacle")
        .args(["-b", "-n", "-f", "-o", &tmp_str])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|e| format!("Failed launching spectacle: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            format!("spectacle exited with {}.", out.status)
        } else {
            format!("spectacle exited with {}: {}", out.status, stderr)
        };
        eprintln!("[NATIVE SCREEN] {msg}");
        return Err(msg);
    }
    let meta_len = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
    if !tmp.exists() || meta_len == 0 {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            "spectacle produced no file or a 0-byte capture.".to_string()
        } else {
            format!("spectacle produced a 0-byte capture: {stderr}")
        };
        eprintln!("[NATIVE SCREEN] {msg}");
        return Err(msg);
    }
    if has_ffmpeg {
        transcode_file_to_jpeg_under_limit(&tmp, width, height, NATIVE_MAX_JPEG_BYTES)
            .ok_or_else(|| "ffmpeg failed to encode spectacle frame into <= 480 KB JPEG.".to_string())
    } else {
        let raw = std::fs::read(&tmp).map_err(|e| format!("Failed reading spectacle capture: {e}"))?;
        if !is_jpeg_bytes(&raw) {
            Err("spectacle output was not JPEG (install ffmpeg to convert PNG frames).".to_string())
        } else if raw.len() > NATIVE_MAX_JPEG_BYTES {
            Err(format!(
                "spectacle JPEG is {} KB (exceeds 480 KB limit; install ffmpeg to downscale).",
                raw.len() / 1024
            ))
        } else {
            Ok(raw)
        }
    }
}

#[tauri::command]
async fn start_native_screen_share(
    deck_id: String,
    channel: String,
    width: Option<u16>,
    height: Option<u16>,
    fps: Option<u8>,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
    native_share: State<'_, NativeScreenShareState>,
) -> Result<String, String> {
    vault.require_unlocked()?;
    let deck = vault
        .get_deck(&deck_id)?
        .ok_or_else(|| "Deck not found.".to_string())?;
    if deck.transport_mode.eq_ignore_ascii_case("ghost") {
        return Err("Ghost Decks are strictly text-only; screen share is disabled.".to_string());
    }
    let my_pk = vault
        .active_profile_snapshot()
        .map(|p| canonical_ed25519_pubkey(&p.public_key))
        .unwrap_or_default();
    if !vault
        .resolve_member_permissions(&deck_id, &my_pk)
        .map(|p| p.stream_video)
        .unwrap_or(false)
    {
        return Err("DECK_FORBIDDEN: Missing Stream Video permission.".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        native_share.stop().await;
        let target_w = width.unwrap_or(1280).clamp(320, 1920);
        let target_h = height.unwrap_or(720).clamp(180, 1080);
        let target_fps = fps.unwrap_or(5).clamp(1, 15);
        let is_wayland = std::env::var("XDG_SESSION_TYPE")
            .map(|s| s.eq_ignore_ascii_case("wayland"))
            .unwrap_or(false)
            || std::env::var("WAYLAND_DISPLAY")
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
        let display = std::env::var("DISPLAY").unwrap_or_default();
        let has_ffmpeg = linux_cmd_exists("ffmpeg");
        let has_grim = linux_cmd_exists("grim");
        let has_spectacle = linux_cmd_exists("spectacle");

        let backend = if is_wayland && has_grim {
            "grim-wayland"
        } else if is_wayland && has_spectacle {
            "spectacle-wayland"
        } else if has_ffmpeg && !display.trim().is_empty() {
            "ffmpeg-x11grab"
        } else if has_spectacle {
            "spectacle"
        } else if has_grim {
            "grim"
        } else {
            return Err("No native Linux screen-capture tool found (install grim, spectacle, or ffmpeg).".to_string());
        };

        println!(
            "[NATIVE SCREEN] Selected backend={backend} (wayland={is_wayland}, display={}, ffmpeg={has_ffmpeg}, target={target_w}x{target_h}@{target_fps}fps)",
            if display.trim().is_empty() { "unset" } else { display.trim() }
        );

        // Smoke-test one frame for snapshot backends before reporting success and emit frame #1 immediately.
        let initial_frame = if backend == "grim-wayland" || backend == "grim" {
            Some(capture_one_frame_grim(target_w, target_h, has_ffmpeg)?)
        } else if backend == "spectacle-wayland" || backend == "spectacle" {
            Some(capture_one_frame_spectacle(target_w, target_h, has_ffmpeg)?)
        } else {
            None
        };
        if let Some(ref jpg) = initial_frame {
            if !jpg.is_empty() && jpg.len() <= 512 * 1024 {
                let b64 = B64.encode(jpg);
                let _ = app.emit(
                    "local_screen_frame",
                    serde_json::json!({
                        "deck_id": &deck_id,
                        "channel": &channel,
                        "kind": "screen",
                        "width": target_w,
                        "height": target_h,
                        "seq": 0u32,
                        "data_b64": &b64,
                    }),
                );
            }
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_flag.clone();
        native_share.stop_flag.store(false, Ordering::SeqCst);
        let v = vault.inner().clone();
        let ds = deck_state.inner().clone();
        let did = deck_id.clone();
        let ch = channel.clone();
        let app_ev = app.clone();
        let backend_owned = backend.to_string();
        let display_owned = display.clone();
        let outer_stop = native_share.stop_flag.clone();

        let handle = tauri::async_runtime::spawn(async move {
            let mut seq: u32 = 1;
            let mut frames_emitted: u64 = 0;
            if backend_owned == "ffmpeg-x11grab" {
                let mut child = match tokio::process::Command::new("ffmpeg")
                    .args([
                        "-loglevel",
                        "error",
                        "-f",
                        "x11grab",
                        "-framerate",
                        &target_fps.to_string(),
                        "-i",
                        &display_owned,
                        "-vf",
                        &format!("scale='min({target_w},iw)':'min({target_h},ih)':force_original_aspect_ratio=decrease"),
                        "-f",
                        "image2pipe",
                        "-vcodec",
                        "mjpeg",
                        "-q:v",
                        "11",
                        "pipe:1",
                    ])
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = format!("ffmpeg x11grab failed to start: {e}");
                        eprintln!("[NATIVE SCREEN] {msg}");
                        let _ = app_ev.emit("local_screen_error", msg);
                        return;
                    }
                };
                let Some(mut stdout) = child.stdout.take() else {
                    let _ = app_ev.emit("local_screen_error", "ffmpeg stdout unavailable.".to_string());
                    return;
                };
                let mut stderr_opt = child.stderr.take();
                use tokio::io::AsyncReadExt as _;
                let mut acc: Vec<u8> = Vec::with_capacity(128 * 1024);
                let mut chunk = [0u8; 8192];
                while !stop_clone.load(Ordering::SeqCst) && !outer_stop.load(Ordering::SeqCst) {
                    match tokio::time::timeout(Duration::from_secs(3), stdout.read(&mut chunk)).await {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Err(e)) => {
                            eprintln!("[NATIVE SCREEN] ffmpeg stdout read error: {e}");
                            break;
                        }
                        Ok(Ok(n)) => {
                            acc.extend_from_slice(&chunk[..n]);
                            if acc.len() > 2 * 1024 * 1024 {
                                acc.clear();
                                continue;
                            }
                            while let Some(soi) = acc.windows(2).position(|w| w == [0xFF, 0xD8]) {
                                if let Some(rel_eoi) = acc[soi + 2..].windows(2).position(|w| w == [0xFF, 0xD9]) {
                                    let end = soi + 2 + rel_eoi + 2;
                                    let frame = acc[soi..end].to_vec();
                                    acc.drain(..end);
                                    if is_jpeg_bytes(&frame) && frame.len() <= 512 * 1024 {
                                        let b64 = B64.encode(&frame);
                                        let _ = app_ev.emit(
                                            "local_screen_frame",
                                            serde_json::json!({
                                                "deck_id": &did,
                                                "channel": &ch,
                                                "kind": "screen",
                                                "width": target_w,
                                                "height": target_h,
                                                "seq": seq,
                                                "data_b64": &b64,
                                            }),
                                        );
                                        let _ = send_live_video_frame_inner(
                                            &did,
                                            &ch,
                                            "jpeg",
                                            "screen",
                                            target_w,
                                            target_h,
                                            seq,
                                            &b64,
                                            &v,
                                            &ds,
                                        )
                                        .await;
                                        frames_emitted += 1;
                                        seq = seq.wrapping_add(1);
                                    }
                                } else {
                                    if soi > 0 {
                                        acc.drain(..soi);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = child.kill().await;
                let status_str = child
                    .wait()
                    .await
                    .map(|s| s.to_string())
                    .unwrap_or_else(|_| "unknown".to_string());
                let mut stderr_buf = Vec::new();
                if let Some(ref mut stderr_r) = stderr_opt {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        stderr_r.read_to_end(&mut stderr_buf),
                    )
                    .await;
                }
                let stderr_text = String::from_utf8_lossy(&stderr_buf).trim().to_string();
                if frames_emitted == 0 && !stop_clone.load(Ordering::SeqCst) && !outer_stop.load(Ordering::SeqCst) {
                    let msg = if stderr_text.is_empty() {
                        format!("ffmpeg x11grab exited ({status_str}) without producing any JPEG frames.")
                    } else {
                        format!("ffmpeg x11grab exited ({status_str}): {stderr_text}")
                    };
                    eprintln!("[NATIVE SCREEN] {msg}");
                    let _ = app_ev.emit("local_screen_error", msg);
                }
            } else {
                let frame_delay = Duration::from_millis((1000 / target_fps.min(4) as u64).max(250));
                let mut consecutive_errs: u32 = 0;
                while !stop_clone.load(Ordering::SeqCst) && !outer_stop.load(Ordering::SeqCst) {
                    let b_name = backend_owned.clone();
                    let cap = tokio::task::spawn_blocking(move || {
                        if b_name.starts_with("grim") {
                            capture_one_frame_grim(target_w, target_h, has_ffmpeg)
                        } else {
                            capture_one_frame_spectacle(target_w, target_h, has_ffmpeg)
                        }
                    })
                    .await;
                    match cap {
                        Ok(Ok(jpeg)) if is_jpeg_bytes(&jpeg) && jpeg.len() <= 512 * 1024 => {
                            consecutive_errs = 0;
                            let b64 = B64.encode(&jpeg);
                            let _ = app_ev.emit(
                                "local_screen_frame",
                                serde_json::json!({
                                    "deck_id": &did,
                                    "channel": &ch,
                                    "kind": "screen",
                                    "width": target_w,
                                    "height": target_h,
                                    "seq": seq,
                                    "data_b64": &b64,
                                }),
                            );
                            let _ = send_live_video_frame_inner(
                                &did,
                                &ch,
                                "jpeg",
                                "screen",
                                target_w,
                                target_h,
                                seq,
                                &b64,
                                &v,
                                &ds,
                            )
                            .await;
                            seq = seq.wrapping_add(1);
                        }
                        Ok(Err(err_msg)) => {
                            consecutive_errs += 1;
                            if consecutive_errs >= 3 {
                                eprintln!("[NATIVE SCREEN] {err_msg}");
                                let _ = app_ev.emit("local_screen_error", err_msg);
                                break;
                            }
                        }
                        _ => {
                            consecutive_errs += 1;
                            if consecutive_errs >= 3 {
                                let msg = "Native screen capture produced 0 bytes or stopped unexpectedly.".to_string();
                                eprintln!("[NATIVE SCREEN] {msg}");
                                let _ = app_ev.emit("local_screen_error", msg);
                                break;
                            }
                        }
                    }
                    tokio::time::sleep(frame_delay).await;
                }
            }
        });
        *native_share.task.lock().await = Some(handle);
        Ok(backend.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (app, width, height, fps, deck_state, native_share);
        Err("Native screen-share fallback is only available on Linux.".to_string())
    }
}

#[tauri::command]
async fn stop_native_screen_share(
    app: AppHandle,
    native_share: State<'_, NativeScreenShareState>,
) -> Result<(), String> {
    native_share.stop().await;
    let _ = app.emit("local_screen_stopped", ());
    Ok(())
}

#[tauri::command]
async fn update_voice_media_state(
    camera_on: bool,
    screen_sharing: bool,
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<(), String> {
    vault.require_unlocked()?;
    update_voice_media_flags_inner(
        camera_on,
        screen_sharing,
        vault.inner(),
        deck_state.inner(),
        Some(app),
    )
    .await
}

#[tauri::command]
fn list_device_subkeys(vault: State<'_, Arc<VaultState>>) -> Result<(Vec<DeviceSubkeyCert>, Option<String>), String> {
    vault.require_unlocked()?;
    let list = vault.list_device_subkeys()?;
    let local_id = vault.current_local_device_id();
    Ok((list, local_id))
}

#[tauri::command]
fn register_current_device_subkey(
    device_name: Option<String>,
    vault: State<'_, Arc<VaultState>>,
) -> Result<DeviceSubkeyCert, String> {
    vault.require_unlocked()?;
    vault.ensure_local_device_subkey(device_name)
}

#[tauri::command]
async fn revoke_device_subkey(
    device_id: String,
    app: AppHandle,
    window: Window,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<DeviceSubkeyCert, String> {
    vault.require_unlocked()?;
    let revoked = vault.revoke_device_subkey(&device_id)?;
    let _ = app.emit("device_revoked", &revoked);

    // Broadcast signed revocation to all accepted DM contacts (with blind mailbox fallback)
    let contacts = vault.load_contacts().unwrap_or_default();
    let pkt = Packet::DeviceRevoked {
        cert: revoked.clone(),
    };
    for c in contacts {
        if c.status != "accepted" {
            continue;
        }
        let target = c.onion_address.trim().to_string();
        if !target.is_empty() {
            let sent = deliver_packet(
                &sockets.tor_client,
                &sockets.main_socket,
                &sockets.peer_socket,
                window.label(),
                &target,
                &pkt,
            )
            .await
            .is_ok();
            if !sent {
                let _ = drop_encrypted_packet_to_decks(
                    &c.pubkey,
                    &pkt,
                    vault.inner(),
                    deck_state.inner(),
                    &sockets.tor_client,
                )
                .await;
            }
        }
    }

    // Broadcast to all joined Decks
    let decks = vault.load_decks().unwrap_or_default();
    for d in decks {
        let _ = broadcast_device_revocation_to_deck(
            &d,
            &revoked,
            deck_state.inner(),
            Some(&sockets.tor_client),
        )
        .await;
    }

    Ok(revoked)
}

#[tauri::command]
fn get_mailbox_relay_status(vault: State<'_, Arc<VaultState>>) -> Result<MailboxRelayStatus, String> {
    let config = vault.get_mailbox_relay_config()?;
    let (stored_count, stored_bytes) = vault.blind_mailbox_stats()?;
    Ok(MailboxRelayStatus {
        config,
        stored_count,
        stored_bytes,
    })
}

#[tauri::command]
fn set_mailbox_relay_config(
    config: MailboxRelayConfig,
    vault: State<'_, Arc<VaultState>>,
) -> Result<MailboxRelayStatus, String> {
    vault.require_unlocked()?;
    let saved = vault.set_mailbox_relay_config(config)?;
    let (stored_count, stored_bytes) = vault.blind_mailbox_stats()?;
    Ok(MailboxRelayStatus {
        config: saved,
        stored_count,
        stored_bytes,
    })
}

#[tauri::command]
async fn sync_trusted_mailboxes(
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
) -> Result<usize, String> {
    vault.require_unlocked()?;
    sync_trusted_mailboxes_inner(
        &app,
        vault.inner(),
        &sockets.tor_client,
        &sockets.filters,
        &sockets.outbox_notify,
    )
    .await
}

#[tauri::command]
fn lock_vault_session(
    vault: State<'_, Arc<VaultState>>,
    native_share: State<'_, NativeScreenShareState>,
) -> Result<(), String> {
    native_share.stop_now();
    if let Some(profile) = vault.active_profile.lock().unwrap().clone() {
        if let Ok(entry) = keyring::Entry::new("nullpoint-vault", &profile.username) {
            let _ = entry.delete_credential();
        }
    }
    vault.lock_and_zeroize();
    Ok(())
}

#[tauri::command]
fn get_hardware_unlock_status(vault: State<'_, Arc<VaultState>>) -> Result<HardwareUnlockStatus, String> {
    let slot = vault.get_hardware_unlock_slot()?;
    #[cfg(feature = "yubikey")]
    let (feature_enabled, cli_available) = (true, vault::yubikey_fido2::cli_available());
    #[cfg(not(feature = "yubikey"))]
    let (feature_enabled, cli_available) = (false, false);
    Ok(HardwareUnlockStatus {
        feature_enabled,
        cli_available,
        enrolled: slot.is_some(),
        label: slot.map(|s| s.label),
    })
}

#[tauri::command]
fn enroll_hardware_unlock(
    label: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<HardwareUnlockStatus, String> {
    vault.require_unlocked()?;
    #[cfg(feature = "yubikey")]
    {
        let mut seed = vault
            .unlocked_seed_copy()
            .ok_or_else(|| "Vault is locked.".to_string())?;
        let profile = vault
            .active_profile_snapshot()
            .ok_or_else(|| "No active profile.".to_string())?;
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        let (cred_id, mut hw_secret) =
            vault::yubikey_fido2::enroll_hmac_secret("nullpoint.local", &profile.username, &salt)?;
        let slot = wrap_vault_key_with_hw_secret(
            "nullpoint.local",
            &cred_id,
            &salt,
            &label,
            &seed,
            &hw_secret,
        )?;
        seed.zeroize();
        hw_secret.zeroize();
        vault.save_hardware_unlock_slot(&slot)?;
        return Ok(HardwareUnlockStatus {
            feature_enabled: true,
            cli_available: vault::yubikey_fido2::cli_available(),
            enrolled: true,
            label: Some(slot.label),
        });
    }
    #[cfg(not(feature = "yubikey"))]
    {
        let _ = label;
        Err("Hardware unlock requires building NullPoint with `--features yubikey` and installing `libfido2-tools`.".to_string())
    }
}

#[tauri::command]
fn unlock_vault_with_hardware_key(
    app: AppHandle,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<AccountProfile, String> {
    #[cfg(feature = "yubikey")]
    {
        let slot = vault
            .get_hardware_unlock_slot()?
            .ok_or_else(|| "No YubiKey / FIDO2 unlock slot is enrolled.".to_string())?;
        let cred_id = B64
            .decode(&slot.credential_id_b64)
            .map_err(|_| "Corrupted hardware credential id.".to_string())?;
        let salt_vec = B64
            .decode(&slot.hmac_salt_b64)
            .map_err(|_| "Corrupted hardware salt.".to_string())?;
        let salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| "Invalid hardware salt length.".to_string())?;
        let mut hw_secret =
            vault::yubikey_fido2::assert_hmac_secret(&slot.rp_id, &cred_id, &salt)?;
        let seed = unwrap_vault_key_with_hw_secret(&slot, &hw_secret)?;
        hw_secret.zeroize();
        let profile = vault.unlock_with_seed_direct(seed)?;
        sockets.outbox_notify.notify_one();
        spawn_deck_transports_on_unlock(&app, vault.inner(), deck_state.inner(), &sockets.tor_client);
        return Ok(profile);
    }
    #[cfg(not(feature = "yubikey"))]
    {
        let _ = (app, vault, sockets, deck_state);
        Err("Hardware unlock requires building NullPoint with `--features yubikey`.".to_string())
    }
}

#[tauri::command]
fn remove_hardware_unlock(vault: State<'_, Arc<VaultState>>) -> Result<(), String> {
    vault.require_unlocked()?;
    vault.remove_hardware_unlock_slot()
}

#[tauri::command]
fn export_recovery_token(
    export_password: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<String, String> {
    vault.export_encrypted_recovery_kit(&export_password)
}

#[tauri::command]
fn get_update_policy(vault: State<'_, Arc<VaultState>>) -> Result<String, String> {
    vault.get_update_policy()
}

#[tauri::command]
fn set_update_policy(
    policy: String,
    vault: State<'_, Arc<VaultState>>,
) -> Result<String, String> {
    vault.set_update_policy(&policy)
}

#[tauri::command]
async fn check_for_update(
    force: Option<bool>,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
) -> Result<updater::UpdateCheckResult, String> {
    let policy = vault.get_update_policy().unwrap_or_else(|_| "notify".to_string());
    let current = env!("CARGO_PKG_VERSION").to_string();
    if !force.unwrap_or(false) && policy == "manual" {
        return Ok(updater::UpdateCheckResult {
            current_version: current.clone(),
            latest_version: current,
            update_available: false,
            release_notes: String::new(),
            html_url: updater::GITHUB_RELEASES_FALLBACK_URL.to_string(),
            published_at: String::new(),
            policy,
            skipped: true,
        });
    }
    let tor_client = sockets.tor_client.read().await.clone();
    updater::fetch_latest_release_via_tor(tor_client, &current, &policy).await
}

#[tauri::command]
async fn install_update(
    html_url: Option<String>,
) -> Result<updater::InstallUpdateResult, String> {
    let mode = updater::detect_install_mode();
    let url = html_url.unwrap_or_else(|| updater::GITHUB_RELEASES_FALLBACK_URL.to_string());
    Ok(updater::build_install_guidance(mode, &url))
}

#[tauri::command]
async fn get_circuit_telemetry(
    active_deck_id: Option<String>,
    vault: State<'_, Arc<VaultState>>,
    sockets: State<'_, SocketsState>,
    deck_state: State<'_, Arc<DeckState>>,
) -> Result<CircuitTelemetry, String> {
    let tor_onion = sockets.onion_address.read().await.clone();
    let tor_online = tor_onion.is_some();
    let iroh_endpoint_id = deck_state.current_endpoint_id().await;
    let iroh_online = iroh_endpoint_id.is_some();
    let strict_no_dns = vault
        .get_privacy_settings()
        .map(|p| p.strict_no_dns_iroh)
        .unwrap_or(true);
    let ephemeral_session = vault.is_ephemeral_mode();

    let (active_transport, path_kind, peer_rtt_ms, connected_peers, relay_url) =
        if let Some(ref did) = active_deck_id.filter(|s| !s.trim().is_empty()) {
            match vault.get_deck(did).ok().flatten() {
                Some(deck) if deck.transport_mode == "ghost" => (
                    "ghost-tor-v3".to_string(),
                    "tor-3hop".to_string(),
                    None,
                    0,
                    None,
                ),
                Some(_) => {
                    let t = deck_state.get_live_connection_telemetry(Some(did)).await;
                    (
                        "iroh-quic".to_string(),
                        if t.path_kind == "none" {
                            if iroh_online { "relay".to_string() } else { "none".to_string() }
                        } else {
                            t.path_kind
                        },
                        t.peer_rtt_ms,
                        t.connected_peers,
                        t.relay_url,
                    )
                }
                None => (
                    if tor_online { "tor-v3" } else { "offline" }.to_string(),
                    if tor_online { "tor-3hop" } else { "none" }.to_string(),
                    None,
                    0,
                    None,
                ),
            }
        } else {
            let t = deck_state.get_live_connection_telemetry(None).await;
            (
                if tor_online { "tor-v3" } else { "offline" }.to_string(),
                if tor_online { "tor-3hop" } else { "none" }.to_string(),
                t.peer_rtt_ms,
                t.connected_peers,
                t.relay_url,
            )
        };

    Ok(CircuitTelemetry {
        tor_online,
        tor_onion,
        tor_hops: if tor_online { 3 } else { 0 },
        iroh_online,
        iroh_endpoint_id,
        iroh_relay_url: relay_url,
        active_transport,
        peer_rtt_ms,
        path_kind,
        connected_peers,
        strict_no_dns,
        ephemeral_session,
    })
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    let close_flag = window.app_handle().state::<Arc<AtomicBool>>();
                    if close_flag.load(Ordering::Relaxed) {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .setup(|app| {
            let handle: AppHandle = app.handle().clone();
            let app_data_dir = resolve_app_data_dir(&handle);
            let app_cache_dir = resolve_app_cache_dir(&handle, &app_data_dir);
            let vault_state = Arc::new(
                VaultState::new(app_data_dir.join("vault.db"))
                    .expect("Failed to initialize NullPoint encrypted vault"),
            );
            let close_to_tray_init = vault_state.get_close_to_tray().unwrap_or(true);
            let close_flag = Arc::new(AtomicBool::new(close_to_tray_init));
            let deck_state = Arc::new(DeckState::new());
            let pairing_state = PairingState::default();
            let audio_state = Arc::new(AudioEngineState::new());
            let native_share_state = NativeScreenShareState::default();

            app.manage(vault_state.clone());
            app.manage(deck_state.clone());
            app.manage(pairing_state);
            app.manage(audio_state);
            app.manage(native_share_state);
            app.manage(close_flag);

            // Allow WebKitGTK media/display permission requests on Linux so getUserMedia/getDisplayMedia
            // aren't silently auto-denied.
            #[cfg(target_os = "linux")]
            if let Some(main_win) = app.get_webview_window("main") {
                let _ = main_win.with_webview(|wv| {
                    use webkit2gtk::glib::object::ObjectExt as _;
                    use webkit2gtk::{
                        DeviceInfoPermissionRequest, PermissionRequestExt as _, SettingsExt as _,
                        UserMediaPermissionRequest, WebViewExt as _,
                    };
                    let wk_wv = wv.inner();
                    if let Some(settings) = wk_wv.settings() {
                        settings.set_enable_media_stream(true);
                    }
                    wk_wv.connect_permission_request(|_wv, req| {
                        if req.is::<UserMediaPermissionRequest>()
                            || req.is::<DeviceInfoPermissionRequest>()
                        {
                            req.allow();
                            true
                        } else {
                            false
                        }
                    });
                });
            }

            // Build system tray icon & menu ("Open NullPoint", "Quit NullPoint")
            let open_item = tauri::menu::MenuItem::with_id(
                app,
                "tray_open",
                "Open NullPoint",
                true,
                None::<&str>,
            )?;
            let quit_item = tauri::menu::MenuItem::with_id(
                app,
                "tray_quit",
                "Quit NullPoint",
                true,
                None::<&str>,
            )?;
            let tray_menu = tauri::menu::Menu::with_items(app, &[&open_item, &quit_item])?;

            let mut tray_builder = tauri::tray::TrayIconBuilder::with_id("nullpoint-tray")
                .menu(&tray_menu)
                .show_menu_on_left_click(false)
                .tooltip("NullPoint // Tor P2P")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "tray_open" => show_and_focus_main_window(app),
                    "tray_quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::Click {
                        button: tauri::tray::MouseButton::Left,
                        button_state: tauri::tray::MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_and_focus_main_window(tray.app_handle());
                    }
                });

            let app_icon = app
                .default_window_icon()
                .cloned()
                .unwrap_or_else(|| tauri::include_image!("icons/icon.png"));
            tray_builder = tray_builder.icon(app_icon.clone());
            let _tray = tray_builder.build(app)?;

            #[cfg(target_os = "linux")]
            if let Ok(xdg_data) = app.path().data_dir() {
                sync_linux_desktop_icons(&xdg_data);
            }

            if let Some(main_win) = app.get_webview_window("main") {
                let _ = main_win.set_icon(app_icon);
                // Boot silently to system tray if started with --minimized
                if std::env::args().any(|a| a == "--minimized") {
                    let _ = main_win.hide();
                }
            }

            tauri::async_runtime::block_on(async move {
                let main_port = std::env::var("PORT")
                    .ok()
                    .and_then(|v| v.trim().parse::<u16>().ok())
                    .unwrap_or(9876);
                let main_sock = Arc::new(
                    bind_udp_with_fallback(main_port)
                        .await
                        .expect("Failed to bind main UDP socket"),
                );
                let peer_sock = Arc::new(
                    bind_udp_with_fallback(9877)
                        .await
                        .expect("Failed to bind peer UDP socket"),
                );

                let filters = Arc::new(RwLock::new(NotificationFilterSettings::default()));
                let tor_client_holder = Arc::new(RwLock::new(None));
                let onion_holder = Arc::new(RwLock::new(None));
                let outbox_notify = Arc::new(Notify::new());
                let in_flight_outbox = Arc::new(AsyncMutex::new(HashSet::new()));
                let dm_service_started = Arc::new(AsyncMutex::new(false));

                // Register encrypted blind-mailbox processor sink for Deck syncs
                {
                    let (mbox_tx, mut mbox_rx) = mpsc::unbounded_channel::<Vec<VaultMailboxEnvelope>>();
                    deck_state.set_mailbox_sink(mbox_tx).await;
                    let h_mbox = handle.clone();
                    let v_mbox = vault_state.clone();
                    let f_mbox = filters.clone();
                    let n_mbox = outbox_notify.clone();
                    tauri::async_runtime::spawn(async move {
                        while let Some(envelopes) = mbox_rx.recv().await {
                            process_mailbox_envelopes(
                                envelopes,
                                &h_mbox,
                                &v_mbox,
                                &f_mbox,
                                &n_mbox,
                            )
                            .await;
                        }
                    });
                }

                // Manage SocketsState before spawning background workers that read it
                app.manage(SocketsState {
                    main_socket: main_sock.clone(),
                    peer_socket: peer_sock.clone(),
                    filters: filters.clone(),
                    tor_client: tor_client_holder.clone(),
                    onion_address: onion_holder,
                    outbox_notify: outbox_notify.clone(),
                    in_flight_outbox: in_flight_outbox.clone(),
                    dm_service_started,
                    pending_dm_attachments: Arc::new(RwLock::new(std::collections::HashMap::new())),
                });

                // Spawn background burn-after-read / expired message sweep (every 5s)
                {
                    let h_exp = handle.clone();
                    let v_exp = vault_state.clone();
                    tauri::async_runtime::spawn(async move {
                        let mut interval = tokio::time::interval(Duration::from_secs(5));
                        loop {
                            interval.tick().await;
                            if !v_exp.is_unlocked() {
                                continue;
                            }
                            if let Ok(purged) = v_exp.purge_expired_messages(now_unix_ms()) {
                                if !purged.dm_ids.is_empty() || !purged.deck_messages.is_empty() {
                                    let _ = h_exp.emit("messages_expired", &purged);
                                }
                            }
                        }
                    });
                }

                // Spawn background offline outbox flusher
                {
                    let h_flush = handle.clone();
                    let tor_flush = tor_client_holder.clone();
                    let main_flush = main_sock.clone();
                    let peer_flush = peer_sock.clone();
                    let notify_flush = outbox_notify.clone();
                    let in_flight_flush = in_flight_outbox.clone();

                    tauri::async_runtime::spawn(async move {
                        let mut interval = tokio::time::interval(Duration::from_secs(15));
                        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

                        loop {
                            tokio::select! {
                                _ = interval.tick() => {}
                                _ = notify_flush.notified() => {}
                            }

                            let vault = h_flush.state::<Arc<VaultState>>();
                            let queued_items = match vault.load_queued_outbox() {
                                Ok(items) => items,
                                Err(e) => {
                                    eprintln!("[OUTBOX FLUSH ERROR] {}", e);
                                    continue;
                                }
                            };

                            if queued_items.is_empty() {
                                continue;
                            }

                            let tor_ready = tor_flush.read().await.is_some();
                            let sender_alias = vault
                                .active_profile_snapshot()
                                .map(|p| p.username)
                                .or_else(|| vault.has_account().ok().flatten().map(|p| p.username))
                                .unwrap_or_else(|| "operator".to_string());

                            for item in queued_items {
                                let Some(target_addr) = item.onion_address.filter(|a| !a.trim().is_empty()) else {
                                    continue;
                                };
                                if target_addr.contains(".onion") && !tor_ready {
                                    continue;
                                }

                                let mut wire_atts = item.message.attachments.clone();
                                for att in &mut wire_atts {
                                    att.local_path = None;
                                }
                                let ts_str = item.message.timestamp.to_string();
                                let dm_sig = sign_dm_packet(
                                    vault.inner(),
                                    &item.message.id,
                                    &item.message.sender_pubkey,
                                    &item.message.peer_pubkey,
                                    &ts_str,
                                    &item.message.content,
                                    item.message.reply_to_id.as_deref(),
                                    item.message.embed_json.as_deref(),
                                    &wire_atts,
                                    item.message.expires_at,
                                );
                                let packet = Packet::DirectMessage {
                                    id: item.message.id.clone(),
                                    sender_pubkey: item.message.sender_pubkey.clone(),
                                    sender_alias: sender_alias.clone(),
                                    recipient_pubkey: item.message.peer_pubkey.clone(),
                                    text: item.message.content.clone(),
                                    timestamp: ts_str,
                                    reply_to_id: item.message.reply_to_id.clone(),
                                    embed_json: item.message.embed_json.clone(),
                                    attachments: wire_atts,
                                    expires_at: item.message.expires_at,
                                    sig_b64: dm_sig,
                                };

                                let msg_id_timeout = item.message.id.clone();
                                let delivery_res = tokio::time::timeout(
                                    Duration::from_secs(20),
                                    attempt_outbox_delivery(
                                        &h_flush,
                                        &tor_flush,
                                        &main_flush,
                                        &peer_flush,
                                        &in_flight_flush,
                                        "main",
                                        &target_addr,
                                        &item.message.peer_pubkey,
                                        &packet,
                                    ),
                                )
                                .await;
                                if delivery_res.is_err() {
                                    eprintln!(
                                        "[OUTBOX TIMEOUT] {} timed out after 20s; continuing queue",
                                        msg_id_timeout
                                    );
                                    let mut guard = in_flight_flush.lock().await;
                                    guard.remove(&msg_id_timeout);
                                }
                            }
                        }
                    });
                }

                // Spawn background Tor bootstrap task
                let tor_client_clone = tor_client_holder.clone();
                let h_boot = handle.clone();
                let notify_boot = outbox_notify.clone();
                let arti_data_dir = app_data_dir.clone();
                let arti_cache_dir = app_cache_dir.clone();
                tauri::async_runtime::spawn(async move {
                    println!(
                        "[TOR/ARTI] Initializing Tor client configuration (state: {}, cache: {})...",
                        arti_data_dir.join("arti_state").display(),
                        arti_cache_dir.join("arti_cache").display()
                    );
                    let config = build_tor_client_config(&arti_data_dir, &arti_cache_dir);
                    match TorClient::create_bootstrapped(config).await {
                        Ok(client) => {
                            println!("[TOR/ARTI SUCCESS] Bootstrapped connection to Tor network.");
                            {
                                let mut write_guard = tor_client_clone.write().await;
                                *write_guard = Some(client);
                            }
                            notify_boot.notify_one();

                            // Activate Ghost Decks + deterministic DM onion service if vault is already unlocked
                            let v_boot = h_boot.state::<Arc<VaultState>>().inner().clone();
                            let ds_boot = h_boot.state::<Arc<DeckState>>().inner().clone();
                            let sockets_boot = h_boot.state::<SocketsState>();

                            activate_ghost_decks_if_ready(
                                v_boot.clone(),
                                ds_boot.clone(),
                                tor_client_clone.clone(),
                                Some(h_boot.clone()),
                            )
                            .await;
                            ensure_dm_onion_service_started(&h_boot, &v_boot, sockets_boot.inner())
                                .await;
                        }
                        Err(e) => eprintln!("[TOR/ARTI BOOT ERROR] Failed: {}", e),
                    }
                });
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            set_keyring_remember,
            try_keyring_auto_unlock,
            lock_and_forget_keyring,
            save_to_password_manager,
            check_local_account,
            create_vault_account,
            unlock_vault_account,
            recover_vault_account,
            save_npkey_backup,
            get_app_settings,
            set_close_to_tray,
            set_autostart_enabled,
            start_device_link_receiver,
            initiate_device_link_sender,
            confirm_device_link_transfer,
            finalize_linked_vault,
            send_friend_request,
            accept_friend_request,
            deny_friend_request,
            sync_deck_mailbox,
            save_contact,
            load_contacts,
            delete_contact,
            save_message,
            load_messages,
            update_message_status,
            send_message,
            get_iroh_status,
            get_privacy_settings,
            set_privacy_settings,
            create_deck,
            get_deck_invite_uri,
            join_deck,
            send_deck_message,
            add_deck_channel,
            update_deck_metadata,
            update_deck_settings,
            add_deck_voice_channel,
            delete_deck_voice_channel,
            load_deck_permissions_snapshot,
            resolve_deck_permissions,
            create_deck_role,
            update_deck_role,
            delete_deck_role,
            assign_deck_member_role,
            set_deck_member_override,
            delete_deck,
            leave_deck,
            join_voice_channel,
            leave_voice_channel,
            set_voice_mute,
            set_voice_deafen,
            send_voice_audio_frame,
            send_live_video_frame,
            start_native_screen_share,
            stop_native_screen_share,
            update_voice_media_state,
            list_device_subkeys,
            register_current_device_subkey,
            revoke_device_subkey,
            get_mailbox_relay_status,
            set_mailbox_relay_config,
            sync_trusted_mailboxes,
            lock_vault_session,
            get_hardware_unlock_status,
            enroll_hardware_unlock,
            unlock_vault_with_hardware_key,
            remove_hardware_unlock,
            export_recovery_token,
            get_update_policy,
            set_update_policy,
            check_for_update,
            install_update,
            get_circuit_telemetry,
            list_audio_devices,
            start_mic_test,
            stop_mic_test,
            set_voice_ptt_active,
            update_voice_capture_config,
            send_typing_indicator,
            send_file_transfer,
            send_file_bytes_transfer,
            begin_chunked_file_upload,
            append_chunked_file_upload,
            abort_chunked_file_upload,
            commit_chunked_file_upload,
            open_attachment_file,
            reveal_attachment_in_folder,
            load_decks,
            load_deck_messages,
            load_deck_members,
            load_deck_banned_pubkeys,
            load_deck_reactions,
            set_member_role,
            moderate_member,
            delete_deck_message,
            toggle_deck_reaction,
            fetch_link_preview,
            init_node,
            send_packet,
            generate_new_identity,
            restore_identity_from_key,
            update_notification_filters
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

fn resolve_headless_arg(flag: &str) -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == flag {
            return args.next();
        }
        if let Some(val) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(val.to_string());
        }
    }
    None
}

fn has_headless_flag(flag: &str) -> bool {
    std::env::args().skip(1).any(|arg| arg == flag)
}

fn default_headless_vault_dir() -> std::path::PathBuf {
    if let Some(dir) = resolve_headless_arg("--vault-dir")
        .or_else(|| std::env::var("NULLPOINT_VAULT_DIR").ok())
    {
        return std::path::PathBuf::from(dir);
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return std::path::PathBuf::from(xdg).join("com.nullpoint.desktop");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return std::path::PathBuf::from(appdata).join("com.nullpoint.desktop");
            }
        }
        if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
            if !local_appdata.trim().is_empty() {
                return std::path::PathBuf::from(local_appdata).join("com.nullpoint.desktop");
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return std::path::PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("com.nullpoint.desktop");
        }
    }
    std::path::PathBuf::from(".nullpoint")
}

pub fn run_headless() {
    let vault_dir = default_headless_vault_dir();
    let db_path = vault_dir.join("vault.db");
    println!("[HEADLESS] Opening NullPoint vault at {}", db_path.display());

    let vault = Arc::new(
        VaultState::new(db_path).expect("Failed to initialize NullPoint vault in headless mode"),
    );

    let password = std::env::var("NULLPOINT_VAULT_PASSWORD").unwrap_or_else(|_| {
        eprint!("Enter vault master password: ");
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .expect("Failed to read vault password from stdin");
        line.trim_end_matches(&['\r', '\n'][..]).to_string()
    });

    let profile = match vault.has_account().expect("Failed to inspect vault account") {
        Some(_) => vault
            .unlock_account(password)
            .expect("Failed to unlock NullPoint vault in headless mode"),
        None => {
            let username = std::env::var("NULLPOINT_CREATE_USER")
                .unwrap_or_else(|_| "nullpoint-host".to_string());
            println!("[HEADLESS] No vault account found; creating '{}'", username);
            let created = vault
                .create_account(username, password)
                .expect("Failed to create headless vault account");
            let show_recovery = has_headless_flag("--show-recovery")
                || matches!(std::env::var("NULLPOINT_SHOW_RECOVERY").as_deref(), Ok("1" | "true"));
            if show_recovery {
                println!("[HEADLESS] Recovery phrase (store offline safely):");
                println!("  {}", created.recovery_phrase);
            } else {
                println!("[HEADLESS] Account created. Pass --show-recovery (or NULLPOINT_SHOW_RECOVERY=1) to display the 12-word recovery phrase.");
            }
            created.profile
        }
    };

    println!(
        "[HEADLESS] Unlocked identity: {} (ed25519_{})",
        profile.account_tag, profile.public_key
    );

    let create_deck_name = resolve_headless_arg("--create-deck")
        .or_else(|| std::env::var("NULLPOINT_CREATE_DECK").ok());
    let create_ghost_mode = has_headless_flag("--ghost")
        || matches!(std::env::var("NULLPOINT_GHOST").as_deref(), Ok("1" | "true"));
    let mailbox_relay_flag = has_headless_flag("--mailbox-relay")
        || matches!(std::env::var("NULLPOINT_MAILBOX_RELAY").as_deref(), Ok("1" | "true"));
    if mailbox_relay_flag {
        let mut cfg = vault.get_mailbox_relay_config().unwrap_or_default();
        cfg.hosting_enabled = true;
        if let Some(mb_str) = resolve_headless_arg("--mailbox-max-mb")
            .or_else(|| std::env::var("NULLPOINT_MAILBOX_MAX_MB").ok())
        {
            if let Ok(mb) = mb_str.trim().parse::<u64>() {
                cfg.max_disk_bytes = mb.saturating_mul(1024 * 1024);
            }
        }
        let saved = vault
            .set_mailbox_relay_config(cfg)
            .expect("Failed to enable headless blind mailbox relay");
        println!(
            "[HEADLESS] Blind Mailbox Relay ENABLED (cap={} MB, TTL={}d)",
            saved.max_disk_bytes / (1024 * 1024),
            saved.ttl_seconds / 86400
        );
    }

    let rt = tokio::runtime::Runtime::new().expect("Failed to create headless Tokio runtime");
    rt.block_on(async move {
        let deck_state = Arc::new(DeckState::new());
        let tor_client_holder: TorClientHolder = Arc::new(RwLock::new(None));

        let existing_decks = vault.load_decks().unwrap_or_default();
        let needs_ghost = existing_decks.iter().any(|d| d.transport_mode == "ghost")
            || (create_deck_name.is_some() && create_ghost_mode)
            || mailbox_relay_flag;
        let needs_live = existing_decks.iter().any(|d| d.transport_mode != "ghost")
            || (create_deck_name.is_some() && !create_ghost_mode);

        if needs_ghost {
            println!("[HEADLESS] Bootstrapping Arti Tor client for Ghost Decks...");
            let cache_dir = std::env::var("XDG_CACHE_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|p| std::path::PathBuf::from(p).join("com.nullpoint.desktop"))
                .or_else(|| {
                    #[cfg(target_os = "windows")]
                    {
                        return std::env::var("LOCALAPPDATA")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .map(|p| std::path::PathBuf::from(p).join("com.nullpoint.desktop").join("cache"));
                    }
                    #[cfg(not(target_os = "windows"))]
                    None
                })
                .unwrap_or_else(|| vault_dir.join("cache"));
            let tor_cfg = build_tor_client_config(&vault_dir, &cache_dir);
            let client = TorClient::create_bootstrapped(tor_cfg)
                .await
                .expect("Failed to bootstrap Tor in headless mode");
            {
                let mut guard = tor_client_holder.write().await;
                *guard = Some(client);
            }
            activate_ghost_decks_if_ready(
                vault.clone(),
                deck_state.clone(),
                tor_client_holder.clone(),
                None,
            )
            .await;
        }

        if needs_live {
            let ep_id = start_iroh_if_unlocked(
                vault.clone(),
                deck_state.clone(),
                Some(tor_client_holder.clone()),
                None,
            )
            .await
            .expect("Failed to start iroh endpoint in headless mode");
            println!("[HEADLESS] iroh EndpointId: {}", ep_id);
        }

        if let Some(deck_name) = create_deck_name {
            let deck_id = format!("deck_{}", random_hex_token(8));
            let secret = random_hex_token(16);
            let mode = if create_ghost_mode { "ghost" } else { "live" };
            let host_ep = if mode == "ghost" {
                start_ghost_deck_service(
                    &deck_id,
                    &tor_client_holder,
                    vault.clone(),
                    deck_state.clone(),
                    None,
                )
                .await
                .expect("Failed to launch Ghost Deck onion service in headless mode")
            } else {
                deck_state
                    .current_endpoint_id()
                    .await
                    .expect("iroh endpoint missing")
            };
            let deck = vault
                .save_deck(
                    &deck_id,
                    &deck_name,
                    &host_ep,
                    &secret,
                    true,
                    &["general".to_string(), "lobby".to_string()],
                    mode,
                )
                .expect("Failed to create headless Deck");
            let (owner_pubkey, owner_alias) = current_vault_actor(&vault);
            if !owner_pubkey.is_empty() {
                let _ = vault.upsert_deck_member(&deck.deck_id, &owner_pubkey, &owner_alias, "owner");
            }
            let addr_ticket = if deck.transport_mode == "live" {
                deck_state.current_addr_ticket().await
            } else {
                None
            };
            let uri = format_deck_invite_uri(
                &deck.transport_mode,
                &deck.deck_id,
                &host_ep,
                &deck.invite_secret,
                addr_ticket.as_deref(),
            );
            println!("[HEADLESS] Created {} Deck '{}' -> {}", mode.to_uppercase(), deck.name, uri);
        }

        if let Ok(decks) = vault.load_decks() {
            let hosted: Vec<_> = decks.into_iter().filter(|d| d.is_host).collect();
            if hosted.is_empty() {
                println!("[HEADLESS] No hosted Decks yet. Pass --create-deck <name> [--ghost] to provision one.");
            } else {
                println!("[HEADLESS] Hosting {} Deck(s):", hosted.len());
                let live_ticket = deck_state.current_addr_ticket().await;
                for d in hosted {
                    let ticket = if d.transport_mode == "live" {
                        live_ticket.as_deref().or(d.host_addr_ticket.as_deref())
                    } else {
                        None
                    };
                    let uri = format_deck_invite_uri(
                        &d.transport_mode,
                        &d.deck_id,
                        &d.host_endpoint_id,
                        &d.invite_secret,
                        ticket,
                    );
                    println!(
                        "  - {} ({}) [{}] -> {}",
                        d.name,
                        d.transport_mode.to_uppercase(),
                        d.channels.join(", "),
                        uri
                    );
                }
            }
        }

        println!("[HEADLESS] Press Ctrl+C to shut down.");
        let _ = tokio::signal::ctrl_c().await;
        println!("[HEADLESS] Shutting down cleanly.");
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_ssrf_private_ip_blocklist() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 4))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))));

        // Public IP should be allowed
        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn test_validate_preview_url_blocks_local_and_private() {
        let ok = url::Url::parse("https://example.com/article?id=1").unwrap();
        assert_eq!(validate_preview_url(&ok).unwrap(), ("example.com".to_string(), 443));

        for bad in [
            "ftp://example.com",
            "http://localhost:8080/secret",
            "https://printer.local/admin",
            "http://metadata.internal/latest",
            "http://127.0.0.1/status",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/panel",
        ] {
            let parsed = url::Url::parse(bad).unwrap();
            assert!(validate_preview_url(&parsed).is_err(), "expected block for {bad}");
        }
    }

    #[test]
    fn test_onion_status_is_published_waits_for_running_publisher() {
        assert!(!onion_status_is_published(
            "OnionServiceStatus { ipt_mgr: ComponentStatus { state: Running }, publisher: ComponentStatus { state: Shutdown } }"
        ));
        assert!(!onion_status_is_published(
            "OnionServiceStatus { ipt_mgr: ComponentStatus { state: Running }, publisher: ComponentStatus { state: Bootstrapping } }"
        ));
        assert!(!onion_status_is_published(
            "OnionServiceStatus { ipt_mgr: ComponentStatus { state: Running }, publisher: ComponentStatus { state: Recovering } }"
        ));
        assert!(!onion_status_is_published(
            "OnionServiceStatus { ipt_mgr: ComponentStatus { state: Bootstrapping }, publisher: ComponentStatus { state: Shutdown } }"
        ));
        assert!(!onion_status_is_published(
            "OnionServiceStatus { ipt_mgr: ComponentStatus { state: Running } }"
        ));
        assert!(onion_status_is_published(
            "OnionServiceStatus { ipt_mgr: ComponentStatus { state: Running }, publisher: ComponentStatus { state: Running } }"
        ));
        assert!(onion_status_is_published(
            "OnionServiceStatus { ipt_mgr: ComponentStatus { state: DegradedReachable }, publisher: ComponentStatus { state: Running } }"
        ));
    }

    #[test]
    fn test_parse_device_link_uri_allows_onion_and_loopback_only() {
        let pk = B64URL.encode([9u8; 32]);
        let tok = "0123456789abcdef0123456789abcdef";
        let future_exp = now_unix_ms() + 60_000;

        let onion_uri = format!(
            "nullpoint-pair://pair_abc@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9876?pk={pk}&tok={tok}&exp={future_exp}"
        );
        let parsed = parse_device_link_uri(&onion_uri).expect("valid onion uri");
        assert_eq!(parsed.transport, "tor");
        assert_eq!(parsed.session_id, "pair_abc");
        assert_eq!(parsed.receiver_pubkey, [9u8; 32]);

        let loop_uri = format!(
            "nullpoint-pair://pair_loop@127.0.0.1:45123?pk={pk}&tok={tok}&exp={future_exp}"
        );
        let parsed_loop = parse_device_link_uri(&loop_uri).expect("valid loopback uri");
        assert_eq!(parsed_loop.transport, "loopback");
        assert_eq!(parsed_loop.endpoint, "127.0.0.1:45123");

        // Reject clearnet IP
        let clearnet_uri = format!(
            "nullpoint-pair://pair_bad@93.184.216.34:9876?pk={pk}&tok={tok}&exp={future_exp}"
        );
        assert!(parse_device_link_uri(&clearnet_uri).is_err());

        // Reject expired URI
        let past_exp = now_unix_ms() - 1_000;
        let expired_uri = format!(
            "nullpoint-pair://pair_exp@127.0.0.1:45123?pk={pk}&tok={tok}&exp={past_exp}"
        );
        assert!(parse_device_link_uri(&expired_uri).is_err());
    }

    #[test]
    fn test_notification_filter_settings_defaults() {
        let minimal = serde_json::json!({
            "user_status": "online",
            "blocked_pubkeys": [],
            "muted_dm_pubkeys": [],
            "muted_servers": [],
            "muted_channels": []
        });
        let parsed: NotificationFilterSettings =
            serde_json::from_value(minimal).expect("deserialize legacy filter payload");
        assert!(parsed.desktop_enabled);
        assert!(parsed.dm_enabled);
        assert!(parsed.friend_request_enabled);
        assert!(parsed.deck_mention_enabled);
    }

    #[test]
    fn test_file_transfer_size_cap_rejects_over_500mb() {
        assert!(validate_file_size(0).is_ok());
        assert!(validate_file_size(524_288_000).is_ok());
        assert!(validate_file_size(524_288_001).is_err());
    }

    #[test]
    fn test_file_stream_frame_roundtrip() {
        let offer = FileStreamFrame::Offer {
            transfer_id: "ft_1".to_string(),
            message_id: "dm_1".to_string(),
            file_name: "clip.mp4".to_string(),
            size_bytes: 1024,
            mime_type: "video/mp4".to_string(),
            sha256_hex: "deadbeef".to_string(),
            sender_pubkey: "ed25519_alice".to_string(),
            sender_alias: "alice".to_string(),
        };
        let bytes = serde_json::to_vec(&offer).expect("serialize");
        let parsed: FileStreamFrame = serde_json::from_slice(&bytes).expect("deserialize");
        match parsed {
            FileStreamFrame::Offer {
                message_id,
                file_name,
                size_bytes,
                mime_type,
                ..
            } => {
                assert_eq!(message_id, "dm_1");
                assert_eq!(file_name, "clip.mp4");
                assert_eq!(size_bytes, 1024);
                assert_eq!(mime_type, "video/mp4");
            }
            _ => panic!("unexpected variant"),
        }
    }

    #[test]
    fn test_build_tor_client_config_creates_isolated_arti_dirs() {
        let base = std::env::temp_dir().join(format!("nullpoint_arti_cfg_{}", rand::random::<u32>()));
        let data_dir = base.join("data");
        let cache_dir = base.join("cache");
        let _cfg = build_tor_client_config(&data_dir, &cache_dir);
        assert!(data_dir.join("arti_state").is_dir());
        assert!(cache_dir.join("arti_cache").is_dir());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_udp_bind_falls_back_on_addr_in_use() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let blocker = UdpSocket::bind("0.0.0.0:0").await.expect("bind blocker");
            let occupied_port = blocker.local_addr().expect("blocker addr").port();

            let fallback = bind_udp_with_fallback(occupied_port)
                .await
                .expect("should fall back to ephemeral port on AddrInUse");
            let fallback_port = fallback.local_addr().expect("fallback addr").port();

            assert_ne!(fallback_port, 0);
            assert_ne!(fallback_port, occupied_port);
        });
    }

    #[test]
    fn test_fetch_link_preview_fails_closed_without_tor() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt
            .block_on(fetch_link_preview_with_client("https://example.com", None))
            .expect_err("must fail closed without Tor client");
        assert!(err.contains("Tor circuit still bootstrapping"));
        assert!(err.contains("DNS/IP leak"));
    }

    #[test]
    fn test_extract_opengraph_metadata() {
        let html = r#"
            <html><head>
              <title>Fallback Title</title>
              <meta property="og:title" content="NullPoint &amp; P2P" />
              <meta property="og:description" content="Encrypted &quot;zero-server&quot; chat" />
              <meta property="og:site_name" content="NullPoint" />
            </head></html>
        "#;
        let preview = extract_opengraph_metadata("https://example.com", html);
        assert_eq!(preview.title.as_deref(), Some("NullPoint & P2P"));
        assert_eq!(
            preview.description.as_deref(),
            Some("Encrypted \"zero-server\" chat")
        );
        assert_eq!(preview.site_name.as_deref(), Some("NullPoint"));
    }

    #[test]
    fn test_deterministic_hsid_derivation() {
        let seed_a = [11u8; 32];
        let seed_b = [22u8; 32];

        let (_kp1, onion1) = derive_deterministic_hsid_keypair(&seed_a);
        let (_kp2, onion2) = derive_deterministic_hsid_keypair(&seed_a);
        let (_kp3, onion3) = derive_deterministic_hsid_keypair(&seed_b);

        assert_eq!(onion1, onion2);
        assert!(onion1.ends_with(".onion"));
        assert_eq!(onion1.len(), 62); // 56-char base32 + ".onion"
        assert_ne!(onion1, onion3);
    }

    #[test]
    fn test_handshake_sign_and_verify() {
        let seed = [33u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pubkey = format!("ed25519_{}", B64.encode(sk.verifying_key().to_bytes()));
        let sig = sign_handshake_packet(
            &seed,
            "friend_request",
            "req_1",
            &pubkey,
            "alice",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            "ed25519_bob",
            1_800_000_000,
        );

        assert!(verify_handshake_packet(
            "friend_request",
            "req_1",
            &pubkey,
            "alice",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            "ed25519_bob",
            1_800_000_000,
            &sig,
        )
        .is_ok());

        // Tampering with sender_addr or missing signature must fail
        assert!(verify_handshake_packet(
            "friend_request",
            "req_1",
            &pubkey,
            "alice",
            "evil.onion",
            "ed25519_bob",
            1_800_000_000,
            &sig,
        )
        .is_err());
        assert!(verify_handshake_packet(
            "friend_request",
            "req_1",
            &pubkey,
            "alice",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
            "ed25519_bob",
            1_800_000_000,
            "",
        )
        .is_err());
    }

    #[test]
    fn test_packet_typing_serde_roundtrip() {
        let pkt = Packet::Typing {
            sender_pubkey: "ed25519_alice".to_string(),
            sender_alias: "alice".to_string(),
            recipient_pubkey: "ed25519_bob".to_string(),
            is_typing: true,
        };
        let json = serde_json::to_string(&pkt).expect("serialize typing packet");
        assert!(json.contains("\"kind\":\"typing\""));
        let decoded: Packet = serde_json::from_str(&json).expect("deserialize typing packet");
        match decoded {
            Packet::Typing {
                sender_pubkey,
                sender_alias,
                recipient_pubkey,
                is_typing,
            } => {
                assert_eq!(sender_pubkey, "ed25519_alice");
                assert_eq!(sender_alias, "alice");
                assert_eq!(recipient_pubkey, "ed25519_bob");
                assert!(is_typing);
            }
            other => panic!("Unexpected packet: {other:?}"),
        }
    }
}
