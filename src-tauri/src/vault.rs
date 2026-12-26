use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountProfile {
    pub username: String,
    pub public_key: String,
    pub account_tag: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedAccountResult {
    pub profile: AccountProfile,
    pub recovery_phrase: String,
    pub recovery_kit_uri: String,
}

fn default_contact_status() -> String {
    "accepted".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultContact {
    pub pubkey: String,
    pub onion_address: String,
    pub alias: String,
    pub added_at: i64,
    pub last_seen_at: Option<i64>,
    #[serde(default = "default_contact_status")]
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMailboxEnvelope {
    pub id: String,
    pub deck_id: String,
    pub recipient_pubkey: String,
    pub ephemeral_pubkey: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageAttachment {
    pub transfer_id: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub mime_type: String,
    #[serde(default)]
    pub sha256_hex: String,
    #[serde(default)]
    pub local_path: Option<String>,
}

pub fn parse_attachments_json(raw: &str) -> Vec<MessageAttachment> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        return Vec::new();
    }
    serde_json::from_str::<Vec<MessageAttachment>>(trimmed).unwrap_or_default()
}

pub fn serialize_attachments_json(list: &[MessageAttachment]) -> String {
    if list.is_empty() {
        return "[]".to_string();
    }
    serde_json::to_string(list).unwrap_or_else(|_| "[]".to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMessage {
    pub id: String,
    pub peer_pubkey: String,
    pub sender_pubkey: String,
    pub content: String,
    pub timestamp: i64,
    pub status: String,
    #[serde(default)]
    pub reply_to_id: Option<String>,
    #[serde(default)]
    pub embed_json: Option<String>,
    #[serde(default)]
    pub attachments: Vec<MessageAttachment>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct QueuedOutboxItem {
    pub message: VaultMessage,
    pub onion_address: Option<String>,
}

fn default_true_vault() -> bool {
    true
}

fn default_voice_channels() -> Vec<String> {
    vec!["voice-1".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDeck {
    pub deck_id: String,
    pub name: String,
    pub host_endpoint_id: String,
    pub invite_secret: String,
    pub is_host: bool,
    pub channels: Vec<String>,
    pub created_at: i64,
    pub transport_mode: String,
    #[serde(default)]
    pub host_addr_ticket: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true_vault")]
    pub allow_file_uploads: bool,
    #[serde(default = "default_voice_channels")]
    pub voice_channels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacySettings {
    pub strict_no_dns_iroh: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDeckMessage {
    pub id: String,
    pub deck_id: String,
    pub channel: String,
    pub sender_pubkey: String,
    pub sender_alias: String,
    pub content: String,
    pub timestamp: i64,
    #[serde(default)]
    pub reply_to_id: Option<String>,
    #[serde(default)]
    pub embed_json: Option<String>,
    #[serde(default)]
    pub attachments: Vec<MessageAttachment>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDeckMember {
    pub deck_id: String,
    pub pubkey: String,
    pub alias: String,
    pub role: String,
    pub muted_until: Option<i64>,
    pub banned: bool,
    pub joined_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDeckReaction {
    pub message_id: String,
    pub deck_id: String,
    pub channel: String,
    pub emoji: String,
    pub pubkey: String,
}

pub fn role_rank(role: &str) -> u8 {
    match role {
        "owner" => 4,
        "admin" => 3,
        "mod" => 2,
        "member" => 1,
        _ => 0,
    }
}

pub fn is_valid_deck_role(role: &str) -> bool {
    matches!(role, "owner" | "admin" | "mod" | "member")
}

pub fn is_builtin_role_id(role_id: &str) -> bool {
    matches!(role_id.trim(), "owner" | "admin" | "mod" | "member")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct DeckPermissions {
    pub send_messages: bool,
    pub upload_files: bool,
    pub manage_messages: bool,
    pub kick_members: bool,
    pub ban_members: bool,
    pub timeout_members: bool,
    pub manage_channels: bool,
    pub manage_roles: bool,
    pub connect_voice: bool,
    pub speak_voice: bool,
    pub stream_video: bool,
}

impl DeckPermissions {
    pub fn all() -> Self {
        Self {
            send_messages: true,
            upload_files: true,
            manage_messages: true,
            kick_members: true,
            ban_members: true,
            timeout_members: true,
            manage_channels: true,
            manage_roles: true,
            connect_voice: true,
            speak_voice: true,
            stream_video: true,
        }
    }

    pub fn default_mod() -> Self {
        Self {
            send_messages: true,
            upload_files: true,
            manage_messages: true,
            kick_members: true,
            ban_members: false,
            timeout_members: true,
            manage_channels: false,
            manage_roles: false,
            connect_voice: true,
            speak_voice: true,
            stream_video: true,
        }
    }

    pub fn default_member() -> Self {
        Self {
            send_messages: true,
            upload_files: true,
            manage_messages: false,
            kick_members: false,
            ban_members: false,
            timeout_members: false,
            manage_channels: false,
            manage_roles: false,
            connect_voice: true,
            speak_voice: true,
            stream_video: true,
        }
    }

    pub fn merge_or(&mut self, other: &Self) {
        self.send_messages |= other.send_messages;
        self.upload_files |= other.upload_files;
        self.manage_messages |= other.manage_messages;
        self.kick_members |= other.kick_members;
        self.ban_members |= other.ban_members;
        self.timeout_members |= other.timeout_members;
        self.manage_channels |= other.manage_channels;
        self.manage_roles |= other.manage_roles;
        self.connect_voice |= other.connect_voice;
        self.speak_voice |= other.speak_voice;
        self.stream_video |= other.stream_video;
    }

    pub fn apply_overrides(&mut self, allow: &Self, deny: &Self) {
        // Apply explicit allows first, then explicit denies (deny beats allow for this user).
        self.merge_or(allow);
        if deny.send_messages {
            self.send_messages = false;
        }
        if deny.upload_files {
            self.upload_files = false;
        }
        if deny.manage_messages {
            self.manage_messages = false;
        }
        if deny.kick_members {
            self.kick_members = false;
        }
        if deny.ban_members {
            self.ban_members = false;
        }
        if deny.timeout_members {
            self.timeout_members = false;
        }
        if deny.manage_channels {
            self.manage_channels = false;
        }
        if deny.manage_roles {
            self.manage_roles = false;
        }
        if deny.connect_voice {
            self.connect_voice = false;
        }
        if deny.speak_voice {
            self.speak_voice = false;
        }
        if deny.stream_video {
            self.stream_video = false;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDeckRole {
    pub deck_id: String,
    pub role_id: String,
    pub name: String,
    pub color: String,
    pub position: i64,
    pub permissions: DeckPermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDeckMemberRole {
    pub deck_id: String,
    pub pubkey: String,
    pub role_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDeckMemberOverride {
    pub deck_id: String,
    pub pubkey: String,
    pub allow: DeckPermissions,
    pub deny: DeckPermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeckPermissionsSnapshot {
    pub deck_id: String,
    pub roles: Vec<VaultDeckRole>,
    pub member_roles: Vec<VaultDeckMemberRole>,
    pub overrides: Vec<VaultDeckMemberOverride>,
    pub allow_file_uploads: bool,
    pub voice_channels: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedRecoveryKit {
    version: u8,
    username: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

pub const DEFAULT_MAILBOX_MAX_DISK_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAILBOX_TTL_SECS: i64 = 7 * 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceSubkeyCert {
    pub device_id: String,
    pub owner_pubkey: String,
    pub device_name: String,
    pub device_pubkey: String,
    pub created_at: i64,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    pub master_sig: String,
    #[serde(default)]
    pub revocation_sig: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailboxRelayConfig {
    pub hosting_enabled: bool,
    pub max_disk_bytes: u64,
    pub ttl_seconds: i64,
    #[serde(default)]
    pub trusted_relays: Vec<String>,
}

impl Default for MailboxRelayConfig {
    fn default() -> Self {
        Self {
            hosting_enabled: false,
            max_disk_bytes: DEFAULT_MAILBOX_MAX_DISK_BYTES,
            ttl_seconds: DEFAULT_MAILBOX_TTL_SECS,
            trusted_relays: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareUnlockSlot {
    pub rp_id: String,
    pub credential_id_b64: String,
    pub hmac_salt_b64: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
    pub label: String,
    pub enrolled_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareUnlockStatus {
    pub feature_enabled: bool,
    pub cli_available: bool,
    pub enrolled: bool,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ExpiredPurgeResult {
    pub dm_ids: Vec<String>,
    pub deck_messages: Vec<(String, String, String)>, // (deck_id, channel, id)
}

pub fn device_cert_sign_payload(
    owner_pubkey: &str,
    device_id: &str,
    device_name: &str,
    device_pubkey: &str,
    created_at: i64,
) -> Vec<u8> {
    format!(
        "nullpoint-device-cert-v1|{}|{}|{}|{}|{}",
        owner_pubkey.trim(),
        device_id.trim(),
        device_name.trim(),
        device_pubkey.trim(),
        created_at
    )
    .into_bytes()
}

pub fn device_revocation_sign_payload(
    owner_pubkey: &str,
    device_id: &str,
    device_pubkey: &str,
    revoked_at: i64,
) -> Vec<u8> {
    format!(
        "nullpoint-device-revoke-v1|{}|{}|{}|{}",
        owner_pubkey.trim(),
        device_id.trim(),
        device_pubkey.trim(),
        revoked_at
    )
    .into_bytes()
}

pub fn verify_device_subkey_cert(cert: &DeviceSubkeyCert) -> bool {
    let raw_pk = cert.owner_pubkey.trim().strip_prefix("ed25519_").unwrap_or(cert.owner_pubkey.trim());
    let Ok(pk_bytes) = B64.decode(raw_pk) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(cert.master_sig.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    let payload = device_cert_sign_payload(
        raw_pk,
        &cert.device_id,
        &cert.device_name,
        &cert.device_pubkey,
        cert.created_at,
    );
    vk.verify_strict(&payload, &sig).is_ok()
}

pub fn verify_device_revocation(cert: &DeviceSubkeyCert) -> bool {
    let (Some(revoked_at), Some(rev_sig_b64)) = (cert.revoked_at, cert.revocation_sig.as_deref()) else {
        return false;
    };
    if !verify_device_subkey_cert(cert) {
        return false;
    }
    let raw_pk = cert.owner_pubkey.trim().strip_prefix("ed25519_").unwrap_or(cert.owner_pubkey.trim());
    let Ok(pk_bytes) = B64.decode(raw_pk) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(rev_sig_b64.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    let payload = device_revocation_sign_payload(raw_pk, &cert.device_id, &cert.device_pubkey, revoked_at);
    vk.verify_strict(&payload, &sig).is_ok()
}

#[cfg(any(feature = "yubikey", test))]
pub fn derive_hw_wrap_key(hw_secret: &[u8; 32], hmac_salt: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("nullpoint-hw-unlock-v1");
    hasher.update(hw_secret);
    hasher.update(hmac_salt);
    let mut key = [0u8; 32];
    hasher.finalize_xof().fill(&mut key);
    key
}

#[cfg(any(feature = "yubikey", test))]
pub fn wrap_vault_key_with_hw_secret(
    rp_id: &str,
    credential_id: &[u8],
    hmac_salt: &[u8],
    label: &str,
    vault_seed: &[u8; 32],
    hw_secret: &[u8; 32],
) -> Result<HardwareUnlockSlot, String> {
    let mut wrap_key = derive_hw_wrap_key(hw_secret, hmac_salt);
    let cipher = ChaCha20Poly1305::new_from_slice(&wrap_key).map_err(|e| e.to_string())?;
    wrap_key.zeroize();
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce: Nonce = nonce_bytes.into();
    let ct = cipher
        .encrypt(&nonce, vault_seed.as_slice())
        .map_err(|e| format!("Hardware key wrap error: {e}"))?;
    Ok(HardwareUnlockSlot {
        rp_id: rp_id.to_string(),
        credential_id_b64: B64.encode(credential_id),
        hmac_salt_b64: B64.encode(hmac_salt),
        nonce_b64: B64.encode(nonce_bytes),
        wrapped_key_b64: B64.encode(ct),
        label: label.trim().to_string(),
        enrolled_at: now_unix_secs(),
    })
}

#[cfg(any(feature = "yubikey", test))]
pub fn unwrap_vault_key_with_hw_secret(
    slot: &HardwareUnlockSlot,
    hw_secret: &[u8; 32],
) -> Result<[u8; 32], String> {
    let salt = B64
        .decode(&slot.hmac_salt_b64)
        .map_err(|_| "Invalid hardware unlock salt.".to_string())?;
    let nonce_bytes = B64
        .decode(&slot.nonce_b64)
        .map_err(|_| "Invalid hardware unlock nonce.".to_string())?;
    if nonce_bytes.len() != 12 {
        return Err("Invalid hardware unlock nonce length.".to_string());
    }
    let ct = B64
        .decode(&slot.wrapped_key_b64)
        .map_err(|_| "Invalid hardware unlock ciphertext.".to_string())?;
    let mut wrap_key = derive_hw_wrap_key(hw_secret, &salt);
    let cipher = ChaCha20Poly1305::new_from_slice(&wrap_key).map_err(|e| e.to_string())?;
    wrap_key.zeroize();
    let mut pt = cipher
        .decrypt(
            &Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| "Invalid nonce length.".to_string())?,
            ct.as_slice(),
        )
        .map_err(|_| "Hardware unlock failed: secret mismatch or corrupted slot.".to_string())?;
    if pt.len() != 32 {
        pt.zeroize();
        return Err("Hardware unlock returned invalid seed length.".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&pt);
    pt.zeroize();
    Ok(seed)
}

#[cfg(feature = "yubikey")]
pub mod yubikey_fido2 {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    pub fn cli_available() -> bool {
        let has_cred = Command::new("fido2-cred")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok();
        let has_assert = Command::new("fido2-assert")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok();
        has_cred && has_assert
    }

    fn first_fido_device() -> Result<String, String> {
        let out = Command::new("fido2-token")
            .arg("-L")
            .output()
            .map_err(|e| format!("Failed to invoke fido2-token (install libfido2-tools): {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .next()
            .and_then(|line| line.split(':').next())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "No FIDO2 / YubiKey device detected. Plug in your key and try again.".to_string())
    }

    pub fn enroll_hmac_secret(rp_id: &str, user_name: &str, salt: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), String> {
        let dev = first_fido_device()?;
        let mut cdh = [0u8; 32];
        OsRng.fill_bytes(&mut cdh);
        let mut user_id = [0u8; 32];
        OsRng.fill_bytes(&mut user_id);
        let mut input = String::new();
        input.push_str(&B64.encode(cdh));
        input.push('\n');
        input.push_str(rp_id);
        input.push('\n');
        input.push_str(user_name);
        input.push('\n');
        input.push_str(&B64.encode(user_id));
        input.push('\n');
        let mut child = Command::new("fido2-cred")
            .args(["-M", "-h", "-i", &dev])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to run fido2-cred: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("YubiKey enrollment failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        if lines.len() < 4 {
            return Err("Unexpected fido2-cred output format.".to_string());
        }
        let cred_id = B64
            .decode(lines[3].trim())
            .map_err(|_| "Failed to decode FIDO2 credential id.".to_string())?;
        let secret = assert_hmac_secret(rp_id, &cred_id, salt)?;
        Ok((cred_id, secret))
    }

    pub fn assert_hmac_secret(rp_id: &str, cred_id: &[u8], salt: &[u8; 32]) -> Result<[u8; 32], String> {
        let dev = first_fido_device()?;
        let mut cdh = [0u8; 32];
        OsRng.fill_bytes(&mut cdh);
        let mut input = String::new();
        input.push_str(&B64.encode(cdh));
        input.push('\n');
        input.push_str(rp_id);
        input.push('\n');
        input.push_str(&B64.encode(cred_id));
        input.push('\n');
        input.push_str(&B64.encode(salt));
        input.push('\n');
        let mut child = Command::new("fido2-assert")
            .args(["-G", "-h", &dev])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to run fido2-assert: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("YubiKey assertion failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let last = stdout
            .lines()
            .last()
            .ok_or_else(|| "Missing hmac-secret line from fido2-assert.".to_string())?;
        let bytes = B64
            .decode(last.trim())
            .map_err(|_| "Failed to decode hmac-secret output.".to_string())?;
        if bytes.len() < 32 {
            return Err("Invalid hmac-secret length.".to_string());
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes[..32]);
        Ok(secret)
    }
}

pub struct VaultState {
    #[allow(dead_code)]
    pub db_path: PathBuf,
    conn: Mutex<Connection>,
    pub unlocked_seed: Mutex<Option<[u8; 32]>>,
    pub active_profile: Mutex<Option<AccountProfile>>,
    pub ephemeral_mode: Mutex<bool>,
}

impl Drop for VaultState {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.unlocked_seed.lock() {
            if let Some(mut seed) = guard.take() {
                seed.zeroize();
            }
        }
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn is_valid_message_status(status: &str) -> bool {
    matches!(status, "sent" | "queued" | "delivered" | "received")
}

pub fn canonical_ed25519_pubkey(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("ed25519_") {
        trimmed.to_string()
    } else {
        format!("ed25519_{trimmed}")
    }
}

pub fn decode_ed25519_pubkey_bytes(raw: &str) -> Result<[u8; 32], String> {
    let clean = raw.trim().trim_start_matches("ed25519_");
    let decoded = B64
        .decode(clean)
        .map_err(|e| format!("Invalid Ed25519 public key base64: {e}"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "Invalid Ed25519 public key length: expected 32 bytes, got {}",
            decoded.len()
        ));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
}

pub fn encrypt_mailbox_payload(
    recipient_pubkey: &str,
    plaintext: &[u8],
) -> Result<(String, String, String), String> {
    let pk_bytes = decode_ed25519_pubkey_bytes(recipient_pubkey)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Invalid Ed25519 verifying key: {e}"))?;
    let recipient_x25519 = X25519PublicKey::from(vk.to_montgomery().to_bytes());

    let mut eph_seed = [0u8; 32];
    OsRng.fill_bytes(&mut eph_seed);
    let eph_secret = X25519StaticSecret::from(eph_seed);
    eph_seed.zeroize();
    let eph_pub = X25519PublicKey::from(&eph_secret);

    let shared = eph_secret.diffie_hellman(&recipient_x25519);
    let mut key_bytes: [u8; 32] = Sha256::new()
        .chain_update(b"nullpoint-mailbox-v1")
        .chain_update(shared.as_bytes())
        .chain_update(eph_pub.as_bytes())
        .chain_update(recipient_x25519.as_bytes())
        .finalize()
        .into();

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new((&key_bytes).into());
    key_bytes.zeroize();
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext)
        .map_err(|e| format!("Mailbox encryption error: {e}"))?;

    Ok((
        B64.encode(eph_pub.as_bytes()),
        B64.encode(nonce_bytes),
        B64.encode(ciphertext),
    ))
}

pub fn decrypt_mailbox_payload(
    my_seed: &[u8; 32],
    ephemeral_pubkey_b64: &str,
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Vec<u8>, String> {
    let eph_bytes = B64
        .decode(ephemeral_pubkey_b64.trim())
        .map_err(|e| format!("Invalid mailbox ephemeral key base64: {e}"))?;
    if eph_bytes.len() != 32 {
        return Err("Invalid mailbox ephemeral key length".to_string());
    }
    let mut eph_arr = [0u8; 32];
    eph_arr.copy_from_slice(&eph_bytes);
    let eph_pub = X25519PublicKey::from(eph_arr);

    let nonce_bytes = B64
        .decode(nonce_b64.trim())
        .map_err(|e| format!("Invalid mailbox nonce base64: {e}"))?;
    if nonce_bytes.len() != 12 {
        return Err("Invalid mailbox nonce length".to_string());
    }
    let ciphertext = B64
        .decode(ciphertext_b64.trim())
        .map_err(|e| format!("Invalid mailbox ciphertext base64: {e}"))?;

    let signing_key = SigningKey::from_bytes(my_seed);
    let my_x25519_secret = X25519StaticSecret::from(signing_key.to_scalar_bytes());
    let my_x25519_pub = X25519PublicKey::from(&my_x25519_secret);
    let shared = my_x25519_secret.diffie_hellman(&eph_pub);

    let mut key_bytes: [u8; 32] = Sha256::new()
        .chain_update(b"nullpoint-mailbox-v1")
        .chain_update(shared.as_bytes())
        .chain_update(eph_pub.as_bytes())
        .chain_update(my_x25519_pub.as_bytes())
        .finalize()
        .into();

    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| "Invalid mailbox nonce length".to_string())?;
    let cipher = ChaCha20Poly1305::new((&key_bytes).into());
    key_bytes.zeroize();
    cipher
        .decrypt(&Nonce::from(nonce_arr), ciphertext.as_slice())
        .map_err(|e| format!("Mailbox decryption failed: {e}"))
}

pub const PAIRING_TTL: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingRole {
    Receiver,
    Sender,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingStatus {
    AwaitingHello,
    AwaitingSasConfirm,
    AwaitingBundle,
    BundleReady,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PairingSession {
    pub session_id: String,
    #[zeroize(skip)]
    pub role: PairingRole,
    #[zeroize(skip)]
    pub status: PairingStatus,
    #[zeroize(skip)]
    secret: Option<X25519StaticSecret>,
    pub our_pubkey: [u8; 32],
    pub peer_pubkey: Option<[u8; 32]>,
    pub pair_token: String,
    pub sas_code: Option<String>,
    pub shared_key: Option<[u8; 32]>,
    pub pending_bundle: Option<Vec<u8>>,
    #[zeroize(skip)]
    pub expires_at: Instant,
    #[zeroize(skip)]
    pub expires_at_ms: i64,
}

impl PairingSession {
    fn random_hex(bytes_len: usize) -> String {
        let mut buf = vec![0u8; bytes_len];
        OsRng.fill_bytes(&mut buf);
        let mut out = String::with_capacity(bytes_len * 2);
        for b in buf {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    pub fn new_receiver() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let secret = X25519StaticSecret::from(seed);
        seed.zeroize();
        let our_pubkey = X25519PublicKey::from(&secret).to_bytes();
        let session_id = format!("pair_{}", Self::random_hex(6));
        let pair_token = Self::random_hex(16);
        let expires_at = Instant::now() + PAIRING_TTL;
        let expires_at_ms = now_unix_ms() + PAIRING_TTL.as_millis() as i64;
        Self {
            session_id,
            role: PairingRole::Receiver,
            status: PairingStatus::AwaitingHello,
            secret: Some(secret),
            our_pubkey,
            peer_pubkey: None,
            pair_token,
            sas_code: None,
            shared_key: None,
            pending_bundle: None,
            expires_at,
            expires_at_ms,
        }
    }

    pub fn new_sender(session_id: String, pair_token: String, expires_at_ms: i64) -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let secret = X25519StaticSecret::from(seed);
        seed.zeroize();
        let our_pubkey = X25519PublicKey::from(&secret).to_bytes();
        let remaining_ms = (expires_at_ms - now_unix_ms()).clamp(1_000, PAIRING_TTL.as_millis() as i64);
        let expires_at = Instant::now() + Duration::from_millis(remaining_ms as u64);
        Self {
            session_id,
            role: PairingRole::Sender,
            status: PairingStatus::AwaitingSasConfirm,
            secret: Some(secret),
            our_pubkey,
            peer_pubkey: None,
            pair_token,
            sas_code: None,
            shared_key: None,
            pending_bundle: None,
            expires_at,
            expires_at_ms,
        }
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    pub fn ensure_active(&self) -> Result<(), String> {
        if self.is_expired() {
            Err("Device linking session expired (90s limit). Start a new pairing QR.".to_string())
        } else {
            Ok(())
        }
    }

    /// Consumes the single-use X25519 secret, derives the BLAKE3 shared key + 6-digit SAS (`XXX-XXX`).
    pub fn derive_session(&mut self, peer_pubkey: [u8; 32]) -> Result<String, String> {
        self.ensure_active()?;
        let secret = self
            .secret
            .take()
            .ok_or_else(|| "Pairing ephemeral key has already been used.".to_string())?;
        let peer_pub = X25519PublicKey::from(peer_pubkey);
        let shared = secret.diffie_hellman(&peer_pub);
        // `secret` drops and zeroizes immediately here.
        let (receiver_pub, sender_pub) = match self.role {
            PairingRole::Receiver => (&self.our_pubkey, &peer_pubkey),
            PairingRole::Sender => (&peer_pubkey, &self.our_pubkey),
        };
        let (key, sas) = derive_pairing_key_and_sas(
            shared.as_bytes(),
            receiver_pub,
            sender_pub,
            &self.session_id,
            &self.pair_token,
        );
        self.peer_pubkey = Some(peer_pubkey);
        self.shared_key = Some(key);
        self.sas_code = Some(sas.clone());
        Ok(sas)
    }

    pub fn clear_shared_key(&mut self) {
        if let Some(mut k) = self.shared_key.take() {
            k.zeroize();
        }
    }
}

pub fn derive_pairing_key_and_sas(
    shared_secret: &[u8; 32],
    receiver_pub: &[u8; 32],
    sender_pub: &[u8; 32],
    session_id: &str,
    pair_token: &str,
) -> ([u8; 32], String) {
    let mut hasher = blake3::Hasher::new_derive_key("nullpoint-device-link-v1");
    hasher.update(shared_secret);
    hasher.update(receiver_pub);
    hasher.update(sender_pub);
    hasher.update(session_id.as_bytes());
    hasher.update(b"|");
    hasher.update(pair_token.as_bytes());
    let mut out = [0u8; 36];
    hasher.finalize_xof().fill(&mut out);

    let mut key = [0u8; 32];
    key.copy_from_slice(&out[..32]);
    let sas_num = u32::from_be_bytes([out[32], out[33], out[34], out[35]]) % 1_000_000;
    out.zeroize();
    let sas = format!("{:03}-{:03}", sas_num / 1000, sas_num % 1000);
    (key, sas)
}

pub fn encrypt_pairing_payload(
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<(String, String), String> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext)
        .map_err(|e| format!("Device link encryption error: {e}"))?;
    Ok((B64.encode(nonce_bytes), B64.encode(ciphertext)))
}

pub fn decrypt_pairing_payload(
    key: &[u8; 32],
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Vec<u8>, String> {
    let nonce_bytes = B64
        .decode(nonce_b64.trim())
        .map_err(|e| format!("Invalid pairing nonce base64: {e}"))?;
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| "Invalid pairing nonce length".to_string())?;
    let ciphertext = B64
        .decode(ciphertext_b64.trim())
        .map_err(|e| format!("Invalid pairing ciphertext base64: {e}"))?;
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(&Nonce::from(nonce_arr), ciphertext.as_slice())
        .map_err(|_| "Device link decryption failed (key mismatch or tampered payload)".to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultTransferBundle {
    pub version: u8,
    pub username: String,
    pub ed_seed: [u8; 32],
    pub created_at: i64,
    #[zeroize(skip)]
    pub contacts: Vec<VaultContact>,
    #[zeroize(skip)]
    pub messages: Vec<VaultMessage>,
    #[zeroize(skip)]
    pub decks: Vec<VaultDeck>,
    #[zeroize(skip)]
    pub deck_messages: Vec<VaultDeckMessage>,
    #[zeroize(skip)]
    pub deck_members: Vec<VaultDeckMember>,
    #[zeroize(skip)]
    pub deck_reactions: Vec<VaultDeckReaction>,
    pub strict_no_dns_iroh: bool,
    pub close_to_tray: bool,
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table],
            |r| r.get(0),
        )
        .map_err(|e| format!("Schema inspect error: {e}"))?;
    Ok(count > 0)
}

fn table_has_column(conn: &Connection, table: &str, col: &str) -> Result<bool, String> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = conn
        .prepare(&pragma)
        .map_err(|e| format!("Pragma prepare error: {e}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("Pragma query error: {e}"))?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let name: String = row.get(1).map_err(|e| e.to_string())?;
        if name == col {
            return Ok(true);
        }
    }
    Ok(false)
}

fn init_vault_schema(conn: &Connection) -> Result<(), String> {
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("SQLite busy_timeout error: {e}"))?;

    conn.execute_batch(
        "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS account (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                username TEXT NOT NULL,
                public_key TEXT NOT NULL,
                account_tag TEXT NOT NULL,
                salt TEXT NOT NULL,
                nonce TEXT NOT NULL,
                encrypted_seed BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
            ",
    )
    .map_err(|e| format!("Account schema init error: {e}"))?;

    // Upgrade legacy Burst 1 stub tables if present with old column layouts
    if table_exists(conn, "contacts")? && !table_has_column(conn, "contacts", "pubkey")? {
        conn.execute_batch(
            "
                ALTER TABLE contacts RENAME TO contacts_legacy_v1;
                CREATE TABLE contacts (
                    pubkey TEXT PRIMARY KEY,
                    onion_address TEXT NOT NULL,
                    alias TEXT NOT NULL,
                    added_at INTEGER NOT NULL,
                    last_seen_at INTEGER
                );
                INSERT OR IGNORE INTO contacts (pubkey, onion_address, alias, added_at, last_seen_at)
                SELECT public_key, COALESCE(onion_addr, ''), username, added_at, NULL
                FROM contacts_legacy_v1;
                DROP TABLE contacts_legacy_v1;
                ",
        )
        .map_err(|e| format!("Contacts migration error: {e}"))?;
    }

    if table_exists(conn, "messages")? && !table_has_column(conn, "messages", "peer_pubkey")? {
        conn.execute_batch(
            "
                ALTER TABLE messages RENAME TO messages_legacy_v1;
                CREATE TABLE messages (
                    id TEXT PRIMARY KEY,
                    peer_pubkey TEXT NOT NULL,
                    sender_pubkey TEXT NOT NULL,
                    content TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('sent', 'queued', 'delivered', 'received'))
                );
                INSERT OR IGNORE INTO messages (id, peer_pubkey, sender_pubkey, content, timestamp, status)
                SELECT id, channel_id, sender_pubkey, content, timestamp,
                       CASE WHEN delivered != 0 THEN 'sent' ELSE 'queued' END
                FROM messages_legacy_v1;
                DROP TABLE messages_legacy_v1;
                ",
        )
        .map_err(|e| format!("Messages migration error: {e}"))?;
    }

    conn.execute_batch(
        "
            CREATE TABLE IF NOT EXISTS contacts (
                pubkey TEXT PRIMARY KEY,
                onion_address TEXT NOT NULL,
                alias TEXT NOT NULL,
                added_at INTEGER NOT NULL,
                last_seen_at INTEGER,
                status TEXT NOT NULL DEFAULT 'accepted' CHECK (status IN ('pending_outgoing', 'incoming_request', 'accepted'))
            );

            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                peer_pubkey TEXT NOT NULL,
                sender_pubkey TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('sent', 'queued', 'delivered', 'received')),
                attachments_json TEXT NOT NULL DEFAULT '[]',
                expires_at INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_messages_peer_ts
                ON messages (peer_pubkey, timestamp ASC);

            CREATE INDEX IF NOT EXISTS idx_messages_status
                ON messages (status);

            CREATE TABLE IF NOT EXISTS decks (
                deck_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                host_endpoint_id TEXT NOT NULL,
                invite_secret TEXT NOT NULL,
                is_host INTEGER NOT NULL,
                channels_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                transport_mode TEXT NOT NULL DEFAULT 'live',
                host_addr_ticket TEXT,
                description TEXT NOT NULL DEFAULT '',
                allow_file_uploads INTEGER NOT NULL DEFAULT 1,
                voice_channels_json TEXT NOT NULL DEFAULT '[\"voice-1\"]'
            );

            CREATE TABLE IF NOT EXISTS deck_roles (
                deck_id TEXT NOT NULL,
                role_id TEXT NOT NULL,
                name TEXT NOT NULL,
                color TEXT NOT NULL DEFAULT '#38bdf8',
                position INTEGER NOT NULL DEFAULT 0,
                permissions_json TEXT NOT NULL,
                PRIMARY KEY (deck_id, role_id)
            );

            CREATE TABLE IF NOT EXISTS deck_member_roles (
                deck_id TEXT NOT NULL,
                pubkey TEXT NOT NULL,
                role_id TEXT NOT NULL,
                PRIMARY KEY (deck_id, pubkey, role_id)
            );

            CREATE TABLE IF NOT EXISTS deck_member_overrides (
                deck_id TEXT NOT NULL,
                pubkey TEXT NOT NULL,
                allow_json TEXT NOT NULL DEFAULT '{}',
                deny_json TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY (deck_id, pubkey)
            );

            CREATE TABLE IF NOT EXISTS deck_messages (
                id TEXT PRIMARY KEY,
                deck_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                sender_pubkey TEXT NOT NULL,
                sender_alias TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                reply_to_id TEXT,
                embed_json TEXT,
                attachments_json TEXT NOT NULL DEFAULT '[]',
                expires_at INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_deck_messages_lookup
                ON deck_messages (deck_id, channel, timestamp ASC);

            CREATE TABLE IF NOT EXISTS deck_members (
                deck_id TEXT NOT NULL,
                pubkey TEXT NOT NULL,
                alias TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'mod', 'member')),
                muted_until INTEGER,
                banned INTEGER NOT NULL DEFAULT 0,
                joined_at INTEGER NOT NULL,
                PRIMARY KEY (deck_id, pubkey)
            );

            CREATE TABLE IF NOT EXISTS deck_reactions (
                message_id TEXT NOT NULL,
                deck_id TEXT NOT NULL,
                channel TEXT NOT NULL,
                emoji TEXT NOT NULL,
                pubkey TEXT NOT NULL,
                PRIMARY KEY (message_id, emoji, pubkey)
            );

            CREATE INDEX IF NOT EXISTS idx_deck_reactions_msg
                ON deck_reactions (deck_id, channel, message_id);

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS deck_mailbox (
                id TEXT PRIMARY KEY,
                deck_id TEXT NOT NULL,
                recipient_pubkey TEXT NOT NULL,
                ephemeral_pubkey TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_deck_mailbox_lookup
                ON deck_mailbox (deck_id, recipient_pubkey, created_at ASC);

            CREATE TABLE IF NOT EXISTS blind_mailbox (
                id TEXT PRIMARY KEY,
                recipient_pubkey TEXT NOT NULL,
                ephemeral_pubkey TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_blind_mailbox_lookup
                ON blind_mailbox (recipient_pubkey, created_at ASC);

            CREATE TABLE IF NOT EXISTS device_subkeys (
                device_id TEXT PRIMARY KEY,
                owner_pubkey TEXT NOT NULL,
                device_name TEXT NOT NULL,
                device_pubkey TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                revoked_at INTEGER,
                master_sig TEXT NOT NULL,
                revocation_sig TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_device_subkeys_owner
                ON device_subkeys (owner_pubkey, device_pubkey);

            CREATE TABLE IF NOT EXISTS banned_pubkeys (
                deck_id TEXT NOT NULL,
                pubkey TEXT NOT NULL,
                banned_by TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                banned_at INTEGER NOT NULL,
                PRIMARY KEY (deck_id, pubkey)
            );
            ",
    )
    .map_err(|e| format!("Schema init error: {e}"))?;

    // Non-destructive column upgrades for existing tables
    for (table, col, ddl_type) in [
        ("contacts", "status", "TEXT NOT NULL DEFAULT 'accepted'"),
        ("messages", "reply_to_id", "TEXT"),
        ("messages", "embed_json", "TEXT"),
        ("messages", "attachments_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("messages", "expires_at", "INTEGER"),
        ("deck_messages", "reply_to_id", "TEXT"),
        ("deck_messages", "embed_json", "TEXT"),
        ("deck_messages", "attachments_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("deck_messages", "expires_at", "INTEGER"),
        ("decks", "transport_mode", "TEXT NOT NULL DEFAULT 'live'"),
        ("decks", "host_addr_ticket", "TEXT"),
        ("decks", "description", "TEXT NOT NULL DEFAULT ''"),
        ("decks", "allow_file_uploads", "INTEGER NOT NULL DEFAULT 1"),
        ("decks", "voice_channels_json", "TEXT NOT NULL DEFAULT '[\"voice-1\"]'"),
        ("decks", "owner_pubkey", "TEXT"),
    ] {
        if !table_has_column(conn, table, col)? {
            conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {col} {ddl_type}"),
                [],
            )
            .map_err(|e| format!("Column migration error ({table}.{col}): {e}"))?;
        }
    }
    Ok(())
}

impl VaultState {
    pub fn new(db_path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create vault dir: {e}"))?;
        }
        let conn = Connection::open(&db_path).map_err(|e| format!("SQLite open error: {e}"))?;
        init_vault_schema(&conn)?;

        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
            unlocked_seed: Mutex::new(None),
            active_profile: Mutex::new(None),
            ephemeral_mode: Mutex::new(false),
        })
    }

    pub fn is_ephemeral_mode(&self) -> bool {
        *self.ephemeral_mode.lock().unwrap()
    }

    pub fn lock_and_zeroize(&self) {
        if let Ok(mut guard) = self.unlocked_seed.lock() {
            if let Some(mut seed) = guard.take() {
                seed.zeroize();
            }
        }
        if let Ok(mut guard) = self.active_profile.lock() {
            *guard = None;
        }
        let was_ephemeral = {
            let mut flag = self.ephemeral_mode.lock().unwrap();
            let prev = *flag;
            *flag = false;
            prev
        };
        if was_ephemeral {
            if let Ok(mut conn) = self.conn.lock() {
                if let Ok(fresh) = Connection::open_in_memory() {
                    let _ = init_vault_schema(&fresh);
                    *conn = fresh;
                }
            }
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked_seed.lock().unwrap().is_some()
    }

    pub fn require_unlocked(&self) -> Result<(), String> {
        if self.is_unlocked() {
            Ok(())
        } else {
            Err("Vault is locked. Unlock your account first.".to_string())
        }
    }

    pub fn active_profile_snapshot(&self) -> Option<AccountProfile> {
        self.active_profile.lock().unwrap().clone()
    }

    pub fn unlocked_seed_copy(&self) -> Option<[u8; 32]> {
        *self.unlocked_seed.lock().unwrap()
    }

    fn derive_key(password: &str, salt_b64: &str) -> Result<[u8; 32], String> {
        let salt_bytes = B64.decode(salt_b64).map_err(|e| format!("Invalid salt: {e}"))?;
        // 64 MiB memory cost, 3 iterations, 1 lane — strong offline brute-force resistance
        let params = Params::new(65536, 3, 1, Some(32)).map_err(|e| format!("Argon2 params error: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), &salt_bytes, &mut key)
            .map_err(|e| format!("Key derivation failed: {e}"))?;
        Ok(key)
    }

    fn encrypt_seed(seed: &[u8; 32], key: &[u8; 32]) -> Result<(String, Vec<u8>), String> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| format!("Cipher init: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| "Nonce error".to_string())?;
        let ciphertext = cipher
            .encrypt(&nonce, seed.as_ref())
            .map_err(|_| "Encryption failed".to_string())?;
        Ok((B64.encode(nonce_bytes), ciphertext))
    }

    fn decrypt_seed(ciphertext: &[u8], nonce_b64: &str, key: &[u8; 32]) -> Result<[u8; 32], String> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|e| format!("Cipher init: {e}"))?;
        let nonce_bytes = B64.decode(nonce_b64).map_err(|_| "Corrupt nonce".to_string())?;
        let nonce = Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| "Invalid nonce length".to_string())?;
        let mut plaintext = cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| "Invalid password or corrupted vault".to_string())?;
        if plaintext.len() != 32 {
            plaintext.zeroize();
            return Err("Invalid seed length".to_string());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&plaintext);
        plaintext.zeroize();
        Ok(seed)
    }

    pub fn has_account(&self) -> Result<Option<AccountProfile>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare("SELECT username, public_key, account_tag, created_at FROM account WHERE id = 1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            Ok(Some(AccountProfile {
                username: row.get(0).map_err(|e| e.to_string())?,
                public_key: row.get(1).map_err(|e| e.to_string())?,
                account_tag: row.get(2).map_err(|e| e.to_string())?,
                created_at: row.get(3).map_err(|e| e.to_string())?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn create_account(&self, username: String, password: String) -> Result<CreatedAccountResult, String> {
        let clean_user = username.trim().to_string();
        if clean_user.len() < 2 || clean_user.len() > 32 {
            return Err("Username must be between 2 and 32 characters.".to_string());
        }
        if password.len() < 10 {
            return Err("Master password must be at least 10 characters.".to_string());
        }

        // 1. Generate 16 bytes of entropy -> 12-word BIP39 mnemonic, and expand to 32-byte Ed25519 seed
        let mut entropy = [0u8; 16];
        OsRng.fill_bytes(&mut entropy);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .map_err(|e| format!("Mnemonic error: {e}"))?;
        let recovery_phrase = mnemonic.to_string();
        let bip39_seed = mnemonic.to_seed("");
        let mut ed_seed = [0u8; 32];
        ed_seed.copy_from_slice(&bip39_seed[..32]);

        let signing_key = SigningKey::from_bytes(&ed_seed);
        let pubkey_b64 = B64.encode(signing_key.verifying_key().to_bytes());
        let short_fp: String = pubkey_b64.chars().filter(|c| c.is_alphanumeric()).take(4).collect();
        let account_tag = format!("@{}#{}", clean_user, short_fp.to_lowercase());

        // 2. Generate 16-byte random salt, derive Argon2id encryption key & encrypt Ed25519 seed
        let mut salt_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut salt_bytes);
        let salt_str = B64.encode(salt_bytes);
        let mut derived_key = Self::derive_key(&password, &salt_str)?;
        let (nonce_b64, encrypted_seed) = Self::encrypt_seed(&ed_seed, &derived_key)?;
        derived_key.zeroize();

        let now = now_unix_secs();

        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.execute(
                "INSERT OR REPLACE INTO account (id, username, public_key, account_tag, salt, nonce, encrypted_seed, created_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![clean_user, pubkey_b64, account_tag, salt_str, nonce_b64, encrypted_seed, now],
            )
            .map_err(|e| format!("Failed to save account: {e}"))?;
        }

        let kit = EncryptedRecoveryKit {
            version: 1,
            username: clean_user.clone(),
            salt: salt_str,
            nonce: nonce_b64,
            ciphertext: B64.encode(&encrypted_seed),
        };
        let kit_json = serde_json::to_string(&kit).map_err(|e| e.to_string())?;
        let recovery_kit_uri = format!("nullpoint-recovery://{}", B64.encode(kit_json.as_bytes()));

        let profile = AccountProfile {
            username: clean_user,
            public_key: pubkey_b64,
            account_tag,
            created_at: now,
        };

        *self.unlocked_seed.lock().unwrap() = Some(ed_seed);
        *self.active_profile.lock().unwrap() = Some(profile.clone());

        Ok(CreatedAccountResult {
            profile,
            recovery_phrase,
            recovery_kit_uri,
        })
    }

    pub fn unlock_account(&self, password: String) -> Result<AccountProfile, String> {
        let row = {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            let mut stmt = conn
                .prepare("SELECT username, public_key, account_tag, salt, nonce, encrypted_seed, created_at FROM account WHERE id = 1")
                .map_err(|e| e.to_string())?;
            stmt.query_row([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|_| "No local account found.".to_string())?
        };

        let mut derived_key = Self::derive_key(&password, &row.3)?;
        let ed_seed = Self::decrypt_seed(&row.5, &row.4, &derived_key)?;
        derived_key.zeroize();

        let profile = AccountProfile {
            username: row.0,
            public_key: row.1,
            account_tag: row.2,
            created_at: row.6,
        };

        *self.unlocked_seed.lock().unwrap() = Some(ed_seed);
        *self.active_profile.lock().unwrap() = Some(profile.clone());
        Ok(profile)
    }

    pub fn recover_account(
        &self,
        recovery_input: String,
        recovery_password: String,
        new_local_password: String,
        override_username: Option<String>,
    ) -> Result<AccountProfile, String> {
        if new_local_password.len() < 10 {
            return Err("New local master password must be at least 10 characters.".to_string());
        }
        let trimmed = recovery_input.trim();
        let (ed_seed, recovered_username) = if let Some(b64_part) = trimmed.strip_prefix("nullpoint-recovery://") {
            let raw_json = B64.decode(b64_part).map_err(|_| "Invalid recovery kit format".to_string())?;
            let kit: EncryptedRecoveryKit =
                serde_json::from_slice(&raw_json).map_err(|_| "Corrupted recovery kit JSON".to_string())?;
            let cipher_bytes = B64.decode(&kit.ciphertext).map_err(|_| "Corrupted ciphertext".to_string())?;
            let mut old_key = Self::derive_key(&recovery_password, &kit.salt)?;
            let seed = Self::decrypt_seed(&cipher_bytes, &kit.nonce, &old_key)?;
            old_key.zeroize();
            (seed, override_username.unwrap_or(kit.username))
        } else {
            let mnemonic = Mnemonic::parse_in(Language::English, trimmed)
                .map_err(|_| "Invalid 12-word recovery phrase or recovery URI.".to_string())?;
            let bip39_seed = mnemonic.to_seed("");
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&bip39_seed[..32]);
            let uname = override_username.unwrap_or_else(|| "operator".to_string());
            (seed, uname)
        };

        let signing_key = SigningKey::from_bytes(&ed_seed);
        let pubkey_b64 = B64.encode(signing_key.verifying_key().to_bytes());
        let short_fp: String = pubkey_b64.chars().filter(|c| c.is_alphanumeric()).take(4).collect();
        let account_tag = format!("@{}#{}", recovered_username, short_fp.to_lowercase());

        let mut salt_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut salt_bytes);
        let salt_str = B64.encode(salt_bytes);
        let mut new_key = Self::derive_key(&new_local_password, &salt_str)?;
        let (nonce_b64, encrypted_seed) = Self::encrypt_seed(&ed_seed, &new_key)?;
        new_key.zeroize();

        let now = now_unix_secs();

        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.execute(
                "INSERT OR REPLACE INTO account (id, username, public_key, account_tag, salt, nonce, encrypted_seed, created_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![recovered_username, pubkey_b64, account_tag, salt_str, nonce_b64, encrypted_seed, now],
            )
            .map_err(|e| e.to_string())?;
        }

        let profile = AccountProfile {
            username: recovered_username,
            public_key: pubkey_b64,
            account_tag,
            created_at: now,
        };

        *self.unlocked_seed.lock().unwrap() = Some(ed_seed);
        *self.active_profile.lock().unwrap() = Some(profile.clone());
        Ok(profile)
    }

    pub fn normalize_contact_status(status: &str) -> Result<&'static str, String> {
        match status.trim().to_ascii_lowercase().as_str() {
            "pending_outgoing" => Ok("pending_outgoing"),
            "incoming_request" => Ok("incoming_request"),
            "accepted" => Ok("accepted"),
            other => Err(format!(
                "Invalid contact status '{other}'. Must be pending_outgoing, incoming_request, or accepted."
            )),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_contact(
        &self,
        pubkey: &str,
        onion_address: &str,
        alias: &str,
    ) -> Result<VaultContact, String> {
        self.save_contact_with_status(pubkey, onion_address, alias, "accepted")
    }

    pub fn save_contact_with_status(
        &self,
        pubkey: &str,
        onion_address: &str,
        alias: &str,
        status: &str,
    ) -> Result<VaultContact, String> {
        let clean_pubkey = pubkey.trim();
        if clean_pubkey.is_empty() {
            return Err("Contact pubkey cannot be empty.".to_string());
        }
        let clean_status = Self::normalize_contact_status(status)?;
        let clean_addr = onion_address.trim();
        let clean_alias = {
            let trimmed = alias.trim();
            if trimmed.is_empty() {
                "Peer Node"
            } else {
                trimmed
            }
        };
        let now = now_unix_secs();

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT INTO contacts (pubkey, onion_address, alias, added_at, last_seen_at, status)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)
             ON CONFLICT(pubkey) DO UPDATE SET
                 onion_address = CASE WHEN excluded.onion_address != '' THEN excluded.onion_address ELSE contacts.onion_address END,
                 alias = CASE WHEN excluded.alias != '' THEN excluded.alias ELSE contacts.alias END,
                 status = CASE
                     WHEN contacts.status = 'accepted' THEN 'accepted'
                     WHEN excluded.status = 'accepted' THEN 'accepted'
                     ELSE excluded.status
                 END",
            params![clean_pubkey, clean_addr, clean_alias, now, clean_status],
        )
        .map_err(|e| format!("Failed to save contact: {e}"))?;

        conn.query_row(
            "SELECT pubkey, onion_address, alias, added_at, last_seen_at, status FROM contacts WHERE pubkey = ?1",
            params![clean_pubkey],
            |r| {
                Ok(VaultContact {
                    pubkey: r.get(0)?,
                    onion_address: r.get(1)?,
                    alias: r.get(2)?,
                    added_at: r.get(3)?,
                    last_seen_at: r.get(4)?,
                    status: r.get(5)?,
                })
            },
        )
        .map_err(|e| format!("Failed to reload contact: {e}"))
    }

    pub fn load_contacts(&self) -> Result<Vec<VaultContact>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare("SELECT pubkey, onion_address, alias, added_at, last_seen_at, status FROM contacts ORDER BY added_at ASC, rowid ASC")
            .map_err(|e| format!("Failed to prepare load_contacts: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(VaultContact {
                    pubkey: r.get(0)?,
                    onion_address: r.get(1)?,
                    alias: r.get(2)?,
                    added_at: r.get(3)?,
                    last_seen_at: r.get(4)?,
                    status: r.get(5)?,
                })
            })
            .map_err(|e| format!("Failed to query contacts: {e}"))?;

        let mut contacts = Vec::new();
        for row in rows {
            contacts.push(row.map_err(|e| format!("Contact row error: {e}"))?);
        }
        Ok(contacts)
    }

    pub fn delete_contact(&self, pubkey: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute("DELETE FROM contacts WHERE pubkey = ?1", params![pubkey.trim()])
            .map_err(|e| format!("Failed to delete contact: {e}"))?;
        Ok(())
    }

    pub fn touch_contact_last_seen(&self, pubkey: &str, seen_at: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "UPDATE contacts SET last_seen_at = ?2 WHERE pubkey = ?1",
            params![pubkey.trim(), seen_at],
        )
        .map_err(|e| format!("Failed to update contact last_seen_at: {e}"))?;
        Ok(())
    }

    pub fn get_contact_onion(&self, pubkey: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.query_row(
            "SELECT onion_address FROM contacts WHERE pubkey = ?1",
            params![pubkey.trim()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("Failed to lookup contact onion address: {e}"))
    }

    #[allow(dead_code)]
    pub fn save_message(
        &self,
        id: &str,
        peer_pubkey: &str,
        sender_pubkey: &str,
        content: &str,
        timestamp: i64,
        status: &str,
    ) -> Result<VaultMessage, String> {
        self.save_message_rich(
            id,
            peer_pubkey,
            sender_pubkey,
            content,
            timestamp,
            status,
            None,
            None,
            &[],
        )
    }

    pub fn save_message_rich(
        &self,
        id: &str,
        peer_pubkey: &str,
        sender_pubkey: &str,
        content: &str,
        timestamp: i64,
        status: &str,
        reply_to_id: Option<&str>,
        embed_json: Option<&str>,
        attachments: &[MessageAttachment],
    ) -> Result<VaultMessage, String> {
        self.save_message_rich_with_expiry(
            id,
            peer_pubkey,
            sender_pubkey,
            content,
            timestamp,
            status,
            reply_to_id,
            embed_json,
            attachments,
            None,
        )
    }

    pub fn save_message_rich_with_expiry(
        &self,
        id: &str,
        peer_pubkey: &str,
        sender_pubkey: &str,
        content: &str,
        timestamp: i64,
        status: &str,
        reply_to_id: Option<&str>,
        embed_json: Option<&str>,
        attachments: &[MessageAttachment],
        expires_at: Option<i64>,
    ) -> Result<VaultMessage, String> {
        if !is_valid_message_status(status) {
            return Err(format!("Invalid message status: {status}"));
        }
        let clean_id = id.trim();
        let clean_peer = peer_pubkey.trim();
        if clean_id.is_empty() || clean_peer.is_empty() {
            return Err("Message id and peer_pubkey cannot be empty.".to_string());
        }
        let att_json = serialize_attachments_json(attachments);

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT OR IGNORE INTO messages (id, peer_pubkey, sender_pubkey, content, timestamp, status, reply_to_id, embed_json, attachments_json, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                clean_id,
                clean_peer,
                sender_pubkey.trim(),
                content,
                timestamp,
                status,
                reply_to_id,
                embed_json,
                att_json,
                expires_at
            ],
        )
        .map_err(|e| format!("Failed to save message: {e}"))?;

        conn.query_row(
            "SELECT id, peer_pubkey, sender_pubkey, content, timestamp, status, reply_to_id, embed_json, attachments_json, expires_at
             FROM messages WHERE id = ?1",
            params![clean_id],
            |r| {
                let raw_att: String = r.get::<_, Option<String>>(8)?.unwrap_or_else(|| "[]".to_string());
                Ok(VaultMessage {
                    id: r.get(0)?,
                    peer_pubkey: r.get(1)?,
                    sender_pubkey: r.get(2)?,
                    content: r.get(3)?,
                    timestamp: r.get(4)?,
                    status: r.get(5)?,
                    reply_to_id: r.get(6)?,
                    embed_json: r.get(7)?,
                    attachments: parse_attachments_json(&raw_att),
                    expires_at: r.get(9)?,
                })
            },
        )
        .map_err(|e| format!("Failed to reload saved message: {e}"))
    }

    pub fn update_dm_attachment_state(
        &self,
        message_id: &str,
        transfer_id: &str,
        sha256_hex: Option<&str>,
        local_path: Option<&str>,
    ) -> Result<bool, String> {
        let clean_mid = message_id.trim();
        let clean_tid = transfer_id.trim();
        if clean_mid.is_empty() || clean_tid.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let raw_opt: Option<String> = conn
            .query_row(
                "SELECT attachments_json FROM messages WHERE id = ?1",
                params![clean_mid],
                |r| r.get(0),
            )
            .ok();
        let Some(raw) = raw_opt else {
            return Ok(false);
        };
        let mut atts = parse_attachments_json(&raw);
        let mut changed = false;
        for att in &mut atts {
            if att.transfer_id == clean_tid {
                if let Some(sha) = sha256_hex.filter(|s| !s.trim().is_empty()) {
                    att.sha256_hex = sha.trim().to_ascii_lowercase();
                    changed = true;
                }
                if let Some(path) = local_path.filter(|s| !s.trim().is_empty()) {
                    att.local_path = Some(path.to_string());
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok(false);
        }
        let updated_json = serialize_attachments_json(&atts);
        conn.execute(
            "UPDATE messages SET attachments_json = ?1 WHERE id = ?2",
            params![updated_json, clean_mid],
        )
        .map_err(|e| format!("Failed to update DM attachment state: {e}"))?;
        Ok(true)
    }

    pub fn load_messages(&self, peer_pubkey: &str, limit: u32) -> Result<Vec<VaultMessage>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = limit.min(5000) as i64;
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, peer_pubkey, sender_pubkey, content, timestamp, status, reply_to_id, embed_json, attachments_json, expires_at
                 FROM (
                     SELECT id, peer_pubkey, sender_pubkey, content, timestamp, status, reply_to_id, embed_json, attachments_json, expires_at, rowid
                     FROM messages
                     WHERE peer_pubkey = ?1
                     ORDER BY timestamp DESC, rowid DESC
                     LIMIT ?2
                 )
                 ORDER BY timestamp ASC, rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare load_messages: {e}"))?;

        let rows = stmt
            .query_map(params![peer_pubkey.trim(), capped], |r| {
                let raw_att: String = r.get::<_, Option<String>>(8)?.unwrap_or_else(|| "[]".to_string());
                Ok(VaultMessage {
                    id: r.get(0)?,
                    peer_pubkey: r.get(1)?,
                    sender_pubkey: r.get(2)?,
                    content: r.get(3)?,
                    timestamp: r.get(4)?,
                    status: r.get(5)?,
                    reply_to_id: r.get(6)?,
                    embed_json: r.get(7)?,
                    attachments: parse_attachments_json(&raw_att),
                    expires_at: r.get(9)?,
                })
            })
            .map_err(|e| format!("Failed to query messages: {e}"))?;

        let mut msgs = Vec::new();
        for row in rows {
            msgs.push(row.map_err(|e| format!("Message row error: {e}"))?);
        }
        Ok(msgs)
    }

    pub fn update_message_status(&self, id: &str, status: &str) -> Result<bool, String> {
        if !is_valid_message_status(status) {
            return Err(format!("Invalid message status: {status}"));
        }
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let changed = conn
            .execute(
                "UPDATE messages SET status = ?2 WHERE id = ?1",
                params![id.trim(), status],
            )
            .map_err(|e| format!("Failed to update message status: {e}"))?;
        Ok(changed > 0)
    }

    pub fn load_queued_outbox(&self) -> Result<Vec<QueuedOutboxItem>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT m.id, m.peer_pubkey, m.sender_pubkey, m.content, m.timestamp, m.status, m.reply_to_id, m.embed_json, m.attachments_json, m.expires_at, c.onion_address
                 FROM messages m
                 LEFT JOIN contacts c
                   ON c.pubkey = m.peer_pubkey
                   OR c.pubkey = 'ed25519_' || m.peer_pubkey
                   OR m.peer_pubkey = 'ed25519_' || c.pubkey
                 WHERE m.status = 'queued'
                 ORDER BY m.timestamp ASC, m.rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare load_queued_outbox: {e}"))?;

        let rows = stmt
            .query_map([], |r| {
                let raw_att: String = r.get::<_, Option<String>>(8)?.unwrap_or_else(|| "[]".to_string());
                Ok(QueuedOutboxItem {
                    message: VaultMessage {
                        id: r.get(0)?,
                        peer_pubkey: r.get(1)?,
                        sender_pubkey: r.get(2)?,
                        content: r.get(3)?,
                        timestamp: r.get(4)?,
                        status: r.get(5)?,
                        reply_to_id: r.get(6)?,
                        embed_json: r.get(7)?,
                        attachments: parse_attachments_json(&raw_att),
                        expires_at: r.get(9)?,
                    },
                    onion_address: r.get(10)?,
                })
            })
            .map_err(|e| format!("Failed to query queued outbox: {e}"))?;

        let mut items = Vec::new();
        for row in rows {
            items.push(row.map_err(|e| format!("Outbox row error: {e}"))?);
        }
        Ok(items)
    }

    pub fn normalize_channel_slug(ch: &str) -> String {
        ch.trim()
            .to_lowercase()
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string()
    }

    pub fn normalize_transport_mode(mode: &str) -> Result<&'static str, String> {
        match mode.trim().to_ascii_lowercase().as_str() {
            "ghost" => Ok("ghost"),
            "live" => Ok("live"),
            other => Err(format!("Unsupported Deck transport mode '{other}'. Must be 'ghost' or 'live'.")),
        }
    }

    fn deck_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<VaultDeck> {
        let ch_raw: String = r.get(5)?;
        let parsed_channels: Vec<String> =
            serde_json::from_str(&ch_raw).unwrap_or_else(|_| vec!["general".to_string()]);
        let raw_mode: String = r.get(7)?;
        let transport_mode = if raw_mode.eq_ignore_ascii_case("ghost") {
            "ghost".to_string()
        } else {
            "live".to_string()
        };
        let allow_file_uploads = r.get::<_, Option<i64>>(10)?.unwrap_or(1) != 0;
        let vc_raw: String = r
            .get::<_, Option<String>>(11)?
            .unwrap_or_else(|| "[\"voice-1\"]".to_string());
        let mut voice_channels: Vec<String> = serde_json::from_str(&vc_raw)
            .unwrap_or_else(|_| vec!["voice-1".to_string()]);
        if transport_mode == "ghost" {
            voice_channels.clear();
        }
        Ok(VaultDeck {
            deck_id: r.get(0)?,
            name: r.get(1)?,
            host_endpoint_id: r.get(2)?,
            invite_secret: r.get(3)?,
            is_host: r.get::<_, i64>(4)? != 0,
            channels: parsed_channels,
            created_at: r.get(6)?,
            transport_mode,
            host_addr_ticket: r.get(8)?,
            description: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            allow_file_uploads,
            voice_channels,
        })
    }

    fn get_bool_setting(&self, key: &str, default: bool) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed to read setting '{key}': {e}"))?;
        Ok(match raw.as_deref() {
            Some("false") | Some("0") => false,
            Some("true") | Some("1") => true,
            _ => default,
        })
    }

    fn set_bool_setting(&self, key: &str, val: bool) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, if val { "true" } else { "false" }],
        )
        .map_err(|e| format!("Failed to save setting '{key}': {e}"))?;
        Ok(val)
    }

    pub fn get_privacy_settings(&self) -> Result<PrivacySettings, String> {
        Ok(PrivacySettings {
            strict_no_dns_iroh: self.get_bool_setting("strict_no_dns_iroh", true)?,
        })
    }

    pub fn set_privacy_settings(&self, strict_no_dns_iroh: bool) -> Result<PrivacySettings, String> {
        self.set_bool_setting("strict_no_dns_iroh", strict_no_dns_iroh)?;
        Ok(PrivacySettings { strict_no_dns_iroh })
    }

    pub fn get_close_to_tray(&self) -> Result<bool, String> {
        self.get_bool_setting("close_to_tray", true)
    }

    pub fn set_close_to_tray(&self, close_to_tray: bool) -> Result<bool, String> {
        self.set_bool_setting("close_to_tray", close_to_tray)
    }

    pub fn get_update_policy(&self) -> Result<String, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'update_policy'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed to read setting 'update_policy': {e}"))?;
        Ok(match raw.as_deref() {
            Some("manual") => "manual".to_string(),
            _ => "notify".to_string(),
        })
    }

    pub fn set_update_policy(&self, policy: &str) -> Result<String, String> {
        let normalized = match policy.trim().to_ascii_lowercase().as_str() {
            "manual" => "manual",
            "notify" => "notify",
            _ => return Err("Invalid update policy (expected 'notify' or 'manual').".to_string()),
        };
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('update_policy', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![normalized],
        )
        .map_err(|e| format!("Failed to save setting 'update_policy': {e}"))?;
        Ok(normalized.to_string())
    }

    pub fn save_mailbox_envelope(&self, env: &VaultMailboxEnvelope) -> Result<(), String> {
        self.save_mailbox_envelope_at(env, now_unix_secs())
    }

    pub fn save_mailbox_envelope_at(
        &self,
        env: &VaultMailboxEnvelope,
        now_secs: i64,
    ) -> Result<(), String> {
        let cutoff = now_secs - 7 * 24 * 60 * 60;
        const MAX_DECK_MAILBOX_ROWS: i64 = 2000;
        const MAX_DECK_MAILBOX_BYTES: i64 = 32 * 1024 * 1024;
        let recip = canonical_ed25519_pubkey(&env.recipient_pubkey);
        let env_bytes = (env.ephemeral_pubkey.len()
            + env.nonce_b64.len()
            + env.ciphertext_b64.len()) as i64;
        if env_bytes > 512 * 1024 {
            return Err("Deck mailbox envelope exceeds 512 KiB limit.".to_string());
        }
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "DELETE FROM deck_mailbox WHERE created_at < ?1",
            params![cutoff],
        )
        .map_err(|e| format!("Mailbox TTL purge error: {e}"))?;
        let (cur_rows, cur_bytes): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(ephemeral_pubkey) + LENGTH(nonce_b64) + LENGTH(ciphertext_b64)), 0) FROM deck_mailbox",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));
        if cur_rows >= MAX_DECK_MAILBOX_ROWS || cur_bytes.saturating_add(env_bytes) > MAX_DECK_MAILBOX_BYTES {
            return Err("Deck mailbox quota reached.".to_string());
        }
        conn.execute(
            "INSERT INTO deck_mailbox (id, deck_id, recipient_pubkey, ephemeral_pubkey, nonce_b64, ciphertext_b64, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO NOTHING",
            params![
                env.id.trim(),
                env.deck_id.trim(),
                recip,
                env.ephemeral_pubkey.trim(),
                env.nonce_b64.trim(),
                env.ciphertext_b64.trim(),
                if env.created_at > 0 && env.created_at <= now_secs.saturating_add(300) {
                    env.created_at
                } else {
                    now_secs
                }
            ],
        )
        .map_err(|e| format!("Failed saving mailbox envelope: {e}"))?;
        Ok(())
    }

    pub fn pickup_mailbox_envelopes(
        &self,
        deck_id: &str,
        recipient_pubkey: &str,
    ) -> Result<Vec<VaultMailboxEnvelope>, String> {
        self.pickup_mailbox_envelopes_at(deck_id, recipient_pubkey, now_unix_secs())
    }

    pub fn pickup_mailbox_envelopes_at(
        &self,
        deck_id: &str,
        recipient_pubkey: &str,
        now_secs: i64,
    ) -> Result<Vec<VaultMailboxEnvelope>, String> {
        let cutoff = now_secs - 7 * 24 * 60 * 60;
        let clean_deck = deck_id.trim();
        let recip = canonical_ed25519_pubkey(recipient_pubkey);
        if clean_deck.is_empty() || recip == "ed25519_" {
            return Ok(Vec::new());
        }

        let mut conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Mailbox tx start error: {e}"))?;
        tx.execute(
            "DELETE FROM deck_mailbox WHERE created_at < ?1",
            params![cutoff],
        )
        .map_err(|e| format!("Mailbox TTL purge error: {e}"))?;

        let mut items = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, deck_id, recipient_pubkey, ephemeral_pubkey, nonce_b64, ciphertext_b64, created_at
                     FROM deck_mailbox
                     WHERE deck_id = ?1 AND recipient_pubkey = ?2
                     ORDER BY created_at ASC, rowid ASC",
                )
                .map_err(|e| format!("Mailbox query error: {e}"))?;
            let rows = stmt
                .query_map(params![clean_deck, &recip], |r| {
                    Ok(VaultMailboxEnvelope {
                        id: r.get(0)?,
                        deck_id: r.get(1)?,
                        recipient_pubkey: r.get(2)?,
                        ephemeral_pubkey: r.get(3)?,
                        nonce_b64: r.get(4)?,
                        ciphertext_b64: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                })
                .map_err(|e| format!("Mailbox query map error: {e}"))?;
            for row in rows {
                items.push(row.map_err(|e| format!("Mailbox row error: {e}"))?);
            }
        }

        if !items.is_empty() {
            tx.execute(
                "DELETE FROM deck_mailbox WHERE deck_id = ?1 AND recipient_pubkey = ?2",
                params![clean_deck, &recip],
            )
            .map_err(|e| format!("Mailbox delete-on-pickup error: {e}"))?;
        }
        tx.commit().map_err(|e| format!("Mailbox commit error: {e}"))?;
        Ok(items)
    }

    pub fn save_deck(
        &self,
        deck_id: &str,
        name: &str,
        host_endpoint_id: &str,
        invite_secret: &str,
        is_host: bool,
        channels: &[String],
        transport_mode: &str,
    ) -> Result<VaultDeck, String> {
        let clean_id = deck_id.trim();
        let clean_name = name.trim();
        let clean_host = host_endpoint_id.trim();
        let clean_secret = invite_secret.trim();
        let clean_mode = Self::normalize_transport_mode(transport_mode)?;
        if clean_id.is_empty() || clean_name.is_empty() || clean_host.is_empty() || clean_secret.is_empty() {
            return Err("Deck id, name, host_endpoint_id, and invite_secret are required.".to_string());
        }

        let mut norm_channels = Vec::new();
        for ch in channels {
            let slug = Self::normalize_channel_slug(ch);
            if !slug.is_empty() && !norm_channels.contains(&slug) {
                norm_channels.push(slug);
            }
        }
        if norm_channels.is_empty() {
            norm_channels.push("general".to_string());
        }

        let channels_json = serde_json::to_string(&norm_channels)
            .map_err(|e| format!("Channel JSON serialize error: {e}"))?;
        let default_vcs: Vec<String> = if clean_mode == "ghost" {
            Vec::new()
        } else {
            vec!["voice-1".to_string()]
        };
        let voice_channels_json = serde_json::to_string(&default_vcs)
            .map_err(|e| format!("Voice channel JSON serialize error: {e}"))?;
        let now = now_unix_secs();

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT INTO decks (deck_id, name, host_endpoint_id, invite_secret, is_host, channels_json, created_at, transport_mode, allow_file_uploads, voice_channels_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)
             ON CONFLICT(deck_id) DO UPDATE SET
                 name = excluded.name,
                 host_endpoint_id = excluded.host_endpoint_id,
                 invite_secret = excluded.invite_secret,
                 channels_json = excluded.channels_json,
                 transport_mode = excluded.transport_mode",
            params![
                clean_id,
                clean_name,
                clean_host,
                clean_secret,
                if is_host { 1i64 } else { 0i64 },
                channels_json,
                now,
                clean_mode,
                voice_channels_json
            ],
        )
        .map_err(|e| format!("Failed to save deck: {e}"))?;

        Self::seed_default_roles_with_conn(&conn, clean_id)?;

        conn.query_row(
            "SELECT deck_id, name, host_endpoint_id, invite_secret, is_host, channels_json, created_at, transport_mode, host_addr_ticket, description, allow_file_uploads, voice_channels_json
             FROM decks WHERE deck_id = ?1",
            params![clean_id],
            Self::deck_from_row,
        )
        .map_err(|e| format!("Failed to reload saved deck: {e}"))
    }

    pub fn update_deck_addr_ticket(
        &self,
        deck_id: &str,
        ticket: Option<&str>,
    ) -> Result<VaultDeck, String> {
        let clean_ticket = ticket.map(|s| s.trim()).filter(|s| !s.is_empty());
        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.execute(
                "UPDATE decks SET host_addr_ticket = ?2 WHERE deck_id = ?1",
                params![deck_id.trim(), clean_ticket],
            )
            .map_err(|e| format!("Failed to update deck addr ticket: {e}"))?;
        }
        self.get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))
    }

    pub fn update_deck_host_endpoint(
        &self,
        deck_id: &str,
        host_endpoint_id: &str,
    ) -> Result<VaultDeck, String> {
        let clean_host = host_endpoint_id.trim();
        if clean_host.is_empty() {
            return Err("host_endpoint_id cannot be empty.".to_string());
        }
        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.execute(
                "UPDATE decks SET host_endpoint_id = ?2 WHERE deck_id = ?1",
                params![deck_id.trim(), clean_host],
            )
            .map_err(|e| format!("Failed to update deck host endpoint: {e}"))?;
        }
        self.get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))
    }

    pub fn load_decks(&self) -> Result<Vec<VaultDeck>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT deck_id, name, host_endpoint_id, invite_secret, is_host, channels_json, created_at, transport_mode, host_addr_ticket, description, allow_file_uploads, voice_channels_json
                 FROM decks ORDER BY created_at ASC, rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare load_decks: {e}"))?;

        let rows = stmt
            .query_map([], Self::deck_from_row)
            .map_err(|e| format!("Failed to query decks: {e}"))?;

        let mut decks = Vec::new();
        for row in rows {
            decks.push(row.map_err(|e| format!("Deck row error: {e}"))?);
        }
        Ok(decks)
    }

    pub fn get_deck(&self, deck_id: &str) -> Result<Option<VaultDeck>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.query_row(
            "SELECT deck_id, name, host_endpoint_id, invite_secret, is_host, channels_json, created_at, transport_mode, host_addr_ticket, description, allow_file_uploads, voice_channels_json
             FROM decks WHERE deck_id = ?1",
            params![deck_id.trim()],
            Self::deck_from_row,
        )
        .optional()
        .map_err(|e| format!("Failed to lookup deck: {e}"))
    }

    pub fn update_deck_metadata(
        &self,
        deck_id: &str,
        name: &str,
        description: &str,
        channels: &[String],
    ) -> Result<VaultDeck, String> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("Deck name cannot be empty.".to_string());
        }
        let clean_desc = description.trim();
        let mut norm_channels = Vec::new();
        for ch in channels {
            let slug = Self::normalize_channel_slug(ch);
            if !slug.is_empty() && !norm_channels.contains(&slug) {
                norm_channels.push(slug);
            }
        }
        if norm_channels.is_empty() {
            norm_channels.push("general".to_string());
        }
        let ch_json = serde_json::to_string(&norm_channels)
            .map_err(|e| format!("Channel JSON serialize error: {e}"))?;

        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            let changed = conn
                .execute(
                    "UPDATE decks SET name = ?2, description = ?3, channels_json = ?4 WHERE deck_id = ?1",
                    params![deck_id.trim(), clean_name, clean_desc, ch_json],
                )
                .map_err(|e| format!("Failed to update deck metadata: {e}"))?;
            if changed == 0 {
                return Err(format!("Deck not found: {deck_id}"));
            }
        }
        self.get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))
    }

    pub fn delete_deck_completely(&self, deck_id: &str) -> Result<(), String> {
        let clean_id = deck_id.trim();
        let mut conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Delete deck tx error: {e}"))?;
        for sql in [
            "DELETE FROM deck_reactions WHERE deck_id = ?1",
            "DELETE FROM deck_messages WHERE deck_id = ?1",
            "DELETE FROM deck_member_roles WHERE deck_id = ?1",
            "DELETE FROM deck_member_overrides WHERE deck_id = ?1",
            "DELETE FROM deck_roles WHERE deck_id = ?1",
            "DELETE FROM deck_members WHERE deck_id = ?1",
            "DELETE FROM banned_pubkeys WHERE deck_id = ?1",
            "DELETE FROM deck_mailbox WHERE deck_id = ?1",
            "DELETE FROM decks WHERE deck_id = ?1",
        ] {
            tx.execute(sql, params![clean_id])
                .map_err(|e| format!("Failed deleting deck data: {e}"))?;
        }
        tx.commit().map_err(|e| format!("Delete deck commit error: {e}"))?;
        Ok(())
    }

    pub fn add_deck_channel(&self, deck_id: &str, channel: &str) -> Result<VaultDeck, String> {
        let clean_ch = Self::normalize_channel_slug(channel);
        if clean_ch.is_empty() {
            return Err("Channel name cannot be empty.".to_string());
        }
        let mut deck = self
            .get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
        if !deck.channels.contains(&clean_ch) {
            deck.channels.push(clean_ch);
            let ch_json = serde_json::to_string(&deck.channels)
                .map_err(|e| format!("Channel JSON serialize error: {e}"))?;
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.execute(
                "UPDATE decks SET channels_json = ?2 WHERE deck_id = ?1",
                params![deck.deck_id, ch_json],
            )
            .map_err(|e| format!("Failed to update deck channels: {e}"))?;
        }
        Ok(deck)
    }

    pub fn save_deck_message(&self, msg: &VaultDeckMessage) -> Result<VaultDeckMessage, String> {
        self.save_deck_message_at(msg, now_unix_ms())
    }

    pub fn save_deck_message_at(
        &self,
        msg: &VaultDeckMessage,
        now_ms: i64,
    ) -> Result<VaultDeckMessage, String> {
        let clean_id = msg.id.trim();
        let clean_deck = msg.deck_id.trim();
        let clean_channel = Self::normalize_channel_slug(&msg.channel);
        if clean_id.is_empty() || clean_deck.is_empty() || clean_channel.is_empty() {
            return Err("Deck message id, deck_id, and channel are required.".to_string());
        }

        const SEVEN_DAYS_MS: i64 = 7 * 24 * 60 * 60 * 1000;
        let cutoff_ms = now_ms.saturating_sub(SEVEN_DAYS_MS);
        let att_json = serialize_attachments_json(&msg.attachments);

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT OR IGNORE INTO deck_messages
             (id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp, reply_to_id, embed_json, attachments_json, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                clean_id,
                clean_deck,
                clean_channel,
                msg.sender_pubkey.trim(),
                msg.sender_alias.trim(),
                msg.content,
                msg.timestamp,
                msg.reply_to_id.as_deref(),
                msg.embed_json.as_deref(),
                att_json,
                msg.expires_at,
            ],
        )
        .map_err(|e| format!("Failed to save deck message: {e}"))?;

        // Prune messages older than 7 days
        conn.execute(
            "DELETE FROM deck_messages WHERE deck_id = ?1 AND timestamp < ?2",
            params![clean_deck, cutoff_ms],
        )
        .map_err(|e| format!("Failed to prune expired deck messages: {e}"))?;

        // Enforce strict 500-message ring buffer cap per (deck_id, channel)
        conn.execute(
            "DELETE FROM deck_messages
             WHERE deck_id = ?1 AND channel = ?2
               AND rowid NOT IN (
                   SELECT rowid FROM deck_messages
                   WHERE deck_id = ?1 AND channel = ?2
                   ORDER BY timestamp DESC, rowid DESC
                   LIMIT 500
               )",
            params![clean_deck, clean_channel],
        )
        .map_err(|e| format!("Failed to enforce deck ring buffer: {e}"))?;

        // Clean up orphaned reactions for messages that rolled off the buffer
        conn.execute(
            "DELETE FROM deck_reactions
             WHERE deck_id = ?1
               AND message_id NOT IN (SELECT id FROM deck_messages WHERE deck_id = ?1)",
            params![clean_deck],
        )
        .map_err(|e| format!("Failed to clean up orphaned deck reactions: {e}"))?;

        Ok(VaultDeckMessage {
            id: clean_id.to_string(),
            deck_id: clean_deck.to_string(),
            channel: clean_channel,
            sender_pubkey: msg.sender_pubkey.trim().to_string(),
            sender_alias: msg.sender_alias.trim().to_string(),
            content: msg.content.clone(),
            timestamp: msg.timestamp,
            reply_to_id: msg.reply_to_id.clone(),
            embed_json: msg.embed_json.clone(),
            attachments: msg.attachments.clone(),
            expires_at: msg.expires_at,
        })
    }

    pub fn update_deck_attachment_state(
        &self,
        message_id: &str,
        deck_id: &str,
        transfer_id: &str,
        sha256_hex: Option<&str>,
        local_path: Option<&str>,
    ) -> Result<bool, String> {
        let clean_mid = message_id.trim();
        let clean_did = deck_id.trim();
        let clean_tid = transfer_id.trim();
        if clean_mid.is_empty() || clean_did.is_empty() || clean_tid.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let raw_opt: Option<String> = conn
            .query_row(
                "SELECT attachments_json FROM deck_messages WHERE id = ?1 AND deck_id = ?2",
                params![clean_mid, clean_did],
                |r| r.get(0),
            )
            .ok();
        let Some(raw) = raw_opt else {
            return Ok(false);
        };
        let mut atts = parse_attachments_json(&raw);
        let mut changed = false;
        for att in &mut atts {
            if att.transfer_id == clean_tid {
                if let Some(sha) = sha256_hex.filter(|s| !s.trim().is_empty()) {
                    att.sha256_hex = sha.trim().to_ascii_lowercase();
                    changed = true;
                }
                if let Some(path) = local_path.filter(|s| !s.trim().is_empty()) {
                    att.local_path = Some(path.to_string());
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok(false);
        }
        let updated_json = serialize_attachments_json(&atts);
        conn.execute(
            "UPDATE deck_messages SET attachments_json = ?1 WHERE id = ?2 AND deck_id = ?3",
            params![updated_json, clean_mid, clean_did],
        )
        .map_err(|e| format!("Failed to update deck attachment state: {e}"))?;
        Ok(true)
    }

    pub fn has_deck_attachment_saved(
        &self,
        message_id: &str,
        deck_id: &str,
        transfer_id: &str,
    ) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        let raw_opt: Option<String> = conn
            .query_row(
                "SELECT attachments_json FROM deck_messages WHERE id = ?1 AND deck_id = ?2",
                params![message_id.trim(), deck_id.trim()],
                |r| r.get(0),
            )
            .ok();
        let Some(raw) = raw_opt else {
            return false;
        };
        parse_attachments_json(&raw)
            .iter()
            .any(|a| a.transfer_id == transfer_id.trim() && a.local_path.as_deref().map(|p| !p.is_empty()).unwrap_or(false))
    }

    pub fn load_deck_messages(
        &self,
        deck_id: &str,
        channel: &str,
        limit: u32,
    ) -> Result<Vec<VaultDeckMessage>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = limit.min(500) as i64;
        let clean_channel = Self::normalize_channel_slug(channel);
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp, reply_to_id, embed_json, attachments_json, expires_at
                 FROM (
                     SELECT id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp, reply_to_id, embed_json, attachments_json, expires_at, rowid
                     FROM deck_messages
                     WHERE deck_id = ?1 AND channel = ?2
                     ORDER BY timestamp DESC, rowid DESC
                     LIMIT ?3
                 )
                 ORDER BY timestamp ASC, rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare load_deck_messages: {e}"))?;

        let rows = stmt
            .query_map(params![deck_id.trim(), clean_channel, capped], |r| {
                let raw_att: String = r.get::<_, Option<String>>(9)?.unwrap_or_else(|| "[]".to_string());
                Ok(VaultDeckMessage {
                    id: r.get(0)?,
                    deck_id: r.get(1)?,
                    channel: r.get(2)?,
                    sender_pubkey: r.get(3)?,
                    sender_alias: r.get(4)?,
                    content: r.get(5)?,
                    timestamp: r.get(6)?,
                    reply_to_id: r.get(7)?,
                    embed_json: r.get(8)?,
                    attachments: parse_attachments_json(&raw_att),
                    expires_at: r.get(10)?,
                })
            })
            .map_err(|e| format!("Failed to query deck messages: {e}"))?;

        let mut msgs = Vec::new();
        for row in rows {
            msgs.push(row.map_err(|e| format!("Deck message row error: {e}"))?);
        }
        Ok(msgs)
    }

    pub fn load_deck_sync_messages(
        &self,
        deck_id: &str,
        since_ts: i64,
        limit: u32,
    ) -> Result<Vec<VaultDeckMessage>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = limit.min(500) as i64;
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp, reply_to_id, embed_json, attachments_json, expires_at
                 FROM (
                     SELECT id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp, reply_to_id, embed_json, attachments_json, expires_at, rowid
                     FROM deck_messages
                     WHERE deck_id = ?1 AND timestamp > ?2
                     ORDER BY timestamp DESC, rowid DESC
                     LIMIT ?3
                 )
                 ORDER BY timestamp ASC, rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare load_deck_sync_messages: {e}"))?;

        let rows = stmt
            .query_map(params![deck_id.trim(), since_ts, capped], |r| {
                let raw_att: String = r.get::<_, Option<String>>(9)?.unwrap_or_else(|| "[]".to_string());
                Ok(VaultDeckMessage {
                    id: r.get(0)?,
                    deck_id: r.get(1)?,
                    channel: r.get(2)?,
                    sender_pubkey: r.get(3)?,
                    sender_alias: r.get(4)?,
                    content: r.get(5)?,
                    timestamp: r.get(6)?,
                    reply_to_id: r.get(7)?,
                    embed_json: r.get(8)?,
                    attachments: parse_attachments_json(&raw_att),
                    expires_at: r.get(10)?,
                })
            })
            .map_err(|e| format!("Failed to query sync deck messages: {e}"))?;

        let mut msgs = Vec::new();
        for row in rows {
            msgs.push(row.map_err(|e| format!("Deck sync row error: {e}"))?);
        }
        Ok(msgs)
    }

    pub fn upsert_deck_member(
        &self,
        deck_id: &str,
        pubkey: &str,
        alias: &str,
        default_role: &str,
    ) -> Result<VaultDeckMember, String> {
        if !is_valid_deck_role(default_role) {
            return Err(format!("Invalid deck role: {default_role}"));
        }
        let clean_deck = deck_id.trim();
        let clean_pub = pubkey.trim();
        if clean_deck.is_empty() || clean_pub.is_empty() {
            return Err("Deck id and member pubkey cannot be empty.".to_string());
        }
        let clean_alias = {
            let trimmed = alias.trim();
            if trimmed.is_empty() {
                "operator"
            } else {
                trimmed
            }
        };
        let now = now_unix_secs();

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT INTO deck_members (deck_id, pubkey, alias, role, muted_until, banned, joined_at)
             VALUES (?1, ?2, ?3, ?4, NULL, 0, ?5)
             ON CONFLICT(deck_id, pubkey) DO UPDATE SET
                 alias = CASE WHEN excluded.alias != '' THEN excluded.alias ELSE deck_members.alias END,
                 role = CASE WHEN excluded.role = 'owner' THEN 'owner' ELSE deck_members.role END",
            params![clean_deck, clean_pub, clean_alias, default_role, now],
        )
        .map_err(|e| format!("Failed to upsert deck member: {e}"))?;

        if default_role == "owner" {
            let _ = conn.execute(
                "UPDATE decks SET owner_pubkey = ?1 WHERE deck_id = ?2 AND (owner_pubkey IS NULL OR owner_pubkey = '')",
                params![canonical_ed25519_pubkey(clean_pub), clean_deck],
            );
        }

        conn.query_row(
            "SELECT deck_id, pubkey, alias, role, muted_until, banned, joined_at
             FROM deck_members WHERE deck_id = ?1 AND pubkey = ?2",
            params![clean_deck, clean_pub],
            |r| {
                Ok(VaultDeckMember {
                    deck_id: r.get(0)?,
                    pubkey: r.get(1)?,
                    alias: r.get(2)?,
                    role: r.get(3)?,
                    muted_until: r.get(4)?,
                    banned: r.get::<_, i64>(5)? != 0,
                    joined_at: r.get(6)?,
                })
            },
        )
        .map_err(|e| format!("Failed to reload deck member: {e}"))
    }

    pub fn load_deck_members(&self, deck_id: &str) -> Result<Vec<VaultDeckMember>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::query_deck_members_with_conn(&conn, deck_id.trim())
    }

    fn query_deck_members_with_conn(
        conn: &Connection,
        deck_id: &str,
    ) -> Result<Vec<VaultDeckMember>, String> {
        let mut stmt = conn
            .prepare(
                "SELECT deck_id, pubkey, alias, role, muted_until, banned, joined_at
                 FROM deck_members
                 WHERE deck_id = ?1
                 ORDER BY
                     CASE role
                         WHEN 'owner' THEN 4
                         WHEN 'admin' THEN 3
                         WHEN 'mod' THEN 2
                         ELSE 1
                     END DESC,
                     joined_at ASC",
            )
            .map_err(|e| format!("Failed to prepare load_deck_members: {e}"))?;

        let rows = stmt
            .query_map(params![deck_id], |r| {
                Ok(VaultDeckMember {
                    deck_id: r.get(0)?,
                    pubkey: r.get(1)?,
                    alias: r.get(2)?,
                    role: r.get(3)?,
                    muted_until: r.get(4)?,
                    banned: r.get::<_, i64>(5)? != 0,
                    joined_at: r.get(6)?,
                })
            })
            .map_err(|e| format!("Failed to query deck members: {e}"))?;

        let mut members = Vec::new();
        for row in rows {
            members.push(row.map_err(|e| format!("Deck member row error: {e}"))?);
        }
        Ok(members)
    }

    pub fn replace_deck_members(
        &self,
        deck_id: &str,
        members: &[VaultDeckMember],
    ) -> Result<(), String> {
        let clean_deck = deck_id.trim();
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "DELETE FROM deck_members WHERE deck_id = ?1",
            params![clean_deck],
        )
        .map_err(|e| format!("Failed to clear deck members: {e}"))?;

        for m in members {
            let role = if is_valid_deck_role(&m.role) {
                m.role.as_str()
            } else {
                "member"
            };
            conn.execute(
                "INSERT OR REPLACE INTO deck_members
                 (deck_id, pubkey, alias, role, muted_until, banned, joined_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    clean_deck,
                    m.pubkey.trim(),
                    m.alias.trim(),
                    role,
                    m.muted_until,
                    if m.banned { 1i64 } else { 0i64 },
                    m.joined_at,
                ],
            )
            .map_err(|e| format!("Failed to insert synced deck member: {e}"))?;
        }
        Ok(())
    }

    pub fn get_deck_member(
        &self,
        deck_id: &str,
        pubkey: &str,
    ) -> Result<Option<VaultDeckMember>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::query_single_member_with_conn(&conn, deck_id.trim(), pubkey.trim())
    }

    fn query_single_member_with_conn(
        conn: &Connection,
        deck_id: &str,
        pubkey: &str,
    ) -> Result<Option<VaultDeckMember>, String> {
        conn.query_row(
            "SELECT deck_id, pubkey, alias, role, muted_until, banned, joined_at
             FROM deck_members WHERE deck_id = ?1 AND pubkey = ?2",
            params![deck_id, pubkey],
            |r| {
                Ok(VaultDeckMember {
                    deck_id: r.get(0)?,
                    pubkey: r.get(1)?,
                    alias: r.get(2)?,
                    role: r.get(3)?,
                    muted_until: r.get(4)?,
                    banned: r.get::<_, i64>(5)? != 0,
                    joined_at: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|e| format!("Failed to lookup deck member: {e}"))
    }

    pub fn is_pubkey_banned(&self, deck_id: &str, pubkey: &str) -> Result<bool, String> {
        let clean_deck = deck_id.trim();
        let clean_pub = canonical_ed25519_pubkey(pubkey);
        let raw_pub = pubkey.trim();
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let in_ban_table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM banned_pubkeys WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                params![clean_deck, &clean_pub, raw_pub],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed checking banned_pubkeys: {e}"))?;
        if in_ban_table > 0 {
            return Ok(true);
        }
        let in_members_banned: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM deck_members WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3) AND banned = 1",
                params![clean_deck, &clean_pub, raw_pub],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed checking deck_members ban: {e}"))?;
        Ok(in_members_banned > 0)
    }

    pub fn load_banned_pubkeys(&self, deck_id: &str) -> Result<Vec<String>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare("SELECT pubkey FROM banned_pubkeys WHERE deck_id = ?1 ORDER BY banned_at DESC")
            .map_err(|e| format!("Failed preparing load_banned_pubkeys: {e}"))?;
        let rows = stmt
            .query_map(params![deck_id.trim()], |r| r.get::<_, String>(0))
            .map_err(|e| format!("Failed querying banned_pubkeys: {e}"))?;
        let mut list = Vec::new();
        for row in rows {
            list.push(row.map_err(|e| e.to_string())?);
        }
        Ok(list)
    }

    pub fn ensure_member_can_post(
        &self,
        deck_id: &str,
        pubkey: &str,
        now_secs: i64,
    ) -> Result<(), String> {
        if self.is_pubkey_banned(deck_id, pubkey)? {
            return Err("DECK_BANNED: You are banned from this Deck.".to_string());
        }
        if let Some(member) = self.get_deck_member(deck_id, pubkey)? {
            if member.banned {
                return Err("DECK_BANNED: You are banned from this Deck.".to_string());
            }
            if let Some(until) = member.muted_until {
                if until > now_secs {
                    return Err(format!(
                        "You are timed out in this Deck for {}s.",
                        until - now_secs
                    ));
                }
            }
        } else {
            let member_count = self.load_deck_members(deck_id)?.len();
            if member_count > 0 {
                return Err("DECK_KICKED: You are not an active member of this Deck.".to_string());
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------------
    // Custom Roles, Granular Permissions, Overrides & Voice Channels
    // ---------------------------------------------------------------------

    fn sanitize_role_color(raw: &str) -> String {
        let t = raw.trim();
        if t.len() == 7 && t.starts_with('#') && t[1..].chars().all(|c| c.is_ascii_hexdigit()) {
            t.to_ascii_lowercase()
        } else {
            "#38bdf8".to_string()
        }
    }

    fn seed_default_roles_with_conn(conn: &Connection, deck_id: &str) -> Result<(), String> {
        let defaults: [(&str, &str, &str, i64, DeckPermissions); 4] = [
            ("owner", "Owner", "#f59e0b", 100, DeckPermissions::all()),
            ("admin", "Admin", "#38bdf8", 80, DeckPermissions::all()),
            ("mod", "Moderator", "#a78bfa", 50, DeckPermissions::default_mod()),
            ("member", "@everyone", "#94a3b8", 0, DeckPermissions::default_member()),
        ];
        for (role_id, name, color, pos, perms) in defaults {
            let perms_json = serde_json::to_string(&perms)
                .map_err(|e| format!("Failed serializing default role perms: {e}"))?;
            conn.execute(
                "INSERT OR IGNORE INTO deck_roles (deck_id, role_id, name, color, position, permissions_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![deck_id, role_id, name, color, pos, perms_json],
            )
            .map_err(|e| format!("Failed seeding default role {role_id}: {e}"))?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn ensure_default_roles(&self, deck_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::seed_default_roles_with_conn(&conn, deck_id.trim())
    }

    fn query_deck_roles_with_conn(
        conn: &Connection,
        deck_id: &str,
    ) -> Result<Vec<VaultDeckRole>, String> {
        Self::seed_default_roles_with_conn(conn, deck_id)?;
        let mut stmt = conn
            .prepare(
                "SELECT deck_id, role_id, name, color, position, permissions_json
                 FROM deck_roles WHERE deck_id = ?1
                 ORDER BY position DESC, name ASC",
            )
            .map_err(|e| format!("Failed preparing load_deck_roles: {e}"))?;
        let rows = stmt
            .query_map(params![deck_id], |r| {
                let perms_raw: String = r.get(5)?;
                let permissions: DeckPermissions =
                    serde_json::from_str(&perms_raw).unwrap_or_default();
                Ok(VaultDeckRole {
                    deck_id: r.get(0)?,
                    role_id: r.get(1)?,
                    name: r.get(2)?,
                    color: r.get(3)?,
                    position: r.get(4)?,
                    permissions,
                })
            })
            .map_err(|e| format!("Failed querying deck_roles: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn query_deck_member_roles_with_conn(
        conn: &Connection,
        deck_id: &str,
    ) -> Result<Vec<VaultDeckMemberRole>, String> {
        let mut stmt = conn
            .prepare(
                "SELECT deck_id, pubkey, role_id FROM deck_member_roles
                 WHERE deck_id = ?1 ORDER BY pubkey ASC, role_id ASC",
            )
            .map_err(|e| format!("Failed preparing deck_member_roles: {e}"))?;
        let rows = stmt
            .query_map(params![deck_id], |r| {
                Ok(VaultDeckMemberRole {
                    deck_id: r.get(0)?,
                    pubkey: r.get(1)?,
                    role_id: r.get(2)?,
                })
            })
            .map_err(|e| format!("Failed querying deck_member_roles: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn query_deck_member_overrides_with_conn(
        conn: &Connection,
        deck_id: &str,
    ) -> Result<Vec<VaultDeckMemberOverride>, String> {
        let mut stmt = conn
            .prepare(
                "SELECT deck_id, pubkey, allow_json, deny_json FROM deck_member_overrides
                 WHERE deck_id = ?1 ORDER BY pubkey ASC",
            )
            .map_err(|e| format!("Failed preparing deck_member_overrides: {e}"))?;
        let rows = stmt
            .query_map(params![deck_id], |r| {
                let allow_raw: String = r.get(2)?;
                let deny_raw: String = r.get(3)?;
                Ok(VaultDeckMemberOverride {
                    deck_id: r.get(0)?,
                    pubkey: r.get(1)?,
                    allow: serde_json::from_str(&allow_raw).unwrap_or_default(),
                    deny: serde_json::from_str(&deny_raw).unwrap_or_default(),
                })
            })
            .map_err(|e| format!("Failed querying deck_member_overrides: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn resolve_member_permissions_with_conn(
        conn: &Connection,
        deck_id: &str,
        pubkey: &str,
    ) -> Result<DeckPermissions, String> {
        let clean_deck = deck_id.trim();
        let canon_pk = canonical_ed25519_pubkey(pubkey);
        Self::seed_default_roles_with_conn(conn, clean_deck)?;

        let allow_file_uploads: bool = conn
            .query_row(
                "SELECT COALESCE(allow_file_uploads, 1) FROM decks WHERE deck_id = ?1",
                params![clean_deck],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )
            .optional()
            .map_err(|e| format!("Failed checking allow_file_uploads: {e}"))?
            .unwrap_or(true);

        let member_opt = Self::query_single_member_with_conn(conn, clean_deck, &canon_pk)?;
        // 1. Owner always has all permissions (bypasses denies and global toggles).
        if let Some(ref mem) = member_opt {
            if mem.role == "owner" {
                return Ok(DeckPermissions::all());
            }
            if mem.banned {
                return Ok(DeckPermissions::default());
            }
        }
        let is_banned: bool = conn
            .query_row(
                "SELECT 1 FROM banned_pubkeys WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3) LIMIT 1",
                params![clean_deck, &canon_pk, pubkey.trim()],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| format!("Failed checking banned_pubkeys: {e}"))?
            .unwrap_or(false);
        if is_banned {
            return Ok(DeckPermissions::default());
        }

        let roles = Self::query_deck_roles_with_conn(conn, clean_deck)?;
        let role_map: std::collections::HashMap<&str, &VaultDeckRole> =
            roles.iter().map(|r| (r.role_id.as_str(), r)).collect();

        // 2. Start with @everyone / 'member' base role permissions.
        let mut perms = role_map
            .get("member")
            .map(|r| r.permissions.clone())
            .unwrap_or_else(DeckPermissions::default_member);

        // 3. OR together legacy role row (if admin/mod) and all assigned custom roles.
        if let Some(ref mem) = member_opt {
            if mem.role != "member" {
                if let Some(legacy_role) = role_map.get(mem.role.as_str()) {
                    perms.merge_or(&legacy_role.permissions);
                }
            }
        }

        let mut stmt = conn
            .prepare(
                "SELECT role_id FROM deck_member_roles WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
            )
            .map_err(|e| format!("Failed preparing member role lookup: {e}"))?;
        let assigned_rows = stmt
            .query_map(params![clean_deck, &canon_pk, pubkey.trim()], |r| r.get::<_, String>(0))
            .map_err(|e| format!("Failed querying member roles: {e}"))?;
        for row in assigned_rows {
            if let Ok(rid) = row {
                if let Some(r) = role_map.get(rid.as_str()) {
                    perms.merge_or(&r.permissions);
                }
            }
        }

        // 4. Apply per-user allow and deny overrides (deny beats allow for that user).
        let override_opt: Option<(String, String)> = conn
            .query_row(
                "SELECT allow_json, deny_json FROM deck_member_overrides
                 WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                params![clean_deck, &canon_pk, pubkey.trim()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("Failed querying member override: {e}"))?;
        if let Some((allow_raw, deny_raw)) = override_opt {
            let allow: DeckPermissions = serde_json::from_str(&allow_raw).unwrap_or_default();
            let deny: DeckPermissions = serde_json::from_str(&deny_raw).unwrap_or_default();
            perms.apply_overrides(&allow, &deny);
        }

        // 5. Enforce Deck-wide allow_file_uploads == false on all non-owners.
        if !allow_file_uploads {
            perms.upload_files = false;
        }

        Ok(perms)
    }

    pub fn resolve_member_permissions(
        &self,
        deck_id: &str,
        pubkey: &str,
    ) -> Result<DeckPermissions, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::resolve_member_permissions_with_conn(&conn, deck_id, pubkey)
    }

    #[allow(dead_code)]
    pub fn load_deck_roles(&self, deck_id: &str) -> Result<Vec<VaultDeckRole>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::query_deck_roles_with_conn(&conn, deck_id.trim())
    }

    pub fn create_deck_role(
        &self,
        deck_id: &str,
        name: &str,
        color: &str,
        position: i64,
        permissions: &DeckPermissions,
    ) -> Result<VaultDeckRole, String> {
        let clean_deck = deck_id.trim();
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("Role name cannot be empty.".to_string());
        }
        let clean_color = Self::sanitize_role_color(color);
        let role_id = format!("role_{}", rand::random::<u32>());
        let perms_json = serde_json::to_string(permissions)
            .map_err(|e| format!("Failed serializing role permissions: {e}"))?;

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::seed_default_roles_with_conn(&conn, clean_deck)?;
        conn.execute(
            "INSERT INTO deck_roles (deck_id, role_id, name, color, position, permissions_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![clean_deck, &role_id, clean_name, &clean_color, position, perms_json],
        )
        .map_err(|e| format!("Failed creating role: {e}"))?;

        Ok(VaultDeckRole {
            deck_id: clean_deck.to_string(),
            role_id,
            name: clean_name.to_string(),
            color: clean_color,
            position,
            permissions: permissions.clone(),
        })
    }

    pub fn update_deck_role(
        &self,
        deck_id: &str,
        role_id: &str,
        name: &str,
        color: &str,
        position: i64,
        permissions: &DeckPermissions,
    ) -> Result<VaultDeckRole, String> {
        let clean_deck = deck_id.trim();
        let clean_role = role_id.trim();
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("Role name cannot be empty.".to_string());
        }
        let clean_color = Self::sanitize_role_color(color);
        let effective_perms = if clean_role == "owner" {
            DeckPermissions::all()
        } else {
            permissions.clone()
        };
        let perms_json = serde_json::to_string(&effective_perms)
            .map_err(|e| format!("Failed serializing role permissions: {e}"))?;

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::seed_default_roles_with_conn(&conn, clean_deck)?;
        let changed = conn
            .execute(
                "UPDATE deck_roles SET name = ?3, color = ?4, position = ?5, permissions_json = ?6
                 WHERE deck_id = ?1 AND role_id = ?2",
                params![clean_deck, clean_role, clean_name, &clean_color, position, perms_json],
            )
            .map_err(|e| format!("Failed updating role: {e}"))?;
        if changed == 0 {
            return Err(format!("Role not found: {clean_role}"));
        }
        Ok(VaultDeckRole {
            deck_id: clean_deck.to_string(),
            role_id: clean_role.to_string(),
            name: clean_name.to_string(),
            color: clean_color,
            position,
            permissions: effective_perms,
        })
    }

    pub fn delete_deck_role(&self, deck_id: &str, role_id: &str) -> Result<(), String> {
        let clean_deck = deck_id.trim();
        let clean_role = role_id.trim();
        if is_builtin_role_id(clean_role) {
            return Err("Built-in roles (owner, admin, mod, member) cannot be deleted.".to_string());
        }
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "DELETE FROM deck_member_roles WHERE deck_id = ?1 AND role_id = ?2",
            params![clean_deck, clean_role],
        )
        .map_err(|e| format!("Failed clearing role assignments: {e}"))?;
        conn.execute(
            "DELETE FROM deck_roles WHERE deck_id = ?1 AND role_id = ?2",
            params![clean_deck, clean_role],
        )
        .map_err(|e| format!("Failed deleting role: {e}"))?;
        Ok(())
    }

    pub fn assign_member_role(
        &self,
        deck_id: &str,
        pubkey: &str,
        role_id: &str,
        assigned: bool,
    ) -> Result<Vec<VaultDeckMemberRole>, String> {
        let clean_deck = deck_id.trim();
        let canon_pk = canonical_ed25519_pubkey(pubkey);
        let clean_role = role_id.trim();
        if canon_pk.is_empty() || clean_role.is_empty() {
            return Err("pubkey and role_id are required.".to_string());
        }
        if clean_role == "owner" {
            return Err("Cannot manually assign or remove the 'owner' role.".to_string());
        }
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        Self::seed_default_roles_with_conn(&conn, clean_deck)?;
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM deck_roles WHERE deck_id = ?1 AND role_id = ?2",
                params![clean_deck, clean_role],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed verifying role exists: {e}"))?;
        if exists == 0 {
            return Err(format!("Role not found: {clean_role}"));
        }
        if assigned {
            conn.execute(
                "INSERT OR IGNORE INTO deck_member_roles (deck_id, pubkey, role_id)
                 VALUES (?1, ?2, ?3)",
                params![clean_deck, &canon_pk, clean_role],
            )
            .map_err(|e| format!("Failed assigning role: {e}"))?;
        } else {
            conn.execute(
                "DELETE FROM deck_member_roles WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3) AND role_id = ?4",
                params![clean_deck, &canon_pk, pubkey.trim(), clean_role],
            )
            .map_err(|e| format!("Failed removing role: {e}"))?;
        }
        Self::query_deck_member_roles_with_conn(&conn, clean_deck)
    }

    pub fn set_member_override(
        &self,
        deck_id: &str,
        pubkey: &str,
        allow: &DeckPermissions,
        deny: &DeckPermissions,
    ) -> Result<Vec<VaultDeckMemberOverride>, String> {
        let clean_deck = deck_id.trim();
        let canon_pk = canonical_ed25519_pubkey(pubkey);
        if canon_pk.is_empty() {
            return Err("pubkey is required.".to_string());
        }
        let empty = DeckPermissions::default();
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        if allow == &empty && deny == &empty {
            conn.execute(
                "DELETE FROM deck_member_overrides WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                params![clean_deck, &canon_pk, pubkey.trim()],
            )
            .map_err(|e| format!("Failed clearing member override: {e}"))?;
        } else {
            let allow_json = serde_json::to_string(allow)
                .map_err(|e| format!("Failed serializing allow override: {e}"))?;
            let deny_json = serde_json::to_string(deny)
                .map_err(|e| format!("Failed serializing deny override: {e}"))?;
            conn.execute(
                "INSERT INTO deck_member_overrides (deck_id, pubkey, allow_json, deny_json)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(deck_id, pubkey) DO UPDATE SET
                     allow_json = excluded.allow_json,
                     deny_json = excluded.deny_json",
                params![clean_deck, &canon_pk, allow_json, deny_json],
            )
            .map_err(|e| format!("Failed saving member override: {e}"))?;
        }
        Self::query_deck_member_overrides_with_conn(&conn, clean_deck)
    }

    pub fn update_deck_settings(
        &self,
        deck_id: &str,
        name: &str,
        description: &str,
        allow_file_uploads: bool,
    ) -> Result<VaultDeck, String> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("Deck name cannot be empty.".to_string());
        }
        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            let changed = conn
                .execute(
                    "UPDATE decks SET name = ?2, description = ?3, allow_file_uploads = ?4 WHERE deck_id = ?1",
                    params![
                        deck_id.trim(),
                        clean_name,
                        description.trim(),
                        if allow_file_uploads { 1i64 } else { 0i64 }
                    ],
                )
                .map_err(|e| format!("Failed updating deck settings: {e}"))?;
            if changed == 0 {
                return Err(format!("Deck not found: {deck_id}"));
            }
        }
        self.get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))
    }

    pub fn add_deck_voice_channel(
        &self,
        deck_id: &str,
        channel: &str,
    ) -> Result<VaultDeck, String> {
        let deck = self
            .get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
        if deck.transport_mode != "live" {
            return Err("Voice channels are strictly disabled on Ghost Decks.".to_string());
        }
        let slug = Self::normalize_channel_slug(channel);
        if slug.is_empty() {
            return Err("Voice channel name cannot be empty.".to_string());
        }
        let mut vcs = deck.voice_channels;
        if !vcs.contains(&slug) {
            vcs.push(slug);
        }
        let vc_json = serde_json::to_string(&vcs)
            .map_err(|e| format!("Voice channel JSON error: {e}"))?;
        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.execute(
                "UPDATE decks SET voice_channels_json = ?2 WHERE deck_id = ?1",
                params![deck.deck_id, vc_json],
            )
            .map_err(|e| format!("Failed saving voice channel: {e}"))?;
        }
        self.get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))
    }

    pub fn delete_deck_voice_channel(
        &self,
        deck_id: &str,
        channel: &str,
    ) -> Result<VaultDeck, String> {
        let deck = self
            .get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))?;
        if deck.transport_mode != "live" {
            return Err("Voice channels are strictly disabled on Ghost Decks.".to_string());
        }
        let slug = Self::normalize_channel_slug(channel);
        let mut vcs = deck.voice_channels;
        vcs.retain(|c| c != &slug);
        if vcs.is_empty() {
            return Err("A Live Deck must keep at least one voice channel.".to_string());
        }
        let vc_json = serde_json::to_string(&vcs)
            .map_err(|e| format!("Voice channel JSON error: {e}"))?;
        {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.execute(
                "UPDATE decks SET voice_channels_json = ?2 WHERE deck_id = ?1",
                params![deck.deck_id, vc_json],
            )
            .map_err(|e| format!("Failed removing voice channel: {e}"))?;
        }
        self.get_deck(deck_id)?
            .ok_or_else(|| format!("Deck not found: {deck_id}"))
    }

    pub fn load_permissions_snapshot(
        &self,
        deck_id: &str,
    ) -> Result<DeckPermissionsSnapshot, String> {
        let clean_deck = deck_id.trim();
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let (allow_file_uploads, voice_channels): (bool, Vec<String>) = conn
            .query_row(
                "SELECT COALESCE(allow_file_uploads, 1), COALESCE(voice_channels_json, '[\"voice-1\"]'), transport_mode
                 FROM decks WHERE deck_id = ?1",
                params![clean_deck],
                |r| {
                    let allow = r.get::<_, i64>(0)? != 0;
                    let raw_vc: String = r.get(1)?;
                    let mode: String = r.get(2)?;
                    let mut vcs: Vec<String> = serde_json::from_str(&raw_vc)
                        .unwrap_or_else(|_| vec!["voice-1".to_string()]);
                    if mode.eq_ignore_ascii_case("ghost") {
                        vcs.clear();
                    }
                    Ok((allow, vcs))
                },
            )
            .optional()
            .map_err(|e| format!("Failed loading deck settings for snapshot: {e}"))?
            .ok_or_else(|| format!("Deck not found: {clean_deck}"))?;
        let roles = Self::query_deck_roles_with_conn(&conn, clean_deck)?;
        let member_roles = Self::query_deck_member_roles_with_conn(&conn, clean_deck)?;
        let overrides = Self::query_deck_member_overrides_with_conn(&conn, clean_deck)?;
        Ok(DeckPermissionsSnapshot {
            deck_id: clean_deck.to_string(),
            roles,
            member_roles,
            overrides,
            allow_file_uploads,
            voice_channels,
        })
    }

    pub fn apply_permissions_snapshot(
        &self,
        snapshot: &DeckPermissionsSnapshot,
    ) -> Result<(), String> {
        let clean_deck = snapshot.deck_id.trim();
        let mut conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Permissions snapshot tx error: {e}"))?;

        tx.execute("DELETE FROM deck_roles WHERE deck_id = ?1", params![clean_deck])
            .map_err(|e| format!("Failed clearing deck_roles: {e}"))?;
        for r in &snapshot.roles {
            let perms_json = serde_json::to_string(&r.permissions)
                .map_err(|e| format!("Failed serializing role perms: {e}"))?;
            tx.execute(
                "INSERT OR REPLACE INTO deck_roles (deck_id, role_id, name, color, position, permissions_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![clean_deck, &r.role_id, &r.name, &r.color, r.position, perms_json],
            )
            .map_err(|e| format!("Failed inserting role: {e}"))?;
        }
        if snapshot.roles.is_empty() {
            Self::seed_default_roles_with_conn(&tx, clean_deck)?;
        }

        tx.execute(
            "DELETE FROM deck_member_roles WHERE deck_id = ?1",
            params![clean_deck],
        )
        .map_err(|e| format!("Failed clearing deck_member_roles: {e}"))?;
        for mr in &snapshot.member_roles {
            tx.execute(
                "INSERT OR IGNORE INTO deck_member_roles (deck_id, pubkey, role_id)
                 VALUES (?1, ?2, ?3)",
                params![clean_deck, canonical_ed25519_pubkey(&mr.pubkey), &mr.role_id],
            )
            .map_err(|e| format!("Failed inserting member role: {e}"))?;
        }

        tx.execute(
            "DELETE FROM deck_member_overrides WHERE deck_id = ?1",
            params![clean_deck],
        )
        .map_err(|e| format!("Failed clearing deck_member_overrides: {e}"))?;
        for ov in &snapshot.overrides {
            let allow_json = serde_json::to_string(&ov.allow)
                .map_err(|e| format!("Failed serializing allow override: {e}"))?;
            let deny_json = serde_json::to_string(&ov.deny)
                .map_err(|e| format!("Failed serializing deny override: {e}"))?;
            tx.execute(
                "INSERT OR REPLACE INTO deck_member_overrides (deck_id, pubkey, allow_json, deny_json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![clean_deck, canonical_ed25519_pubkey(&ov.pubkey), allow_json, deny_json],
            )
            .map_err(|e| format!("Failed inserting member override: {e}"))?;
        }

        let vc_json = serde_json::to_string(&snapshot.voice_channels)
            .map_err(|e| format!("Voice channel JSON error: {e}"))?;
        tx.execute(
            "UPDATE decks SET allow_file_uploads = ?2, voice_channels_json = CASE WHEN transport_mode = 'ghost' THEN '[]' ELSE ?3 END
             WHERE deck_id = ?1",
            params![
                clean_deck,
                if snapshot.allow_file_uploads { 1i64 } else { 0i64 },
                vc_json
            ],
        )
        .map_err(|e| format!("Failed updating deck settings from snapshot: {e}"))?;

        tx.commit()
            .map_err(|e| format!("Permissions snapshot commit error: {e}"))?;
        Ok(())
    }

    pub fn set_member_role(
        &self,
        deck_id: &str,
        actor_pubkey: &str,
        target_pubkey: &str,
        new_role: &str,
    ) -> Result<Vec<VaultDeckMember>, String> {
        if !matches!(new_role, "admin" | "mod" | "member") {
            return Err("Role must be 'admin', 'mod', or 'member'.".to_string());
        }
        let clean_deck = deck_id.trim();
        let clean_actor = actor_pubkey.trim();
        let clean_target = target_pubkey.trim();
        if clean_actor == clean_target {
            return Err("Cannot change your own role.".to_string());
        }

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let actor = Self::query_single_member_with_conn(&conn, clean_deck, clean_actor)?
            .ok_or_else(|| "Actor is not a member of this Deck.".to_string())?;
        if actor.banned || !matches!(actor.role.as_str(), "owner" | "admin") {
            return Err("Only 'owner' or 'admin' can change member roles.".to_string());
        }

        let target = Self::query_single_member_with_conn(&conn, clean_deck, clean_target)?
            .ok_or_else(|| "Target member not found in this Deck.".to_string())?;
        if role_rank(&actor.role) <= role_rank(&target.role) {
            return Err("Cannot modify role of an equal or higher-ranked member.".to_string());
        }
        if actor.role != "owner" && role_rank(&actor.role) <= role_rank(new_role) {
            return Err("Admins can only assign 'mod' or 'member' roles.".to_string());
        }

        conn.execute(
            "UPDATE deck_members SET role = ?3 WHERE deck_id = ?1 AND pubkey = ?2",
            params![clean_deck, clean_target, new_role],
        )
        .map_err(|e| format!("Failed to update member role: {e}"))?;

        Self::query_deck_members_with_conn(&conn, clean_deck)
    }

    pub fn moderate_member(
        &self,
        deck_id: &str,
        actor_pubkey: &str,
        target_pubkey: &str,
        action: &str,
        duration_secs: Option<i64>,
    ) -> Result<Vec<VaultDeckMember>, String> {
        let clean_deck = deck_id.trim();
        let clean_actor = actor_pubkey.trim();
        let clean_target = target_pubkey.trim();
        if clean_actor == clean_target {
            return Err("Cannot moderate yourself.".to_string());
        }
        if !matches!(action, "kick" | "ban" | "unban" | "timeout") {
            return Err(format!("Unsupported moderation action: {action}"));
        }

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let actor = Self::query_single_member_with_conn(&conn, clean_deck, clean_actor)?
            .ok_or_else(|| "Actor is not a member of this Deck.".to_string())?;
        if actor.banned {
            return Err("Banned members cannot moderate.".to_string());
        }
        let perms = Self::resolve_member_permissions_with_conn(&conn, clean_deck, clean_actor)?;
        let allowed = match action {
            "kick" => perms.kick_members,
            "ban" | "unban" => perms.ban_members,
            "timeout" => perms.timeout_members,
            _ => false,
        };
        if !allowed {
            return Err(format!("Insufficient permissions to {action} members."));
        }

        let target_opt = Self::query_single_member_with_conn(&conn, clean_deck, clean_target)?;
        if let Some(ref target) = target_opt {
            if role_rank(&actor.role) <= role_rank(&target.role) {
                return Err("Cannot moderate an equal or higher-ranked member.".to_string());
            }
        } else if action != "unban" {
            return Err("Target member not found in this Deck.".to_string());
        }

        let canonical_target = canonical_ed25519_pubkey(clean_target);
        match action {
            "kick" => {
                conn.execute(
                    "DELETE FROM deck_members WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                    params![clean_deck, clean_target, &canonical_target],
                )
                .map_err(|e| format!("Failed to kick member: {e}"))?;
            }
            "ban" => {
                conn.execute(
                    "INSERT INTO banned_pubkeys (deck_id, pubkey, banned_by, reason, banned_at)
                     VALUES (?1, ?2, ?3, '', ?4)
                     ON CONFLICT(deck_id, pubkey) DO UPDATE SET banned_by = excluded.banned_by, banned_at = excluded.banned_at",
                    params![clean_deck, &canonical_target, clean_actor, now_unix_secs()],
                )
                .map_err(|e| format!("Failed to persist ban: {e}"))?;
                conn.execute(
                    "DELETE FROM deck_members WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                    params![clean_deck, clean_target, &canonical_target],
                )
                .map_err(|e| format!("Failed removing banned member from roster: {e}"))?;
                let _ = conn.execute(
                    "DELETE FROM deck_member_roles WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                    params![clean_deck, clean_target, &canonical_target],
                );
                let _ = conn.execute(
                    "DELETE FROM deck_member_overrides WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                    params![clean_deck, clean_target, &canonical_target],
                );
            }
            "unban" => {
                conn.execute(
                    "DELETE FROM banned_pubkeys WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                    params![clean_deck, clean_target, &canonical_target],
                )
                .map_err(|e| format!("Failed to unban member: {e}"))?;
                conn.execute(
                    "UPDATE deck_members SET banned = 0 WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?3)",
                    params![clean_deck, clean_target, &canonical_target],
                )
                .map_err(|e| format!("Failed to clear banned flag: {e}"))?;
            }
            "timeout" => {
                let secs = duration_secs.unwrap_or(300).max(1);
                let until = now_unix_secs() + secs;
                conn.execute(
                    "UPDATE deck_members SET muted_until = ?3 WHERE deck_id = ?1 AND (pubkey = ?2 OR pubkey = ?4)",
                    params![clean_deck, clean_target, until, &canonical_target],
                )
                .map_err(|e| format!("Failed to timeout member: {e}"))?;
            }
            _ => {}
        }

        Self::query_deck_members_with_conn(&conn, clean_deck)
    }

    pub fn delete_deck_message(
        &self,
        deck_id: &str,
        channel: &str,
        message_id: &str,
        actor_pubkey: &str,
    ) -> Result<bool, String> {
        let clean_deck = deck_id.trim();
        let clean_channel = Self::normalize_channel_slug(channel);
        let clean_msg = message_id.trim();
        let clean_actor = actor_pubkey.trim();

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let sender_opt: Option<String> = conn
            .query_row(
                "SELECT sender_pubkey FROM deck_messages
                 WHERE id = ?1 AND deck_id = ?2 AND channel = ?3",
                params![clean_msg, clean_deck, clean_channel],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed to lookup message for deletion: {e}"))?;

        let Some(sender_pubkey) = sender_opt else {
            return Ok(false);
        };

        if sender_pubkey != clean_actor {
            let perms = Self::resolve_member_permissions_with_conn(&conn, clean_deck, clean_actor)?;
            if !perms.manage_messages {
                return Err("Insufficient permissions to delete another member's message.".to_string());
            }
        }

        conn.execute(
            "DELETE FROM deck_messages WHERE id = ?1 AND deck_id = ?2",
            params![clean_msg, clean_deck],
        )
        .map_err(|e| format!("Failed to delete deck message: {e}"))?;

        conn.execute(
            "DELETE FROM deck_reactions WHERE message_id = ?1 AND deck_id = ?2",
            params![clean_msg, clean_deck],
        )
        .map_err(|e| format!("Failed to delete message reactions: {e}"))?;

        Ok(true)
    }

    pub fn force_delete_deck_message(
        &self,
        deck_id: &str,
        message_id: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "DELETE FROM deck_messages WHERE id = ?1 AND deck_id = ?2",
            params![message_id.trim(), deck_id.trim()],
        )
        .map_err(|e| format!("Failed to delete synced message: {e}"))?;
        conn.execute(
            "DELETE FROM deck_reactions WHERE message_id = ?1 AND deck_id = ?2",
            params![message_id.trim(), deck_id.trim()],
        )
        .map_err(|e| format!("Failed to delete synced reactions: {e}"))?;
        Ok(())
    }

    pub fn toggle_deck_reaction(
        &self,
        deck_id: &str,
        channel: &str,
        message_id: &str,
        emoji: &str,
        pubkey: &str,
    ) -> Result<Vec<VaultDeckReaction>, String> {
        let clean_deck = deck_id.trim();
        let clean_channel = Self::normalize_channel_slug(channel);
        let clean_msg = message_id.trim();
        let clean_emoji = emoji.trim();
        let clean_pub = pubkey.trim();

        if clean_msg.is_empty() || clean_emoji.is_empty() || clean_emoji.len() > 32 || clean_pub.is_empty() {
            return Err("Invalid reaction parameters.".to_string());
        }

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        if let Some(member) = Self::query_single_member_with_conn(&conn, clean_deck, clean_pub)? {
            if member.banned {
                return Err("Banned members cannot react to messages.".to_string());
            }
        }

        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM deck_reactions
                 WHERE message_id = ?1 AND emoji = ?2 AND pubkey = ?3",
                params![clean_msg, clean_emoji, clean_pub],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed checking existing reaction: {e}"))?;

        if exists > 0 {
            conn.execute(
                "DELETE FROM deck_reactions
                 WHERE message_id = ?1 AND emoji = ?2 AND pubkey = ?3",
                params![clean_msg, clean_emoji, clean_pub],
            )
            .map_err(|e| format!("Failed to remove reaction: {e}"))?;
        } else {
            conn.execute(
                "INSERT INTO deck_reactions (message_id, deck_id, channel, emoji, pubkey)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![clean_msg, clean_deck, clean_channel, clean_emoji, clean_pub],
            )
            .map_err(|e| format!("Failed to insert reaction: {e}"))?;
        }

        Self::query_reactions_for_message_with_conn(&conn, clean_deck, clean_msg)
    }

    fn query_reactions_for_message_with_conn(
        conn: &Connection,
        deck_id: &str,
        message_id: &str,
    ) -> Result<Vec<VaultDeckReaction>, String> {
        let mut stmt = conn
            .prepare(
                "SELECT message_id, deck_id, channel, emoji, pubkey
                 FROM deck_reactions
                 WHERE deck_id = ?1 AND message_id = ?2
                 ORDER BY rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare message reactions query: {e}"))?;
        let rows = stmt
            .query_map(params![deck_id, message_id], |r| {
                Ok(VaultDeckReaction {
                    message_id: r.get(0)?,
                    deck_id: r.get(1)?,
                    channel: r.get(2)?,
                    emoji: r.get(3)?,
                    pubkey: r.get(4)?,
                })
            })
            .map_err(|e| format!("Failed to query message reactions: {e}"))?;

        let mut list = Vec::new();
        for row in rows {
            list.push(row.map_err(|e| format!("Reaction row error: {e}"))?);
        }
        Ok(list)
    }

    pub fn load_deck_reactions(
        &self,
        deck_id: &str,
        channel: &str,
    ) -> Result<Vec<VaultDeckReaction>, String> {
        let clean_channel = Self::normalize_channel_slug(channel);
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT message_id, deck_id, channel, emoji, pubkey
                 FROM deck_reactions
                 WHERE deck_id = ?1 AND channel = ?2
                 ORDER BY rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare load_deck_reactions: {e}"))?;
        let rows = stmt
            .query_map(params![deck_id.trim(), clean_channel], |r| {
                Ok(VaultDeckReaction {
                    message_id: r.get(0)?,
                    deck_id: r.get(1)?,
                    channel: r.get(2)?,
                    emoji: r.get(3)?,
                    pubkey: r.get(4)?,
                })
            })
            .map_err(|e| format!("Failed to query deck reactions: {e}"))?;

        let mut list = Vec::new();
        for row in rows {
            list.push(row.map_err(|e| format!("Reaction row error: {e}"))?);
        }
        Ok(list)
    }

    pub fn load_all_deck_reactions(&self, deck_id: &str) -> Result<Vec<VaultDeckReaction>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT message_id, deck_id, channel, emoji, pubkey
                 FROM deck_reactions
                 WHERE deck_id = ?1
                 ORDER BY rowid ASC",
            )
            .map_err(|e| format!("Failed to prepare load_all_deck_reactions: {e}"))?;
        let rows = stmt
            .query_map(params![deck_id.trim()], |r| {
                Ok(VaultDeckReaction {
                    message_id: r.get(0)?,
                    deck_id: r.get(1)?,
                    channel: r.get(2)?,
                    emoji: r.get(3)?,
                    pubkey: r.get(4)?,
                })
            })
            .map_err(|e| format!("Failed to query all deck reactions: {e}"))?;

        let mut list = Vec::new();
        for row in rows {
            list.push(row.map_err(|e| format!("Reaction row error: {e}"))?);
        }
        Ok(list)
    }

    pub fn replace_message_reactions(
        &self,
        deck_id: &str,
        message_id: &str,
        reactions: &[VaultDeckReaction],
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "DELETE FROM deck_reactions WHERE deck_id = ?1 AND message_id = ?2",
            params![deck_id.trim(), message_id.trim()],
        )
        .map_err(|e| format!("Failed to clear message reactions: {e}"))?;
        for r in reactions {
            conn.execute(
                "INSERT OR IGNORE INTO deck_reactions (message_id, deck_id, channel, emoji, pubkey)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    r.message_id.trim(),
                    deck_id.trim(),
                    Self::normalize_channel_slug(&r.channel),
                    r.emoji.trim(),
                    r.pubkey.trim(),
                ],
            )
            .map_err(|e| format!("Failed to insert synced reaction: {e}"))?;
        }
        Ok(())
    }

    pub fn replace_all_deck_reactions(
        &self,
        deck_id: &str,
        reactions: &[VaultDeckReaction],
    ) -> Result<(), String> {
        let clean_deck = deck_id.trim();
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "DELETE FROM deck_reactions WHERE deck_id = ?1",
            params![clean_deck],
        )
        .map_err(|e| format!("Failed to clear deck reactions: {e}"))?;
        for r in reactions {
            conn.execute(
                "INSERT OR IGNORE INTO deck_reactions (message_id, deck_id, channel, emoji, pubkey)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    r.message_id.trim(),
                    clean_deck,
                    Self::normalize_channel_slug(&r.channel),
                    r.emoji.trim(),
                    r.pubkey.trim(),
                ],
            )
            .map_err(|e| format!("Failed to insert synced deck reaction: {e}"))?;
        }
        Ok(())
    }

    pub fn export_transfer_bundle(&self) -> Result<VaultTransferBundle, String> {
        self.require_unlocked()?;
        let ed_seed = self
            .unlocked_seed_copy()
            .ok_or_else(|| "Vault seed unavailable.".to_string())?;
        let profile = self
            .active_profile_snapshot()
            .or_else(|| self.has_account().ok().flatten())
            .ok_or_else(|| "No active account profile found.".to_string())?;

        let contacts = self.load_contacts()?;
        let decks = self.load_decks()?;
        let strict_no_dns_iroh = self.get_privacy_settings()?.strict_no_dns_iroh;
        let close_to_tray = self.get_close_to_tray()?;

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;

        let mut msg_stmt = conn
            .prepare(
                "SELECT id, peer_pubkey, sender_pubkey, content, timestamp, status, reply_to_id, embed_json, attachments_json, expires_at
                 FROM messages ORDER BY timestamp ASC, rowid ASC",
            )
            .map_err(|e| format!("Export messages prepare error: {e}"))?;
        let messages = msg_stmt
            .query_map([], |r| {
                let raw_att: String = r.get::<_, Option<String>>(8)?.unwrap_or_else(|| "[]".to_string());
                Ok(VaultMessage {
                    id: r.get(0)?,
                    peer_pubkey: r.get(1)?,
                    sender_pubkey: r.get(2)?,
                    content: r.get(3)?,
                    timestamp: r.get(4)?,
                    status: r.get(5)?,
                    reply_to_id: r.get(6)?,
                    embed_json: r.get(7)?,
                    attachments: parse_attachments_json(&raw_att),
                    expires_at: r.get(9)?,
                })
            })
            .map_err(|e| format!("Export messages query error: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Export messages row error: {e}"))?;

        let mut dm_stmt = conn
            .prepare(
                "SELECT id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp, reply_to_id, embed_json, attachments_json, expires_at
                 FROM deck_messages ORDER BY timestamp ASC, rowid ASC",
            )
            .map_err(|e| format!("Export deck_messages prepare error: {e}"))?;
        let deck_messages = dm_stmt
            .query_map([], |r| {
                let raw_att: String = r.get::<_, Option<String>>(9)?.unwrap_or_else(|| "[]".to_string());
                Ok(VaultDeckMessage {
                    id: r.get(0)?,
                    deck_id: r.get(1)?,
                    channel: r.get(2)?,
                    sender_pubkey: r.get(3)?,
                    sender_alias: r.get(4)?,
                    content: r.get(5)?,
                    timestamp: r.get(6)?,
                    reply_to_id: r.get(7)?,
                    embed_json: r.get(8)?,
                    attachments: parse_attachments_json(&raw_att),
                    expires_at: r.get(10)?,
                })
            })
            .map_err(|e| format!("Export deck_messages query error: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Export deck_messages row error: {e}"))?;

        let mut mem_stmt = conn
            .prepare(
                "SELECT deck_id, pubkey, alias, role, muted_until, banned, joined_at
                 FROM deck_members ORDER BY joined_at ASC",
            )
            .map_err(|e| format!("Export deck_members prepare error: {e}"))?;
        let deck_members = mem_stmt
            .query_map([], |r| {
                Ok(VaultDeckMember {
                    deck_id: r.get(0)?,
                    pubkey: r.get(1)?,
                    alias: r.get(2)?,
                    role: r.get(3)?,
                    muted_until: r.get(4)?,
                    banned: r.get::<_, i64>(5)? != 0,
                    joined_at: r.get(6)?,
                })
            })
            .map_err(|e| format!("Export deck_members query error: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Export deck_members row error: {e}"))?;

        let mut rx_stmt = conn
            .prepare(
                "SELECT message_id, deck_id, channel, emoji, pubkey FROM deck_reactions",
            )
            .map_err(|e| format!("Export deck_reactions prepare error: {e}"))?;
        let deck_reactions = rx_stmt
            .query_map([], |r| {
                Ok(VaultDeckReaction {
                    message_id: r.get(0)?,
                    deck_id: r.get(1)?,
                    channel: r.get(2)?,
                    emoji: r.get(3)?,
                    pubkey: r.get(4)?,
                })
            })
            .map_err(|e| format!("Export deck_reactions query error: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Export deck_reactions row error: {e}"))?;

        Ok(VaultTransferBundle {
            version: 1,
            username: profile.username,
            ed_seed,
            created_at: profile.created_at,
            contacts,
            messages,
            decks,
            deck_messages,
            deck_members,
            deck_reactions,
            strict_no_dns_iroh,
            close_to_tray,
        })
    }

    pub fn import_transfer_bundle(
        &self,
        bundle: &VaultTransferBundle,
        local_password: &str,
    ) -> Result<AccountProfile, String> {
        if local_password.len() < 10 {
            return Err("Local master password must be at least 10 characters.".to_string());
        }
        let clean_user = bundle.username.trim().to_string();
        if clean_user.len() < 2 || clean_user.len() > 32 {
            return Err("Transferred username is invalid.".to_string());
        }

        let signing_key = SigningKey::from_bytes(&bundle.ed_seed);
        let pubkey_b64 = B64.encode(signing_key.verifying_key().to_bytes());
        let short_fp: String = pubkey_b64
            .chars()
            .filter(|c| c.is_alphanumeric())
            .take(4)
            .collect();
        let account_tag = format!("@{}#{}", clean_user, short_fp.to_lowercase());

        let mut salt_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut salt_bytes);
        let salt_str = B64.encode(salt_bytes);
        let mut derived_key = Self::derive_key(local_password, &salt_str)?;
        let (nonce_b64, encrypted_seed) = Self::encrypt_seed(&bundle.ed_seed, &derived_key)?;
        derived_key.zeroize();

        {
            let mut conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            let tx = conn
                .transaction()
                .map_err(|e| format!("Import transaction start error: {e}"))?;

            tx.execute(
                "INSERT OR REPLACE INTO account (id, username, public_key, account_tag, salt, nonce, encrypted_seed, created_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    clean_user,
                    pubkey_b64,
                    account_tag,
                    salt_str,
                    nonce_b64,
                    encrypted_seed,
                    bundle.created_at
                ],
            )
            .map_err(|e| format!("Import account error: {e}"))?;

            for c in &bundle.contacts {
                let status = Self::normalize_contact_status(&c.status).unwrap_or("accepted");
                tx.execute(
                    "INSERT OR REPLACE INTO contacts (pubkey, onion_address, alias, added_at, last_seen_at, status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![c.pubkey, c.onion_address, c.alias, c.added_at, c.last_seen_at, status],
                )
                .map_err(|e| format!("Import contact error: {e}"))?;
            }

            for m in &bundle.messages {
                if !is_valid_message_status(&m.status) {
                    continue;
                }
                let att_json = serialize_attachments_json(&m.attachments);
                tx.execute(
                    "INSERT OR REPLACE INTO messages (id, peer_pubkey, sender_pubkey, content, timestamp, status, reply_to_id, embed_json, attachments_json, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        m.id,
                        m.peer_pubkey,
                        m.sender_pubkey,
                        m.content,
                        m.timestamp,
                        m.status,
                        m.reply_to_id,
                        m.embed_json,
                        att_json,
                        m.expires_at
                    ],
                )
                .map_err(|e| format!("Import message error: {e}"))?;
            }

            for d in &bundle.decks {
                let mode = Self::normalize_transport_mode(&d.transport_mode).unwrap_or("live");
                let ch_json = serde_json::to_string(&d.channels)
                    .unwrap_or_else(|_| "[\"general\"]".to_string());
                tx.execute(
                    "INSERT OR REPLACE INTO decks (deck_id, name, host_endpoint_id, invite_secret, is_host, channels_json, created_at, transport_mode, host_addr_ticket, description)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        d.deck_id,
                        d.name,
                        d.host_endpoint_id,
                        d.invite_secret,
                        if d.is_host { 1i64 } else { 0i64 },
                        ch_json,
                        d.created_at,
                        mode,
                        d.host_addr_ticket,
                        d.description
                    ],
                )
                .map_err(|e| format!("Import deck error: {e}"))?;
            }

            for dm in &bundle.deck_messages {
                let att_json = serialize_attachments_json(&dm.attachments);
                tx.execute(
                    "INSERT OR REPLACE INTO deck_messages (id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp, reply_to_id, embed_json, attachments_json, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        dm.id,
                        dm.deck_id,
                        dm.channel,
                        dm.sender_pubkey,
                        dm.sender_alias,
                        dm.content,
                        dm.timestamp,
                        dm.reply_to_id,
                        dm.embed_json,
                        att_json,
                        dm.expires_at
                    ],
                )
                .map_err(|e| format!("Import deck_message error: {e}"))?;
            }

            for mem in &bundle.deck_members {
                if !is_valid_deck_role(&mem.role) {
                    continue;
                }
                tx.execute(
                    "INSERT OR REPLACE INTO deck_members (deck_id, pubkey, alias, role, muted_until, banned, joined_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        mem.deck_id,
                        mem.pubkey,
                        mem.alias,
                        mem.role,
                        mem.muted_until,
                        if mem.banned { 1i64 } else { 0i64 },
                        mem.joined_at
                    ],
                )
                .map_err(|e| format!("Import deck_member error: {e}"))?;
            }

            for rx in &bundle.deck_reactions {
                tx.execute(
                    "INSERT OR IGNORE INTO deck_reactions (message_id, deck_id, channel, emoji, pubkey)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![rx.message_id, rx.deck_id, rx.channel, rx.emoji, rx.pubkey],
                )
                .map_err(|e| format!("Import deck_reaction error: {e}"))?;
            }

            for (key, val) in [
                ("strict_no_dns_iroh", bundle.strict_no_dns_iroh),
                ("close_to_tray", bundle.close_to_tray),
            ] {
                tx.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, if val { "true" } else { "false" }],
                )
                .map_err(|e| format!("Import setting error: {e}"))?;
            }

            tx.commit()
                .map_err(|e| format!("Import transaction commit error: {e}"))?;
        }

        let profile = AccountProfile {
            username: clean_user,
            public_key: pubkey_b64,
            account_tag,
            created_at: bundle.created_at,
        };

        *self.unlocked_seed.lock().unwrap() = Some(bundle.ed_seed);
        *self.active_profile.lock().unwrap() = Some(profile.clone());
        Ok(profile)
    }

    /// Switches this VaultState to a RAM-only SQLite instance and imports `bundle` without
    /// writing the master seed or any linked records to disk.
    pub fn activate_ephemeral_import(
        &self,
        bundle: &VaultTransferBundle,
        local_password: &str,
    ) -> Result<AccountProfile, String> {
        if local_password.len() < 10 {
            return Err("Local master password must be at least 10 characters.".to_string());
        }
        let clean_user = bundle.username.trim();
        if clean_user.len() < 2 || clean_user.len() > 32 {
            return Err("Transferred username is invalid.".to_string());
        }
        let mem_conn = Connection::open_in_memory()
            .map_err(|e| format!("Failed to open in-memory ephemeral vault: {e}"))?;
        init_vault_schema(&mem_conn)?;
        {
            let mut conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            *conn = mem_conn;
        }
        *self.ephemeral_mode.lock().unwrap() = true;
        self.import_transfer_bundle(bundle, local_password)
    }

    /// Unlocks the vault directly from a hardware-unwrapped 32-byte seed after validating it
    /// matches the persisted account public key.
    #[cfg(any(feature = "yubikey", test))]
    pub fn unlock_with_seed_direct(&self, mut ed_seed: [u8; 32]) -> Result<AccountProfile, String> {
        let signing_key = SigningKey::from_bytes(&ed_seed);
        let derived_pub = B64.encode(signing_key.verifying_key().to_bytes());
        let profile = {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.query_row(
                "SELECT username, public_key, account_tag, created_at FROM account WHERE id = 1",
                [],
                |r| {
                    Ok(AccountProfile {
                        username: r.get(0)?,
                        public_key: r.get(1)?,
                        account_tag: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                },
            )
            .map_err(|_| "No local account found.".to_string())?
        };
        if profile.public_key != derived_pub {
            ed_seed.zeroize();
            return Err("Hardware-unwrapped seed does not match this local vault account.".to_string());
        }
        *self.unlocked_seed.lock().unwrap() = Some(ed_seed);
        *self.active_profile.lock().unwrap() = Some(profile.clone());
        Ok(profile)
    }

    /// Re-exports a fresh Argon2id + ChaCha20-Poly1305 encrypted `nullpoint-recovery://` token
    /// from the currently unlocked vault seed.
    pub fn export_encrypted_recovery_kit(&self, export_password: &str) -> Result<String, String> {
        self.require_unlocked()?;
        if export_password.len() < 10 {
            return Err("Recovery token passphrase must be at least 10 characters.".to_string());
        }
        let mut seed = self
            .unlocked_seed_copy()
            .ok_or_else(|| "Vault is locked.".to_string())?;
        let profile = self
            .active_profile_snapshot()
            .ok_or_else(|| "No active vault profile.".to_string())?;
        let mut salt_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut salt_bytes);
        let salt_str = B64.encode(salt_bytes);
        let mut key = Self::derive_key(export_password, &salt_str)?;
        let (nonce_b64, encrypted_seed) = Self::encrypt_seed(&seed, &key)?;
        key.zeroize();
        seed.zeroize();
        let kit = EncryptedRecoveryKit {
            version: 1,
            username: profile.username,
            salt: salt_str,
            nonce: nonce_b64,
            ciphertext: B64.encode(&encrypted_seed),
        };
        let kit_json = serde_json::to_string(&kit).map_err(|e| e.to_string())?;
        Ok(format!("nullpoint-recovery://{}", B64.encode(kit_json.as_bytes())))
    }

    // -----------------------------------------------------------------------
    // Device Subkey Certificates & Revocation
    // -----------------------------------------------------------------------

    pub fn ensure_local_device_subkey(
        &self,
        device_name: Option<String>,
    ) -> Result<DeviceSubkeyCert, String> {
        self.require_unlocked()?;
        let mut master_seed = self
            .unlocked_seed_copy()
            .ok_or_else(|| "Vault is locked.".to_string())?;
        let profile = self
            .active_profile_snapshot()
            .ok_or_else(|| "No active vault profile.".to_string())?;
        let owner_pubkey = profile.public_key.trim().to_string();

        let existing_id: Option<String> = {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.query_row(
                "SELECT value FROM settings WHERE key = 'local_device_id'",
                [],
                |r| r.get(0),
            )
            .ok()
        };
        if let Some(dev_id) = existing_id {
            let existing = self.list_device_subkeys()?.into_iter().find(|d| d.device_id == dev_id);
            if let Some(cert) = existing {
                master_seed.zeroize();
                return Ok(cert);
            }
        }

        let mut dev_seed = [0u8; 32];
        OsRng.fill_bytes(&mut dev_seed);
        let dev_sk = SigningKey::from_bytes(&dev_seed);
        let dev_pub_b64 = B64.encode(dev_sk.verifying_key().to_bytes());
        let mut id_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut id_bytes);
        let device_id = format!("dev_{}", hex_encode(&id_bytes));
        let clean_name = device_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                std::env::var("HOSTNAME")
                    .or_else(|_| std::env::var("COMPUTERNAME"))
                    .unwrap_or_else(|_| format!("{} Workstation", std::env::consts::OS))
            });
        let created_at = now_unix_secs();

        let master_sk = SigningKey::from_bytes(&master_seed);
        let cert_payload = device_cert_sign_payload(
            &owner_pubkey,
            &device_id,
            &clean_name,
            &dev_pub_b64,
            created_at,
        );
        let master_sig = B64.encode(master_sk.sign(&cert_payload).to_bytes());

        // Encrypt the local device private seed under a key derived from the master seed.
        let mut wrap_key = blake3::Hasher::new_derive_key("nullpoint-local-device-key-v1")
            .update(&master_seed)
            .finalize()
            .into();
        let (nonce_b64, wrapped_dev_seed) = Self::encrypt_seed(&dev_seed, &wrap_key)?;
        wrap_key.zeroize();
        dev_seed.zeroize();
        master_seed.zeroize();

        let cert = DeviceSubkeyCert {
            device_id: device_id.clone(),
            owner_pubkey: owner_pubkey.clone(),
            device_name: clean_name.clone(),
            device_pubkey: dev_pub_b64.clone(),
            created_at,
            revoked_at: None,
            master_sig: master_sig.clone(),
            revocation_sig: None,
        };

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT OR REPLACE INTO device_subkeys (device_id, owner_pubkey, device_name, device_pubkey, created_at, revoked_at, master_sig, revocation_sig)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, NULL)",
            params![device_id, owner_pubkey, clean_name, dev_pub_b64, created_at, master_sig],
        )
        .map_err(|e| format!("Failed to persist device subkey cert: {e}"))?;
        for (k, v) in [
            ("local_device_id", cert.device_id.clone()),
            (
                "local_device_seed_enc",
                format!("{}:{}", nonce_b64, B64.encode(wrapped_dev_seed)),
            ),
        ] {
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )
            .map_err(|e| format!("Failed to persist local device setting: {e}"))?;
        }

        Ok(cert)
    }

    pub fn current_local_device_id(&self) -> Option<String> {
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT value FROM settings WHERE key = 'local_device_id'",
            [],
            |r| r.get(0),
        )
        .ok()
    }

    pub fn list_device_subkeys(&self) -> Result<Vec<DeviceSubkeyCert>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT device_id, owner_pubkey, device_name, device_pubkey, created_at, revoked_at, master_sig, revocation_sig
                 FROM device_subkeys
                 ORDER BY created_at DESC",
            )
            .map_err(|e| format!("Failed to prepare list_device_subkeys: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DeviceSubkeyCert {
                    device_id: r.get(0)?,
                    owner_pubkey: r.get(1)?,
                    device_name: r.get(2)?,
                    device_pubkey: r.get(3)?,
                    created_at: r.get(4)?,
                    revoked_at: r.get(5)?,
                    master_sig: r.get(6)?,
                    revocation_sig: r.get(7)?,
                })
            })
            .map_err(|e| format!("Failed to query device_subkeys: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("device_subkeys row error: {e}"))?);
        }
        Ok(out)
    }

    pub fn revoke_device_subkey(&self, device_id: &str) -> Result<DeviceSubkeyCert, String> {
        self.require_unlocked()?;
        let clean_id = device_id.trim();
        let mut master_seed = self
            .unlocked_seed_copy()
            .ok_or_else(|| "Vault is locked.".to_string())?;
        let mut cert = {
            let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
            conn.query_row(
                "SELECT device_id, owner_pubkey, device_name, device_pubkey, created_at, revoked_at, master_sig, revocation_sig
                 FROM device_subkeys WHERE device_id = ?1",
                params![clean_id],
                |r| {
                    Ok(DeviceSubkeyCert {
                        device_id: r.get(0)?,
                        owner_pubkey: r.get(1)?,
                        device_name: r.get(2)?,
                        device_pubkey: r.get(3)?,
                        created_at: r.get(4)?,
                        revoked_at: r.get(5)?,
                        master_sig: r.get(6)?,
                        revocation_sig: r.get(7)?,
                    })
                },
            )
            .map_err(|_| format!("Device subkey '{clean_id}' not found."))?
        };
        let profile = self
            .active_profile_snapshot()
            .ok_or_else(|| "No active profile.".to_string())?;
        if cert.owner_pubkey != profile.public_key {
            master_seed.zeroize();
            return Err("Cannot revoke a device subkey owned by another identity.".to_string());
        }
        let revoked_at = cert.revoked_at.unwrap_or_else(now_unix_secs);
        let payload = device_revocation_sign_payload(
            &cert.owner_pubkey,
            &cert.device_id,
            &cert.device_pubkey,
            revoked_at,
        );
        let master_sk = SigningKey::from_bytes(&master_seed);
        master_seed.zeroize();
        let rev_sig = B64.encode(master_sk.sign(&payload).to_bytes());
        cert.revoked_at = Some(revoked_at);
        cert.revocation_sig = Some(rev_sig.clone());

        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "UPDATE device_subkeys SET revoked_at = ?1, revocation_sig = ?2 WHERE device_id = ?3",
            params![revoked_at, rev_sig, clean_id],
        )
        .map_err(|e| format!("Failed to persist device revocation: {e}"))?;
        Ok(cert)
    }

    pub fn record_remote_device_revocation(&self, cert: &DeviceSubkeyCert) -> Result<bool, String> {
        if !verify_device_revocation(cert) {
            return Err("Invalid device subkey revocation signature.".to_string());
        }
        let owner_raw = cert.owner_pubkey.trim().strip_prefix("ed25519_").unwrap_or(cert.owner_pubkey.trim());
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let changed = conn
            .execute(
                "INSERT INTO device_subkeys (device_id, owner_pubkey, device_name, device_pubkey, created_at, revoked_at, master_sig, revocation_sig)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(device_id) DO UPDATE SET revoked_at = excluded.revoked_at, revocation_sig = excluded.revocation_sig",
                params![
                    cert.device_id.trim(),
                    owner_raw,
                    cert.device_name.trim(),
                    cert.device_pubkey.trim(),
                    cert.created_at,
                    cert.revoked_at,
                    cert.master_sig.trim(),
                    cert.revocation_sig.as_deref()
                ],
            )
            .map_err(|e| format!("Failed to store remote device revocation: {e}"))?;
        Ok(changed > 0)
    }

    #[allow(dead_code)]
    pub fn is_device_pubkey_revoked(&self, owner_pubkey: &str, device_pubkey: &str) -> bool {
        let owner_raw = owner_pubkey.trim().strip_prefix("ed25519_").unwrap_or(owner_pubkey.trim());
        let dev_raw = device_pubkey.trim();
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT COUNT(1) FROM device_subkeys WHERE owner_pubkey = ?1 AND device_pubkey = ?2 AND revoked_at IS NOT NULL",
            params![owner_raw, dev_raw],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false)
    }

    pub fn is_any_device_pubkey_revoked(&self, device_pubkey: &str) -> bool {
        let dev_raw = device_pubkey.trim().strip_prefix("ed25519_").unwrap_or(device_pubkey.trim());
        if dev_raw.is_empty() {
            return false;
        }
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT COUNT(1) FROM device_subkeys WHERE (device_pubkey = ?1 OR device_pubkey = ?2) AND revoked_at IS NOT NULL",
            params![dev_raw, format!("ed25519_{dev_raw}")],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c > 0)
        .unwrap_or(false)
    }

    pub fn is_contact_pending_outgoing(&self, pubkey: &str) -> bool {
        let canon = canonical_ed25519_pubkey(pubkey);
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT status FROM contacts WHERE pubkey = ?1 OR pubkey = ?2 LIMIT 1",
            params![pubkey.trim(), canon],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .map(|s| s == "pending_outgoing")
        .unwrap_or(false)
    }

    pub fn get_deck_owner_pubkey(&self, deck_id: &str) -> Option<String> {
        let clean = deck_id.trim();
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT owner_pubkey FROM decks WHERE deck_id = ?1 LIMIT 1",
            params![clean],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            conn.query_row(
                "SELECT pubkey FROM deck_members WHERE deck_id = ?1 AND role = 'owner' LIMIT 1",
                params![clean],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .filter(|s| !s.trim().is_empty())
        })
    }

    pub fn pin_deck_owner_pubkey(&self, deck_id: &str, owner_pubkey: &str) {
        let clean = deck_id.trim();
        let canon = canonical_ed25519_pubkey(owner_pubkey);
        if clean.is_empty() || canon.is_empty() {
            return;
        }
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "UPDATE decks SET owner_pubkey = ?1 WHERE deck_id = ?2 AND (owner_pubkey IS NULL OR owner_pubkey = '')",
                params![canon, clean],
            );
        }
    }

    // -----------------------------------------------------------------------
    // Blind Store-and-Forward Mailbox Relay
    // -----------------------------------------------------------------------

    pub fn get_mailbox_relay_config(&self) -> Result<MailboxRelayConfig, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'mailbox_relay_config'",
                [],
                |r| r.get(0),
            )
            .ok();
        match raw {
            Some(s) => Ok(serde_json::from_str(&s).unwrap_or_default()),
            None => Ok(MailboxRelayConfig::default()),
        }
    }

    pub fn set_mailbox_relay_config(&self, mut cfg: MailboxRelayConfig) -> Result<MailboxRelayConfig, String> {
        cfg.max_disk_bytes = cfg.max_disk_bytes.clamp(1024 * 1024, 2 * 1024 * 1024 * 1024);
        cfg.ttl_seconds = cfg.ttl_seconds.clamp(60, 30 * 24 * 60 * 60);
        let mut dedup = Vec::new();
        for r in cfg.trusted_relays {
            let trimmed = r.trim().to_string();
            if trimmed.is_empty() {
                continue;
            }
            if !dedup.contains(&trimmed) {
                dedup.push(trimmed);
            }
        }
        cfg.trusted_relays = dedup;
        let json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('mailbox_relay_config', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )
        .map_err(|e| format!("Failed to save mailbox relay config: {e}"))?;
        Ok(cfg)
    }

    pub fn store_blind_envelope(
        &self,
        env: &VaultMailboxEnvelope,
        now_secs: i64,
    ) -> Result<(), String> {
        let cfg = self.get_mailbox_relay_config()?;
        if !cfg.hosting_enabled {
            return Err("Blind mailbox relay hosting is disabled on this node.".to_string());
        }
        let clean_id = env.id.trim();
        let clean_recip = env.recipient_pubkey.trim();
        if clean_id.is_empty() || clean_recip.is_empty() {
            return Err("Mailbox envelope id and recipient_pubkey are required.".to_string());
        }
        let size_bytes = (env.ephemeral_pubkey.len()
            + env.nonce_b64.len()
            + env.ciphertext_b64.len()
            + clean_id.len()
            + clean_recip.len()) as u64;
        if size_bytes > cfg.max_disk_bytes {
            return Err("Envelope exceeds mailbox disk cap.".to_string());
        }
        let cutoff = now_secs.saturating_sub(cfg.ttl_seconds);
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "DELETE FROM blind_mailbox WHERE created_at < ?1",
            params![cutoff],
        )
        .map_err(|e| format!("Blind mailbox TTL purge error: {e}"))?;

        let used_bytes: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM blind_mailbox",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if (used_bytes.max(0) as u64).saturating_add(size_bytes) > cfg.max_disk_bytes {
            return Err("Blind mailbox disk quota exceeded.".to_string());
        }

        conn.execute(
            "INSERT OR IGNORE INTO blind_mailbox (id, recipient_pubkey, ephemeral_pubkey, nonce_b64, ciphertext_b64, size_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                clean_id,
                clean_recip,
                env.ephemeral_pubkey.trim(),
                env.nonce_b64.trim(),
                env.ciphertext_b64.trim(),
                size_bytes as i64,
                if env.created_at > 0 && env.created_at <= now_secs.saturating_add(300) {
                    env.created_at
                } else {
                    now_secs
                }
            ],
        )
        .map_err(|e| format!("Failed to store blind mailbox envelope: {e}"))?;
        Ok(())
    }

    pub fn pull_blind_envelopes(
        &self,
        recipient_pubkey: &str,
        now_secs: i64,
    ) -> Result<Vec<VaultMailboxEnvelope>, String> {
        let cfg = self.get_mailbox_relay_config()?;
        let cutoff = now_secs.saturating_sub(cfg.ttl_seconds);
        let clean_recip = recipient_pubkey.trim();
        let mut conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Blind mailbox tx error: {e}"))?;
        tx.execute(
            "DELETE FROM blind_mailbox WHERE created_at < ?1",
            params![cutoff],
        )
        .map_err(|e| format!("Blind mailbox TTL purge error: {e}"))?;

        let mut stmt = tx
            .prepare(
                "SELECT id, recipient_pubkey, ephemeral_pubkey, nonce_b64, ciphertext_b64, created_at
                 FROM blind_mailbox
                 WHERE recipient_pubkey = ?1
                 ORDER BY created_at ASC",
            )
            .map_err(|e| format!("Blind mailbox prepare error: {e}"))?;
        let envs: Vec<VaultMailboxEnvelope> = stmt
            .query_map(params![clean_recip], |r| {
                Ok(VaultMailboxEnvelope {
                    id: r.get(0)?,
                    deck_id: "__relay__".to_string(),
                    recipient_pubkey: r.get(1)?,
                    ephemeral_pubkey: r.get(2)?,
                    nonce_b64: r.get(3)?,
                    ciphertext_b64: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })
            .map_err(|e| format!("Blind mailbox query error: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Blind mailbox row error: {e}"))?;
        drop(stmt);

        tx.execute(
            "DELETE FROM blind_mailbox WHERE recipient_pubkey = ?1",
            params![clean_recip],
        )
        .map_err(|e| format!("Blind mailbox delete-on-pickup error: {e}"))?;
        tx.commit()
            .map_err(|e| format!("Blind mailbox commit error: {e}"))?;
        Ok(envs)
    }

    pub fn blind_mailbox_stats(&self) -> Result<(usize, u64), String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let row: (i64, i64) = conn
            .query_row(
                "SELECT COUNT(1), COALESCE(SUM(size_bytes), 0) FROM blind_mailbox",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));
        Ok((row.0.max(0) as usize, row.1.max(0) as u64))
    }

    // -----------------------------------------------------------------------
    // Hardware Unlock Slot Persistence
    // -----------------------------------------------------------------------

    pub fn get_hardware_unlock_slot(&self) -> Result<Option<HardwareUnlockSlot>, String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'hw_unlock_slot'",
                [],
                |r| r.get(0),
            )
            .ok();
        match raw {
            Some(s) => Ok(serde_json::from_str(&s).ok()),
            None => Ok(None),
        }
    }

    #[cfg(any(feature = "yubikey", test))]
    pub fn save_hardware_unlock_slot(&self, slot: &HardwareUnlockSlot) -> Result<(), String> {
        let json = serde_json::to_string(slot).map_err(|e| e.to_string())?;
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('hw_unlock_slot', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )
        .map_err(|e| format!("Failed to save hardware unlock slot: {e}"))?;
        Ok(())
    }

    pub fn remove_hardware_unlock_slot(&self) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        conn.execute("DELETE FROM settings WHERE key = 'hw_unlock_slot'", [])
            .map_err(|e| format!("Failed to remove hardware unlock slot: {e}"))?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Ephemeral / Burn-After-Read Message Purge
    // -----------------------------------------------------------------------

    pub fn purge_expired_messages(&self, now_ms: i64) -> Result<ExpiredPurgeResult, String> {
        let mut conn = self.conn.lock().map_err(|e| format!("Vault lock error: {e}"))?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Expired purge tx error: {e}"))?;

        let mut dm_stmt = tx
            .prepare("SELECT id FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?1")
            .map_err(|e| e.to_string())?;
        let dm_ids: Vec<String> = dm_stmt
            .query_map(params![now_ms], |r| r.get(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(dm_stmt);
        if !dm_ids.is_empty() {
            tx.execute(
                "DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                params![now_ms],
            )
            .map_err(|e| e.to_string())?;
        }

        let mut d_stmt = tx
            .prepare(
                "SELECT deck_id, channel, id FROM deck_messages WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            )
            .map_err(|e| e.to_string())?;
        let deck_messages: Vec<(String, String, String)> = d_stmt
            .query_map(params![now_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(d_stmt);
        if !deck_messages.is_empty() {
            tx.execute(
                "DELETE FROM deck_messages WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                params![now_ms],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM deck_reactions WHERE message_id NOT IN (SELECT id FROM deck_messages)",
                [],
            )
            .map_err(|e| e.to_string())?;
        }

        tx.commit().map_err(|e| e.to_string())?;
        Ok(ExpiredPurgeResult {
            dm_ids,
            deck_messages,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_vault_path(name: &str) -> PathBuf {
        let idx = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        std::env::temp_dir().join(format!("nullpoint_test_{name}_{pid}_{idx}.db"))
    }

    #[test]
    fn test_save_and_load_contacts() {
        let path = temp_vault_path("contacts");
        let vault = VaultState::new(path.clone()).expect("init vault");

        let saved = vault
            .save_contact("ed25519_alice", "alice123456.onion", "Alice")
            .expect("save contact");
        assert_eq!(saved.pubkey, "ed25519_alice");
        assert_eq!(saved.onion_address, "alice123456.onion");
        assert_eq!(saved.alias, "Alice");
        assert!(saved.last_seen_at.is_none());

        // Upsert updates alias & onion_address while keeping original added_at
        let updated = vault
            .save_contact("ed25519_alice", "alice789.onion", "Alice V2")
            .expect("upsert contact");
        assert_eq!(updated.added_at, saved.added_at);
        assert_eq!(updated.onion_address, "alice789.onion");
        assert_eq!(updated.alias, "Alice V2");

        vault
            .save_contact("ed25519_bob", "bob123.onion", "Bob")
            .expect("save second contact");

        let contacts = vault.load_contacts().expect("load contacts");
        assert_eq!(contacts.len(), 2);
        assert_eq!(contacts[0].pubkey, "ed25519_alice");
        assert_eq!(contacts[1].pubkey, "ed25519_bob");

        vault.delete_contact("ed25519_alice").expect("delete contact");
        let after_delete = vault.load_contacts().expect("load after delete");
        assert_eq!(after_delete.len(), 1);
        assert_eq!(after_delete[0].pubkey, "ed25519_bob");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_save_load_messages_and_outbox_transitions() {
        let path = temp_vault_path("messages");
        let vault = VaultState::new(path.clone()).expect("init vault");

        vault
            .save_contact("ed25519_peer", "peerxyz.onion", "Peer")
            .expect("save contact");

        let m1 = vault
            .save_message("msg_1", "ed25519_peer", "ed25519_me", "first", 1000, "received")
            .expect("save m1");
        let m2 = vault
            .save_message("msg_2", "ed25519_peer", "ed25519_me", "second", 2000, "queued")
            .expect("save m2");
        let m3 = vault
            .save_message("msg_3", "ed25519_peer", "ed25519_me", "third", 3000, "queued")
            .expect("save m3");

        assert_eq!(m1.status, "received");
        assert_eq!(m2.status, "queued");
        assert_eq!(m3.status, "queued");

        // Verify limit returns the newest N messages in chronological order
        let latest_two = vault.load_messages("ed25519_peer", 2).expect("load latest 2");
        assert_eq!(latest_two.len(), 2);
        assert_eq!(latest_two[0].id, "msg_2");
        assert_eq!(latest_two[1].id, "msg_3");

        // Verify outbox contains both queued messages joined with contact onion_address
        let outbox = vault.load_queued_outbox().expect("load outbox");
        assert_eq!(outbox.len(), 2);
        assert_eq!(outbox[0].message.id, "msg_2");
        assert_eq!(outbox[0].onion_address.as_deref(), Some("peerxyz.onion"));

        // Transition msg_2 from queued -> sent
        let updated = vault
            .update_message_status("msg_2", "sent")
            .expect("update status");
        assert!(updated);

        let outbox_after = vault.load_queued_outbox().expect("load outbox after");
        assert_eq!(outbox_after.len(), 1);
        assert_eq!(outbox_after[0].message.id, "msg_3");

        let all_msgs = vault.load_messages("ed25519_peer", 100).expect("load all");
        assert_eq!(all_msgs.len(), 3);
        assert_eq!(all_msgs[1].status, "sent");

        // Invalid status should fail cleanly
        assert!(vault.update_message_status("msg_3", "invalid").is_err());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_legacy_burst1_schema_migration() {
        let path = temp_vault_path("migration");
        {
            let conn = Connection::open(&path).expect("open legacy db");
            conn.execute_batch(
                "
                CREATE TABLE contacts (
                    public_key TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    onion_addr TEXT,
                    iroh_node_id TEXT,
                    added_at INTEGER NOT NULL
                );
                CREATE TABLE messages (
                    id TEXT PRIMARY KEY,
                    channel_id TEXT NOT NULL,
                    sender_pubkey TEXT NOT NULL,
                    sender_name TEXT NOT NULL,
                    content TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 1
                );
                ",
            )
            .expect("seed legacy schema");
        }

        let vault = VaultState::new(path.clone()).expect("migrate vault");
        let contact = vault
            .save_contact("ed25519_mig", "mig.onion", "Migrated")
            .expect("save migrated contact");
        assert_eq!(contact.alias, "Migrated");

        let msg = vault
            .save_message("mig_1", "ed25519_mig", "ed25519_me", "hello", 5000, "queued")
            .expect("save migrated msg");
        assert_eq!(msg.status, "queued");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_deck_crud_and_ring_buffer_pruning() {
        let path = temp_vault_path("decks");
        let vault = VaultState::new(path.clone()).expect("init vault");

        let deck = vault
            .save_deck(
                "deck_alpha",
                "Obsidian Ops",
                "endpoint_123",
                "sec_abc",
                true,
                &["General".to_string(), "Dev Telemetry".to_string()],
                "live",
            )
            .expect("save deck");
        assert_eq!(deck.channels, vec!["general", "dev-telemetry"]);
        assert!(deck.is_host);

        let updated = vault
            .add_deck_channel("deck_alpha", "Cypher Punks")
            .expect("add channel");
        assert_eq!(updated.channels, vec!["general", "dev-telemetry", "cypher-punks"]);

        let loaded_decks = vault.load_decks().expect("load decks");
        assert_eq!(loaded_decks.len(), 1);
        assert_eq!(loaded_decks[0].name, "Obsidian Ops");

        // 1. Test 7-day TTL pruning: insert an expired message + fresh messages
        let base_now_ms: i64 = 1_750_000_000_000;
        let eight_days_ms: i64 = 8 * 24 * 60 * 60 * 1000;
        vault
            .save_deck_message_at(
                &VaultDeckMessage {
                    id: "old_msg".to_string(),
                    deck_id: "deck_alpha".to_string(),
                    channel: "general".to_string(),
                    sender_pubkey: "ed25519_a".to_string(),
                    sender_alias: "alice".to_string(),
                    content: "expired".to_string(),
                    timestamp: base_now_ms - eight_days_ms,
                    reply_to_id: None,
                    embed_json: None,
                    attachments: vec![],
                    expires_at: None,
                },
                base_now_ms,
            )
            .expect("save old msg");

        // 2. Test 500-message ring buffer cap per (deck_id, channel)
        for i in 0..520i64 {
            vault
                .save_deck_message_at(
                    &VaultDeckMessage {
                        id: format!("m_{i}"),
                        deck_id: "deck_alpha".to_string(),
                        channel: "general".to_string(),
                        sender_pubkey: "ed25519_a".to_string(),
                        sender_alias: "alice".to_string(),
                        content: format!("msg {i}"),
                        timestamp: base_now_ms + i,
                        reply_to_id: None,
                        embed_json: None,
                        attachments: vec![],
                        expires_at: None,
                    },
                    base_now_ms + i,
                )
                .expect("save ring buffer msg");
        }

        let remaining = vault
            .load_deck_messages("deck_alpha", "general", 500)
            .expect("load ring buffer");
        assert_eq!(remaining.len(), 500);
        assert_eq!(remaining[0].id, "m_20");
        assert_eq!(remaining[499].id, "m_519");

        // Other channels are isolated from general's 500-message cap
        vault
            .save_deck_message_at(
                &VaultDeckMessage {
                    id: "other_ch_1".to_string(),
                    deck_id: "deck_alpha".to_string(),
                    channel: "dev-telemetry".to_string(),
                    sender_pubkey: "ed25519_b".to_string(),
                    sender_alias: "bob".to_string(),
                    content: "telemetry online".to_string(),
                    timestamp: base_now_ms + 600,
                    reply_to_id: None,
                    embed_json: None,
                    attachments: vec![],
                    expires_at: None,
                },
                base_now_ms + 600,
            )
            .expect("save other channel msg");
        let dev_msgs = vault
            .load_deck_messages("deck_alpha", "dev-telemetry", 50)
            .expect("load dev-telemetry");
        assert_eq!(dev_msgs.len(), 1);
        assert_eq!(dev_msgs[0].id, "other_ch_1");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_deck_roles_and_moderation() {
        let path = temp_vault_path("roles_mod");
        let vault = VaultState::new(path.clone()).expect("init vault");

        vault
            .upsert_deck_member("deck_r", "ed25519_owner", "owner_user", "owner")
            .expect("add owner");
        vault
            .upsert_deck_member("deck_r", "ed25519_mod", "mod_user", "member")
            .expect("add mod candidate");
        vault
            .upsert_deck_member("deck_r", "ed25519_target", "target_user", "member")
            .expect("add target");

        // Owner promotes mod_user -> mod
        let members = vault
            .set_member_role("deck_r", "ed25519_owner", "ed25519_mod", "mod")
            .expect("owner promotes mod");
        assert_eq!(members.len(), 3);
        assert_eq!(members[0].role, "owner");
        assert_eq!(members[1].role, "mod");

        // Mod cannot promote or demote anyone
        assert!(vault
            .set_member_role("deck_r", "ed25519_mod", "ed25519_target", "admin")
            .is_err());

        // Mod cannot moderate owner
        assert!(vault
            .moderate_member("deck_r", "ed25519_mod", "ed25519_owner", "ban", None)
            .is_err());

        // Mod can timeout target_user
        vault
            .moderate_member("deck_r", "ed25519_mod", "ed25519_target", "timeout", Some(120))
            .expect("mod timeouts target");
        let now = now_unix_secs();
        assert!(vault
            .ensure_member_can_post("deck_r", "ed25519_target", now)
            .is_err());
        assert!(vault
            .ensure_member_can_post("deck_r", "ed25519_target", now + 200)
            .is_ok());

        // Admin can ban target_user: removed from active roster, added to banned_pubkeys, blocks posting
        vault
            .set_member_role("deck_r", "ed25519_owner", "ed25519_mod", "admin")
            .expect("owner promotes admin");
        let after_ban = vault
            .moderate_member("deck_r", "ed25519_mod", "ed25519_target", "ban", None)
            .expect("admin bans target");
        assert_eq!(after_ban.len(), 2);
        assert!(vault.is_pubkey_banned("deck_r", "ed25519_target").expect("banned flag"));
        let err_msg = vault
            .ensure_member_can_post("deck_r", "ed25519_target", now + 9999)
            .expect_err("banned user rejected");
        assert!(err_msg.contains("DECK_BANNED"));

        // Unban removes from banned_pubkeys; target can rejoin and later be kicked
        vault
            .moderate_member("deck_r", "ed25519_mod", "ed25519_target", "unban", None)
            .expect("admin unbans target");
        assert!(!vault.is_pubkey_banned("deck_r", "ed25519_target").expect("unbanned"));
        vault
            .upsert_deck_member("deck_r", "ed25519_target", "target_user", "member")
            .expect("re-join after unban");
        assert!(vault
            .ensure_member_can_post("deck_r", "ed25519_target", now + 9999)
            .is_ok());
        let after_kick = vault
            .moderate_member("deck_r", "ed25519_mod", "ed25519_target", "kick", None)
            .expect("admin kicks target");
        assert_eq!(after_kick.len(), 2);
        let kick_err = vault
            .ensure_member_can_post("deck_r", "ed25519_target", now + 9999)
            .expect_err("kicked user cannot post");
        assert!(kick_err.contains("DECK_KICKED"));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_deck_metadata_update_and_delete_completely() {
        let path = temp_vault_path("deck_meta_del");
        let vault = VaultState::new(path.clone()).expect("init vault");

        vault
            .save_deck(
                "d_edit",
                "Original Name",
                "ep_1",
                "sec_1",
                true,
                &["general".to_string(), "random".to_string()],
                "live",
            )
            .expect("save deck");
        let updated = vault
            .update_deck_metadata(
                "d_edit",
                "Obsidian HQ",
                "MOTD: Zero clearnet DNS",
                &["general".to_string(), "ops-room".to_string()],
            )
            .expect("update meta");
        assert_eq!(updated.name, "Obsidian HQ");
        assert_eq!(updated.description, "MOTD: Zero clearnet DNS");
        assert_eq!(updated.channels, vec!["general", "ops-room"]);

        vault
            .upsert_deck_member("d_edit", "ed25519_owner", "owner", "owner")
            .expect("owner");
        vault
            .moderate_member("d_edit", "ed25519_owner", "ed25519_bad", "unban", None)
            .expect("unban noop");

        vault.delete_deck_completely("d_edit").expect("delete deck");
        assert!(vault.get_deck("d_edit").expect("get").is_none());
        assert!(vault.load_deck_members("d_edit").expect("members").is_empty());
        assert!(vault.load_banned_pubkeys("d_edit").expect("bans").is_empty());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_reactions_replies_embeds_and_orphan_cleanup() {
        let path = temp_vault_path("rich_msgs");
        let vault = VaultState::new(path.clone()).expect("init vault");

        vault
            .upsert_deck_member("deck_x", "ed25519_owner", "owner", "owner")
            .expect("owner");
        vault
            .upsert_deck_member("deck_x", "ed25519_alice", "alice", "member")
            .expect("alice");
        vault
            .upsert_deck_member("deck_x", "ed25519_bob", "bob", "member")
            .expect("bob");

        let base_ms = 1_800_000_000_000i64;
        let embed = r#"{"url":"https://example.com","title":"Example","description":"Desc","site_name":"Example"}"#;
        let m1 = vault
            .save_deck_message_at(
                &VaultDeckMessage {
                    id: "rm_1".to_string(),
                    deck_id: "deck_x".to_string(),
                    channel: "general".to_string(),
                    sender_pubkey: "ed25519_alice".to_string(),
                    sender_alias: "alice".to_string(),
                    content: "Check https://example.com".to_string(),
                    timestamp: base_ms,
                    reply_to_id: None,
                    embed_json: Some(embed.to_string()),
                    attachments: vec![],
                    expires_at: None,
                },
                base_ms,
            )
            .expect("save rm_1");
        assert_eq!(m1.embed_json.as_deref(), Some(embed));

        let m2 = vault
            .save_deck_message_at(
                &VaultDeckMessage {
                    id: "rm_2".to_string(),
                    deck_id: "deck_x".to_string(),
                    channel: "general".to_string(),
                    sender_pubkey: "ed25519_bob".to_string(),
                    sender_alias: "bob".to_string(),
                    content: "Nice link!".to_string(),
                    timestamp: base_ms + 1,
                    reply_to_id: Some("rm_1".to_string()),
                    embed_json: None,
                    attachments: vec![],
                    expires_at: None,
                },
                base_ms + 1,
            )
            .expect("save rm_2");
        assert_eq!(m2.reply_to_id.as_deref(), Some("rm_1"));

        // Toggle reaction add & remove
        let r1 = vault
            .toggle_deck_reaction("deck_x", "general", "rm_1", "🔥", "ed25519_bob")
            .expect("add reaction");
        assert_eq!(r1.len(), 1);
        let r2 = vault
            .toggle_deck_reaction("deck_x", "general", "rm_1", "🔥", "ed25519_bob")
            .expect("remove reaction");
        assert_eq!(r2.len(), 0);

        // Add a reaction back to rm_1 and verify ring buffer purge cleans orphaned reaction
        vault
            .toggle_deck_reaction("deck_x", "general", "rm_1", "⚡", "ed25519_bob")
            .expect("re-add reaction");
        for i in 0..505i64 {
            vault
                .save_deck_message_at(
                    &VaultDeckMessage {
                        id: format!("fill_{i}"),
                        deck_id: "deck_x".to_string(),
                        channel: "general".to_string(),
                        sender_pubkey: "ed25519_alice".to_string(),
                        sender_alias: "alice".to_string(),
                        content: format!("fill {i}"),
                        timestamp: base_ms + 10 + i,
                        reply_to_id: None,
                        embed_json: None,
                        attachments: vec![],
                        expires_at: None,
                    },
                    base_ms + 10 + i,
                )
                .expect("fill buffer");
        }
        let leftover = vault
            .load_deck_reactions("deck_x", "general")
            .expect("load reactions after purge");
        assert_eq!(leftover.len(), 0);

        // Bob cannot delete Alice's message, Alice or Owner can
        assert!(vault
            .delete_deck_message("deck_x", "general", "fill_504", "ed25519_bob")
            .is_err());
        assert!(vault
            .delete_deck_message("deck_x", "general", "fill_504", "ed25519_owner")
            .expect("owner deletes"));

        // 1:1 DM reply & embed persistence
        let dm = vault
            .save_message_rich(
                "dm_rich_1",
                "ed25519_peer",
                "ed25519_me",
                "reply dm",
                base_ms,
                "queued",
                Some("dm_orig"),
                Some(embed),
                &[],
            )
            .expect("save rich dm");
        assert_eq!(dm.reply_to_id.as_deref(), Some("dm_orig"));
        assert_eq!(dm.embed_json.as_deref(), Some(embed));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_dual_mode_decks_and_privacy_settings() {
        let path = temp_vault_path("dual_mode_privacy");
        {
            // Simulate pre-Burst-5 `decks` table lacking `transport_mode`
            let conn = Connection::open(&path).expect("open legacy db");
            conn.execute_batch(
                "CREATE TABLE decks (
                    deck_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    host_endpoint_id TEXT NOT NULL,
                    invite_secret TEXT NOT NULL,
                    is_host INTEGER NOT NULL,
                    channels_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO decks VALUES ('legacy_1', 'Legacy Live', 'ep_legacy', 'sec_1', 1, '[\"general\"]', 100);",
            )
            .expect("seed legacy deck");
        }

        let vault = VaultState::new(path.clone()).expect("migrate vault");
        let defaults = vault.get_privacy_settings().expect("default privacy");
        assert!(defaults.strict_no_dns_iroh);

        let updated = vault.set_privacy_settings(false).expect("disable strict no dns");
        assert!(!updated.strict_no_dns_iroh);
        assert!(!vault.get_privacy_settings().expect("read privacy").strict_no_dns_iroh);

        let loaded = vault.load_decks().expect("load migrated decks");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].transport_mode, "live");

        let ghost = vault
            .save_deck(
                "ghost_1",
                "Phantom Ops",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
                "sec_g",
                true,
                &["general".to_string()],
                "ghost",
            )
            .expect("save ghost deck");
        assert_eq!(ghost.transport_mode, "ghost");

        assert!(vault
            .save_deck(
                "bad_1",
                "Bad Mode",
                "ep_bad",
                "sec_b",
                true,
                &["general".to_string()],
                "clearnet",
            )
            .is_err());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_contact_3state_transitions_and_tray_setting() {
        let path = temp_vault_path("contact_3state");
        let vault = VaultState::new(path.clone()).expect("init vault");

        assert!(vault.get_close_to_tray().expect("default close_to_tray"));
        vault.set_close_to_tray(false).expect("disable close_to_tray");
        assert!(!vault.get_close_to_tray().expect("read close_to_tray"));

        let c1 = vault
            .save_contact_with_status("ed25519_bob", "bob.onion", "Bob", "pending_outgoing")
            .expect("pending outgoing");
        assert_eq!(c1.status, "pending_outgoing");

        // Accepting upgrades pending_outgoing -> accepted
        let c1_acc = vault
            .save_contact_with_status("ed25519_bob", "bob.onion", "Bob", "accepted")
            .expect("accept");
        assert_eq!(c1_acc.status, "accepted");

        // Re-sending friend_request never downgrades an accepted friend
        let c1_stay = vault
            .save_contact_with_status("ed25519_bob", "bob.onion", "Bob", "incoming_request")
            .expect("no downgrade");
        assert_eq!(c1_stay.status, "accepted");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_mailbox_x25519_e2ee_and_ttl_delete_on_pickup() {
        let path = temp_vault_path("mailbox_e2ee");
        let vault = VaultState::new(path.clone()).expect("init vault");

        let seed = [42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pubkey = format!("ed25519_{}", B64.encode(sk.verifying_key().to_bytes()));

        let secret_msg = b"{\"kind\":\"friend_request\",\"id\":\"r1\"}";
        let (eph, nonce, ct) = encrypt_mailbox_payload(&pubkey, secret_msg).expect("encrypt");
        let decrypted = decrypt_mailbox_payload(&seed, &eph, &nonce, &ct).expect("decrypt");
        assert_eq!(decrypted, secret_msg);

        // Wrong seed fails decryption
        let wrong_seed = [9u8; 32];
        assert!(decrypt_mailbox_payload(&wrong_seed, &eph, &nonce, &ct).is_err());

        let now = 1_800_000_000i64;
        // Expired envelope (> 7 days old)
        vault
            .save_mailbox_envelope_at(
                &VaultMailboxEnvelope {
                    id: "env_old".to_string(),
                    deck_id: "deck_m".to_string(),
                    recipient_pubkey: pubkey.clone(),
                    ephemeral_pubkey: eph.clone(),
                    nonce_b64: nonce.clone(),
                    ciphertext_b64: ct.clone(),
                    created_at: now - (8 * 24 * 60 * 60),
                },
                now,
            )
            .expect("save old");

        // Fresh envelope
        vault
            .save_mailbox_envelope_at(
                &VaultMailboxEnvelope {
                    id: "env_fresh".to_string(),
                    deck_id: "deck_m".to_string(),
                    recipient_pubkey: pubkey.clone(),
                    ephemeral_pubkey: eph,
                    nonce_b64: nonce,
                    ciphertext_b64: ct,
                    created_at: now - 10,
                },
                now,
            )
            .expect("save fresh");

        let picked = vault
            .pickup_mailbox_envelopes_at("deck_m", &pubkey, now)
            .expect("pickup");
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].id, "env_fresh");

        // Delete-on-pickup: second pickup returns empty
        let picked_again = vault
            .pickup_mailbox_envelopes_at("deck_m", &pubkey, now)
            .expect("pickup 2");
        assert!(picked_again.is_empty());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_load_queued_outbox_normalizes_ed25519_prefix() {
        let path = temp_vault_path("outbox_prefix");
        let vault = VaultState::new(path.clone()).expect("init vault");

        vault
            .save_contact("ed25519_peerabc", "peerabc.onion", "PeerABC")
            .expect("save contact");
        vault
            .save_message("m_noprefix", "peerabc", "me", "hello offline", 5000, "queued")
            .expect("save queued msg without prefix");

        let outbox = vault.load_queued_outbox().expect("load outbox");
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].message.id, "m_noprefix");
        assert_eq!(outbox[0].onion_address.as_deref(), Some("peerabc.onion"));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_pairing_session_ecdh_sas_match_and_single_use() {
        let mut receiver = PairingSession::new_receiver();
        let mut sender = PairingSession::new_sender(
            receiver.session_id.clone(),
            receiver.pair_token.clone(),
            receiver.expires_at_ms,
        );

        let rx_pub = receiver.our_pubkey;
        let tx_pub = sender.our_pubkey;

        let rx_sas = receiver.derive_session(tx_pub).expect("receiver derive");
        let tx_sas = sender.derive_session(rx_pub).expect("sender derive");

        assert_eq!(rx_sas, tx_sas);
        assert_eq!(rx_sas.len(), 7);
        assert_eq!(&rx_sas[3..4], "-");
        assert!(rx_sas.chars().enumerate().all(|(i, c)| i == 3 || c.is_ascii_digit()));
        assert_eq!(receiver.shared_key, sender.shared_key);

        // Single-use: second DH call must fail
        assert!(receiver.derive_session(tx_pub).is_err());
        assert!(sender.derive_session(rx_pub).is_err());
    }

    #[test]
    fn test_pairing_encrypt_decrypt_roundtrip_and_tamper_reject() {
        let mut receiver = PairingSession::new_receiver();
        let mut sender = PairingSession::new_sender(
            receiver.session_id.clone(),
            receiver.pair_token.clone(),
            receiver.expires_at_ms,
        );
        let rx_pub = receiver.our_pubkey;
        let tx_pub = sender.our_pubkey;
        receiver.derive_session(tx_pub).expect("rx dh");
        sender.derive_session(rx_pub).expect("tx dh");

        let tx_key = sender.shared_key.expect("tx key");
        let rx_key = receiver.shared_key.expect("rx key");
        let payload = br#"{"hello":"nullpoint"}"#;
        let (nonce, ct) = encrypt_pairing_payload(&tx_key, payload).expect("encrypt");
        let decrypted = decrypt_pairing_payload(&rx_key, &nonce, &ct).expect("decrypt");
        assert_eq!(decrypted, payload);

        // Wrong key fails
        let wrong_key = [7u8; 32];
        assert!(decrypt_pairing_payload(&wrong_key, &nonce, &ct).is_err());

        // Tampered ciphertext fails
        let mut bad_ct = B64.decode(&ct).expect("decode ct");
        bad_ct[0] ^= 0xFF;
        assert!(decrypt_pairing_payload(&rx_key, &nonce, &B64.encode(bad_ct)).is_err());
    }

    #[test]
    fn test_vault_transfer_bundle_export_import_roundtrip() {
        let src_path = temp_vault_path("transfer_src");
        let dst_path = temp_vault_path("transfer_dst");
        let src = VaultState::new(src_path.clone()).expect("init src");
        let dst = VaultState::new(dst_path.clone()).expect("init dst");

        let created = src
            .create_account("alice".to_string(), "source-password-123".to_string())
            .expect("create src");
        src.save_contact("ed25519_bob", "bob.onion", "Bob").expect("save contact");
        src.save_message("dm_1", "ed25519_bob", &created.profile.public_key, "hi bob", 1234, "sent")
            .expect("save msg");
        src.save_deck(
            "deck_1",
            "Alpha",
            "alpha.onion",
            "sec_1234",
            true,
            &["general".to_string()],
            "ghost",
        )
        .expect("save deck");
        src.upsert_deck_member("deck_1", &created.profile.public_key, "alice", "owner")
            .expect("upsert owner");
        src.save_deck_message(&VaultDeckMessage {
            id: "dmsg_1".to_string(),
            deck_id: "deck_1".to_string(),
            channel: "general".to_string(),
            sender_pubkey: created.profile.public_key.clone(),
            sender_alias: "alice".to_string(),
            content: "welcome".to_string(),
            timestamp: now_unix_ms(),
            reply_to_id: None,
            embed_json: None,
            attachments: vec![],
            expires_at: None,
        })
        .expect("save deck msg");
        src.set_privacy_settings(false).expect("set privacy");

        let bundle = src.export_transfer_bundle().expect("export");
        let imported = dst
            .import_transfer_bundle(&bundle, "new-device-pass-999")
            .expect("import");

        assert_eq!(imported.public_key, created.profile.public_key);
        assert_eq!(imported.username, "alice");
        assert!(dst.is_unlocked());
        assert_eq!(dst.load_contacts().unwrap().len(), 1);
        assert_eq!(dst.load_messages("ed25519_bob", 50).unwrap().len(), 1);
        assert_eq!(dst.load_decks().unwrap().len(), 1);
        assert_eq!(dst.load_deck_messages("deck_1", "general", 50).unwrap().len(), 1);
        assert!(!dst.get_privacy_settings().unwrap().strict_no_dns_iroh);

        // New device password unlocks cleanly
        let unlocked = dst
            .unlock_account("new-device-pass-999".to_string())
            .expect("unlock with new pw");
        assert_eq!(unlocked.public_key, created.profile.public_key);

        let _ = std::fs::remove_file(src_path);
        let _ = std::fs::remove_file(dst_path);
    }

    #[test]
    fn test_custom_role_crud_and_builtin_delete_guard() {
        let path = temp_vault_path("custom_role_crud");
        let vault = VaultState::new(path.clone()).expect("open vault");
        vault
            .save_deck("d_roles", "Role Deck", "ep", "sec", true, &["general".to_string()], "live")
            .expect("save deck");

        let seeded = vault.load_deck_roles("d_roles").expect("load seeded roles");
        assert_eq!(seeded.len(), 4);
        assert!(vault.delete_deck_role("d_roles", "owner").is_err());
        assert!(vault.delete_deck_role("d_roles", "member").is_err());

        let dj_perms = DeckPermissions {
            connect_voice: true,
            speak_voice: true,
            ..DeckPermissions::default()
        };
        let dj = vault
            .create_deck_role("d_roles", "DJ", "#10b981", 25, &dj_perms)
            .expect("create custom role");
        assert_eq!(dj.color, "#10b981");

        let updated = vault
            .update_deck_role(
                "d_roles",
                &dj.role_id,
                "Head DJ",
                "#22c55e",
                30,
                &DeckPermissions {
                    manage_messages: true,
                    ..dj_perms
                },
            )
            .expect("update custom role");
        assert_eq!(updated.name, "Head DJ");
        assert!(updated.permissions.manage_messages);

        vault.delete_deck_role("d_roles", &dj.role_id).expect("delete custom role");
        assert_eq!(vault.load_deck_roles("d_roles").unwrap().len(), 4);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_multi_role_permission_or_merging() {
        let path = temp_vault_path("multi_role_or");
        let vault = VaultState::new(path.clone()).expect("open vault");
        vault
            .save_deck("d_or", "Merge Deck", "ep", "sec", true, &["general".to_string()], "live")
            .expect("save deck");
        vault
            .upsert_deck_member("d_or", "ed25519_bob", "bob", "member")
            .expect("add bob");

        // Strip default member perms so we test pure OR merging
        vault
            .update_deck_role("d_or", "member", "@everyone", "#94a3b8", 0, &DeckPermissions::default())
            .expect("strip member perms");

        let r1 = vault
            .create_deck_role(
                "d_or",
                "Speaker",
                "#38bdf8",
                10,
                &DeckPermissions {
                    connect_voice: true,
                    speak_voice: true,
                    ..DeckPermissions::default()
                },
            )
            .unwrap();
        let r2 = vault
            .create_deck_role(
                "d_or",
                "Janitor",
                "#a78bfa",
                20,
                &DeckPermissions {
                    manage_messages: true,
                    send_messages: true,
                    ..DeckPermissions::default()
                },
            )
            .unwrap();

        vault.assign_member_role("d_or", "ed25519_bob", &r1.role_id, true).unwrap();
        vault.assign_member_role("d_or", "ed25519_bob", &r2.role_id, true).unwrap();

        let resolved = vault.resolve_member_permissions("d_or", "ed25519_bob").unwrap();
        assert!(resolved.connect_voice);
        assert!(resolved.speak_voice);
        assert!(resolved.manage_messages);
        assert!(resolved.send_messages);
        assert!(!resolved.ban_members);
        assert!(!resolved.manage_roles);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_member_allow_deny_override_precedence() {
        let path = temp_vault_path("override_prec");
        let vault = VaultState::new(path.clone()).expect("open vault");
        vault
            .save_deck("d_ov", "Override Deck", "ep", "sec", true, &["general".to_string()], "live")
            .expect("save deck");
        vault
            .upsert_deck_member("d_ov", "ed25519_owner", "alice", "owner")
            .unwrap();
        vault
            .upsert_deck_member("d_ov", "ed25519_bob", "bob", "member")
            .unwrap();

        // Allow manage_channels + send_messages, but ALSO deny send_messages & connect_voice.
        // Deny must beat both role grant and explicit allow.
        let allow = DeckPermissions {
            manage_channels: true,
            send_messages: true,
            ..DeckPermissions::default()
        };
        let deny = DeckPermissions {
            send_messages: true,
            connect_voice: true,
            ..DeckPermissions::default()
        };
        vault
            .set_member_override("d_ov", "ed25519_bob", &allow, &deny)
            .unwrap();

        let bob_perms = vault.resolve_member_permissions("d_ov", "ed25519_bob").unwrap();
        assert!(bob_perms.manage_channels, "explicit allow grants missing perm");
        assert!(!bob_perms.send_messages, "explicit deny overrides role & allow");
        assert!(!bob_perms.connect_voice, "explicit deny overrides role");

        // Owner bypasses all denies
        vault
            .set_member_override("d_ov", "ed25519_owner", &DeckPermissions::default(), &DeckPermissions::all())
            .unwrap();
        let owner_perms = vault.resolve_member_permissions("d_ov", "ed25519_owner").unwrap();
        assert_eq!(owner_perms, DeckPermissions::all());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_allow_file_uploads_deck_setting_blocks_non_owners_only() {
        let path = temp_vault_path("allow_uploads_setting");
        let vault = VaultState::new(path.clone()).expect("open vault");
        vault
            .save_deck("d_up", "Upload Deck", "ep", "sec", true, &["general".to_string()], "live")
            .unwrap();
        vault
            .upsert_deck_member("d_up", "ed25519_owner", "alice", "owner")
            .unwrap();
        vault
            .upsert_deck_member("d_up", "ed25519_admin", "carol", "admin")
            .unwrap();

        // Even with explicit allow override on admin, global toggle blocks non-owner uploads
        vault
            .set_member_override(
                "d_up",
                "ed25519_admin",
                &DeckPermissions {
                    upload_files: true,
                    ..DeckPermissions::default()
                },
                &DeckPermissions::default(),
            )
            .unwrap();
        vault
            .update_deck_settings("d_up", "Upload Deck", "no files", false)
            .unwrap();

        assert!(
            !vault
                .resolve_member_permissions("d_up", "ed25519_admin")
                .unwrap()
                .upload_files
        );
        assert!(
            vault
                .resolve_member_permissions("d_up", "ed25519_owner")
                .unwrap()
                .upload_files
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_message_attachments_roundtrip_and_state_update() {
        let path = temp_vault_path("attachments_roundtrip");
        let vault = VaultState::new(path.clone()).unwrap();

        let att = MessageAttachment {
            transfer_id: "ft_123".to_string(),
            file_name: "diagram.png".to_string(),
            size_bytes: 2048,
            mime_type: "image/png".to_string(),
            sha256_hex: String::new(),
            local_path: None,
        };

        // DM with empty caption + attachment
        let dm = vault
            .save_message_rich(
                "dm_att_1",
                "ed25519_peer",
                "ed25519_me",
                "",
                1000,
                "queued",
                None,
                None,
                std::slice::from_ref(&att),
            )
            .unwrap();
        assert_eq!(dm.attachments, vec![att.clone()]);

        let updated = vault
            .update_dm_attachment_state(
                "dm_att_1",
                "ft_123",
                Some("ABCDEF0123"),
                Some("/tmp/diagram.png"),
            )
            .unwrap();
        assert!(updated);

        let loaded_dms = vault.load_messages("ed25519_peer", 10).unwrap();
        assert_eq!(loaded_dms.len(), 1);
        assert_eq!(loaded_dms[0].content, "");
        assert_eq!(loaded_dms[0].attachments.len(), 1);
        assert_eq!(loaded_dms[0].attachments[0].sha256_hex, "abcdef0123");
        assert_eq!(
            loaded_dms[0].attachments[0].local_path.as_deref(),
            Some("/tmp/diagram.png")
        );

        // Deck message with caption + attachment
        let dmsg = VaultDeckMessage {
            id: "dmsg_att_1".to_string(),
            deck_id: "deck_att".to_string(),
            channel: "general".to_string(),
            sender_pubkey: "ed25519_me".to_string(),
            sender_alias: "alice".to_string(),
            content: "check this out".to_string(),
            timestamp: 2000,
            reply_to_id: None,
            embed_json: None,
            attachments: vec![att],
            expires_at: None,
        };
        vault.save_deck_message_at(&dmsg, 2000).unwrap();
        assert!(!vault.has_deck_attachment_saved("dmsg_att_1", "deck_att", "ft_123"));

        let d_updated = vault
            .update_deck_attachment_state(
                "dmsg_att_1",
                "deck_att",
                "ft_123",
                Some("998877"),
                Some("/tmp/deck_diagram.png"),
            )
            .unwrap();
        assert!(d_updated);
        assert!(vault.has_deck_attachment_saved("dmsg_att_1", "deck_att", "ft_123"));

        let loaded_deck = vault.load_deck_messages("deck_att", "general", 10).unwrap();
        assert_eq!(loaded_deck.len(), 1);
        assert_eq!(loaded_deck[0].content, "check this out");
        assert_eq!(loaded_deck[0].attachments[0].sha256_hex, "998877");
        assert_eq!(
            loaded_deck[0].attachments[0].local_path.as_deref(),
            Some("/tmp/deck_diagram.png")
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_attachments_json_legacy_migration() {
        let path = temp_vault_path("attachments_migration");
        let _ = std::fs::remove_file(&path);
        // Create legacy DB missing attachments_json on messages & deck_messages
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE messages (
                    id TEXT PRIMARY KEY,
                    peer_pubkey TEXT NOT NULL,
                    sender_pubkey TEXT NOT NULL,
                    content TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    status TEXT NOT NULL
                );
                INSERT INTO messages (id, peer_pubkey, sender_pubkey, content, timestamp, status)
                VALUES ('old_dm', 'ed25519_p', 'ed25519_m', 'legacy', 1, 'received');
                CREATE TABLE deck_messages (
                    id TEXT PRIMARY KEY,
                    deck_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    sender_pubkey TEXT NOT NULL,
                    sender_alias TEXT NOT NULL,
                    content TEXT NOT NULL,
                    timestamp INTEGER NOT NULL
                );
                INSERT INTO deck_messages (id, deck_id, channel, sender_pubkey, sender_alias, content, timestamp)
                VALUES ('old_dmsg', 'd1', 'general', 'ed25519_m', 'alice', 'legacy deck', 2);",
            )
            .unwrap();
        }
        let vault = VaultState::new(path.clone()).unwrap();
        let dms = vault.load_messages("ed25519_p", 10).unwrap();
        assert_eq!(dms.len(), 1);
        assert!(dms[0].attachments.is_empty());
        let dmsgs = vault.load_deck_messages("d1", "general", 10).unwrap();
        assert_eq!(dmsgs.len(), 1);
        assert!(dmsgs[0].attachments.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_device_subkey_cert_and_revocation_roundtrip() {
        let path = temp_vault_path("device_subkeys");
        let vault = VaultState::new(path.clone()).unwrap();
        let created = vault
            .create_account("subkeyop".into(), "correct-horse-battery".into())
            .unwrap();
        let cert = vault
            .ensure_local_device_subkey(Some("ThinkPad X1".into()))
            .unwrap();
        assert!(verify_device_subkey_cert(&cert));
        assert!(!verify_device_revocation(&cert));
        assert!(!vault.is_device_pubkey_revoked(&created.profile.public_key, &cert.device_pubkey));

        // Tampering fails verification
        let mut tampered = cert.clone();
        tampered.device_name = "Evil Box".into();
        assert!(!verify_device_subkey_cert(&tampered));

        // Revoke locally and verify signature + lookup
        let revoked = vault.revoke_device_subkey(&cert.device_id).unwrap();
        assert!(verify_device_revocation(&revoked));
        assert!(vault.is_device_pubkey_revoked(&created.profile.public_key, &cert.device_pubkey));

        // Remote vault accepts valid revocation notice
        let peer_path = temp_vault_path("device_subkeys_peer");
        let peer = VaultState::new(peer_path.clone()).unwrap();
        assert!(peer.record_remote_device_revocation(&revoked).unwrap());
        assert!(peer.is_device_pubkey_revoked(&created.profile.public_key, &cert.device_pubkey));

        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(peer_path);
    }

    #[test]
    fn test_blind_mailbox_ttl_disk_cap_and_delete_on_pickup() {
        let path = temp_vault_path("blind_mailbox");
        let vault = VaultState::new(path.clone()).unwrap();

        // Disabled by default
        let env = VaultMailboxEnvelope {
            id: "bm_1".into(),
            deck_id: "__relay__".into(),
            recipient_pubkey: "recip_a".into(),
            ephemeral_pubkey: "eph".into(),
            nonce_b64: "nonce".into(),
            ciphertext_b64: "cipher".into(),
            created_at: 1000,
        };
        assert!(vault.store_blind_envelope(&env, 1000).is_err());

        // Enable with 1 MiB minimum cap and 100s TTL
        vault
            .set_mailbox_relay_config(MailboxRelayConfig {
                hosting_enabled: true,
                max_disk_bytes: 1024 * 1024,
                ttl_seconds: 100,
                trusted_relays: vec!["abc.onion".into(), "abc.onion".into()],
            })
            .unwrap();
        let cfg = vault.get_mailbox_relay_config().unwrap();
        assert!(cfg.hosting_enabled);
        assert_eq!(cfg.trusted_relays.len(), 1);

        // Store expired + fresh envelopes
        let expired = VaultMailboxEnvelope {
            id: "bm_old".into(),
            created_at: 500,
            ..env.clone()
        };
        let fresh = VaultMailboxEnvelope {
            id: "bm_fresh".into(),
            created_at: 990,
            ..env.clone()
        };
        vault.store_blind_envelope(&expired, 500).unwrap();
        vault.store_blind_envelope(&fresh, 1000).unwrap();
        assert_eq!(vault.blind_mailbox_stats().unwrap().0, 1);

        // Pull deletes on pickup
        let pulled = vault.pull_blind_envelopes("recip_a", 1000).unwrap();
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].id, "bm_fresh");
        assert_eq!(vault.blind_mailbox_stats().unwrap().0, 0);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_ephemeral_ram_only_import_and_wipe() {
        let src_path = temp_vault_path("eph_src");
        let dst_path = temp_vault_path("eph_dst");
        let src = VaultState::new(src_path.clone()).unwrap();
        let created = src
            .create_account("ramop".into(), "super-secret-pw".into())
            .unwrap();
        let bundle = src.export_transfer_bundle().unwrap();

        let dst = VaultState::new(dst_path.clone()).unwrap();
        let imported = dst
            .activate_ephemeral_import(&bundle, "ephemeral-temp-pw")
            .unwrap();
        assert_eq!(imported.public_key, created.profile.public_key);
        assert!(dst.is_ephemeral_mode());
        assert!(dst.is_unlocked());

        // Disk file must remain untouched without an account row
        let disk_check = VaultState::new(dst_path.clone()).unwrap();
        assert!(disk_check.has_account().unwrap().is_none());

        // Locking wipes & zeroizes the in-memory vault
        dst.lock_and_zeroize();
        assert!(!dst.is_unlocked());
        assert!(!dst.is_ephemeral_mode());
        assert!(dst.has_account().unwrap().is_none());

        let _ = std::fs::remove_file(src_path);
        let _ = std::fs::remove_file(dst_path);
    }

    #[test]
    fn test_hardware_unlock_wrap_unwrap_and_recovery_reexport() {
        let path = temp_vault_path("hw_and_recovery");
        let vault = VaultState::new(path.clone()).unwrap();
        let created = vault
            .create_account("hwuser".into(), "initial-master-pw".into())
            .unwrap();
        let seed = vault.unlocked_seed_copy().unwrap();

        let hw_secret = [0x42u8; 32];
        let salt = [0x77u8; 32];
        let slot = wrap_vault_key_with_hw_secret(
            "nullpoint.local",
            b"cred-1",
            &salt,
            "YubiKey 5C",
            &seed,
            &hw_secret,
        )
        .unwrap();
        vault.save_hardware_unlock_slot(&slot).unwrap();
        let loaded = vault.get_hardware_unlock_slot().unwrap().unwrap();
        let unwrapped = unwrap_vault_key_with_hw_secret(&loaded, &hw_secret).unwrap();
        assert_eq!(unwrapped, seed);
        assert!(unwrap_vault_key_with_hw_secret(&loaded, &[0x99u8; 32]).is_err());

        // Unlock directly with unwrapped seed
        vault.lock_and_zeroize();
        assert!(!vault.is_unlocked());
        let unlocked = vault.unlock_with_seed_direct(unwrapped).unwrap();
        assert_eq!(unlocked.public_key, created.profile.public_key);

        // Re-export recovery token and restore into fresh vault
        let kit = vault.export_encrypted_recovery_kit("export-passphrase-123").unwrap();
        assert!(kit.starts_with("nullpoint-recovery://"));
        let rpath = temp_vault_path("hw_recover");
        let rvault = VaultState::new(rpath.clone()).unwrap();
        let restored = rvault
            .recover_account(kit, "export-passphrase-123".into(), "new-local-pass-456".into(), None)
            .unwrap();
        assert_eq!(restored.public_key, created.profile.public_key);

        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(rpath);
    }

    #[test]
    fn test_expired_messages_purge() {
        let path = temp_vault_path("burn_purge");
        let vault = VaultState::new(path.clone()).unwrap();
        vault
            .save_message_rich_with_expiry(
                "dm_burn",
                "peer",
                "me",
                "burn me",
                100,
                "sent",
                None,
                None,
                &[],
                Some(500),
            )
            .unwrap();
        vault
            .save_message_rich_with_expiry(
                "dm_keep",
                "peer",
                "me",
                "keep me",
                100,
                "sent",
                None,
                None,
                &[],
                Some(5000),
            )
            .unwrap();
        vault
            .save_deck_message_at(
                &VaultDeckMessage {
                    id: "dmsg_burn".into(),
                    deck_id: "d1".into(),
                    channel: "general".into(),
                    sender_pubkey: "me".into(),
                    sender_alias: "alice".into(),
                    content: "ephemeral deck note".into(),
                    timestamp: 100,
                    reply_to_id: None,
                    embed_json: None,
                    attachments: vec![],
                    expires_at: Some(500),
                },
                100,
            )
            .unwrap();

        let purged = vault.purge_expired_messages(1000).unwrap();
        assert_eq!(purged.dm_ids, vec!["dm_burn"]);
        assert_eq!(purged.deck_messages.len(), 1);
        assert_eq!(purged.deck_messages[0].2, "dmsg_burn");
        assert_eq!(vault.load_messages("peer", 10).unwrap().len(), 1);
        assert_eq!(vault.load_deck_messages("d1", "general", 10).unwrap().len(), 0);

        let _ = std::fs::remove_file(path);
    }
}
