import React, { useState, useEffect, useRef, useId } from "react";
import { invoke, convertFileSrc } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { QRCodeSVG } from "qrcode.react";
import SettingsModal, { type SettingsTabId } from "./components/SettingsModal";
import {
  loadNullPointSettings,
  saveNullPointSettings,
  type NullPointSettings,
} from "./settings";
import { playEventSound } from "./audio/sounds";

function NullPointLogo({ className = "w-8 h-8" }: { className?: string }) {
  const uid = useId().replace(/:/g, "");
  const bgId = `np-bg-${uid}`;
  const ringId = `np-ring-${uid}`;
  const rimId = `np-rim-${uid}`;
  const glowId = `np-glow-${uid}`;
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 1024 1024"
      className={className}
      aria-label="NullPoint"
      role="img"
    >
      <defs>
        <linearGradient id={bgId} x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#090c12" />
          <stop offset="50%" stopColor="#050608" />
          <stop offset="100%" stopColor="#030406" />
        </linearGradient>
        <linearGradient id={ringId} x1="15%" y1="85%" x2="85%" y2="15%">
          <stop offset="0%" stopColor="#10b981" />
          <stop offset="52%" stopColor="#06b6d4" />
          <stop offset="100%" stopColor="#22d3ee" />
        </linearGradient>
        <linearGradient id={rimId} x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#06b6d4" stopOpacity="0.45" />
          <stop offset="50%" stopColor="#8b5cf6" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#10b981" stopOpacity="0.35" />
        </linearGradient>
        <radialGradient id={glowId} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#ecfeff" stopOpacity="0.95" />
          <stop offset="22%" stopColor="#22d3ee" stopOpacity="0.55" />
          <stop offset="55%" stopColor="#06b6d4" stopOpacity="0.16" />
          <stop offset="100%" stopColor="#050608" stopOpacity="0" />
        </radialGradient>
      </defs>
      <rect x="24" y="24" width="976" height="976" rx="220" ry="220" fill={`url(#${bgId})`} />
      <rect
        x="24"
        y="24"
        width="976"
        height="976"
        rx="220"
        ry="220"
        fill="none"
        stroke={`url(#${rimId})`}
        strokeWidth="10"
      />
      <g stroke="#8b5cf6" strokeLinecap="round">
        <line x1="512" y1="112" x2="512" y2="176" strokeWidth="22" opacity="0.95" />
        <line x1="512" y1="848" x2="512" y2="912" strokeWidth="22" opacity="0.95" />
        <line x1="112" y1="512" x2="176" y2="512" strokeWidth="22" opacity="0.95" />
        <line x1="848" y1="512" x2="912" y2="512" strokeWidth="22" opacity="0.95" />
        <line x1="229" y1="229" x2="269" y2="269" strokeWidth="14" opacity="0.72" />
        <line x1="229" y1="795" x2="269" y2="755" strokeWidth="14" opacity="0.72" />
        <line x1="795" y1="795" x2="755" y2="755" strokeWidth="14" opacity="0.72" />
      </g>
      <path
        d="M 600.4 240.0 A 286 286 0 1 0 791.7 452.5"
        fill="none"
        stroke={`url(#${ringId})`}
        strokeWidth="68"
        strokeLinecap="round"
      />
      <circle
        cx="512"
        cy="512"
        r="182"
        fill="none"
        stroke="#06b6d4"
        strokeWidth="12"
        strokeDasharray="48 28 14 28"
        strokeLinecap="round"
        opacity="0.5"
      />
      <line
        x1="646"
        y1="378"
        x2="788"
        y2="236"
        stroke="#8b5cf6"
        strokeWidth="16"
        strokeLinecap="round"
        opacity="0.88"
      />
      <circle cx="798" cy="226" r="18" fill="#10b981" />
      <circle cx="512" cy="512" r="130" fill={`url(#${glowId})`} />
      <circle cx="512" cy="512" r="52" fill="#06b6d4" opacity="0.32" />
      <circle cx="512" cy="512" r="36" fill="#ecfeff" />
    </svg>
  );
}

interface DeviceLinkReceiverInfo {
  session_id: string;
  link_uri: string;
  transport: "tor" | "loopback";
  expires_at_ms: number;
}

interface DeviceLinkSasInfo {
  session_id: string;
  sas_code: string;
  peer_endpoint: string;
  transport: "tor" | "loopback";
  expires_at_ms: number;
}

interface DeviceLinkSasEvent {
  session_id: string;
  sas_code: string;
  expires_at_ms: number;
}

interface DeviceLinkBundleReceivedEvent {
  session_id: string;
  username: string;
  account_tag: string;
  contacts_count: number;
  messages_count: number;
  decks_count: number;
}

interface VoiceParticipant {
  pubkey: string;
  alias: string;
  channel: string;
  muted: boolean;
  deafened: boolean;
  camera_on?: boolean;
  screen_sharing?: boolean;
}

interface VideoFrameEvent {
  deck_id: string;
  channel: string;
  sender_pubkey: string;
  sender_alias: string;
  codec: string;
  kind: string;
  width: number;
  height: number;
  seq: number;
  data_b64: string;
}

interface CircuitTelemetry {
  tor_online: boolean;
  tor_onion: string | null;
  tor_hops: number;
  iroh_online: boolean;
  iroh_endpoint_id: string | null;
  iroh_relay_url: string | null;
  active_transport: string;
  peer_rtt_ms: number | null;
  path_kind: string;
  connected_peers: number;
  strict_no_dns: boolean;
  ephemeral_session: boolean;
}

interface HardwareUnlockStatus {
  feature_enabled: boolean;
  cli_available: boolean;
  enrolled: boolean;
  label: string | null;
}

interface ExpiredPurgeEvent {
  dm_ids: string[];
  deck_messages: Array<[string, string, string]>;
}

interface VoiceSessionInfo {
  deck_id: string;
  channel: string;
  muted: boolean;
  deafened: boolean;
  participants: VoiceParticipant[];
  native_capture_active?: boolean;
}

interface MessageAttachment {
  transfer_id: string;
  file_name: string;
  size_bytes: number;
  mime_type: string;
  sha256_hex: string;
  local_path?: string | null;
}

function inferMimeType(fileName: string, provided?: string): string {
  if (provided && provided.trim().includes("/")) {
    return provided.trim().toLowerCase();
  }
  const ext = fileName.includes(".") ? fileName.split(".").pop()!.toLowerCase() : "";
  switch (ext) {
    case "png":
      return "image/png";
    case "jpg":
    case "jpeg":
      return "image/jpeg";
    case "gif":
      return "image/gif";
    case "webp":
      return "image/webp";
    case "svg":
      return "image/svg+xml";
    case "bmp":
      return "image/bmp";
    case "avif":
      return "image/avif";
    case "mp4":
    case "m4v":
      return "video/mp4";
    case "webm":
      return "video/webm";
    case "mov":
      return "video/quicktime";
    case "mkv":
      return "video/x-matroska";
    case "mp3":
      return "audio/mpeg";
    case "wav":
      return "audio/wav";
    case "ogg":
    case "oga":
      return "audio/ogg";
    case "flac":
      return "audio/flac";
    case "pdf":
      return "application/pdf";
    case "txt":
    case "md":
    case "log":
    case "csv":
      return "text/plain";
    case "json":
      return "application/json";
    case "zip":
      return "application/zip";
    default:
      return "application/octet-stream";
  }
}

interface FileTransferProgressEvent {
  transfer_id: string;
  message_id?: string | null;
  direction: "tx" | "rx";
  file_name: string;
  transferred_bytes: number;
  total_bytes: number;
  status: "active" | "completed" | "error";
  saved_path?: string | null;
  sha256_verified: boolean;
  sha256_hex?: string | null;
  error?: string | null;
  target_id: string;
}

const MAX_FILE_TRANSFER_BYTES = 524_288_000; // 500 MB

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function extractDirectMediaUrl(text: string): { url: string; kind: "video" | "image" } | null {
  const match = text.match(/https?:\/\/[^\s<>()]+/gi);
  if (!match) return null;
  for (const raw of match) {
    const cleanPath = raw.split("?")[0].split("#")[0].toLowerCase();
    if (cleanPath.endsWith(".mp4")) return { url: raw, kind: "video" };
    if (cleanPath.endsWith(".gif") || cleanPath.endsWith(".webp")) {
      return { url: raw, kind: "image" };
    }
  }
  return null;
}

function expandSlashCommand(raw: string, username: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/")) return raw;
  const sp = trimmed.indexOf(" ");
  const cmd = (sp === -1 ? trimmed : trimmed.slice(0, sp)).toLowerCase();
  const arg = sp === -1 ? "" : trimmed.slice(sp + 1).trim();

  switch (cmd) {
    case "/shrug":
      return arg ? `${arg} ¯\\_(ツ)_/¯` : "¯\\_(ツ)_/¯";
    case "/tableflip":
      return arg ? `${arg} (╯°□°)╯︵ ┻━┻` : "(╯°□°)╯︵ ┻━┻";
    case "/coinflip": {
      const side = Math.random() < 0.5 ? "HEADS" : "TAILS";
      return `*${username} flipped a coin: **${side}***`;
    }
    case "/roll": {
      const m = arg.match(/^(\d{1,3})d(\d{1,4})$/i);
      if (!m) return raw;
      const count = Math.min(100, Math.max(1, Number(m[1])));
      const sides = Math.min(1000, Math.max(2, Number(m[2])));
      const rolls: number[] = [];
      let total = 0;
      for (let i = 0; i < count; i++) {
        const r = Math.floor(Math.random() * sides) + 1;
        rolls.push(r);
        total += r;
      }
      const detail = count <= 10 ? `[${rolls.join(", ")}] = ` : "";
      return `*${username} rolled ${count}d${sides}: ${detail}**${total}***`;
    }
    case "/me":
      return arg ? `*${username} ${arg}*` : raw;
    default:
      return raw;
  }
}

interface VoiceRosterEvent {
  deck_id: string;
  participants: VoiceParticipant[];
}

interface VoiceAudioFrameEvent {
  deck_id: string;
  channel: string;
  sender_pubkey: string;
  pcm_b64: string;
  level: number;
}

interface VoiceSpeakingEvent {
  deck_id: string;
  channel: string;
  pubkey: string;
  speaking: boolean;
}

interface TypingUpdateEvent {
  scope: "dm" | "deck";
  target_id: string;
  channel: string | null;
  sender_pubkey: string;
  sender_alias: string;
  is_typing: boolean;
}

interface TypingPeerEntry {
  alias: string;
  expiresAt: number;
}

const canonPubkey = (raw?: string | null): string => {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "";
  return trimmed.startsWith("ed25519_") ? trimmed : `ed25519_${trimmed}`;
};

export type UserStatus = "online" | "idle" | "dnd" | "invisible";

interface FriendRequestPacket {
  kind: "friend_request";
  id: string;
  sender_pubkey: string;
  sender_alias: string;
  sender_addr: string;
  recipient_pubkey: string;
}

interface FriendAcceptPacket {
  kind: "friend_accept";
  id: string;
  sender_pubkey: string;
  sender_alias: string;
  sender_addr: string;
  recipient_pubkey: string;
}

export type MessageStatus = "sent" | "queued" | "delivered" | "received";

type Packet =
  | {
      kind: "dm";
      id: string;
      sender_pubkey: string;
      sender_alias: string;
      recipient_pubkey: string;
      text: string;
      timestamp: string;
      status?: MessageStatus;
      reply_to_id?: string | null;
      embed_json?: string | null;
      attachments?: MessageAttachment[];
      expires_at?: number | null;
    }
  | {
      kind: "server";
      id: string;
      room_id: string;
      channel: string;
      sender_alias: string;
      sender_pubkey: string;
      text: string;
      timestamp: string;
      reply_to_id?: string | null;
      embed_json?: string | null;
      attachments?: MessageAttachment[];
      expires_at?: number | null;
    };

export type ContactStatus = "pending_outgoing" | "incoming_request" | "accepted";

interface VaultContact {
  pubkey: string;
  onion_address: string;
  alias: string;
  added_at: number;
  last_seen_at?: number | null;
  status?: ContactStatus;
}

interface AppSettings {
  close_to_tray: boolean;
  autostart_enabled: boolean;
}

interface VaultMessage {
  id: string;
  peer_pubkey: string;
  sender_pubkey: string;
  content: string;
  timestamp: number;
  status: MessageStatus;
  reply_to_id?: string | null;
  embed_json?: string | null;
  attachments?: MessageAttachment[];
  expires_at?: number | null;
}

interface MessageStatusEvent {
  id: string;
  peer_pubkey: string;
  status: MessageStatus;
}

interface LinkPreview {
  url: string;
  title?: string | null;
  description?: string | null;
  site_name?: string | null;
}

interface VaultDeckMember {
  deck_id: string;
  pubkey: string;
  alias: string;
  role: "owner" | "admin" | "mod" | "member";
  muted_until?: number | null;
  banned: boolean;
  joined_at: number;
}

interface VaultDeckReaction {
  message_id: string;
  deck_id: string;
  channel: string;
  emoji: string;
  pubkey: string;
}

interface DeckMembersEvent {
  deck_id: string;
  members: VaultDeckMember[];
}

interface DeckReactionEvent {
  deck_id: string;
  channel: string;
  message_id: string;
  reactions: VaultDeckReaction[];
}

interface DeckMessageDeletedEvent {
  deck_id: string;
  channel: string;
  message_id: string;
}

interface DeckModerationEventPayload {
  deck_id: string;
  action: string;
  target_pubkey: string;
  actor_pubkey: string;
  reason: string;
}

interface DeckDeletedEventPayload {
  deck_id: string;
}

interface NodeIdentity {
  label: string;
  local_port: number;
  target_port: number;
  pubkey: string;
  shareable_invite: string;
  alias: string;
  target_alias: string;
  onion_address?: string | null;
  wan_endpoint?: string;
  app_version?: string;
}

interface StoredAccount {
  username: string;
  secret_key: string;
  pubkey: string;
  account_tag?: string;
}

interface VaultProfile {
  username: string;
  public_key: string;
  account_tag: string;
  created_at: number;
}

interface CreatedVaultResult {
  profile: VaultProfile;
  recovery_phrase: string;
  recovery_kit_uri: string;
}

interface DeckPermissions {
  send_messages: boolean;
  upload_files: boolean;
  manage_messages: boolean;
  kick_members: boolean;
  ban_members: boolean;
  timeout_members: boolean;
  manage_channels: boolean;
  manage_roles: boolean;
  connect_voice: boolean;
  speak_voice: boolean;
  stream_video: boolean;
}

interface VaultDeckRole {
  deck_id: string;
  role_id: string;
  name: string;
  color: string;
  position: number;
  permissions: DeckPermissions;
}

interface VaultDeckMemberRole {
  deck_id: string;
  pubkey: string;
  role_id: string;
}

interface VaultDeckMemberOverride {
  deck_id: string;
  pubkey: string;
  allow: DeckPermissions;
  deny: DeckPermissions;
}

interface DeckPermissionsSnapshot {
  deck_id: string;
  roles: VaultDeckRole[];
  member_roles: VaultDeckMemberRole[];
  overrides: VaultDeckMemberOverride[];
  allow_file_uploads: boolean;
  voice_channels: string[];
}

const PERMISSION_KEYS: Array<{ key: keyof DeckPermissions; label: string }> = [
  { key: "send_messages", label: "Send Messages" },
  { key: "upload_files", label: "Upload Files" },
  { key: "manage_messages", label: "Manage Messages" },
  { key: "kick_members", label: "Kick" },
  { key: "ban_members", label: "Ban" },
  { key: "timeout_members", label: "Timeout" },
  { key: "manage_channels", label: "Manage Channels" },
  { key: "manage_roles", label: "Manage Roles" },
  { key: "connect_voice", label: "Connect Voice" },
  { key: "speak_voice", label: "Speak" },
  { key: "stream_video", label: "Stream Video" },
];

const EMPTY_DECK_PERMS: DeckPermissions = {
  send_messages: false,
  upload_files: false,
  manage_messages: false,
  kick_members: false,
  ban_members: false,
  timeout_members: false,
  manage_channels: false,
  manage_roles: false,
  connect_voice: false,
  speak_voice: false,
  stream_video: false,
};

const ALL_DECK_PERMS: DeckPermissions = {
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
};

const DEFAULT_MEMBER_PERMS: DeckPermissions = {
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
};

const BUILTIN_ROLE_IDS = new Set(["owner", "admin", "mod", "member"]);

function resolveEffectivePermissions(
  deck: VaultDeck | undefined,
  snapshot: DeckPermissionsSnapshot | undefined,
  members: VaultDeckMember[],
  pubkey: string
): DeckPermissions {
  if (!deck) return EMPTY_DECK_PERMS;
  const cp = canonPubkey(pubkey);
  const member = members.find((m) => canonPubkey(m.pubkey) === cp);
  if (deck.is_host && !member) return ALL_DECK_PERMS;
  if (member?.role === "owner") return ALL_DECK_PERMS;
  if (member?.banned) return EMPTY_DECK_PERMS;

  const roleMap = new Map<string, VaultDeckRole>();
  if (snapshot) {
    for (const r of snapshot.roles) roleMap.set(r.role_id, r);
  }
  const base = roleMap.get("member")?.permissions || DEFAULT_MEMBER_PERMS;
  const perms: DeckPermissions = { ...base };
  const mergeOr = (src?: DeckPermissions) => {
    if (!src) return;
    for (const { key } of PERMISSION_KEYS) {
      if (src[key]) perms[key] = true;
    }
  };

  if (member && member.role !== "member") {
    if (member.role === "admin") mergeOr(roleMap.get("admin")?.permissions || ALL_DECK_PERMS);
    else if (member.role === "mod") {
      mergeOr(
        roleMap.get("mod")?.permissions || {
          ...DEFAULT_MEMBER_PERMS,
          manage_messages: true,
          kick_members: true,
          timeout_members: true,
        }
      );
    }
  }
  if (snapshot) {
    for (const mr of snapshot.member_roles) {
      if (canonPubkey(mr.pubkey) === cp) {
        mergeOr(roleMap.get(mr.role_id)?.permissions);
      }
    }
    const ov = snapshot.overrides.find((o) => canonPubkey(o.pubkey) === cp);
    if (ov) {
      mergeOr(ov.allow);
      for (const { key } of PERMISSION_KEYS) {
        if (ov.deny[key]) perms[key] = false;
      }
    }
  }

  const allowUploads = snapshot?.allow_file_uploads ?? deck.allow_file_uploads ?? true;
  if (!allowUploads) {
    perms.upload_files = false;
  }
  return perms;
}

function getAssignedRolesForMember(
  snapshot: DeckPermissionsSnapshot | undefined,
  pubkey: string
): VaultDeckRole[] {
  if (!snapshot) return [];
  const cp = canonPubkey(pubkey);
  const ids = new Set(
    snapshot.member_roles
      .filter((mr) => canonPubkey(mr.pubkey) === cp)
      .map((mr) => mr.role_id)
  );
  return snapshot.roles
    .filter((r) => ids.has(r.role_id))
    .sort((a, b) => b.position - a.position);
}

interface VaultDeck {
  deck_id: string;
  name: string;
  description?: string;
  host_endpoint_id: string;
  invite_secret: string;
  is_host: boolean;
  channels: string[];
  created_at: number;
  transport_mode: "ghost" | "live";
  host_addr_ticket?: string | null;
  allow_file_uploads?: boolean;
  voice_channels?: string[];
}

interface PrivacySettings {
  strict_no_dns_iroh: boolean;
}

function parseDeckInvitePreview(uri: string): {
  mode: "ghost" | "live";
  deckId: string;
  hostEndpointId: string;
} | null {
  const trimmed = uri.trim();
  if (!trimmed.startsWith("nullpoint-deck://")) return null;
  let rest = trimmed.slice("nullpoint-deck://".length);
  let mode: "ghost" | "live" = "live";
  if (rest.startsWith("ghost/")) {
    mode = "ghost";
    rest = rest.slice("ghost/".length);
  } else if (rest.startsWith("live/")) {
    mode = "live";
    rest = rest.slice("live/".length);
  }
  const hashIdx = rest.indexOf("#");
  if (hashIdx <= 0) return null;
  const left = rest.slice(0, hashIdx);
  const atIdx = left.indexOf("@");
  if (atIdx <= 0 || atIdx >= left.length - 1) return null;
  const epPart = left.slice(atIdx + 1).split("?")[0].trim();
  return {
    mode,
    deckId: left.slice(0, atIdx).trim(),
    hostEndpointId: epPart,
  };
}

interface CreateDeckResult {
  deck: VaultDeck;
  invite_uri: string;
}

interface VaultDeckMessage {
  id: string;
  deck_id: string;
  channel: string;
  sender_pubkey: string;
  sender_alias: string;
  content: string;
  timestamp: number;
  reply_to_id?: string | null;
  embed_json?: string | null;
  attachments?: MessageAttachment[];
  expires_at?: number | null;
}

const QUICK_EMOJIS = ["👍", "🔥", "⚡", "👀", "✅", "💀"];

function extractFirstHttpUrl(text: string): string | null {
  const match = text.match(/https?:\/\/[^\s<>()]+/i);
  return match ? match[0] : null;
}

function parseEmbed(embedJson?: string | null): LinkPreview | null {
  if (!embedJson) return null;
  try {
    const parsed = JSON.parse(embedJson) as LinkPreview;
    if (parsed && parsed.url && (parsed.title || parsed.description || parsed.site_name)) {
      const u = new URL(parsed.url);
      if (u.protocol !== "http:" && u.protocol !== "https:") return null;
      return parsed;
    }
  } catch {
    return null;
  }
  return null;
}

function roleRank(role?: string): number {
  switch (role) {
    case "owner":
      return 4;
    case "admin":
      return 3;
    case "mod":
      return 2;
    case "member":
      return 1;
    default:
      return 0;
  }
}

interface Contact {
  alias: string;
  pubkey: string;
  addr: string;
  status?: ContactStatus;
}

interface InAppToast {
  id: string;
  title: string;
  body: string;
  kind: "dm" | "server";
  targetId?: string;
  roomId?: string;
}

const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

function generateId() {
  return `pkt_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`;
}

function formatMessageTimestamp(ts: string | number): string {
  const num = typeof ts === "number" ? ts : /^\d+$/.test(ts.trim()) ? Number(ts.trim()) : NaN;
  if (!Number.isNaN(num) && num > 0) {
    const ms = num < 1_000_000_000_000 ? num * 1000 : num;
    return new Date(ms).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  }
  return String(ts);
}

export default function App() {
  // Cryptographic Root of Trust for Developer Badge
  const VERIFIED_DEV_KEYS = new Set([
    "ed25519_5kI73IK1HJEST4iRiDUXjsN3sFMRJ2+9FIwuQc4PsnI=",
    "5kI73IK1HJEST4iRiDUXjsN3sFMRJ2+9FIwuQc4PsnI=",
  ]);

  const renderDevBadge = (senderPubkey?: string) => {
    if (senderPubkey && VERIFIED_DEV_KEYS.has(senderPubkey)) {
      return (
        <span
          title="Verified NullPoint Root Developer (Ed25519)"
          className="ml-2 px-1.5 py-0.5 text-[10px] font-mono font-bold uppercase tracking-widest bg-cyan-500/15 text-cyan-300 rounded border border-cyan-400/40 shadow-[0_0_10px_rgba(6,182,212,0.25)] select-none inline-flex items-center gap-1"
        >
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
          DEV
        </span>
      );
    }
    return null;
  };

  const [userStatus, setUserStatus] = useState<UserStatus>("online");
  const statusRef = useRef<UserStatus>("online");

  const [incomingRequests, setIncomingRequests] = useState<FriendRequestPacket[]>([]);
  const [inviteInput, setInviteInput] = useState("");
  const [manualAlias, setManualAlias] = useState("");

  const [account, setAccount] = useState<StoredAccount | null>(null);
  const [identity, setIdentity] = useState<NodeIdentity | null>(null);

  const [toasts, setToasts] = useState<InAppToast[]>([]);
  const [vaultChecked, setVaultChecked] = useState<boolean>(false);
  const [showAuthModal, setShowAuthModal] = useState<boolean>(false);
  const [authTab, setAuthTab] = useState<"unlock" | "new" | "import" | "link">("new");
  const [linkReceiver, setLinkReceiver] = useState<DeviceLinkReceiverInfo | null>(null);
  const [linkReceiverSas, setLinkReceiverSas] = useState<string | null>(null);
  const [linkReceiverBundle, setLinkReceiverBundle] =
    useState<DeviceLinkBundleReceivedEvent | null>(null);
  const [linkReceiverBusy, setLinkReceiverBusy] = useState(false);
  const [linkReceiverError, setLinkReceiverError] = useState("");
  const [linkReceiverCopied, setLinkReceiverCopied] = useState(false);
  const [linkLocalPassword, setLinkLocalPassword] = useState("");
  const [linkLocalPasswordConfirm, setLinkLocalPasswordConfirm] = useState("");
  const [linkNowMs, setLinkNowMs] = useState(() => Date.now());
  const [senderLinkUriInput, setSenderLinkUriInput] = useState("");
  const [senderLinkSasInfo, setSenderLinkSasInfo] = useState<DeviceLinkSasInfo | null>(null);
  const [senderLinkBusy, setSenderLinkBusy] = useState(false);
  const [senderLinkError, setSenderLinkError] = useState("");
  const [senderLinkDone, setSenderLinkDone] = useState(false);
  const [voiceSession, setVoiceSession] = useState<VoiceSessionInfo | null>(null);
  const [voiceRosters, setVoiceRosters] = useState<Record<string, VoiceParticipant[]>>({});
  const [speakingPubkeys, setSpeakingPubkeys] = useState<Set<string>>(() => new Set());
  const [typingPeers, setTypingPeers] = useState<Record<string, TypingPeerEntry>>({});
  const [voiceMicError, setVoiceMicError] = useState("");
  const voiceAudioCtxRef = useRef<AudioContext | null>(null);
  const voiceNextPlayTimeRef = useRef<number>(0);
  const voiceMutedRef = useRef<boolean>(false);
  const voiceDeafenedRef = useRef<boolean>(false);
  const voiceSessionRef = useRef<VoiceSessionInfo | null>(null);
  const fallbackSpeakingTimerRef = useRef<number | null>(null);
  const lastTypingSentRef = useRef<{
    targetMode: "dm" | "deck" | null;
    targetId: string;
    channel: string | null;
    sentAt: number;
    isTyping: boolean;
  }>({ targetMode: null, targetId: "", channel: null, sentAt: 0, isTyping: false });
  const [existingProfile, setExistingProfile] = useState<VaultProfile | null>(null);
  const [usernameInput, setUsernameInput] = useState("");
  const [passwordInput, setPasswordInput] = useState("");
  const [confirmPasswordInput, setConfirmPasswordInput] = useState("");
  const [secretKeyInput, setSecretKeyInput] = useState("");
  const [recoveryPasswordInput, setRecoveryPasswordInput] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState("");
  const [rememberOnDevice, setRememberOnDevice] = useState(false);
  const [tempSignupSecret, setTempSignupSecret] = useState("");
  const [pmSaveStatus, setPmSaveStatus] = useState<string | null>(null);
  const [newRecoveryKit, setNewRecoveryKit] = useState<CreatedVaultResult | null>(null);
  const [savedBackupPath, setSavedBackupPath] = useState<string | null>(null);
  const [showPhraseWords, setShowPhraseWords] = useState(false);
  const [showExportModal, setShowExportModal] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTabId>("account");
  const [showTorPopover, setShowTorPopover] = useState(false);
  const [appPrefs, setAppPrefs] = useState<NullPointSettings>(() => loadNullPointSettings());
  const appPrefsRef = useRef<NullPointSettings>(appPrefs);
  const pttHeldRef = useRef<boolean>(false);
  const voiceRostersRef = useRef<Record<string, VoiceParticipant[]>>({});
  const [pendingAttachment, setPendingAttachment] = useState<{
    file: File;
    name: string;
    size: number;
    mimeType: string;
    previewUrl?: string;
  } | null>(null);
  const [localPreviewUrls, setLocalPreviewUrls] = useState<Record<string, string>>({});
  const localPreviewUrlsRef = useRef<Record<string, string>>({});
  useEffect(() => {
    localPreviewUrlsRef.current = localPreviewUrls;
  }, [localPreviewUrls]);
  const revokeAllLocalPreviews = () => {
    Object.values(localPreviewUrlsRef.current).forEach((u) => {
      try {
        URL.revokeObjectURL(u);
      } catch {
        // ignore
      }
    });
    setLocalPreviewUrls({});
  };
  const [lightboxAttachment, setLightboxAttachment] = useState<{
    src: string;
    fileName: string;
    sizeBytes: number;
    localPath?: string | null;
  } | null>(null);
  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const [fileTransferBusy, setFileTransferBusy] = useState(false);
  const [fileTransfers, setFileTransfers] = useState<Record<string, FileTransferProgressEvent>>({});
  const [stripExifStaged, setStripExifStaged] = useState(false);
  const [failedFileRetries, setFailedFileRetries] = useState<
    Record<
      string,
      {
        targetMode: "dm" | "deck";
        targetId: string;
        channel: string | null;
        messageId: string;
        transferId: string;
        staged: { file: File; name: string; size: number; mimeType: string; previewUrl?: string };
        stripExif: boolean;
      }
    >
  >({});
  const [ephemeralLinkOnly, setEphemeralLinkOnly] = useState(false);
  const [hwUnlockStatus, setHwUnlockStatus] = useState<HardwareUnlockStatus | null>(null);
  const [circuitTelemetry, setCircuitTelemetry] = useState<CircuitTelemetry | null>(null);
  const [messageExpirySecs, setMessageExpirySecs] = useState<number>(0);
  const [expiryNowMs, setExpiryNowMs] = useState<number>(() => Date.now());
  const [cameraOn, setCameraOn] = useState(false);
  const cameraOnRef = useRef(false);
  const [screenSharing, setScreenSharing] = useState(false);
  const [remoteVideoFrames, setRemoteVideoFrames] = useState<Record<string, VideoFrameEvent>>({});
  const [localScreenPreview, setLocalScreenPreview] = useState<{
    deck_id: string;
    channel: string;
    width: number;
    height: number;
    data_b64: string;
  } | null>(null);
  const [localScreenError, setLocalScreenError] = useState<string>("");
  const localScreenGotFrameRef = useRef<boolean>(false);
  const localScreenWatchdogRef = useRef<number | null>(null);
  const videoSeqRef = useRef<number>(1);
  const cameraStreamRef = useRef<MediaStream | null>(null);
  const screenStreamRef = useRef<MediaStream | null>(null);
  const nativeScreenShareRef = useRef<boolean>(false);
  const cameraTimerRef = useRef<number | null>(null);
  const screenTimerRef = useRef<number | null>(null);
  const [unlockedMediaUrls, setUnlockedMediaUrls] = useState<Record<string, boolean>>({});
  const [showQuickSwitcher, setShowQuickSwitcher] = useState(false);
  const [quickSwitcherQuery, setQuickSwitcherQuery] = useState("");
  const [quickSwitcherIndex, setQuickSwitcherIndex] = useState(0);

  // Navigation: "deck" (home telemetry dashboard), "dm" (direct peer stream), "server" (iroh Deck channel)
  const [navMode, setNavMode] = useState<"deck" | "dm" | "server">("deck");
  const [activeDeckId, setActiveDeckId] = useState<string>("");
  const [activeChannel, setActiveChannel] = useState<string>("general");
  const [activeContact, setActiveContact] = useState<Contact | null>(null);

  const [unreads, setUnreads] = useState<Record<string, number>>({});
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [decks, setDecks] = useState<VaultDeck[]>([]);
  const [deckMembers, setDeckMembers] = useState<Record<string, VaultDeckMember[]>>({});
  const [deckReactions, setDeckReactions] = useState<Record<string, VaultDeckReaction[]>>({});
  const [irohEndpointId, setIrohEndpointId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Packet[]>([]);
  const [deckMessages, setDeckMessages] = useState<VaultDeckMessage[]>([]);
  const [inputText, setInputText] = useState("");
  const [replyingTo, setReplyingTo] = useState<{
    id: string;
    sender_alias: string;
    text: string;
  } | null>(null);
  const [reactionPickerForId, setReactionPickerForId] = useState<string | null>(null);
  const [showMembersPopover, setShowMembersPopover] = useState(false);

  const [showAddContactModal, setShowAddContactModal] = useState(false);
  const [showCreateDeckModal, setShowCreateDeckModal] = useState(false);
  const [newDeckName, setNewDeckName] = useState("");
  const [newDeckChannels, setNewDeckChannels] = useState("general, lobby");
  const [newDeckMode, setNewDeckMode] = useState<"ghost" | "live">("ghost");
  const [strictNoDnsIroh, setStrictNoDnsIroh] = useState(true);
  const [privacySaving, setPrivacySaving] = useState(false);
  const [closeToTray, setCloseToTray] = useState(true);
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [traySettingsSaving, setTraySettingsSaving] = useState(false);
  const [showJoinDeckModal, setShowJoinDeckModal] = useState(false);
  const [joinDeckUri, setJoinDeckUri] = useState("");
  const [joinDeckBusy, setJoinDeckBusy] = useState(false);
  const [joinDeckError, setJoinDeckError] = useState("");
  const [copiedDeckId, setCopiedDeckId] = useState<string | null>(null);
  const [showAddChannelModal, setShowAddChannelModal] = useState(false);
  const [newChannelName, setNewChannelName] = useState("");
  const [copiedKey, setCopiedKey] = useState(false);
  const [appVersion, setAppVersion] = useState<string>("...");
  const [updateInfo, setUpdateInfo] = useState<{
    current_version: string;
    latest_version: string;
    update_available: boolean;
    release_notes: string;
    html_url: string;
    published_at: string;
    policy: string;
    skipped: boolean;
  } | null>(null);
  const [updateBannerDismissed, setUpdateBannerDismissed] = useState(false);
  const [showReleaseNotesModal, setShowReleaseNotesModal] = useState(false);
  const [updateInstallBusy, setUpdateInstallBusy] = useState(false);
  const didAutoCheckUpdateRef = useRef(false);
  const [revokedDecks, setRevokedDecks] = useState<
    Record<string, { action: string; reason: string }>
  >({});
  const [bannedPubkeysByDeck, setBannedPubkeysByDeck] = useState<Record<string, string[]>>({});
  const [showEditDeckModal, setShowEditDeckModal] = useState(false);
  const [editDeckId, setEditDeckId] = useState<string | null>(null);
  const [editDeckName, setEditDeckName] = useState("");
  const [editDeckDescription, setEditDeckDescription] = useState("");
  const [editDeckChannels, setEditDeckChannels] = useState<string[]>([]);
  const [editDeckVoiceChannels, setEditDeckVoiceChannels] = useState<string[]>([]);
  const [editNewVoiceChannelName, setEditNewVoiceChannelName] = useState("");
  const [editDeckAllowUploads, setEditDeckAllowUploads] = useState(true);
  const [editDeckTab, setEditDeckTab] = useState<"general" | "roles" | "channels">("general");
  const [deckPermissionsByDeck, setDeckPermissionsByDeck] = useState<Record<string, DeckPermissionsSnapshot>>({});
  const [roleDraftId, setRoleDraftId] = useState<string | null>(null);
  const [roleDraftName, setRoleDraftName] = useState("");
  const [roleDraftColor, setRoleDraftColor] = useState("#38bdf8");
  const [roleDraftPosition, setRoleDraftPosition] = useState(10);
  const [roleDraftPerms, setRoleDraftPerms] = useState<DeckPermissions>({ ...DEFAULT_MEMBER_PERMS });
  const [expandedOverridePubkey, setExpandedOverridePubkey] = useState<string | null>(null);
  const [editNewChannelName, setEditNewChannelName] = useState("");
  const [confirmDeleteDeck, setConfirmDeleteDeck] = useState(false);
  const [deckMgmtBusy, setDeckMgmtBusy] = useState(false);

  const navModeRef = useRef(navMode);
  const activeContactRef = useRef(activeContact);
  const activeDeckIdRef = useRef(activeDeckId);
  const activeChannelRef = useRef(activeChannel);
  const accountRef = useRef(account);
  const identityRef = useRef(identity);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    accountRef.current = account;
    identityRef.current = identity;
  }, [account, identity]);

  useEffect(() => {
    navModeRef.current = navMode;
    activeContactRef.current = activeContact;
    activeDeckIdRef.current = activeDeckId;
    activeChannelRef.current = activeChannel;
  }, [navMode, activeContact, activeDeckId, activeChannel]);

  // Clear outgoing typing indicator when switching conversations or channels
  useEffect(() => {
    return () => {
      const prev = lastTypingSentRef.current;
      if (isTauri && prev.isTyping && prev.targetMode && prev.targetId) {
        invoke("send_typing_indicator", {
          targetMode: prev.targetMode,
          targetId: prev.targetId,
          channel: prev.channel,
          isTyping: false,
        }).catch(() => {});
        lastTypingSentRef.current = {
          targetMode: null,
          targetId: "",
          channel: null,
          sentAt: 0,
          isTyping: false,
        };
      }
    };
  }, [navMode, activeContact?.pubkey, activeDeckId, activeChannel]);

  useEffect(() => {
    statusRef.current = userStatus;
  }, [userStatus]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, deckMessages, navMode, activeContact, activeDeckId, activeChannel]);

  // Check encrypted Rust SQLite vault on boot
  useEffect(() => {
    if (isTauri) {
      getVersion()
        .then((v) => {
          if (v) setAppVersion(v);
        })
        .catch(() => {});
    }
    const bootVault = async () => {
      try {
        if (isTauri) {
          try {
            const autoUnlocked = await invoke<VaultProfile | null>("try_keyring_auto_unlock");
            if (autoUnlocked) {
              setAccount({
                username: autoUnlocked.username,
                secret_key: "[LOCKED_IN_RUST_VAULT]",
                pubkey: autoUnlocked.public_key.startsWith("ed25519_")
                  ? autoUnlocked.public_key
                  : `ed25519_${autoUnlocked.public_key}`,
                account_tag: autoUnlocked.account_tag,
              });
              setShowAuthModal(false);
              return;
            }
            const found = await invoke<VaultProfile | null>("check_local_account");
            if (found) {
              setExistingProfile(found);
              setUsernameInput(found.username);
              setAuthTab("unlock");
              setShowAuthModal(true);
              return;
            }
          } catch (err) {
            console.error("Vault check failed:", err);
          }
        }
        setAuthTab("new");
        setShowAuthModal(true);
      } finally {
        setVaultChecked(true);
      }
    };
    bootVault();

    if (!isTauri) {
      const savedContacts = localStorage.getItem("nullpoint_contacts");
      if (savedContacts) {
        try {
          setContacts(JSON.parse(savedContacts));
        } catch {
          // ignore corrupted cache
        }
      }
    }
  }, []);

  // Listen for ephemeral device linking events even before vault unlock
  useEffect(() => {
    if (!isTauri) return;
    let active = true;
    const unsubs: Array<() => void> = [];
    (async () => {
      const u1 = await listen<DeviceLinkSasEvent>("device_link_sas_ready", (ev) => {
        if (!active) return;
        setLinkReceiverSas(ev.payload.sas_code);
      });
      const u2 = await listen<DeviceLinkBundleReceivedEvent>(
        "device_link_bundle_received",
        (ev) => {
          if (!active) return;
          setLinkReceiverBundle(ev.payload);
        }
      );
      unsubs.push(u1, u2);
      if (!active) {
        unsubs.forEach((fn) => fn());
        unsubs.length = 0;
      }
    })();
    return () => {
      active = false;
      unsubs.forEach((fn) => fn());
    };
  }, []);

  // Tick countdown clock while a pairing session is displayed
  useEffect(() => {
    const hasActive = Boolean(
      (authTab === "link" && linkReceiver && !linkReceiverBundle) ||
        (showExportModal && settingsTab === "linking" && senderLinkSasInfo && !senderLinkDone)
    );
    if (!hasActive) return;
    const id = setInterval(() => setLinkNowMs(Date.now()), 500);
    return () => clearInterval(id);
  }, [authTab, linkReceiver, linkReceiverBundle, showExportModal, settingsTab, senderLinkSasInfo, senderLinkDone]);

  // Clear expired ephemeral typing indicators (5s auto-expiry per peer)
  useEffect(() => {
    if (Object.keys(typingPeers).length === 0) return;
    const id = setInterval(() => {
      const now = Date.now();
      setTypingPeers((prev) => {
        let changed = false;
        const next: Record<string, TypingPeerEntry> = {};
        for (const [k, entry] of Object.entries(prev)) {
          if (entry.expiresAt > now) next[k] = entry;
          else changed = true;
        }
        return changed ? next : prev;
      });
    }, 500);
    return () => clearInterval(id);
  }, [Object.keys(typingPeers).length]);

  // Keep refs synced for Web Audio capture callback & persist nullpoint_settings
  useEffect(() => {
    voiceSessionRef.current = voiceSession;
    voiceMutedRef.current = Boolean(voiceSession?.muted);
    voiceDeafenedRef.current = Boolean(voiceSession?.deafened);
  }, [voiceSession]);

  useEffect(() => {
    appPrefsRef.current = appPrefs;
    saveNullPointSettings(appPrefs);
  }, [appPrefs]);

  useEffect(() => {
    voiceRostersRef.current = voiceRosters;
  }, [voiceRosters]);

  // Sync notification preferences & DND state to Rust native notification filter
  useEffect(() => {
    if (!isTauri) return;
    invoke("update_notification_filters", {
      settings: {
        user_status: userStatus,
        blocked_pubkeys: [],
        muted_dm_pubkeys: [],
        muted_servers: [],
        muted_channels: [],
        desktop_enabled: appPrefs.notifications.desktopEnabled,
        dm_enabled: appPrefs.notifications.dmEnabled,
        friend_request_enabled: appPrefs.notifications.friendRequestEnabled,
        deck_mention_enabled: appPrefs.notifications.deckMentionEnabled,
      },
    }).catch(() => {});
  }, [
    userStatus,
    appPrefs.notifications.desktopEnabled,
    appPrefs.notifications.dmEnabled,
    appPrefs.notifications.friendRequestEnabled,
    appPrefs.notifications.deckMentionEnabled,
  ]);

  // Track Push-to-Talk key hold state
  useEffect(() => {
    if (!voiceSession || appPrefs.audio.inputMode !== "ptt") {
      pttHeldRef.current = false;
      return;
    }
    const targetCode = appPrefs.audio.pttKey || "Space";
    const isTypingTarget = (el: EventTarget | null) => {
      if (!(el instanceof HTMLElement)) return false;
      const tag = el.tagName;
      return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
    };
    const onDown = (e: KeyboardEvent) => {
      if (isTypingTarget(e.target)) return;
      if (e.code === targetCode && !pttHeldRef.current) {
        pttHeldRef.current = true;
        if (isTauri) invoke("set_voice_ptt_active", { active: true }).catch(() => {});
      }
    };
    const onUp = (e: KeyboardEvent) => {
      if (e.code === targetCode) {
        pttHeldRef.current = false;
        if (isTauri) invoke("set_voice_ptt_active", { active: false }).catch(() => {});
      }
    };
    const onBlur = () => {
      pttHeldRef.current = false;
      if (isTauri) invoke("set_voice_ptt_active", { active: false }).catch(() => {});
    };
    window.addEventListener("keydown", onDown);
    window.addEventListener("keyup", onUp);
    window.addEventListener("blur", onBlur);
    return () => {
      pttHeldRef.current = false;
      window.removeEventListener("keydown", onDown);
      window.removeEventListener("keyup", onUp);
      window.removeEventListener("blur", onBlur);
    };
  }, [voiceSession, appPrefs.audio.inputMode, appPrefs.audio.pttKey]);

  // Listen for Live Deck voice roster & encrypted audio frames
  useEffect(() => {
    if (!isTauri) return;
    let active = true;
    const unsubs: Array<() => void> = [];
    (async () => {
      const u1 = await listen<VoiceRosterEvent>("voice_roster_updated", (ev) => {
        if (!active) return;
        const prevCount = (voiceRostersRef.current[ev.payload.deck_id] || []).length;
        const nextCount = ev.payload.participants.length;
        if (nextCount > prevCount) {
          playEventSound("voice_join", appPrefsRef.current, statusRef.current);
        } else if (nextCount < prevCount) {
          playEventSound("voice_leave", appPrefsRef.current, statusRef.current);
        }
        setVoiceRosters((prev) => ({
          ...prev,
          [ev.payload.deck_id]: ev.payload.participants,
        }));
        setVoiceSession((prev) =>
          prev && prev.deck_id === ev.payload.deck_id
            ? { ...prev, participants: ev.payload.participants }
            : prev
        );
        const activeVoiceKeys = new Set(
          ev.payload.participants.map((p) => canonPubkey(p.pubkey))
        );
        setRemoteVideoFrames((prev) => {
          let changed = false;
          const next: Record<string, VideoFrameEvent> = {};
          for (const [k, f] of Object.entries(prev)) {
            if (f.deck_id === ev.payload.deck_id && !activeVoiceKeys.has(canonPubkey(f.sender_pubkey))) {
              changed = true;
              continue;
            }
            next[k] = f;
          }
          return changed ? next : prev;
        });
        if (voiceSessionRef.current?.deck_id === ev.payload.deck_id) {
          const activeSpeakersAllowed = new Set(
            ev.payload.participants
              .filter((p) => !p.muted && !p.deafened)
              .map((p) => canonPubkey(p.pubkey))
          );
          setSpeakingPubkeys((prev) => {
            if (prev.size === 0) return prev;
            let changed = false;
            const next = new Set<string>();
            for (const pk of prev) {
              if (activeSpeakersAllowed.has(pk)) next.add(pk);
              else changed = true;
            }
            return changed ? next : prev;
          });
        }
      });
      const u2 = await listen<VoiceAudioFrameEvent>("voice_audio_frame", (ev) => {
        if (!active || voiceDeafenedRef.current) return;
        const { pcm_b64 } = ev.payload;
        try {
          let ctx = voiceAudioCtxRef.current;
          if (!ctx) {
            ctx = new AudioContext({ sampleRate: 16000 });
            voiceAudioCtxRef.current = ctx;
            voiceNextPlayTimeRef.current = ctx.currentTime;
          }
          const outId = appPrefsRef.current.audio.outputDeviceId;
          if (outId && typeof (ctx as unknown as { setSinkId?: (id: string) => Promise<void> }).setSinkId === "function") {
            (ctx as unknown as { setSinkId: (id: string) => Promise<void> }).setSinkId(outId).catch(() => {});
          }
          if (ctx.state === "suspended") {
            ctx.resume().catch(() => {});
          }
          const bin = atob(pcm_b64);
          const samples = Math.floor(bin.length / 2);
          if (samples === 0) return;
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          const view = new DataView(bytes.buffer);
          const buffer = ctx.createBuffer(1, samples, 16000);
          const chData = buffer.getChannelData(0);
          for (let i = 0; i < samples; i++) {
            chData[i] = view.getInt16(i * 2, true) / 32768;
          }
          const src = ctx.createBufferSource();
          src.buffer = buffer;
          const gainNode = ctx.createGain();
          gainNode.gain.value = appPrefsRef.current.audio.outputVolume / 100;
          src.connect(gainNode);
          gainNode.connect(ctx.destination);
          const startAt = Math.max(ctx.currentTime + 0.01, voiceNextPlayTimeRef.current);
          src.start(startAt);
          voiceNextPlayTimeRef.current = startAt + buffer.duration;
        } catch {
          // ignore malformed audio frame
        }
      });
      const u3 = await listen<VoiceSpeakingEvent>("voice_speaking_update", (ev) => {
        if (!active) return;
        const { deck_id, channel, pubkey, speaking } = ev.payload;
        const session = voiceSessionRef.current;
        if (session && (session.deck_id !== deck_id || session.channel !== channel)) {
          return;
        }
        const cp = canonPubkey(pubkey);
        if (!cp) return;
        setSpeakingPubkeys((prev) => {
          const has = prev.has(cp);
          if (speaking && has) return prev;
          if (!speaking && !has) return prev;
          const next = new Set(prev);
          if (speaking) next.add(cp);
          else next.delete(cp);
          return next;
        });
      });
      const u4 = await listen<TypingUpdateEvent>("typing_update", (ev) => {
        if (!active) return;
        const { scope, target_id, channel, sender_pubkey, sender_alias, is_typing } = ev.payload;
        const cp = canonPubkey(sender_pubkey);
        if (!cp) return;
        const myCp = canonPubkey(accountRef.current?.pubkey || identityRef.current?.pubkey);
        if (myCp && cp === myCp) return;
        const key =
          scope === "dm"
            ? `dm:${canonPubkey(target_id || cp)}`
            : `deck:${target_id}:${(channel || "general").toLowerCase()}:${cp}`;
        setTypingPeers((prev) => {
          if (is_typing) {
            return {
              ...prev,
              [key]: {
                alias: sender_alias || "peer",
                expiresAt: Date.now() + 5000,
              },
            };
          }
          if (!(key in prev)) return prev;
          const next = { ...prev };
          delete next[key];
          return next;
        });
      });
      unsubs.push(u1, u2, u3, u4);
      if (!active) {
        unsubs.forEach((fn) => fn());
        unsubs.length = 0;
      }
    })();
    return () => {
      active = false;
      unsubs.forEach((fn) => fn());
    };
  }, []);

  // Keep native cpal capture controls synced live while in voice
  useEffect(() => {
    if (!isTauri || !voiceSession?.native_capture_active) return;
    invoke("update_voice_capture_config", {
      inputVolume: appPrefs.audio.inputVolume,
      inputMode: appPrefs.audio.inputMode,
      vadThreshold: appPrefs.audio.vadThreshold,
    }).catch(() => {});
  }, [
    voiceSession?.native_capture_active,
    appPrefs.audio.inputVolume,
    appPrefs.audio.inputMode,
    appPrefs.audio.vadThreshold,
  ]);

  // Listen for chunked P2P file transfer progress & completion events
  useEffect(() => {
    if (!isTauri) return;
    let active = true;
    const unsubs: Array<() => void> = [];
    const applyAttachmentPatch = (p: FileTransferProgressEvent) => {
      if (!p.saved_path && !p.sha256_hex) return;
      const patchAtts = (atts?: MessageAttachment[]): MessageAttachment[] | undefined => {
        if (!atts || atts.length === 0) return atts;
        let touched = false;
        const next = atts.map((a) => {
          if (a.transfer_id !== p.transfer_id) return a;
          touched = true;
          return {
            ...a,
            sha256_hex: p.sha256_hex || a.sha256_hex,
            local_path: p.saved_path || a.local_path,
          };
        });
        return touched ? next : atts;
      };
      setMessages((prev) => {
        let anyChanged = false;
        const next = prev.map((m) => {
          if (p.message_id && m.id !== p.message_id) return m;
          const patched = patchAtts(m.attachments);
          if (patched === m.attachments) return m;
          anyChanged = true;
          return { ...m, attachments: patched };
        });
        return anyChanged ? next : prev;
      });
      setDeckMessages((prev) => {
        let anyChanged = false;
        const next = prev.map((m) => {
          if (p.message_id && m.id !== p.message_id) return m;
          const patched = patchAtts(m.attachments);
          if (patched === m.attachments) return m;
          anyChanged = true;
          return { ...m, attachments: patched };
        });
        return anyChanged ? next : prev;
      });
    };
    listen<FileTransferProgressEvent>("file_transfer_progress", (ev) => {
      if (!active) return;
      const p = ev.payload;
      setFileTransfers((prev) => ({ ...prev, [p.transfer_id]: p }));
      if (p.status === "completed") {
        applyAttachmentPatch(p);
        pushToast({
          title: p.direction === "rx" ? "FILE RECEIVED (SHA-256 ✓)" : "FILE SENT (SHA-256 ✓)",
          body: `${p.file_name} (${formatBytes(p.total_bytes)})${p.saved_path ? ` → ${p.saved_path}` : ""}`,
          kind: "dm",
        });
      } else if (p.status === "error" && p.direction === "rx") {
        pushToast({
          title: "FILE RECEIVE ERROR",
          body: `${p.file_name}: ${p.error || "Transfer failed"}`,
          kind: "dm",
        });
      }
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    listen<FileTransferProgressEvent>("file_transfer_complete", (ev) => {
      if (!active) return;
      applyAttachmentPatch(ev.payload);
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    listen<ExpiredPurgeEvent>("messages_expired", (ev) => {
      if (!active) return;
      const dmSet = new Set(ev.payload.dm_ids || []);
      if (dmSet.size > 0) {
        setMessages((prev) => prev.filter((m) => !dmSet.has(m.id)));
      }
      const deckPairs = ev.payload.deck_messages || [];
      if (deckPairs.length > 0) {
        const deckKeySet = new Set(deckPairs.map(([did, ch, id]) => `${did}:${ch}:${id}`));
        setDeckMessages((prev) =>
          prev.filter((m) => !deckKeySet.has(`${m.deck_id}:${m.channel}:${m.id}`))
        );
      }
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    listen<VideoFrameEvent>("video_frame_received", (ev) => {
      if (!active) return;
      const f = ev.payload;
      const key = `${canonPubkey(f.sender_pubkey)}:${f.kind}`;
      setRemoteVideoFrames((prev) => ({ ...prev, [key]: f }));
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    listen<{
      deck_id: string;
      channel: string;
      width: number;
      height: number;
      data_b64: string;
    }>("local_screen_frame", (ev) => {
      if (!active) return;
      localScreenGotFrameRef.current = true;
      if (localScreenWatchdogRef.current !== null) {
        window.clearTimeout(localScreenWatchdogRef.current);
        localScreenWatchdogRef.current = null;
      }
      setLocalScreenError("");
      setLocalScreenPreview(ev.payload);
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    listen("local_screen_stopped", () => {
      if (!active) return;
      nativeScreenShareRef.current = false;
      if (localScreenWatchdogRef.current !== null) {
        window.clearTimeout(localScreenWatchdogRef.current);
        localScreenWatchdogRef.current = null;
      }
      setLocalScreenPreview(null);
      setLocalScreenError("");
      setScreenSharing(false);
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    listen<string>("local_screen_error", (ev) => {
      if (!active) return;
      nativeScreenShareRef.current = false;
      if (localScreenWatchdogRef.current !== null) {
        window.clearTimeout(localScreenWatchdogRef.current);
        localScreenWatchdogRef.current = null;
      }
      const errText = ev.payload || "Native screen capture failed to produce frames.";
      setLocalScreenPreview(null);
      setLocalScreenError(errText);
      pushToast({
        title: "SCREEN SHARE ERROR",
        body: errText,
        kind: "server",
      });
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    listen<{ device_name?: string; device_id?: string }>("device_revoked", (ev) => {
      if (!active) return;
      const label = ev.payload?.device_name || ev.payload?.device_id || "device";
      pushToast({
        title: "DEVICE SUBKEY REVOKED",
        body: `Revocation certificate recorded for ${label}.`,
        kind: "dm",
      });
    }).then((fn) => {
      if (!active) fn();
      else unsubs.push(fn);
    });
    return () => {
      active = false;
      unsubs.forEach((u) => u());
    };
  }, []);

  // Global Ctrl+K / Cmd+K Quick Switcher shortcut
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowQuickSwitcher((prev) => !prev);
        setQuickSwitcherQuery("");
        setQuickSwitcherIndex(0);
      } else if (e.key === "Escape" && lightboxAttachment) {
        setLightboxAttachment(null);
      } else if (e.key === "Escape" && showQuickSwitcher) {
        setShowQuickSwitcher(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [showQuickSwitcher, lightboxAttachment]);

  // Capture microphone PCM16 (16kHz mono, 20ms / 320 samples) — FALLBACK ONLY if native cpal failed
  useEffect(() => {
    if (!isTauri || !voiceSession || voiceSession.native_capture_active) return;
    let cancelled = false;
    let stream: MediaStream | null = null;
    let captureCtx: AudioContext | null = null;
    let processor: ScriptProcessorNode | null = null;
    let pending: number[] = [];
    const myPub = account?.pubkey || "";

    (async () => {
      try {
        setVoiceMicError("");
        const audioConstraint: MediaTrackConstraints = {
          echoCancellation: appPrefsRef.current.audio.echoCancellation,
          noiseSuppression: appPrefsRef.current.audio.noiseSuppression,
          autoGainControl: appPrefsRef.current.audio.autoGainControl,
        };
        if (appPrefsRef.current.audio.inputDeviceId) {
          audioConstraint.deviceId = { exact: appPrefsRef.current.audio.inputDeviceId };
        }
        stream = await navigator.mediaDevices.getUserMedia({ audio: audioConstraint });
        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        captureCtx = new AudioContext();
        const inputRate = captureCtx.sampleRate;
        const source = captureCtx.createMediaStreamSource(stream);
        processor = captureCtx.createScriptProcessor(1024, 1, 1);
        const ratio = inputRate / 16000;
        processor.onaudioprocess = (ev) => {
          if (cancelled || voiceMutedRef.current || voiceDeafenedRef.current) return;
          const prefs = appPrefsRef.current.audio;
          if (prefs.inputMode === "ptt" && !pttHeldRef.current) return;
          const inGain = prefs.inputVolume / 100;
          const input = ev.inputBuffer.getChannelData(0);
          for (let i = 0; i < input.length; i += ratio) {
            const idx = Math.floor(i);
            if (idx < input.length) pending.push(input[idx] * inGain);
          }
          while (pending.length >= 320) {
            const frame = pending.splice(0, 320);
            const pcmBuf = new ArrayBuffer(640);
            const view = new DataView(pcmBuf);
            let sumSq = 0;
            for (let j = 0; j < 320; j++) {
              const s = Math.max(-1, Math.min(1, frame[j]));
              sumSq += s * s;
              view.setInt16(j * 2, s < 0 ? s * 0x8000 : s * 0x7fff, true);
            }
            const rms = Math.sqrt(sumSq / 320);
            const level = Math.min(100, Math.round(rms * 350));
            if (prefs.inputMode === "vad" && level < prefs.vadThreshold) continue;
            if (myPub && level >= 8) {
              const myCp = canonPubkey(myPub);
              setSpeakingPubkeys((prev) => {
                if (prev.has(myCp)) return prev;
                const next = new Set(prev);
                next.add(myCp);
                return next;
              });
              if (fallbackSpeakingTimerRef.current !== null) {
                window.clearTimeout(fallbackSpeakingTimerRef.current);
              }
              fallbackSpeakingTimerRef.current = window.setTimeout(() => {
                fallbackSpeakingTimerRef.current = null;
                setSpeakingPubkeys((prev) => {
                  if (!prev.has(myCp)) return prev;
                  const next = new Set(prev);
                  next.delete(myCp);
                  return next;
                });
              }, 300);
            }
            const bytes = new Uint8Array(pcmBuf);
            let bin = "";
            for (let j = 0; j < bytes.length; j++) bin += String.fromCharCode(bytes[j]);
            invoke("send_voice_audio_frame", { pcmB64: btoa(bin), level }).catch(() => {});
          }
        };
        source.connect(processor);
        processor.connect(captureCtx.destination);
      } catch {
        if (!cancelled) {
          setVoiceMicError("Mic unavailable — listen-only mode.");
        }
      }
    })();

    return () => {
      cancelled = true;
      try {
        processor?.disconnect();
        captureCtx?.close().catch(() => {});
        stream?.getTracks().forEach((t) => t.stop());
      } catch {
        // ignore teardown errors
      }
    };
  }, [
    voiceSession?.deck_id,
    voiceSession?.channel,
    account?.pubkey,
    appPrefs.audio.inputDeviceId,
    appPrefs.audio.noiseSuppression,
    appPrefs.audio.echoCancellation,
    appPrefs.audio.autoGainControl,
  ]);

  // Persist contacts in browser-only preview mode (Tauri uses encrypted vault.db)
  useEffect(() => {
    if (!isTauri) {
      localStorage.setItem("nullpoint_contacts", JSON.stringify(contacts));
    }
  }, [contacts]);

  const pushToast = (toast: Omit<InAppToast, "id">) => {
    const id = generateId();
    setToasts((prev) => [...prev, { ...toast, id }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  };

  // Clear unreads when viewing active circuit or Deck channel
  useEffect(() => {
    if (navMode === "dm" && activeContact) {
      setUnreads((prev) => {
        const next = { ...prev };
        delete next[`dm:${activeContact.pubkey}`];
        delete next[`dm:${activeContact.addr}`];
        return next;
      });
    } else if (navMode === "server" && activeDeckId) {
      setUnreads((prev) => {
        const next = { ...prev };
        delete next[`deck:${activeDeckId}:${activeChannel}`];
        return next;
      });
    }
  }, [navMode, activeContact, activeDeckId, activeChannel]);

  useEffect(() => {
    if (!isTauri || !account) return;
    let cancelled = false;
    let cleanupFns: Array<() => void> = [];

    const mapVaultMessagesToPackets = (
      vaultMsgs: VaultMessage[],
      peerAlias: string,
      peerPubkey: string
    ): Packet[] => {
      return vaultMsgs.map((vm) => {
        const isFromMe = vm.sender_pubkey === account.pubkey;
        return {
          kind: "dm" as const,
          id: vm.id,
          sender_pubkey: vm.sender_pubkey,
          sender_alias: isFromMe ? account.username : peerAlias,
          recipient_pubkey: isFromMe ? peerPubkey : account.pubkey,
          text: vm.content,
          timestamp: String(vm.timestamp),
          status: vm.status,
          reply_to_id: vm.reply_to_id ?? null,
          embed_json: vm.embed_json ?? null,
          attachments: vm.attachments ?? [],
          expires_at: vm.expires_at ?? null,
        };
      });
    };

    const init = async () => {
      try {
        const id = await invoke<NodeIdentity>("init_node");
        if (cancelled) return;
        id.alias = account.username;
        id.pubkey = account.pubkey;

        const hostEndpoint =
          id.onion_address || id.wan_endpoint || `127.0.0.1:${id.local_port || 9876}`;
        id.shareable_invite = `nullpoint://${account.pubkey}@${hostEndpoint}`;
        if (id.app_version) {
          setAppVersion(id.app_version);
        }
        setIdentity(id);

        // Load persistent contacts, DM history, Decks, and App/Privacy Settings from vault.db upon unlock
        try {
          const [vaultContacts, vaultDecks, epId, privacy, appSettings] = await Promise.all([
            invoke<VaultContact[]>("load_contacts"),
            invoke<VaultDeck[]>("load_decks"),
            invoke<string | null>("get_iroh_status"),
            invoke<PrivacySettings>("get_privacy_settings").catch(() => ({
              strict_no_dns_iroh: true,
            })),
            invoke<AppSettings>("get_app_settings").catch(() => ({
              close_to_tray: true,
              autostart_enabled: false,
            })),
          ]);
          if (cancelled) return;

          setStrictNoDnsIroh(privacy.strict_no_dns_iroh);
          setCloseToTray(appSettings.close_to_tray);
          setAutostartEnabled(appSettings.autostart_enabled);
          if (epId) {
            setIrohEndpointId(epId);
          }

          setDecks(vaultDecks);
          if (vaultDecks.length > 0) {
            setActiveDeckId((prev) => prev || vaultDecks[0].deck_id);
            setActiveChannel((prev) => prev || vaultDecks[0].channels[0] || "general");
            const memberEntries = await Promise.all(
              vaultDecks.map(async (vd) => {
                const [mems, snap] = await Promise.all([
                  invoke<VaultDeckMember[]>("load_deck_members", {
                    deckId: vd.deck_id,
                  }).catch(() => []),
                  invoke<DeckPermissionsSnapshot>("load_deck_permissions_snapshot", {
                    deckId: vd.deck_id,
                  }).catch(() => null),
                ]);
                return [vd.deck_id, mems, snap] as const;
              })
            );
            if (!cancelled) {
              setDeckMembers((prev) => {
                const next = { ...prev };
                for (const [did, mems] of memberEntries) {
                  next[did] = mems;
                }
                return next;
              });
              setDeckPermissionsByDeck((prev) => {
                const next = { ...prev };
                for (const [did, , snap] of memberEntries) {
                  if (snap) next[did] = snap;
                }
                return next;
              });
            }
          }

          const incomingFromVault: FriendRequestPacket[] = vaultContacts
            .filter((vc) => vc.status === "incoming_request")
            .map((vc) => ({
              kind: "friend_request",
              id: `vault_${vc.pubkey}`,
              sender_pubkey: vc.pubkey,
              sender_alias: vc.alias,
              sender_addr: vc.onion_address,
              recipient_pubkey: account.pubkey,
            }));
          if (incomingFromVault.length > 0) {
            setIncomingRequests((prev) => {
              const byPub = new Map(prev.map((r) => [r.sender_pubkey, r]));
              for (const req of incomingFromVault) {
                if (!byPub.has(req.sender_pubkey)) {
                  byPub.set(req.sender_pubkey, req);
                }
              }
              return Array.from(byPub.values());
            });
          }

          const mappedContacts: Contact[] = vaultContacts
            .filter((vc) => vc.status !== "incoming_request")
            .map((vc) => ({
              alias: vc.alias,
              pubkey: vc.pubkey,
              addr: vc.onion_address,
              status: vc.status || "accepted",
            }));
          setContacts(mappedContacts);

          const historyBatches = await Promise.all(
            vaultContacts.map(async (vc) => {
              const rows = await invoke<VaultMessage[]>("load_messages", {
                peerPubkey: vc.pubkey,
                limit: 200,
              });
              return mapVaultMessagesToPackets(rows, vc.alias, vc.pubkey);
            })
          );
          if (cancelled) return;
          const loadedDms = historyBatches.flat();
          if (loadedDms.length > 0) {
            setMessages((prev) => {
              const seen = new Set(prev.map((m) => m.id));
              const merged = [...prev, ...loadedDms.filter((m) => !seen.has(m.id))];
              return merged;
            });
          }
        } catch (vaultErr) {
          console.error("Failed to load vault contacts/messages/decks:", vaultErr);
        }

        const updateOnionState = (onion: string) => {
          setIdentity((prev) => {
            if (!prev) return prev;
            return {
              ...prev,
              onion_address: onion,
              shareable_invite: `nullpoint://${account.pubkey}@${onion}`,
            };
          });
        };

        const unlistenTor = await listen<string>("tor_onion_ready", (event) => {
          updateOnionState(event.payload);
          pushToast({
            title: "TOR V3 ONLINE",
            body: `Hidden service active: ${event.payload.slice(0, 16)}...`,
            kind: "dm",
          });
        });
        cleanupFns.push(unlistenTor);

        const unlistenIroh = await listen<string>("iroh_ready", (event) => {
          setIrohEndpointId(event.payload);
        });
        cleanupFns.push(unlistenIroh);

        const unlistenDeckUpdated = await listen<VaultDeck>("deck_updated", (event) => {
          const updated = event.payload;
          setDecks((prev) => {
            const exists = prev.some((d) => d.deck_id === updated.deck_id);
            if (exists) {
              return prev.map((d) => (d.deck_id === updated.deck_id ? updated : d));
            }
            return [...prev, updated];
          });
        });
        cleanupFns.push(unlistenDeckUpdated);

        const unlistenDeckMsg = await listen<VaultDeckMessage>("deck_message", (event) => {
          const msg = event.payload;
          setDeckMessages((prev) => {
            if (prev.some((m) => m.id === msg.id)) return prev;
            return [...prev, msg];
          });
          const senderCp = canonPubkey(msg.sender_pubkey);
          const deckTypingKey = `deck:${msg.deck_id}:${msg.channel.toLowerCase()}:${senderCp}`;
          setTypingPeers((prev) => {
            if (!(deckTypingKey in prev)) return prev;
            const next = { ...prev };
            delete next[deckTypingKey];
            return next;
          });

          const isViewing =
            navModeRef.current === "server" &&
            activeDeckIdRef.current === msg.deck_id &&
            activeChannelRef.current === msg.channel;

          if (!isViewing && statusRef.current !== "dnd" && msg.sender_pubkey !== account.pubkey) {
            const isMention =
              Boolean(account.username) &&
              msg.content.toLowerCase().includes(`@${account.username.toLowerCase()}`);
            if (isMention) {
              playEventSound("deck_mention", appPrefsRef.current, statusRef.current);
            }
            setUnreads((prev) => ({
              ...prev,
              [`deck:${msg.deck_id}:${msg.channel}`]:
                (prev[`deck:${msg.deck_id}:${msg.channel}`] || 0) + 1,
            }));
            pushToast({
              title: `DECK #${msg.channel} // ${msg.sender_alias}`,
              body: msg.content,
              kind: "server",
              roomId: msg.deck_id,
              targetId: msg.channel,
            });
          }
        });
        cleanupFns.push(unlistenDeckMsg);

        const unlistenDeckMembers = await listen<DeckMembersEvent>(
          "deck_members_updated",
          (event) => {
            setDeckMembers((prev) => ({
              ...prev,
              [event.payload.deck_id]: event.payload.members,
            }));
          }
        );
        cleanupFns.push(unlistenDeckMembers);

        const unlistenDeckPerms = await listen<DeckPermissionsSnapshot>(
          "deck_permissions_updated",
          (event) => {
            const snap = event.payload;
            setDeckPermissionsByDeck((prev) => ({
              ...prev,
              [snap.deck_id]: snap,
            }));
            setDecks((prev) =>
              prev.map((d) =>
                d.deck_id === snap.deck_id
                  ? {
                      ...d,
                      allow_file_uploads: snap.allow_file_uploads,
                      voice_channels: d.transport_mode === "ghost" ? [] : snap.voice_channels,
                    }
                  : d
              )
            );
          }
        );
        cleanupFns.push(unlistenDeckPerms);

        const unlistenDeckReaction = await listen<DeckReactionEvent>(
          "deck_reaction_updated",
          (event) => {
            setDeckReactions((prev) => ({
              ...prev,
              [event.payload.message_id]: event.payload.reactions,
            }));
          }
        );
        cleanupFns.push(unlistenDeckReaction);

        const unlistenDeckDeleted = await listen<DeckMessageDeletedEvent>(
          "deck_message_deleted",
          (event) => {
            setDeckMessages((prev) =>
              prev.filter((m) => m.id !== event.payload.message_id)
            );
            setDeckReactions((prev) => {
              const next = { ...prev };
              delete next[event.payload.message_id];
              return next;
            });
          }
        );
        cleanupFns.push(unlistenDeckDeleted);

        const unlistenDeckModeration = await listen<DeckModerationEventPayload>(
          "deck_moderation_event",
          (event) => {
            const { deck_id, action, target_pubkey, reason } = event.payload;
            const normTarget = target_pubkey.trim().replace(/^ed25519_/, "");
            const normSelf = (account?.pubkey || "").trim().replace(/^ed25519_/, "");
            if (action === "kick" || action === "ban") {
              setDeckMembers((prev) => ({
                ...prev,
                [deck_id]: (prev[deck_id] || []).filter(
                  (m) => m.pubkey.trim().replace(/^ed25519_/, "") !== normTarget
                ),
              }));
              if (normSelf && normTarget === normSelf) {
                setRevokedDecks((prev) => ({
                  ...prev,
                  [deck_id]: {
                    action,
                    reason:
                      reason ||
                      (action === "ban"
                        ? "You were permanently banned from this Deck."
                        : "You were kicked from this Deck."),
                  },
                }));
                pushToast({
                  title: action === "ban" ? "DECK BANNED" : "DECK KICKED",
                  body:
                    reason ||
                    (action === "ban"
                      ? "You were permanently banned from this Deck."
                      : "You were kicked from this Deck."),
                  kind: "server",
                  roomId: deck_id,
                });
              }
            }
          }
        );
        cleanupFns.push(unlistenDeckModeration);

        const unlistenDeckRemoved = await listen<DeckDeletedEventPayload>(
          "deck_deleted",
          (event) => {
            const deletedId = event.payload.deck_id;
            setDecks((prev) => {
              const next = prev.filter((d) => d.deck_id !== deletedId);
              if (activeDeckIdRef.current === deletedId) {
                if (next.length > 0) {
                  setActiveDeckId(next[0].deck_id);
                  setActiveChannel(next[0].channels[0] || "general");
                } else {
                  setActiveDeckId("");
                  setNavMode("dm");
                }
              }
              return next;
            });
            setDeckMessages((prev) => prev.filter((m) => m.deck_id !== deletedId));
            setDeckMembers((prev) => {
              const next = { ...prev };
              delete next[deletedId];
              return next;
            });
            setRevokedDecks((prev) => {
              const next = { ...prev };
              delete next[deletedId];
              return next;
            });
            pushToast({
              title: "DECK REMOVED",
              body: "Deck deleted or removed from this node.",
              kind: "server",
            });
          }
        );
        cleanupFns.push(unlistenDeckRemoved);

        const unlistenContacts = await listen("contacts_updated", async () => {
          try {
            const refreshed = await invoke<VaultContact[]>("load_contacts");
            setContacts(
              refreshed
                .filter((vc) => vc.status !== "incoming_request")
                .map((vc) => ({
                  alias: vc.alias,
                  pubkey: vc.pubkey,
                  addr: vc.onion_address,
                  status: vc.status || "accepted",
                }))
            );
            setIncomingRequests((prev) => {
              const incomingList = refreshed
                .filter((vc) => vc.status === "incoming_request")
                .map((vc) => ({
                  kind: "friend_request" as const,
                  id: `vault_${vc.pubkey}`,
                  sender_pubkey: vc.pubkey,
                  sender_alias: vc.alias,
                  sender_addr: vc.onion_address,
                  recipient_pubkey: account.pubkey,
                }));
              const byPub = new Map(prev.map((r) => [r.sender_pubkey, r]));
              for (const r of incomingList) {
                if (!byPub.has(r.sender_pubkey)) {
                  byPub.set(r.sender_pubkey, r);
                }
              }
              return Array.from(byPub.values());
            });
          } catch (_) {}
        });
        cleanupFns.push(unlistenContacts);

        const unlistenStatus = await listen<MessageStatusEvent>(
          "message_status_updated",
          (event) => {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === event.payload.id && m.kind === "dm"
                  ? { ...m, status: event.payload.status }
                  : m
              )
            );
          }
        );
        cleanupFns.push(unlistenStatus);

        const onionPoll = setInterval(async () => {
          try {
            const check = await invoke<NodeIdentity>("init_node");
            if (check.onion_address) {
              updateOnionState(check.onion_address);
            }
            const ep = await invoke<string | null>("get_iroh_status");
            if (ep) {
              setIrohEndpointId(ep);
            }
          } catch (_) {}
        }, 1500);
        cleanupFns.push(() => clearInterval(onionPoll));

        const unlisten = await listen<any>("p2p_message", (event) => {
          const packet = event.payload;

          if (packet.kind === "friend_request") {
            setIncomingRequests((prev) => {
              if (
                prev.some(
                  (r) => r.id === packet.id || r.sender_pubkey === packet.sender_pubkey
                )
              ) {
                return prev;
              }
              return [...prev, packet as FriendRequestPacket];
            });
            pushToast({
              title: `INCOMING FRIEND REQUEST // ${packet.sender_alias}`,
              body: `Signed request from ${packet.sender_addr.slice(0, 18)}...`,
              kind: "dm",
            });
            playEventSound("friend_request", appPrefsRef.current, statusRef.current);
            return;
          }

          if (packet.kind === "friend_accept") {
            const newPeer: Contact = {
              alias: packet.sender_alias || "Verified Peer",
              pubkey: packet.sender_pubkey,
              addr: packet.sender_addr,
              status: "accepted",
            };
            setContacts((prev) => [
              ...prev.filter((c) => c.pubkey !== newPeer.pubkey && c.addr !== newPeer.addr),
              newPeer,
            ]);
            setActiveContact((prev) =>
              prev && prev.pubkey === newPeer.pubkey ? newPeer : prev
            );
            pushToast({
              title: `FRIEND REQUEST ACCEPTED // ${newPeer.alias}`,
              body: `Mutual circuit unlocked with ${newPeer.addr}`,
              kind: "dm",
              targetId: newPeer.pubkey,
            });
            return;
          }

          const normalizedPacket: Packet =
            packet.kind === "dm"
              ? { ...(packet as Extract<Packet, { kind: "dm" }>), status: "received" }
              : (packet as Packet);

          setMessages((prev) => {
            if (prev.some((m) => m.id === normalizedPacket.id)) return prev;
            return [...prev, normalizedPacket];
          });

          if (packet.kind === "dm") {
            if (packet.sender_pubkey !== account.pubkey) {
              playEventSound("dm", appPrefsRef.current, statusRef.current);
            }
            setContacts((prev) => {
              const exists = prev.some(
                (c) => c.pubkey === packet.sender_pubkey || (!c.pubkey && c.alias === packet.sender_alias)
              );
              const senderAddr = packet.sender_addr || ((window as any).__TAURI_INTERNALS__ ? "127.0.0.1:9877" : "");
              if (exists) {
                return prev.map((c) =>
                  !c.pubkey || c.pubkey === packet.sender_pubkey
                    ? {
                        ...c,
                        pubkey: packet.sender_pubkey,
                        alias: packet.sender_alias || c.alias,
                        addr: c.addr && c.addr !== "inbound_circuit" ? c.addr : senderAddr,
                      }
                    : c
                );
              }
              const inboundContact: Contact = {
                alias: packet.sender_alias || "Inbound Peer",
                pubkey: packet.sender_pubkey,
                addr: senderAddr || "127.0.0.1:9877",
              };
              invoke("save_contact", {
                pubkey: inboundContact.pubkey,
                onionAddress: inboundContact.addr,
                alias: inboundContact.alias,
              }).catch(console.error);
              return [...prev, inboundContact];
            });

            const dmTypingKey = `dm:${canonPubkey(packet.sender_pubkey)}`;
            setTypingPeers((prev) => {
              if (!(dmTypingKey in prev)) return prev;
              const next = { ...prev };
              delete next[dmTypingKey];
              return next;
            });

            const isViewing =
              navModeRef.current === "dm" &&
              activeContactRef.current?.pubkey === packet.sender_pubkey;

            if (!isViewing && statusRef.current !== "dnd") {
              setUnreads((prev) => ({
                ...prev,
                [`dm:${packet.sender_pubkey}`]: (prev[`dm:${packet.sender_pubkey}`] || 0) + 1,
              }));

              pushToast({
                title: `ENCRYPTED PKT // @${packet.sender_alias}`,
                body: packet.text,
                kind: "dm",
                targetId: packet.sender_pubkey,
              });
            }
          } else if (packet.kind === "server") {
            const isViewing =
              navModeRef.current === "server" &&
              activeDeckIdRef.current === packet.room_id &&
              activeChannelRef.current === packet.channel;

            if (!isViewing && statusRef.current !== "dnd") {
              setUnreads((prev) => ({
                ...prev,
                [`deck:${packet.room_id}:${packet.channel}`]:
                  (prev[`deck:${packet.room_id}:${packet.channel}`] || 0) + 1,
              }));

              pushToast({
                title: `DECK #${packet.channel} // ${packet.sender_alias}`,
                body: packet.text,
                kind: "server",
                roomId: packet.room_id,
                targetId: packet.channel,
              });
            }
          }
        });
        cleanupFns.push(unlisten);

        if (cancelled) {
          cleanupFns.forEach((fn) => fn());
          cleanupFns = [];
        }
      } catch (err) {
        console.error("Init error:", err);
      }
    };

    init();
    return () => {
      cancelled = true;
      cleanupFns.forEach((fn) => fn());
    };
  }, [account]);

  const handleUnlockAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError("");
    if (!passwordInput) return;
    setAuthBusy(true);
    try {
      const profile = await invoke<VaultProfile>("unlock_vault_account", {
        password: passwordInput,
      });
      await invoke("set_keyring_remember", {
        username: profile.username,
        password: passwordInput,
        remember: rememberOnDevice,
      });
      setAccount({
        username: profile.username,
        secret_key: "[LOCKED_IN_RUST_VAULT]",
        pubkey: profile.public_key.startsWith("ed25519_")
          ? profile.public_key
          : `ed25519_${profile.public_key}`,
        account_tag: profile.account_tag,
      });
      setPasswordInput("");
      setShowAuthModal(false);
    } catch (err: any) {
      setAuthError(err.toString());
    } finally {
      setAuthBusy(false);
    }
  };

  const handleUnlockWithHardwareKey = async () => {
    setAuthError("");
    setAuthBusy(true);
    try {
      const profile = await invoke<VaultProfile>("unlock_vault_with_hardware_key");
      setAccount({
        username: profile.username,
        secret_key: "[LOCKED_IN_RUST_VAULT]",
        pubkey: profile.public_key.startsWith("ed25519_")
          ? profile.public_key
          : `ed25519_${profile.public_key}`,
        account_tag: profile.account_tag,
      });
      setPasswordInput("");
      setShowAuthModal(false);
      pushToast({
        title: "HARDWARE UNLOCK",
        body: `Unlocked ${profile.account_tag} with FIDO2 key.`,
        kind: "dm",
      });
    } catch (err: any) {
      setAuthError(String(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLockVaultSession = async () => {
    if (!isTauri) return;
    stopLocalVideoCapture();
    try {
      await invoke("lock_vault_session");
    } catch {
      // ignore
    }
    setAccount(null);
    setCircuitTelemetry(null);
    setMessages([]);
    setDeckMessages([]);
    setVoiceSession(null);
    setRemoteVideoFrames({});
    revokeAllLocalPreviews();
    setTempSignupSecret("");
    setShowAuthModal(true);
    setAuthTab("unlock");
  };

  useEffect(() => {
    cameraOnRef.current = cameraOn;
  }, [cameraOn]);

  useEffect(() => {
    return () => {
      stopLocalVideoCapture();
      Object.values(localPreviewUrlsRef.current).forEach((u) => {
        try {
          URL.revokeObjectURL(u);
        } catch {
          // ignore
        }
      });
    };
  }, []);

  const stopVideoKind = (kind: "camera" | "screen") => {
    const timerRef = kind === "camera" ? cameraTimerRef : screenTimerRef;
    const streamRef = kind === "camera" ? cameraStreamRef : screenStreamRef;
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (kind === "camera") setCameraOn(false);
    else {
      if (nativeScreenShareRef.current) {
        nativeScreenShareRef.current = false;
        void invoke("stop_native_screen_share").catch(() => {});
      }
      if (localScreenWatchdogRef.current !== null) {
        window.clearTimeout(localScreenWatchdogRef.current);
        localScreenWatchdogRef.current = null;
      }
      localScreenGotFrameRef.current = false;
      setLocalScreenPreview(null);
      setLocalScreenError("");
      setScreenSharing(false);
    }
  };

  const stopLocalVideoCapture = () => {
    stopVideoKind("camera");
    stopVideoKind("screen");
  };

  const startVideoCaptureLoop = (
    kind: "camera" | "screen",
    stream: MediaStream,
    deckId: string,
    channel: string
  ) => {
    const preset = appPrefsRef.current.privacy.videoPreset || "720p15";
    const targetWidth = preset === "480p15" ? 640 : 1280;
    const targetHeight = preset === "480p15" ? 360 : 720;
    const fps = preset === "720p30" ? 30 : 15;
    const video = document.createElement("video");
    video.srcObject = stream;
    video.muted = true;
    video.playsInline = true;
    void video.play().catch(() => {});
    const canvas = document.createElement("canvas");
    canvas.width = targetWidth;
    canvas.height = targetHeight;
    const ctx = canvas.getContext("2d");
    let busy = false;
    const timerRef = kind === "camera" ? cameraTimerRef : screenTimerRef;
    timerRef.current = window.setInterval(() => {
      if (busy || !ctx || video.readyState < 2) return;
      busy = true;
      try {
        ctx.drawImage(video, 0, 0, targetWidth, targetHeight);
        const dataUrl = canvas.toDataURL("image/jpeg", 0.55);
        const comma = dataUrl.indexOf(",");
        if (comma > 0) {
          const dataB64 = dataUrl.slice(comma + 1);
          if (kind === "screen") {
            setLocalScreenPreview({
              deck_id: deckId,
              channel,
              width: targetWidth,
              height: targetHeight,
              data_b64: dataB64,
            });
          }
          const seq = videoSeqRef.current++;
          void invoke("send_live_video_frame", {
            deckId,
            channel,
            codec: "jpeg",
            kind,
            width: targetWidth,
            height: targetHeight,
            seq,
            dataB64,
          }).catch(() => {});
        }
      } finally {
        busy = false;
      }
    }, Math.max(66, Math.round(1000 / Math.min(fps, 15))));
  };

  const toggleCameraShare = async () => {
    if (!voiceSession) return;
    const vDeck = decks.find((d) => d.deck_id === voiceSession.deck_id);
    if (!vDeck || vDeck.transport_mode === "ghost") {
      pushToast({ title: "VIDEO DISABLED", body: "Ghost Decks are strictly text-only.", kind: "server" });
      return;
    }
    if (cameraOn) {
      stopVideoKind("camera");
      await invoke("update_voice_media_state", { cameraOn: false, screenSharing }).catch(() => {});
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { width: 640, height: 360 } });
      cameraStreamRef.current = stream;
      setCameraOn(true);
      await invoke("update_voice_media_state", { cameraOn: true, screenSharing }).catch(() => {});
      startVideoCaptureLoop("camera", stream, voiceSession.deck_id, voiceSession.channel);
    } catch (err: any) {
      const msg = String(err?.message || err || "");
      const name = String(err?.name || "");
      const lower = `${name} ${msg}`.toLowerCase();
      const friendly =
        name === "NotFoundError" ||
        lower.includes("notfounderror") ||
        lower.includes("requested device not found") ||
        lower.includes("no camera") ||
        lower.includes("0 device")
          ? "No camera detected on this device"
          : name === "NotAllowedError" || lower.includes("notallowederror")
            ? "Camera permission was denied. Check your OS/WebKitGTK camera permissions."
            : msg;
      pushToast({ title: "CAMERA ERROR", body: friendly, kind: "server" });
    }
  };

  const toggleScreenShare = async () => {
    if (!voiceSession) return;
    const vDeck = decks.find((d) => d.deck_id === voiceSession.deck_id);
    if (!vDeck || vDeck.transport_mode === "ghost") {
      pushToast({ title: "SCREEN SHARE DISABLED", body: "Ghost Decks are strictly text-only.", kind: "server" });
      return;
    }
    if (screenSharing) {
      stopVideoKind("screen");
      await invoke("update_voice_media_state", { cameraOn, screenSharing: false }).catch(() => {});
      return;
    }
    const runNativeScreenShare = async (browserErr?: string) => {
      try {
        const preset = appPrefsRef.current.privacy.videoPreset || "720p15";
        const targetW = preset === "480p15" ? 640 : 1280;
        const targetH = preset === "480p15" ? 360 : 720;
        localScreenGotFrameRef.current = false;
        setLocalScreenError("");
        if (localScreenWatchdogRef.current !== null) {
          window.clearTimeout(localScreenWatchdogRef.current);
        }
        const backend = await invoke<string>("start_native_screen_share", {
          deckId: voiceSession.deck_id,
          channel: voiceSession.channel,
          width: targetW,
          height: targetH,
          fps: preset === "720p30" ? 10 : 5,
        });
        nativeScreenShareRef.current = true;
        setScreenSharing(true);
        localScreenWatchdogRef.current = window.setTimeout(() => {
          if (!localScreenGotFrameRef.current) {
            setLocalScreenError((prev) =>
              prev ||
              `No screen frame arrived within 5s from native backend (${backend}). Check app stdout/stderr logs for capture errors.`
            );
          }
        }, 5000);
        await invoke("update_voice_media_state", { cameraOn, screenSharing: true }).catch(() => {});
        pushToast({
          title: "SCREEN SHARE (NATIVE)",
          body: browserErr
            ? `Browser screen capture failed; switched to native capture (${backend}).`
            : `Sharing screen via native Linux capture (${backend}).`,
          kind: "server",
        });
      } catch (fallbackErr: any) {
        const fbMsg = String(fallbackErr?.message || fallbackErr);
        pushToast({
          title: "SCREEN SHARE ERROR",
          body: browserErr
            ? `Browser error: ${browserErr} | Native fallback failed: ${fbMsg}`
            : fbMsg,
          kind: "server",
        });
      }
    };

    // On Linux Tauri (WebKitGTK), invoke native screen capture directly to avoid
    // native SIGSEGVs inside libwebkit2gtk-4.1.so.0 during getDisplayMedia().
    const ua = navigator.userAgent || "";
    const plat = navigator.platform || "";
    const isLinuxTauri = isTauri && /linux/i.test(`${ua} ${plat}`) && !/android/i.test(ua);
    if (isLinuxTauri) {
      await runNativeScreenShare();
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
      screenStreamRef.current = stream;
      setScreenSharing(true);
      stream.getVideoTracks()[0]?.addEventListener("ended", () => {
        stopVideoKind("screen");
        void invoke("update_voice_media_state", { cameraOn: cameraOnRef.current, screenSharing: false }).catch(() => {});
      });
      await invoke("update_voice_media_state", { cameraOn, screenSharing: true }).catch(() => {});
      startVideoCaptureLoop("screen", stream, voiceSession.deck_id, voiceSession.channel);
    } catch (err: any) {
      const rawMsg = String(err?.message || err || "");
      const errName = String(err?.name || "");
      const lower = `${errName} ${rawMsg}`.toLowerCase();
      const isDeniedOrUnsupported =
        errName === "NotAllowedError" ||
        lower.includes("notallowederror") ||
        lower.includes("permission denied") ||
        lower.includes("not supported") ||
        lower.includes("gstwebrtc") ||
        lower.includes("webrtc") ||
        lower.includes("gst-plugins-bad");
      if (isTauri && isDeniedOrUnsupported) {
        await runNativeScreenShare(rawMsg);
        return;
      }
      pushToast({ title: "SCREEN SHARE ERROR", body: rawMsg, kind: "server" });
    }
  };

  // Query hardware unlock status when auth modal is on unlock tab
  useEffect(() => {
    if (!isTauri || !showAuthModal || authTab !== "unlock") return;
    invoke<HardwareUnlockStatus>("get_hardware_unlock_status")
      .then(setHwUnlockStatus)
      .catch(() => setHwUnlockStatus(null));
  }, [showAuthModal, authTab]);

  // Poll circuit/transport telemetry every 5s when unlocked
  useEffect(() => {
    if (!isTauri || !account) return;
    let cancelled = false;
    const poll = () => {
      invoke<CircuitTelemetry>("get_circuit_telemetry", {
        activeDeckId: navMode === "server" && activeDeckId ? activeDeckId : null,
      })
        .then((t) => {
          if (!cancelled) setCircuitTelemetry(t);
        })
        .catch(() => {});
    };
    poll();
    const timer = window.setInterval(poll, 5000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [account, navMode, activeDeckId]);

  // Run one quiet Tor-routed update check per session (backend skips if update_policy == "manual").
  useEffect(() => {
    if (!isTauri || !account || !circuitTelemetry?.tor_online || didAutoCheckUpdateRef.current) {
      return;
    }
    didAutoCheckUpdateRef.current = true;
    invoke<{
      current_version: string;
      latest_version: string;
      update_available: boolean;
      release_notes: string;
      html_url: string;
      published_at: string;
      policy: string;
      skipped: boolean;
    }>("check_for_update", { force: false })
      .then((res) => {
        if (!res.skipped && res.update_available) {
          setUpdateInfo(res);
          setUpdateBannerDismissed(false);
        }
      })
      .catch(() => {});
  }, [account, circuitTelemetry?.tor_online]);

  // Lightweight 1s countdown ticker only when expiring messages are present
  const hasExpiringMessages =
    messages.some((m) => Boolean(m.expires_at)) || deckMessages.some((m) => Boolean(m.expires_at));
  useEffect(() => {
    if (!hasExpiringMessages) return;
    setExpiryNowMs(Date.now());
    const timer = window.setInterval(() => setExpiryNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [hasExpiringMessages]);

  const formatExpiryCountdown = (expiresAt?: number | null): string | null => {
    if (!expiresAt) return null;
    const diffSec = Math.max(0, Math.ceil((expiresAt - expiryNowMs) / 1000));
    if (diffSec < 60) return `${diffSec}s`;
    if (diffSec < 3600) return `${Math.ceil(diffSec / 60)}m`;
    return `${Math.ceil(diffSec / 3600)}h`;
  };

  const handleCreateAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError("");
    if (!usernameInput.trim()) return;
    if (passwordInput.length < 10) {
      setAuthError("Master password must be at least 10 characters.");
      return;
    }
    if (passwordInput !== confirmPasswordInput) {
      setAuthError("Passwords do not match.");
      return;
    }

    setAuthBusy(true);
    try {
      const created = await invoke<CreatedVaultResult>("create_vault_account", {
        username: usernameInput.trim(),
        password: passwordInput,
      });
      await invoke("set_keyring_remember", {
        username: created.profile.username,
        password: passwordInput,
        remember: rememberOnDevice,
      });
      setTempSignupSecret(passwordInput);
      const acc: StoredAccount = {
        username: created.profile.username,
        secret_key: "[LOCKED_IN_RUST_VAULT]",
        pubkey: created.profile.public_key.startsWith("ed25519_")
          ? created.profile.public_key
          : `ed25519_${created.profile.public_key}`,
        account_tag: created.profile.account_tag,
      };
      setAccount(acc);
      setNewRecoveryKit(created);
      setPasswordInput("");
      setConfirmPasswordInput("");
      setShowAuthModal(false);
    } catch (err: any) {
      setAuthError(err.toString());
    } finally {
      setAuthBusy(false);
    }
  };

  const handleImportAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError("");
    if (!secretKeyInput.trim() || !passwordInput) return;
    if (passwordInput.length < 10) {
      setAuthError("New local master password must be at least 10 characters.");
      return;
    }

    setAuthBusy(true);
    try {
      const profile = await invoke<VaultProfile>("recover_vault_account", {
        recoveryInput: secretKeyInput.trim(),
        recoveryPassword: recoveryPasswordInput || passwordInput,
        newLocalPassword: passwordInput,
        overrideUsername: usernameInput.trim() ? usernameInput.trim() : null,
      });
      setAccount({
        username: profile.username,
        secret_key: "[LOCKED_IN_RUST_VAULT]",
        pubkey: profile.public_key.startsWith("ed25519_")
          ? profile.public_key
          : `ed25519_${profile.public_key}`,
        account_tag: profile.account_tag,
      });
      setSecretKeyInput("");
      setRecoveryPasswordInput("");
      setPasswordInput("");
      setShowAuthModal(false);
    } catch (err: any) {
      setAuthError(err.toString());
    } finally {
      setAuthBusy(false);
    }
  };

  const handleStartLinkReceiver = async () => {
    setLinkReceiverError("");
    setLinkReceiverSas(null);
    setLinkReceiverBundle(null);
    setLinkReceiverCopied(false);
    setLinkLocalPassword("");
    setLinkLocalPasswordConfirm("");
    if (!isTauri) {
      setLinkReceiverError("Device linking requires the desktop NullPoint runtime.");
      return;
    }
    setLinkReceiverBusy(true);
    try {
      const info = await invoke<DeviceLinkReceiverInfo>("start_device_link_receiver");
      setLinkReceiver(info);
      setLinkNowMs(Date.now());
    } catch (err: any) {
      setLinkReceiverError(err.toString());
    } finally {
      setLinkReceiverBusy(false);
    }
  };

  const handleFinalizeLinkedVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setLinkReceiverError("");
    if (linkLocalPassword.length < 10) {
      setLinkReceiverError("Local master password must be at least 10 characters.");
      return;
    }
    if (linkLocalPassword !== linkLocalPasswordConfirm) {
      setLinkReceiverError("Passwords do not match.");
      return;
    }
    setLinkReceiverBusy(true);
    try {
      const profile = await invoke<VaultProfile>("finalize_linked_vault", {
        localPassword: linkLocalPassword,
        ephemeralOnly: ephemeralLinkOnly,
      });
      if (!ephemeralLinkOnly) {
        await invoke("set_keyring_remember", {
          username: profile.username,
          password: linkLocalPassword,
          remember: rememberOnDevice,
        }).catch(() => {});
      }
      setAccount({
        username: profile.username,
        secret_key: "[LOCKED_IN_RUST_VAULT]",
        pubkey: profile.public_key.startsWith("ed25519_")
          ? profile.public_key
          : `ed25519_${profile.public_key}`,
        account_tag: profile.account_tag,
      });
      setLinkReceiver(null);
      setLinkReceiverSas(null);
      setLinkReceiverBundle(null);
      setLinkLocalPassword("");
      setLinkLocalPasswordConfirm("");
      const wasEphemeral = ephemeralLinkOnly;
      setEphemeralLinkOnly(false);
      setShowAuthModal(false);
      pushToast({
        title: wasEphemeral ? "EPHEMERAL SESSION ACTIVE" : "DEVICE LINKED",
        body: wasEphemeral
          ? `RAM-only vault loaded for ${profile.account_tag}. Wiped on lock/exit.`
          : `Synced encrypted vault for ${profile.account_tag}.`,
        kind: "dm",
      });
    } catch (err: any) {
      setLinkReceiverError(err.toString());
    } finally {
      setLinkReceiverBusy(false);
    }
  };

  const handleInitiateSenderLink = async (e: React.FormEvent) => {
    e.preventDefault();
    setSenderLinkError("");
    setSenderLinkDone(false);
    if (!senderLinkUriInput.trim()) return;
    setSenderLinkBusy(true);
    try {
      const info = await invoke<DeviceLinkSasInfo>("initiate_device_link_sender", {
        linkUri: senderLinkUriInput.trim(),
      });
      setSenderLinkSasInfo(info);
      setLinkNowMs(Date.now());
    } catch (err: any) {
      setSenderLinkError(err.toString());
    } finally {
      setSenderLinkBusy(false);
    }
  };

  const handleConfirmSenderTransfer = async () => {
    setSenderLinkError("");
    setSenderLinkBusy(true);
    try {
      await invoke("confirm_device_link_transfer");
      setSenderLinkDone(true);
      pushToast({
        title: "VAULT TRANSFERRED",
        body: "Encrypted identity & history sent to new device.",
        kind: "dm",
      });
    } catch (err: any) {
      setSenderLinkError(err.toString());
    } finally {
      setSenderLinkBusy(false);
    }
  };

  const handleJoinVoice = async (deckId: string, channel: string) => {
    if (!isTauri) return;
    try {
      const info = await invoke<VoiceSessionInfo>("join_voice_channel", {
        deckId,
        channel,
        deviceName: appPrefs.audio.inputDeviceId || null,
        inputVolume: appPrefs.audio.inputVolume,
        inputMode: appPrefs.audio.inputMode,
        vadThreshold: appPrefs.audio.vadThreshold,
      });
      setSpeakingPubkeys(new Set());
      setVoiceSession(info);
      setVoiceRosters((prev) => ({ ...prev, [deckId]: info.participants }));
      pushToast({
        title: info.native_capture_active ? "VOICE CONNECTED (NATIVE CPAL)" : "VOICE CONNECTED (E2EE)",
        body: `Joined #${channel} over iroh QUIC datagrams.`,
        kind: "server",
        roomId: deckId,
        targetId: channel,
      });
    } catch (err: any) {
      pushToast({
        title: "VOICE BLOCKED",
        body: err.toString(),
        kind: "server",
      });
    }
  };

  const handleLeaveVoice = async () => {
    if (!isTauri) return;
    stopLocalVideoCapture();
    setRemoteVideoFrames({});
    try {
      await invoke("leave_voice_channel");
    } catch {
      // ignore
    }
    if (fallbackSpeakingTimerRef.current !== null) {
      window.clearTimeout(fallbackSpeakingTimerRef.current);
      fallbackSpeakingTimerRef.current = null;
    }
    setSpeakingPubkeys(new Set());
    setVoiceSession(null);
    setVoiceMicError("");
  };

  const handleToggleVoiceMute = async () => {
    if (!voiceSession) return;
    try {
      const info = await invoke<VoiceSessionInfo>("set_voice_mute", {
        muted: !voiceSession.muted,
      });
      setVoiceSession(info);
      if (info.muted) {
        const myCp = canonPubkey(account?.pubkey || identity?.pubkey);
        setSpeakingPubkeys((prev) => {
          if (!prev.has(myCp)) return prev;
          const next = new Set(prev);
          next.delete(myCp);
          return next;
        });
      }
    } catch {
      // ignore
    }
  };

  const handleToggleVoiceDeafen = async () => {
    if (!voiceSession) return;
    try {
      const info = await invoke<VoiceSessionInfo>("set_voice_deafen", {
        deafened: !voiceSession.deafened,
      });
      setVoiceSession(info);
      if (info.deafened) {
        setSpeakingPubkeys(new Set());
      }
    } catch {
      // ignore
    }
  };

  const parseAndAddInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inviteInput.trim()) return;
    let targetPubkey = "";
    let targetAddr = "";
    const alias = manualAlias.trim() || "Peer Node";

    const clean = inviteInput.trim().replace(/^nullpoint:\/\//, "");
    if (clean.includes("@")) {
      const [pub, addr] = clean.split("@");
      targetPubkey = pub;
      targetAddr = addr;
    } else if (clean.includes(":")) {
      targetAddr = clean;
      targetPubkey = `peer_${clean.replace(/[^a-zA-Z0-9]/g, "")}`;
    } else {
      targetPubkey = clean;
      targetAddr = "127.0.0.1:9877";
    }

    let newContact: Contact = {
      alias,
      pubkey: targetPubkey,
      addr: targetAddr,
      status: "pending_outgoing",
    };

    if (isTauri) {
      try {
        const saved = await invoke<VaultContact>("send_friend_request", {
          peerPubkey: targetPubkey,
          peerOnion: targetAddr,
          alias,
        });
        newContact = {
          alias: saved.alias,
          pubkey: saved.pubkey,
          addr: saved.onion_address,
          status: saved.status || "pending_outgoing",
        };
        pushToast({
          title:
            newContact.status === "accepted"
              ? `CIRCUIT ACTIVE // ${newContact.alias}`
              : `FRIEND REQUEST SENT // ${newContact.alias}`,
          body:
            newContact.status === "accepted"
              ? "Mutual peer circuit active."
              : "Signed request dispatched (with Deck blind mailbox fallback if offline).",
          kind: "dm",
          targetId: newContact.pubkey,
        });
      } catch (err) {
        pushToast({
          title: "FRIEND REQUEST ERROR",
          body: String(err),
          kind: "dm",
        });
      }
    }

    setContacts((prev) => {
      const filtered = prev.filter((c) => c.pubkey !== newContact.pubkey);
      return [...filtered, newContact];
    });
    await handleSelectContact(newContact);
    setInviteInput("");
    setManualAlias("");
    setShowAddContactModal(false);
  };

  const handleSelectContact = async (c: Contact) => {
    setActiveContact(c);
    setNavMode("dm");
    if (isTauri && account && c.pubkey) {
      try {
        const rows = await invoke<VaultMessage[]>("load_messages", {
          peerPubkey: c.pubkey,
          limit: 200,
        });
        const mapped: Packet[] = rows.map((vm) => {
          const isFromMe = vm.sender_pubkey === account.pubkey;
          return {
            kind: "dm",
            id: vm.id,
            sender_pubkey: vm.sender_pubkey,
            sender_alias: isFromMe ? account.username : c.alias,
            recipient_pubkey: isFromMe ? c.pubkey : account.pubkey,
            text: vm.content,
            timestamp: String(vm.timestamp),
            status: vm.status,
            reply_to_id: vm.reply_to_id ?? null,
            embed_json: vm.embed_json ?? null,
            attachments: vm.attachments ?? [],
            expires_at: vm.expires_at ?? null,
          };
        });
        setMessages((prev) => {
          const byId = new Map(prev.map((m) => [m.id, m]));
          for (const m of mapped) {
            byId.set(m.id, m);
          }
          return Array.from(byId.values());
        });
      } catch (err) {
        console.error("Failed to load contact messages:", err);
      }
    }
  };

  const handleDeleteContact = async (pubkey: string) => {
    if (isTauri) {
      try {
        await invoke("delete_contact", { pubkey });
      } catch (err) {
        console.error("Failed to delete contact:", err);
        return;
      }
    }
    setContacts((prev) => prev.filter((c) => c.pubkey !== pubkey));
    if (activeContact?.pubkey === pubkey) {
      setActiveContact(null);
      setNavMode("deck");
    }
  };

  const handleAcceptRequest = async (req: FriendRequestPacket) => {
    let newPeer: Contact = {
      alias: req.sender_alias || "Verified Peer",
      pubkey: req.sender_pubkey,
      addr: req.sender_addr,
      status: "accepted",
    };

    if (isTauri) {
      try {
        const accepted = await invoke<VaultContact>("accept_friend_request", {
          senderPubkey: req.sender_pubkey,
        });
        newPeer = {
          alias: accepted.alias,
          pubkey: accepted.pubkey,
          addr: accepted.onion_address,
          status: "accepted",
        };
      } catch (err) {
        console.error("Failed to accept friend request:", err);
      }
    }

    setContacts((prev) => [
      ...prev.filter((c) => c.pubkey !== newPeer.pubkey && c.addr !== newPeer.addr),
      newPeer,
    ]);
    setIncomingRequests((prev) =>
      prev.filter((r) => r.id !== req.id && r.sender_pubkey !== req.sender_pubkey)
    );
    await handleSelectContact(newPeer);
  };

  const handleDenyRequest = async (req: FriendRequestPacket) => {
    if (isTauri) {
      try {
        await invoke("deny_friend_request", { senderPubkey: req.sender_pubkey });
      } catch (err) {
        console.error("Failed to deny friend request:", err);
      }
    }
    setIncomingRequests((prev) =>
      prev.filter((r) => r.id !== req.id && r.sender_pubkey !== req.sender_pubkey)
    );
  };

  const handleToggleCloseToTray = async () => {
    if (traySettingsSaving) return;
    const nextVal = !closeToTray;
    setTraySettingsSaving(true);
    try {
      const updated = await invoke<boolean>("set_close_to_tray", {
        closeToTray: nextVal,
      });
      setCloseToTray(updated);
      pushToast({
        title: updated ? "TRAY PERSISTENCE // ON" : "TRAY PERSISTENCE // OFF",
        body: updated
          ? "Closing the main window hides NullPoint to the system tray."
          : "Closing the main window will exit NullPoint completely.",
        kind: "server",
      });
    } catch (err) {
      pushToast({
        title: "TRAY SETTING ERROR",
        body: String(err),
        kind: "server",
      });
    } finally {
      setTraySettingsSaving(false);
    }
  };

  const handleToggleAutostart = async () => {
    if (traySettingsSaving) return;
    const nextVal = !autostartEnabled;
    setTraySettingsSaving(true);
    try {
      const updated = await invoke<boolean>("set_autostart_enabled", {
        enabled: nextVal,
      });
      setAutostartEnabled(updated);
      pushToast({
        title: updated ? "LOGIN AUTOSTART // ENABLED" : "LOGIN AUTOSTART // DISABLED",
        body: updated
          ? "NullPoint will launch silently into the system tray on login."
          : "NullPoint will no longer launch automatically on login.",
        kind: "server",
      });
    } catch (err) {
      pushToast({
        title: "AUTOSTART ERROR",
        body: String(err),
        kind: "server",
      });
    } finally {
      setTraySettingsSaving(false);
    }
  };

  const clearPendingAttachment = () => {
    setPendingAttachment((prev) => {
      if (prev?.previewUrl) URL.revokeObjectURL(prev.previewUrl);
      return null;
    });
  };

  const stageAttachmentFile = (file: File) => {
    if (navMode === "server" && activeDeck) {
      const snap = deckPermissionsByDeck[activeDeck.deck_id];
      const mems = deckMembers[activeDeck.deck_id] || [];
      const perms = resolveEffectivePermissions(activeDeck, snap, mems, myPubkeyNormalized);
      if (!perms.upload_files) {
        const allowGlobal = snap?.allow_file_uploads ?? activeDeck.allow_file_uploads ?? true;
        pushToast({
          title: "UPLOAD DISABLED",
          body: !allowGlobal
            ? "File uploads are disabled in this Deck"
            : "Missing Upload Files permission in this Deck.",
          kind: "server",
        });
        return;
      }
    }
    if (file.size > MAX_FILE_TRANSFER_BYTES) {
      pushToast({
        title: "FILE TOO LARGE",
        body: `${file.name} (${formatBytes(file.size)}) exceeds the 500 MB limit.`,
        kind: "dm",
      });
      return;
    }
    setPendingAttachment((prev) => {
      if (prev?.previewUrl) URL.revokeObjectURL(prev.previewUrl);
      const name = file.name || `paste_${Date.now()}.png`;
      const mimeType = inferMimeType(name, file.type);
      const previewUrl = mimeType.startsWith("image/") || mimeType.startsWith("video/")
        ? URL.createObjectURL(file)
        : undefined;
      return { file, name, size: file.size, mimeType, previewUrl };
    });
    const isGhost = navMode === "server" && activeDeck?.transport_mode === "ghost";
    setStripExifStaged(isGhost ? true : Boolean(appPrefsRef.current.privacy?.stripExifDefaultLive));
  };

  const handleComposerPaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (item.kind === "file") {
        const f = item.getAsFile();
        if (f) {
          e.preventDefault();
          stageAttachmentFile(f);
          return;
        }
      }
    }
  };

  const handleComposerDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDraggingFile(false);
    const f = e.dataTransfer?.files?.[0];
    if (f) stageAttachmentFile(f);
  };

  const openAttachment = async (localPath?: string | null) => {
    if (!localPath || !isTauri) return;
    try {
      await invoke("open_attachment_file", { path: localPath });
    } catch (err: any) {
      pushToast({ title: "OPEN FILE ERROR", body: String(err), kind: "dm" });
    }
  };

  const revealAttachment = async (localPath?: string | null) => {
    if (!localPath || !isTauri) return;
    try {
      await invoke("reveal_attachment_in_folder", { path: localPath });
    } catch (err: any) {
      pushToast({ title: "REVEAL FILE ERROR", body: String(err), kind: "dm" });
    }
  };

  const uploadStagedAttachment = async (
    targetMode: "dm" | "deck",
    targetId: string,
    channel: string | null,
    messageId: string,
    transferId: string,
    staged: { file: File; name: string; size: number; mimeType: string; previewUrl?: string },
    stripExif = false
  ) => {
    if (!isTauri) return;
    setFileTransferBusy(true);
    let stagedPath: string | null = null;
    try {
      stagedPath = await invoke<string>("begin_chunked_file_upload", {
        fileName: staged.name,
        totalBytes: staged.size,
      });
      const CHUNK_SIZE = 2 * 1024 * 1024;
      for (let offset = 0; offset < staged.file.size; offset += CHUNK_SIZE) {
        const slice = staged.file.slice(offset, offset + CHUNK_SIZE);
        const buf = new Uint8Array(await slice.arrayBuffer());
        let bin = "";
        const step = 0x8000;
        for (let i = 0; i < buf.length; i += step) {
          bin += String.fromCharCode(...buf.subarray(i, i + step));
        }
        await invoke("append_chunked_file_upload", {
          stagedPath,
          chunkB64: btoa(bin),
        });
      }
      await invoke("commit_chunked_file_upload", {
        stagedPath,
        targetMode,
        targetId,
        channel,
        fileName: staged.name,
        messageId,
        transferId,
        mimeType: staged.mimeType,
        stripExif,
      });
      stagedPath = null;
      setFailedFileRetries((prev) => {
        if (!prev[transferId]) return prev;
        const next = { ...prev };
        delete next[transferId];
        return next;
      });
    } catch (err: any) {
      if (stagedPath) {
        void invoke("abort_chunked_file_upload", { stagedPath }).catch(() => {});
      }
      const msg = String(err);
      setFailedFileRetries((prev) => ({
        ...prev,
        [transferId]: { targetMode, targetId, channel, messageId, transferId, staged, stripExif },
      }));
      const lower = msg.toLowerCase();
      const title =
        lower.includes("disabled in this deck") ||
        lower.includes("upload files permission") ||
        lower.includes("deck_forbidden") ||
        lower.includes("allow_file_uploads")
          ? "UPLOAD BLOCKED"
          : lower.includes("500 mb")
            ? "FILE TOO LARGE"
            : lower.includes("connect") ||
                lower.includes("tor") ||
                lower.includes("onion") ||
                lower.includes("endpoint") ||
                lower.includes("stream")
              ? "FILE CONNECTION ERROR"
              : "FILE SEND ERROR";
      pushToast({ title, body: msg, kind: targetMode === "deck" ? "server" : "dm" });
    } finally {
      setFileTransferBusy(false);
    }
  };

  const emitTyping = (isTyping: boolean) => {
    if (!isTauri) return;
    let targetMode: "dm" | "deck" | null = null;
    let targetId = "";
    let channel: string | null = null;
    if (navMode === "dm" && activeContact?.pubkey) {
      targetMode = "dm";
      targetId = activeContact.pubkey;
    } else if (navMode === "server" && activeDeckId && !revokedDecks[activeDeckId]) {
      targetMode = "deck";
      targetId = activeDeckId;
      channel = activeChannel;
    }
    if (!targetMode || !targetId) return;

    const now = Date.now();
    const prev = lastTypingSentRef.current;
    const sameTarget =
      prev.targetMode === targetMode &&
      prev.targetId === targetId &&
      prev.channel === channel;

    if (isTyping) {
      if (sameTarget && prev.isTyping && now - prev.sentAt < 3000) {
        return;
      }
      lastTypingSentRef.current = { targetMode, targetId, channel, sentAt: now, isTyping: true };
      invoke("send_typing_indicator", { targetMode, targetId, channel, isTyping: true }).catch(() => {});
    } else if (sameTarget && prev.isTyping) {
      lastTypingSentRef.current = { targetMode, targetId, channel, sentAt: now, isTyping: false };
      invoke("send_typing_indicator", { targetMode, targetId, channel, isTyping: false }).catch(() => {});
    }
  };

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    const hasText = inputText.trim().length > 0;
    const staged = pendingAttachment;
    if ((!hasText && !staged) || !identity) return;
    if (staged && fileTransferBusy) return;

    emitTyping(false);

    const sendNavMode = navMode;
    const sendContact = activeContact;
    const sendDeckId = activeDeckId;
    const sendChannel = activeChannel;

    const nowMs = Date.now();
    const messageId =
      sendNavMode === "server"
        ? `dmsg_${nowMs}_${Math.random().toString(16).slice(2, 10)}`
        : generateId();
    const textToSend = hasText
      ? expandSlashCommand(inputText, account?.username || identity.alias || "operator")
      : "";
    const replyId = replyingTo?.id ?? null;
    const expiresAt = messageExpirySecs > 0 ? nowMs + messageExpirySecs * 1000 : null;
    const stripExifForUpload = stripExifStaged;

    let transferId: string | null = null;
    const attachments: MessageAttachment[] = [];
    if (staged) {
      transferId = `ft_${nowMs}_${Math.random().toString(16).slice(2, 10)}`;
      attachments.push({
        transfer_id: transferId,
        file_name: staged.name,
        size_bytes: staged.size,
        mime_type: staged.mimeType,
        sha256_hex: "",
        local_path: null,
      });
      if (staged.previewUrl) {
        const previewCopy = staged.previewUrl;
        setLocalPreviewUrls((prev) => ({ ...prev, [transferId!]: previewCopy }));
      }
      // Clear staged chip without revoking previewUrl since it's now owned by localPreviewUrls
      setPendingAttachment(null);
    }

    setInputText("");
    setReplyingTo(null);

    let embedJson: string | null = null;
    if (isTauri && textToSend) {
      const detectedUrl = extractFirstHttpUrl(textToSend);
      if (detectedUrl) {
        const preview = await invoke<LinkPreview>("fetch_link_preview", {
          url: detectedUrl,
        }).catch(() => null);
        if (preview && (preview.title || preview.description || preview.site_name)) {
          embedJson = JSON.stringify(preview);
        }
      }
    }

    if (sendNavMode === "dm" && sendContact) {
      const targetAddr = (!sendContact.addr || sendContact.addr === "inbound_circuit")
        ? "127.0.0.1:9877"
        : sendContact.addr;

      const optimisticPacket: Packet = {
        kind: "dm",
        id: messageId,
        sender_pubkey: identity.pubkey,
        sender_alias: identity.alias,
        recipient_pubkey: sendContact.pubkey || "pending",
        text: textToSend,
        timestamp: String(nowMs),
        status: "queued",
        reply_to_id: replyId,
        embed_json: embedJson,
        attachments,
        expires_at: expiresAt,
      };

      setMessages((prev) => [...prev, optimisticPacket]);

      if (isTauri) {
        const savedOk = await invoke("send_message", {
          id: messageId,
          peerPubkey: sendContact.pubkey || "pending",
          targetAddr,
          senderPubkey: identity.pubkey,
          senderAlias: identity.alias,
          content: textToSend,
          timestamp: nowMs,
          replyToId: replyId,
          embedJson,
          attachments: attachments.length > 0 ? attachments : null,
          expiresAt,
        })
          .then(() => true)
          .catch((err) => {
            pushToast({
              title: "VAULT OUTBOX ERROR",
              body: String(err),
              kind: "dm",
            });
            return false;
          });
        if (savedOk && staged && transferId) {
          void uploadStagedAttachment(
            "dm",
            sendContact.pubkey || "pending",
            null,
            messageId,
            transferId,
            staged,
            stripExifForUpload
          );
        }
      }
    } else if (sendNavMode === "server") {
      const deck = decks.find((d) => d.deck_id === sendDeckId);
      if (!deck) return;
      if (revokedDecks[deck.deck_id]) {
        pushToast({
          title: "DECK ACCESS REVOKED",
          body: revokedDecks[deck.deck_id].reason,
          kind: "server",
          roomId: deck.deck_id,
        });
        return;
      }

      if (isTauri) {
        try {
          const saved = await invoke<VaultDeckMessage>("send_deck_message", {
            id: messageId,
            deckId: deck.deck_id,
            channel: sendChannel,
            content: textToSend,
            replyToId: replyId,
            embedJson,
            attachments: attachments.length > 0 ? attachments : null,
            expiresAt,
          });
          setDeckMessages((prev) => {
            if (prev.some((m) => m.id === saved.id)) return prev;
            return [...prev, saved];
          });
          if (staged && transferId) {
            void uploadStagedAttachment(
              "deck",
              deck.deck_id,
              sendChannel,
              saved.id,
              transferId,
              staged,
              stripExifForUpload
            );
          }
        } catch (err) {
          const errStr = String(err);
          const upper = errStr.toUpperCase();
          if (upper.includes("DECK_BANNED") || upper.includes("DECK_KICKED")) {
            setRevokedDecks((prev) => ({
              ...prev,
              [deck.deck_id]: {
                action: upper.includes("DECK_BANNED") ? "ban" : "kick",
                reason: errStr,
              },
            }));
          }
          pushToast({
            title: "DECK QUIC TX ERROR",
            body: errStr,
            kind: "server",
            roomId: deck.deck_id,
            targetId: activeChannel,
          });
        }
      }
    }
  };

  const handleSelectDeckChannel = async (deckId: string, channel: string) => {
    setActiveDeckId(deckId);
    setActiveChannel(channel);
    setNavMode("server");
    setReplyingTo(null);
    setReactionPickerForId(null);
    setShowMembersPopover(false);
    if (isTauri) {
      try {
        const [rows, members, reactions] = await Promise.all([
          invoke<VaultDeckMessage[]>("load_deck_messages", {
            deckId,
            channel,
            limit: 200,
          }),
          invoke<VaultDeckMember[]>("load_deck_members", { deckId }).catch(() => []),
          invoke<VaultDeckReaction[]>("load_deck_reactions", {
            deckId,
            channel,
          }).catch(() => []),
        ]);
        setDeckMessages((prev) => {
          const byId = new Map(prev.map((m) => [m.id, m]));
          for (const r of rows) {
            byId.set(r.id, r);
          }
          return Array.from(byId.values());
        });
        setDeckMembers((prev) => ({ ...prev, [deckId]: members }));
        const grouped: Record<string, VaultDeckReaction[]> = {};
        for (const rx of reactions) {
          if (!grouped[rx.message_id]) grouped[rx.message_id] = [];
          grouped[rx.message_id].push(rx);
        }
        setDeckReactions((prev) => ({ ...prev, ...grouped }));
      } catch (err) {
        console.error("Failed to load deck messages:", err);
      }
    }
  };

  const handleSetMemberRole = async (
    deckId: string,
    targetPubkey: string,
    role: "admin" | "mod" | "member"
  ) => {
    try {
      const updated = await invoke<VaultDeckMember[]>("set_member_role", {
        deckId,
        targetPubkey,
        role,
      });
      setDeckMembers((prev) => ({ ...prev, [deckId]: updated }));
    } catch (err) {
      pushToast({ title: "ROLE UPDATE ERROR", body: String(err), kind: "server" });
    }
  };

  const refreshBannedPubkeys = async (deckId: string) => {
    if (!isTauri) return;
    try {
      const banned = await invoke<string[]>("load_deck_banned_pubkeys", { deckId });
      setBannedPubkeysByDeck((prev) => ({ ...prev, [deckId]: banned }));
    } catch (_) {}
  };

  const handleModerateMember = async (
    deckId: string,
    targetPubkey: string,
    action: "kick" | "ban" | "unban" | "timeout",
    durationSecs?: number
  ) => {
    try {
      const updated = await invoke<VaultDeckMember[]>("moderate_member", {
        deckId,
        targetPubkey,
        action,
        durationSecs: durationSecs ?? null,
      });
      const normTarget = targetPubkey.trim().replace(/^ed25519_/, "");
      const filtered =
        action === "kick" || action === "ban"
          ? updated.filter((m) => m.pubkey.trim().replace(/^ed25519_/, "") !== normTarget)
          : updated;
      setDeckMembers((prev) => ({ ...prev, [deckId]: filtered }));
      if (action === "ban" || action === "unban") {
        await refreshBannedPubkeys(deckId);
      }
      pushToast({
        title: `MODERATION // ${action.toUpperCase()}`,
        body: `Action applied to ${targetPubkey.slice(0, 14)}...`,
        kind: "server",
      });
    } catch (err) {
      pushToast({ title: "MODERATION ERROR", body: String(err), kind: "server" });
    }
  };

  const openEditDeckModal = (deck: VaultDeck, initialTab: "general" | "roles" | "channels" = "general") => {
    const snap = deckPermissionsByDeck[deck.deck_id];
    setEditDeckId(deck.deck_id);
    setEditDeckName(deck.name);
    setEditDeckDescription(deck.description || "");
    setEditDeckChannels(deck.channels.length > 0 ? [...deck.channels] : ["general"]);
    setEditDeckVoiceChannels(
      deck.transport_mode === "ghost"
        ? []
        : (snap?.voice_channels || deck.voice_channels || ["voice-1"]).slice()
    );
    setEditDeckAllowUploads(snap?.allow_file_uploads ?? deck.allow_file_uploads ?? true);
    setEditNewChannelName("");
    setEditNewVoiceChannelName("");
    setRoleDraftId(null);
    setRoleDraftName("");
    setRoleDraftColor("#38bdf8");
    setRoleDraftPosition(10);
    setRoleDraftPerms({ ...DEFAULT_MEMBER_PERMS });
    setEditDeckTab(initialTab);
    setConfirmDeleteDeck(false);
    setShowEditDeckModal(true);
    if (isTauri) {
      invoke<DeckPermissionsSnapshot>("load_deck_permissions_snapshot", { deckId: deck.deck_id })
        .then((s) => {
          setDeckPermissionsByDeck((prev) => ({ ...prev, [deck.deck_id]: s }));
          setEditDeckAllowUploads(s.allow_file_uploads);
          if (deck.transport_mode !== "ghost") {
            setEditDeckVoiceChannels(s.voice_channels.length > 0 ? [...s.voice_channels] : ["voice-1"]);
          }
        })
        .catch(() => {});
    }
  };

  const handleSaveRoleDraft = async () => {
    if (!editDeckId || !roleDraftName.trim() || !isTauri) return;
    setDeckMgmtBusy(true);
    try {
      const snap = roleDraftId
        ? await invoke<DeckPermissionsSnapshot>("update_deck_role", {
            deckId: editDeckId,
            roleId: roleDraftId,
            name: roleDraftName.trim(),
            color: roleDraftColor,
            position: roleDraftPosition,
            permissions: roleDraftPerms,
          })
        : await invoke<DeckPermissionsSnapshot>("create_deck_role", {
            deckId: editDeckId,
            name: roleDraftName.trim(),
            color: roleDraftColor,
            position: roleDraftPosition,
            permissions: roleDraftPerms,
          });
      setDeckPermissionsByDeck((prev) => ({ ...prev, [editDeckId]: snap }));
      setRoleDraftId(null);
      setRoleDraftName("");
      setRoleDraftColor("#38bdf8");
      setRoleDraftPosition(10);
      setRoleDraftPerms({ ...DEFAULT_MEMBER_PERMS });
    } catch (err) {
      pushToast({ title: "ROLE ERROR", body: String(err), kind: "server" });
    } finally {
      setDeckMgmtBusy(false);
    }
  };

  const handleDeleteRole = async (deckId: string, roleId: string) => {
    if (!isTauri) return;
    setDeckMgmtBusy(true);
    try {
      const snap = await invoke<DeckPermissionsSnapshot>("delete_deck_role", { deckId, roleId });
      setDeckPermissionsByDeck((prev) => ({ ...prev, [deckId]: snap }));
      if (roleDraftId === roleId) {
        setRoleDraftId(null);
        setRoleDraftName("");
      }
    } catch (err) {
      pushToast({ title: "DELETE ROLE ERROR", body: String(err), kind: "server" });
    } finally {
      setDeckMgmtBusy(false);
    }
  };

  const handleToggleMemberCustomRole = async (
    deckId: string,
    targetPubkey: string,
    roleId: string,
    assigned: boolean
  ) => {
    if (!isTauri) return;
    try {
      const snap = await invoke<DeckPermissionsSnapshot>("assign_deck_member_role", {
        deckId,
        targetPubkey,
        roleId,
        assigned,
      });
      setDeckPermissionsByDeck((prev) => ({ ...prev, [deckId]: snap }));
    } catch (err) {
      pushToast({ title: "ROLE ASSIGN ERROR", body: String(err), kind: "server" });
    }
  };

  const handleSetMemberPermOverride = async (
    deckId: string,
    targetPubkey: string,
    key: keyof DeckPermissions,
    mode: "inherit" | "allow" | "deny"
  ) => {
    if (!isTauri) return;
    const snap = deckPermissionsByDeck[deckId];
    const cp = canonPubkey(targetPubkey);
    const existing = snap?.overrides.find((o) => canonPubkey(o.pubkey) === cp);
    const nextAllow: DeckPermissions = { ...(existing?.allow || EMPTY_DECK_PERMS) };
    const nextDeny: DeckPermissions = { ...(existing?.deny || EMPTY_DECK_PERMS) };
    nextAllow[key] = mode === "allow";
    nextDeny[key] = mode === "deny";
    try {
      const updated = await invoke<DeckPermissionsSnapshot>("set_deck_member_override", {
        deckId,
        targetPubkey: cp,
        allow: nextAllow,
        deny: nextDeny,
      });
      setDeckPermissionsByDeck((prev) => ({ ...prev, [deckId]: updated }));
    } catch (err) {
      pushToast({ title: "OVERRIDE ERROR", body: String(err), kind: "server" });
    }
  };

  const handleAddVoiceChannel = async (deckId: string, channelName: string) => {
    const clean = channelName.trim().toLowerCase().replace(/\s+/g, "-");
    if (!clean || !isTauri) return;
    try {
      const updated = await invoke<VaultDeck>("add_deck_voice_channel", {
        deckId,
        channel: clean,
      });
      setDecks((prev) => prev.map((d) => (d.deck_id === updated.deck_id ? updated : d)));
      if (editDeckId === deckId) {
        setEditDeckVoiceChannels(updated.voice_channels || []);
      }
      setEditNewVoiceChannelName("");
    } catch (err) {
      pushToast({ title: "VOICE CHANNEL ERROR", body: String(err), kind: "server" });
    }
  };

  const handleDeleteVoiceChannel = async (deckId: string, channelName: string) => {
    if (!isTauri) return;
    try {
      const updated = await invoke<VaultDeck>("delete_deck_voice_channel", {
        deckId,
        channel: channelName,
      });
      setDecks((prev) => prev.map((d) => (d.deck_id === updated.deck_id ? updated : d)));
      if (editDeckId === deckId) {
        setEditDeckVoiceChannels(updated.voice_channels || []);
      }
    } catch (err) {
      pushToast({ title: "VOICE CHANNEL ERROR", body: String(err), kind: "server" });
    }
  };

  const handleSaveEditDeck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editDeckId || !editDeckName.trim() || editDeckChannels.length === 0) return;
    setDeckMgmtBusy(true);
    try {
      const cleanedChannels = editDeckChannels
        .map((c) => c.trim().toLowerCase().replace(/\s+/g, "-"))
        .filter(Boolean);
      const updatedSettings = await invoke<VaultDeck>("update_deck_settings", {
        deckId: editDeckId,
        name: editDeckName.trim(),
        description: editDeckDescription.trim(),
        allowFileUploads: editDeckAllowUploads,
      });
      const updated = await invoke<VaultDeck>("update_deck_metadata", {
        deckId: editDeckId,
        name: updatedSettings.name,
        description: updatedSettings.description || "",
        channels: cleanedChannels.length > 0 ? cleanedChannels : ["general"],
      });
      setDecks((prev) => prev.map((d) => (d.deck_id === updated.deck_id ? updated : d)));
      if (activeDeckId === updated.deck_id && !updated.channels.includes(activeChannel)) {
        setActiveChannel(updated.channels[0] || "general");
      }
      setShowEditDeckModal(false);
      pushToast({
        title: "DECK UPDATED",
        body: `${updated.name} saved and broadcast to connected peers.`,
        kind: "server",
      });
    } catch (err) {
      pushToast({ title: "DECK UPDATE ERROR", body: String(err), kind: "server" });
    } finally {
      setDeckMgmtBusy(false);
    }
  };

  const handleDeleteDeck = async (deckId: string) => {
    setDeckMgmtBusy(true);
    try {
      await invoke("delete_deck", { deckId });
      setShowEditDeckModal(false);
      setConfirmDeleteDeck(false);
    } catch (err) {
      pushToast({ title: "DELETE DECK ERROR", body: String(err), kind: "server" });
    } finally {
      setDeckMgmtBusy(false);
    }
  };

  const handleLeaveDeck = async (deckId: string) => {
    setDeckMgmtBusy(true);
    try {
      await invoke("leave_deck", { deckId });
    } catch (err) {
      pushToast({ title: "LEAVE DECK ERROR", body: String(err), kind: "server" });
    } finally {
      setDeckMgmtBusy(false);
    }
  };

  const handleDeleteDeckMessage = async (
    deckId: string,
    channel: string,
    messageId: string
  ) => {
    try {
      await invoke("delete_deck_message", { deckId, channel, messageId });
      setDeckMessages((prev) => prev.filter((m) => m.id !== messageId));
    } catch (err) {
      pushToast({ title: "DELETE ERROR", body: String(err), kind: "server" });
    }
  };

  const handleToggleReaction = async (
    deckId: string,
    channel: string,
    messageId: string,
    emoji: string
  ) => {
    setReactionPickerForId(null);
    try {
      const updated = await invoke<VaultDeckReaction[]>("toggle_deck_reaction", {
        deckId,
        channel,
        messageId,
        emoji,
      });
      setDeckReactions((prev) => ({ ...prev, [messageId]: updated }));
    } catch (err) {
      const errStr = String(err);
      const upper = errStr.toUpperCase();
      if (upper.includes("DECK_BANNED") || upper.includes("DECK_KICKED")) {
        setRevokedDecks((prev) => ({
          ...prev,
          [deckId]: {
            action: upper.includes("DECK_BANNED") ? "ban" : "kick",
            reason: errStr,
          },
        }));
      }
      pushToast({ title: "REACTION ERROR", body: errStr, kind: "server" });
    }
  };

  const copyDeckInviteUri = async (deck: VaultDeck) => {
    const modePrefix = deck.transport_mode === "ghost" ? "ghost" : "live";
    const addrSuffix =
      modePrefix === "live" && deck.host_addr_ticket
        ? `?addr=${deck.host_addr_ticket}`
        : "";
    let uri = `nullpoint-deck://${modePrefix}/${deck.deck_id}@${deck.host_endpoint_id}${addrSuffix}#${deck.invite_secret}`;
    if (isTauri) {
      try {
        uri = await invoke<string>("get_deck_invite_uri", { deckId: deck.deck_id });
      } catch (_) {}
    }
    navigator.clipboard.writeText(uri);
    setCopiedDeckId(deck.deck_id);
    setTimeout(() => setCopiedDeckId(null), 2000);
  };

  const handleToggleStrictNoDns = async () => {
    if (privacySaving) return;
    const nextVal = !strictNoDnsIroh;
    setPrivacySaving(true);
    try {
      const updated = await invoke<PrivacySettings>("set_privacy_settings", {
        strictNoDnsIroh: nextVal,
      });
      setStrictNoDnsIroh(updated.strict_no_dns_iroh);
      pushToast({
        title: updated.strict_no_dns_iroh
          ? "ZERO-DNS IROH // ENABLED"
          : "LIVE DISCOVERY // ENABLED",
        body: updated.strict_no_dns_iroh
          ? "Live Decks use presets::Minimal (zero iroh.link DNS/Pkarr lookups)."
          : "Live Decks can publish/resolve via Pkarr on next endpoint start.",
        kind: "server",
      });
    } catch (err) {
      pushToast({
        title: "PRIVACY SETTING ERROR",
        body: String(err),
        kind: "server",
      });
    } finally {
      setPrivacySaving(false);
    }
  };

  const handleCreateDeck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDeckName.trim()) return;
    const channels = newDeckChannels
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      const created = await invoke<CreateDeckResult>("create_deck", {
        name: newDeckName.trim(),
        channels: channels.length > 0 ? channels : ["general"],
        transportMode: newDeckMode,
      });
      setDecks((prev) => [...prev, created.deck]);
      navigator.clipboard.writeText(created.invite_uri);
      setCopiedDeckId(created.deck.deck_id);
      setTimeout(() => setCopiedDeckId(null), 2500);
      pushToast({
        title: `${created.deck.transport_mode === "ghost" ? "GHOST" : "LIVE"} DECK CREATED // ${created.deck.name}`,
        body: "Invite URI copied to clipboard",
        kind: "server",
        roomId: created.deck.deck_id,
        targetId: created.deck.channels[0] || "general",
      });
      setNewDeckName("");
      setNewDeckChannels("general, lobby");
      setNewDeckMode("ghost");
      setShowCreateDeckModal(false);
      await handleSelectDeckChannel(
        created.deck.deck_id,
        created.deck.channels[0] || "general"
      );
    } catch (err) {
      pushToast({
        title: "CREATE DECK ERROR",
        body: String(err),
        kind: "server",
      });
    }
  };

  const handleJoinDeck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!joinDeckUri.trim()) return;
    setJoinDeckError("");
    setJoinDeckBusy(true);
    try {
      const joined = await invoke<VaultDeck>("join_deck", {
        inviteUri: joinDeckUri.trim(),
      });
      setDecks((prev) => [
        ...prev.filter((d) => d.deck_id !== joined.deck_id),
        joined,
      ]);
      setJoinDeckUri("");
      setShowJoinDeckModal(false);
      const firstCh = joined.channels[0] || "general";
      await handleSelectDeckChannel(joined.deck_id, firstCh);
      pushToast({
        title: `DECK SYNCED // ${joined.name}`,
        body: `Connected to host ${joined.host_endpoint_id.slice(0, 12)}...`,
        kind: "server",
        roomId: joined.deck_id,
        targetId: firstCh,
      });
    } catch (err: any) {
      setJoinDeckError(String(err));
    } finally {
      setJoinDeckBusy(false);
    }
  };

  const copyMyInvite = () => {
    if (!identity) return;
    navigator.clipboard.writeText(identity.shareable_invite);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  const currentMessages: Packet[] =
    navMode === "dm" && activeContact
      ? messages.filter((m) => {
          if (m.kind !== "dm") return false;
          const myPub = identity?.pubkey || account?.pubkey;
          return (
            (m.sender_pubkey === myPub &&
              m.recipient_pubkey === (activeContact.pubkey || "pending")) ||
            (activeContact.pubkey && m.sender_pubkey === activeContact.pubkey) ||
            (!activeContact.pubkey && m.sender_pubkey !== myPub)
          );
        })
      : navMode === "server" && activeDeckId
      ? deckMessages
          .filter((dm) => dm.deck_id === activeDeckId && dm.channel === activeChannel)
          .map((dm) => ({
            kind: "server" as const,
            id: dm.id,
            room_id: dm.deck_id,
            channel: dm.channel,
            sender_alias: dm.sender_alias,
            sender_pubkey: dm.sender_pubkey,
            text: dm.content,
            timestamp: String(dm.timestamp),
            reply_to_id: dm.reply_to_id ?? null,
            embed_json: dm.embed_json ?? null,
            attachments: dm.attachments ?? [],
            expires_at: dm.expires_at ?? null,
          }))
      : [];

  const isTorOnline = Boolean(identity?.onion_address);
  const activeDeck = decks.find((d) => d.deck_id === activeDeckId);
  const currentDeckMembers = activeDeckId ? deckMembers[activeDeckId] || [] : [];
  const activeDeckPermSnap = activeDeckId ? deckPermissionsByDeck[activeDeckId] : undefined;
  const myPubkeyNormalized = identity?.pubkey || account?.pubkey || "";
  const myDeckMember = currentDeckMembers.find((m) => canonPubkey(m.pubkey) === canonPubkey(myPubkeyNormalized));
  const myDeckRole = myDeckMember?.role || (activeDeck?.is_host ? "owner" : "member");
  const myDeckPerms = resolveEffectivePermissions(
    activeDeck,
    activeDeckPermSnap,
    currentDeckMembers,
    myPubkeyNormalized
  );
  const canModerateDeck =
    navMode === "server" &&
    (myDeckPerms.kick_members || myDeckPerms.ban_members || myDeckPerms.timeout_members);
  const deckUploadAllowed =
    navMode !== "server" || !activeDeck ? true : myDeckPerms.upload_files;
  const deckUploadDisabledReason =
    activeDeck && !(activeDeckPermSnap?.allow_file_uploads ?? activeDeck.allow_file_uploads ?? true)
      ? "File uploads are disabled in this Deck"
      : "Missing Upload Files permission in this Deck";
  const activeDeckRevocation =
    navMode === "server" && activeDeck ? revokedDecks[activeDeck.deck_id] : undefined;
  const activeDeckBannedPubkeys = activeDeck
    ? bannedPubkeysByDeck[activeDeck.deck_id] || []
    : [];

  return (
    <div
      className="relative flex flex-col h-screen w-screen overflow-hidden text-slate-200 font-sans antialiased select-none"
      style={{
        backgroundColor: "#050608",
        backgroundImage:
          "radial-gradient(circle at 15% 0%, rgba(6, 182, 212, 0.08) 0%, transparent 45%), radial-gradient(circle at 85% 100%, rgba(139, 92, 246, 0.07) 0%, transparent 45%)",
      }}
      onContextMenu={(e) => e.preventDefault()}
    >
      {/* Toast Notification Stack */}
      <div className="absolute top-14 right-4 z-50 flex flex-col gap-2 max-w-[min(92vw,24rem)] pointer-events-none">
        {toasts.map((toast) => (
          <div
            key={toast.id}
            onClick={() => {
              if (toast.kind === "dm" && toast.targetId) {
                const c = contacts.find((item) => item.pubkey === toast.targetId);
                if (c) {
                  handleSelectContact(c);
                }
              } else if (toast.kind === "server" && toast.roomId && toast.targetId) {
                handleSelectDeckChannel(toast.roomId, toast.targetId);
              }
              setToasts((prev) => prev.filter((t) => t.id !== toast.id));
            }}
            className="pointer-events-auto cursor-pointer bg-[#0b0e14]/90 backdrop-blur-xl border border-cyan-500/30 border-l-4 border-l-cyan-400 rounded-md shadow-[0_12px_32px_rgba(0,0,0,0.75)] p-3 flex flex-col gap-1 hover:bg-[#111622] transition-all"
          >
            <div className="flex items-center justify-between gap-3">
              <span className="text-[11px] font-mono font-bold text-cyan-300 tracking-wider truncate">
                {toast.title}
              </span>
              <span className="text-[9px] font-mono text-slate-500 uppercase">NOW</span>
            </div>
            <p
              className={`text-xs text-slate-300 break-words whitespace-pre-wrap ${
                /error|failed|denied|blocked/i.test(toast.title) ? "" : "line-clamp-2"
              }`}
            >
              {toast.body}
            </p>
          </div>
        ))}
      </div>

      {/* TOP MINIMAL HEADER */}
      <header className="relative h-12 flex-shrink-0 px-3 sm:px-4 flex items-center justify-between gap-2 border-b border-white/[0.07] bg-[#080a0f]/85 backdrop-blur-md z-20">
        {/* Left: Brand & Compact Clickable Tor Status Pill */}
        <div className="flex items-center gap-2 sm:gap-3 min-w-0">
          <button
            onClick={() => setNavMode("deck")}
            className="flex items-center gap-2.5 group cursor-pointer"
          >
            <NullPointLogo className="w-7 h-7 drop-shadow-[0_0_8px_rgba(6,182,212,0.4)] group-hover:scale-105 transition-transform flex-shrink-0" />
            <span className="text-xs font-mono font-bold tracking-widest text-white uppercase">
              NULLPOINT
            </span>
          </button>

          <div className="relative">
            <button
              type="button"
              onClick={() => setShowTorPopover((v) => !v)}
              className="flex items-center gap-1.5 px-2 py-1 rounded-full bg-white/[0.03] hover:bg-white/[0.07] border border-white/[0.08] text-[10px] font-mono cursor-pointer transition-all"
              title="Tor circuit status & quick invite"
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  isTorOnline
                    ? "bg-emerald-400 shadow-[0_0_8px_#34d399]"
                    : "bg-amber-400 animate-pulse"
                }`}
              />
              <span className={isTorOnline ? "text-emerald-300" : "text-amber-300"}>
                {circuitTelemetry
                  ? circuitTelemetry.active_transport === "ghost-tor-v3"
                    ? "GHOST TOR"
                    : circuitTelemetry.active_transport === "iroh-quic"
                      ? circuitTelemetry.path_kind === "direct"
                        ? `QUIC DIRECT${circuitTelemetry.peer_rtt_ms != null ? ` · ${circuitTelemetry.peer_rtt_ms}ms` : ""}`
                        : `QUIC RELAY${circuitTelemetry.peer_rtt_ms != null ? ` · ${circuitTelemetry.peer_rtt_ms}ms` : ""}`
                      : circuitTelemetry.tor_online
                        ? `TOR ${circuitTelemetry.tor_hops || 3}-HOP`
                        : "Bootstrapping"
                  : isTorOnline
                    ? "TOR 3-HOP"
                    : "Bootstrapping"}
              </span>
            </button>

            {showTorPopover && (
              <div className="absolute left-0 top-9 w-80 p-3.5 rounded-xl bg-[#0b0f17]/95 backdrop-blur-xl border border-white/[0.12] shadow-2xl space-y-2.5 z-50 font-mono text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] uppercase tracking-wider text-slate-400">
                    Arti Hidden Service
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowTorPopover(false)}
                    className="text-[10px] text-slate-500 hover:text-white cursor-pointer"
                  >
                    ✕
                  </button>
                </div>
                <div className="text-[11px] text-slate-200 font-sans">
                  {isTorOnline
                    ? "Published and reachable over Tor v3 onion circuits."
                    : "Listening locally; waiting for Tor descriptor publication…"}
                </div>
                {identity?.onion_address && (
                  <div className="p-2 rounded bg-black/60 border border-white/[0.08] text-[10px] text-cyan-300 break-all select-all">
                    {identity.onion_address}
                  </div>
                )}
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      copyMyInvite();
                      setShowTorPopover(false);
                    }}
                    className="flex-1 py-1.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-[10px] text-cyan-300 uppercase font-bold cursor-pointer"
                  >
                    {copiedKey ? "✓ Copied" : "Copy Invite URI"}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setShowTorPopover(false);
                      setSettingsTab("account");
                      setShowExportModal(true);
                    }}
                    className="px-2.5 py-1.5 rounded bg-white/[0.05] hover:bg-white/[0.1] border border-white/[0.1] text-[10px] text-slate-300 uppercase cursor-pointer"
                  >
                    Details
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right: Ephemeral Badge, Lock Button & Settings Gear */}
        <div className="flex items-center gap-2">
          {circuitTelemetry?.ephemeral_session && (
            <span
              className="px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-400/40 text-[9px] font-mono font-bold text-amber-300 uppercase tracking-wider"
              title="RAM-only session: vault is never written to disk and is wiped on lock or exit"
            >
              RAM-ONLY
            </span>
          )}
          {account && (
            <button
              type="button"
              onClick={handleLockVaultSession}
              className="px-2 py-1 rounded bg-white/[0.03] hover:bg-rose-500/15 border border-white/[0.08] hover:border-rose-400/40 text-[10px] font-mono text-slate-300 hover:text-rose-200 uppercase tracking-wider cursor-pointer transition-colors"
              title="Lock vault & zeroize session keys"
            >
              LOCK
            </button>
          )}
        <button
          type="button"
          onClick={() => {
            setShowTorPopover(false);
            setSettingsTab("account");
            setShowExportModal(true);
          }}
          className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-white/[0.03] hover:bg-white/[0.08] border border-white/[0.08] text-slate-300 hover:text-white transition-all cursor-pointer"
          title="Settings"
          aria-label="Open Settings"
        >
          <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            className="w-4 h-4"
          >
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c0 .66.39 1.26 1 1.51.16.07.33.1.51.1H21a2 2 0 1 1 0 4h-.09c-.66 0-1.26.39-1.51 1Z" />
          </svg>
          <span className="text-[11px] font-mono hidden sm:inline">Settings</span>
        </button>
        </div>
      </header>

      {/* Subtle Dismissible Single-Track Update Banner */}
      {updateInfo?.update_available && !updateBannerDismissed && (
        <div className="flex-shrink-0 px-3 sm:px-4 py-1.5 bg-cyan-950/50 border-b border-cyan-500/30 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] z-10">
          <div className="inline-flex items-center gap-2 text-cyan-200 font-bold uppercase tracking-wider">
            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 shadow-[0_0_8px_#22d3ee]" />
            <span>v{updateInfo.latest_version} Available</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setShowReleaseNotesModal(true)}
              className="px-2 py-0.5 rounded bg-white/[0.06] hover:bg-white/[0.12] border border-white/[0.12] text-slate-200 uppercase cursor-pointer"
            >
              What's New
            </button>
            <button
              type="button"
              disabled={updateInstallBusy}
              onClick={async () => {
                setUpdateInstallBusy(true);
                try {
                  const res = await invoke<{
                    installed: boolean;
                    manual_required: boolean;
                    html_url: string;
                    message: string;
                  }>("install_update", { htmlUrl: updateInfo.html_url });
                  pushToast({
                    title: res.manual_required ? "MANUAL UPDATE" : "UPDATING",
                    body: res.message,
                    kind: "dm",
                  });
                } catch (e) {
                  pushToast({ title: "UPDATE ERROR", body: String(e), kind: "dm" });
                } finally {
                  setUpdateInstallBusy(false);
                }
              }}
              className="px-2.5 py-0.5 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold uppercase cursor-pointer disabled:opacity-50"
            >
              {updateInstallBusy ? "Checking…" : "Update & Restart"}
            </button>
            <button
              type="button"
              onClick={() => setUpdateBannerDismissed(true)}
              className="px-2 py-0.5 rounded bg-white/[0.03] hover:bg-white/[0.08] border border-white/[0.08] text-slate-400 hover:text-slate-200 uppercase cursor-pointer"
            >
              Stay on v{updateInfo.current_version}
            </button>
          </div>
        </div>
      )}

      {/* MODAL: RELEASE NOTES ("What's New") */}
      {showReleaseNotesModal && updateInfo && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg max-h-[80vh] flex flex-col p-5 rounded-xl bg-[#0b0e15] border border-cyan-500/35 shadow-2xl space-y-3 font-mono">
            <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] pb-2">
              <div>
                <div className="text-xs font-bold text-cyan-300 uppercase tracking-wider">
                  What's New — NullPoint v{updateInfo.latest_version}
                </div>
                {updateInfo.published_at && (
                  <div className="text-[10px] text-slate-500">
                    Published {updateInfo.published_at.slice(0, 10)}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => setShowReleaseNotesModal(false)}
                className="text-xs text-slate-400 hover:text-white cursor-pointer"
              >
                [ESC]
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-3 rounded bg-black/60 border border-white/[0.08] text-xs font-sans text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
              {updateInfo.release_notes || "No release notes provided for this version."}
            </div>
            <div className="flex items-center justify-between gap-2 pt-1">
              <a
                href={updateInfo.html_url}
                target="_blank"
                rel="noopener noreferrer"
                className="text-[10px] text-cyan-300 underline"
              >
                Open on GitHub
              </a>
              <button
                type="button"
                onClick={() => setShowReleaseNotesModal(false)}
                className="px-3 py-1.5 rounded bg-white/[0.06] hover:bg-white/[0.12] border border-white/[0.1] text-[10px] text-slate-200 uppercase cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MAIN WORKSPACE */}
      <div className="flex flex-1 min-h-0 min-w-0 overflow-hidden">
        {/* LEFT RAIL: UNIFIED CIRCUIT & SWARM DECK */}
        <aside className="w-56 md:w-60 lg:w-64 xl:w-72 flex-shrink-0 min-w-0 flex flex-col justify-between border-r border-white/[0.07] bg-[#090c12]/75 backdrop-blur-xl">
          <div className="p-3 space-y-5 overflow-y-auto flex-1">
            {/* Command Deck Home Button */}
            <div>
              <button
                onClick={() => setNavMode("deck")}
                className={`w-full px-3 py-2 rounded-md font-mono text-xs flex items-center justify-between transition-all cursor-pointer border ${
                  navMode === "deck"
                    ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40 shadow-[inset_0_0_12px_rgba(6,182,212,0.15)]"
                    : "bg-white/[0.02] text-slate-400 border-white/[0.05] hover:bg-white/[0.05] hover:text-slate-200"
                }`}
              >
                <span className="flex items-center gap-2 font-semibold tracking-wider">
                  <span className="text-cyan-400">⌘</span> // NULL_COMMAND_DECK
                </span>
                <span className="text-[10px] text-slate-500">HOME</span>
              </button>
            </div>

            {/* Inbound Handshake Requests */}
            {incomingRequests.length > 0 && (
              <div className="p-2.5 rounded-md bg-amber-500/10 border border-amber-500/30 space-y-2">
                <div className="text-[10px] font-mono font-bold uppercase tracking-wider text-amber-300">
                  INCOMING REQUESTS ({incomingRequests.length})
                </div>
                {incomingRequests.map((req) => (
                  <div
                    key={req.sender_pubkey || req.id}
                    className="p-2 rounded bg-black/40 border border-white/[0.06] flex flex-col gap-1.5"
                  >
                    <div className="text-xs font-mono font-semibold text-white truncate">
                      {req.sender_alias}
                    </div>
                    <div className="text-[10px] font-mono text-slate-400 truncate">
                      {req.sender_addr}
                    </div>
                    <div className="flex gap-1.5 pt-1">
                      <button
                        onClick={() => handleAcceptRequest(req)}
                        className="flex-1 py-1 bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300 rounded text-[10px] font-mono font-bold cursor-pointer"
                      >
                        ACCEPT
                      </button>
                      <button
                        onClick={() => handleDenyRequest(req)}
                        className="px-2 py-1 bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-300 rounded text-[10px] font-mono cursor-pointer"
                      >
                        DENY
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* DIRECT PEER CIRCUITS */}
            <div>
              <div className="flex items-center justify-between mb-2 px-1">
                <span className="text-[10px] font-mono font-bold tracking-widest text-slate-400 uppercase">
                  DIRECT CIRCUITS ({contacts.length})
                </span>
                <button
                  onClick={() => setShowAddContactModal(true)}
                  className="text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 transition-all cursor-pointer"
                >
                  + DIAL PEER
                </button>
              </div>

              {contacts.length === 0 ? (
                <div className="px-3 py-4 rounded border border-dashed border-white/[0.07] bg-white/[0.01] text-center space-y-1.5">
                  <div className="text-[11px] font-mono text-slate-400">NO ACTIVE CIRCUITS</div>
                  <p className="text-[10px] text-slate-500 leading-relaxed">
                    Dial a <span className="font-mono text-cyan-400/80">nullpoint://</span> onion URI
                    to establish an encrypted P2P stream.
                  </p>
                </div>
              ) : (
                <div className="space-y-1">
                  {contacts.map((c) => {
                    const unreadCount =
                      (c.pubkey ? unreads[`dm:${c.pubkey}`] : 0) || unreads[`dm:${c.addr}`] || 0;
                    const isSelected =
                      navMode === "dm" &&
                      (activeContact?.pubkey
                        ? activeContact.pubkey === c.pubkey
                        : activeContact?.addr === c.addr);
                    const isOnion = c.addr.endsWith(".onion");

                    return (
                      <div
                        key={c.pubkey || c.addr + c.alias}
                        onClick={() => handleSelectContact(c)}
                        className={`group px-2.5 py-2 rounded-md flex items-center justify-between cursor-pointer border transition-all ${
                          isSelected
                            ? "bg-cyan-500/15 border-cyan-500/40 text-white shadow-[inset_0_0_12px_rgba(6,182,212,0.12)]"
                            : "bg-white/[0.015] border-transparent hover:border-white/[0.07] hover:bg-white/[0.04] text-slate-300"
                        }`}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${
                                c.status === "pending_outgoing"
                                  ? "bg-amber-400 animate-pulse"
                                  : isOnion
                                    ? "bg-cyan-400"
                                    : "bg-emerald-400"
                              }`}
                            />
                            <span className="text-xs font-medium truncate">{c.alias}</span>
                            {c.status === "pending_outgoing" && (
                              <span
                                title="Friend request sent — waiting for peer acceptance"
                                className="px-1 py-0.2 text-[8px] font-mono font-bold uppercase rounded bg-amber-500/15 border border-amber-400/40 text-amber-300 flex-shrink-0"
                              >
                                PENDING
                              </span>
                            )}
                            {renderDevBadge(c.pubkey)}
                          </div>
                          <div className="text-[10px] font-mono text-slate-500 truncate pl-3">
                            {isOnion ? `${c.addr.slice(0, 14)}...onion` : c.addr}
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 ml-2">
                          {unreadCount > 0 && (
                            <span className="px-1.5 py-0.5 text-[10px] font-mono font-bold bg-cyan-500 text-slate-950 rounded">
                              {unreadCount}
                            </span>
                          )}
                          <button
                            type="button"
                            title="Remove contact"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDeleteContact(c.pubkey);
                            }}
                            className="opacity-0 group-hover:opacity-100 px-1 py-0.5 text-[10px] font-mono text-slate-500 hover:text-rose-400 transition-opacity cursor-pointer"
                          >
                            ×
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* MULTI-CHANNEL DECKS (IROH QUIC P2P) */}
            <div>
              <div className="flex items-center justify-between mb-2 px-1">
                <span className="text-[10px] font-mono font-bold tracking-widest text-slate-400 uppercase">
                  DECKS ({decks.length})
                </span>
                <div className="flex items-center gap-1">
                  <button
                    onClick={() => {
                      setJoinDeckError("");
                      setShowJoinDeckModal(true);
                    }}
                    className="text-[10px] font-mono text-cyan-300 hover:text-cyan-200 px-1.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 cursor-pointer"
                  >
                    + JOIN
                  </button>
                  <button
                    onClick={() => setShowCreateDeckModal(true)}
                    className="text-[10px] font-mono text-violet-300 hover:text-violet-200 px-1.5 py-0.5 rounded bg-violet-500/10 border border-violet-500/30 cursor-pointer"
                  >
                    + CREATE
                  </button>
                </div>
              </div>

              {decks.length === 0 ? (
                <div className="px-3 py-4 rounded border border-dashed border-white/[0.07] bg-white/[0.01] text-center space-y-1.5">
                  <div className="text-[11px] font-mono text-slate-400">NO DECKS JOINED</div>
                  <p className="text-[10px] text-slate-500 leading-relaxed">
                    Host a <span className="font-mono text-emerald-400">Ghost Deck (Tor v3)</span> or{" "}
                    <span className="font-mono text-amber-300">Live Deck (iroh QUIC)</span>, or join via{" "}
                    <span className="font-mono text-cyan-400/80">nullpoint-deck://</span>.
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {decks.map((d) => {
                    const isGhost = d.transport_mode === "ghost";
                    const dSnap = deckPermissionsByDeck[d.deck_id];
                    const dMems = deckMembers[d.deck_id] || [];
                    const dPerms = resolveEffectivePermissions(d, dSnap, dMems, myPubkeyNormalized);
                    const dVoiceChannels = isGhost
                      ? []
                      : (dSnap?.voice_channels && dSnap.voice_channels.length > 0
                          ? dSnap.voice_channels
                          : d.voice_channels && d.voice_channels.length > 0
                          ? d.voice_channels
                          : ["voice-1"]);
                    return (
                    <div
                      key={d.deck_id}
                      className="p-2 rounded-md bg-white/[0.015] border border-white/[0.06] space-y-1"
                    >
                      <div className="flex items-center justify-between gap-1 px-1 pb-1 border-b border-white/[0.05]">
                        <div className="flex items-center gap-1 min-w-0">
                          <span
                            className={`text-[11px] font-mono font-bold truncate ${
                              isGhost ? "text-emerald-300" : "text-violet-300"
                            }`}
                          >
                            {d.name}
                          </span>
                          <span
                            title={
                              isGhost
                                ? "GHOST // IP-HIDDEN (TOR V3): Host and member IPs are hidden inside Tor v3 circuits."
                                : "LIVE // DIRECT QUIC (IP VISIBLE TO ROOM): Direct iroh QUIC P2P can expose your IP address to the host and room peers."
                            }
                            className={`text-[8px] font-mono px-1 py-0.5 rounded border uppercase flex-shrink-0 ${
                              isGhost
                                ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
                                : "bg-amber-500/15 border-amber-500/35 text-amber-300"
                            }`}
                          >
                            {isGhost ? "GHOST" : "LIVE"}
                          </span>
                          <span className="text-[9px] font-mono px-1 rounded bg-white/[0.05] text-slate-400 uppercase flex-shrink-0">
                            {d.is_host ? "HOST" : "PEER"}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5 flex-shrink-0">
                          <button
                            type="button"
                            onClick={() => copyDeckInviteUri(d)}
                            className="text-[9px] font-mono text-cyan-300 hover:text-cyan-200 cursor-pointer"
                            title="Copy nullpoint-deck:// invite URI"
                          >
                            {copiedDeckId === d.deck_id ? "✓" : "URI"}
                          </button>
                          {(d.is_host || dPerms.manage_roles || dPerms.manage_channels) && (
                            <button
                              type="button"
                              onClick={() => openEditDeckModal(d, "general")}
                              className="text-[10px] font-mono text-amber-300 hover:text-amber-200 cursor-pointer"
                              title="Deck Settings, Roles & Channels"
                            >
                              ✎
                            </button>
                          )}
                          {dPerms.manage_channels && (
                            <button
                              type="button"
                              onClick={() => {
                                setActiveDeckId(d.deck_id);
                                setShowAddChannelModal(true);
                              }}
                              className="text-[10px] font-mono text-slate-400 hover:text-white cursor-pointer"
                              title="Add Deck Text Channel"
                            >
                              + CH
                            </button>
                          )}
                        </div>
                      </div>

                      {d.channels.map((ch) => {
                        const chUnread = unreads[`deck:${d.deck_id}:${ch}`] || 0;
                        const isSelected =
                          navMode === "server" &&
                          activeDeckId === d.deck_id &&
                          activeChannel === ch;

                        return (
                          <button
                            key={ch}
                            onClick={() => handleSelectDeckChannel(d.deck_id, ch)}
                            className={`w-full px-2 py-1.5 rounded text-left font-mono text-xs flex items-center justify-between transition-all cursor-pointer ${
                              isSelected
                                ? "bg-violet-500/20 text-violet-200 border border-violet-500/40"
                                : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-200 border border-transparent"
                            }`}
                          >
                            <span className="truncate">
                              <span className="text-violet-400/70 mr-1">#</span>
                              {ch}
                            </span>
                            {chUnread > 0 && (
                              <span className="px-1.5 py-0.2 text-[10px] font-bold bg-violet-500 text-white rounded">
                                {chUnread}
                              </span>
                            )}
                          </button>
                        );
                      })}

                      {!isGhost && (
                        <div className="mt-2 pt-1.5 border-t border-white/[0.05] space-y-1">
                          <div className="flex items-center justify-between px-1">
                            <span className="text-[9px] font-mono text-emerald-400/80 uppercase tracking-wider">
                              Voice Channels
                            </span>
                            {dPerms.manage_channels && (
                              <button
                                type="button"
                                onClick={() => openEditDeckModal(d, "channels")}
                                className="text-[9px] font-mono text-emerald-300/80 hover:text-emerald-200 cursor-pointer"
                                title="Add Voice Channel"
                              >
                                + Add Voice Channel
                              </button>
                            )}
                          </div>
                          {dVoiceChannels.map((vc) => {
                            const vcPeers = (voiceRosters[d.deck_id] || []).filter(
                              (vp) => vp.channel === vc
                            );
                            const isJoinedHere =
                              voiceSession?.deck_id === d.deck_id && voiceSession?.channel === vc;
                            const canConnect = dPerms.connect_voice;
                            return (
                              <div key={vc} className="space-y-0.5">
                                <button
                                  type="button"
                                  disabled={!canConnect}
                                  onClick={() => {
                                    if (!canConnect) return;
                                    handleJoinVoice(d.deck_id, vc);
                                  }}
                                  title={
                                    !canConnect
                                      ? "Locked: Missing Connect Voice permission"
                                      : isJoinedHere
                                      ? `Connected to voice channel #${vc}`
                                      : `Join voice channel #${vc}`
                                  }
                                  className={`w-full px-2 py-1 rounded text-left font-mono text-[11px] flex items-center justify-between transition-all ${
                                    !canConnect
                                      ? "text-slate-600 bg-white/[0.01] border border-transparent cursor-not-allowed opacity-70"
                                      : isJoinedHere
                                      ? "bg-emerald-500/20 text-emerald-200 border border-emerald-400/40 cursor-pointer"
                                      : "text-slate-400 hover:bg-emerald-500/10 hover:text-emerald-200 border border-transparent cursor-pointer"
                                  }`}
                                >
                                  <span className="truncate flex items-center gap-1.5">
                                    <span>{!canConnect ? "🔒" : isJoinedHere ? "●" : "🔊"}</span>
                                    <span>{vc}</span>
                                  </span>
                                  {vcPeers.length > 0 && (
                                    <span className="text-[9px] text-emerald-400/90">
                                      {vcPeers.length}
                                    </span>
                                  )}
                                </button>
                                {vcPeers.length > 0 && (
                                  <div className="pl-3 space-y-0.5 border-l border-emerald-500/25 ml-2">
                                    {vcPeers.map((vp) => {
                                      const isMuted = vp.muted || vp.deafened;
                                      const isSpeaking =
                                        !isMuted &&
                                        (!voiceSession ||
                                          (voiceSession.deck_id === d.deck_id &&
                                            voiceSession.channel === vc)) &&
                                        speakingPubkeys.has(canonPubkey(vp.pubkey));
                                      return (
                                        <div
                                          key={`${vp.pubkey}:${vp.channel}`}
                                          className={`flex items-center justify-between gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono transition-all ${
                                            isSpeaking
                                              ? "bg-emerald-500/[0.08] ring-1 ring-emerald-400/50"
                                              : "bg-white/[0.02]"
                                          }`}
                                        >
                                          <span className="flex items-center gap-1.5 min-w-0">
                                            <span
                                              className={`w-2 h-2 rounded-full flex-shrink-0 transition-all ${
                                                isSpeaking
                                                  ? "bg-emerald-400 ring-2 ring-emerald-400 shadow-[0_0_8px_#34d399] animate-pulse"
                                                  : isMuted
                                                  ? "bg-rose-400/75"
                                                  : "bg-cyan-400/60"
                                              }`}
                                            />
                                            <span
                                              className={`truncate ${
                                                isSpeaking
                                                  ? "text-emerald-200 font-semibold"
                                                  : "text-slate-200"
                                              }`}
                                            >
                                              {vp.alias}
                                            </span>
                                          </span>
                                          {isMuted && (
                                            <span className="text-[8px] uppercase text-rose-400/90 font-semibold flex-shrink-0">
                                              {vp.deafened ? "DEAF" : "MUTED"}
                                            </span>
                                          )}
                                        </div>
                                      );
                                    })}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Bottom Node Telemetry Footer */}
          <div className="p-3 border-t border-white/[0.07] bg-[#06080c]/90 space-y-2">
            <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
              <span>PUBKEY FINGERPRINT</span>
              <span className="text-cyan-400">ED25519</span>
            </div>
            <div className="px-2 py-1.5 rounded bg-black/50 border border-white/[0.06] font-mono text-[10px] text-slate-300 truncate">
              {identity?.pubkey || account?.pubkey || "INITIALIZING..."}
            </div>
            <div className="grid grid-cols-4 gap-1 pt-0.5">
              {(["online", "idle", "dnd", "invisible"] as UserStatus[]).map((st) => (
                <button
                  key={st}
                  onClick={() => setUserStatus(st)}
                  className={`py-1 rounded text-[9px] font-mono uppercase border transition-all cursor-pointer ${
                    userStatus === st
                      ? "bg-white/[0.1] text-white border-white/30 font-bold"
                      : "bg-transparent text-slate-500 border-white/[0.05] hover:text-slate-300"
                  }`}
                >
                  {st === "invisible" ? "ghost" : st}
                </button>
              ))}
            </div>
          </div>
        </aside>

        {/* CENTER VIEWPORT: COMMAND DECK OR SIGNED PACKET STREAM */}
        <main className="flex-1 flex flex-col min-w-0 min-h-0 bg-[#050608]/60">
          {navMode === "deck" ? (
            /* CLEAN DECLUTTERED HOME SCREEN */
            <div className="flex-1 overflow-y-auto px-4 sm:px-6 py-8 md:py-12 flex flex-col max-w-3xl mx-auto w-full min-w-0 gap-8">
              {/* Calm Greeting + Primary Actions */}
              <div className="flex flex-col items-center text-center gap-5 py-4 min-w-0">
                <NullPointLogo className="w-16 h-16 drop-shadow-[0_0_18px_rgba(6,182,212,0.4)] flex-shrink-0" />
                <div className="space-y-1.5 min-w-0 max-w-full">
                  <h1 className="text-xl sm:text-2xl font-mono font-bold text-white tracking-tight inline-flex flex-wrap items-center justify-center break-words">
                    Welcome, {account?.username || identity?.alias || "operator"}
                    {renderDevBadge(identity?.pubkey || account?.pubkey)}
                  </h1>
                  <p className="text-xs text-slate-400">
                    {isTorOnline
                      ? "Your encrypted Tor v3 node is online and ready."
                      : "Starting embedded Tor v3 node — you can still browse local chats and settings."}
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => setShowAddContactModal(true)}
                    className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-mono font-bold text-xs uppercase tracking-wider cursor-pointer transition-all shadow-[0_0_18px_rgba(6,182,212,0.3)]"
                  >
                    + Dial Peer
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowJoinDeckModal(true)}
                    className="px-4 py-2 rounded-lg bg-violet-500/15 hover:bg-violet-500/25 border border-violet-400/40 text-violet-200 font-mono font-semibold text-xs uppercase tracking-wider cursor-pointer transition-all"
                  >
                    Join Deck
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowCreateDeckModal(true)}
                    className="px-4 py-2 rounded-lg bg-white/[0.04] hover:bg-white/[0.09] border border-white/[0.1] text-slate-200 font-mono text-xs uppercase tracking-wider cursor-pointer transition-all"
                  >
                    Create Deck
                  </button>
                  <button
                    type="button"
                    onClick={copyMyInvite}
                    className="px-3.5 py-2 rounded-lg bg-white/[0.03] hover:bg-white/[0.08] border border-white/[0.08] text-cyan-300 font-mono text-xs cursor-pointer transition-all"
                  >
                    {copiedKey ? "✓ Invite Copied" : "Copy Invite"}
                  </button>
                </div>
              </div>

              {/* Pending Friend Requests */}
              {incomingRequests.length > 0 && (
                <section className="space-y-2.5">
                  <h2 className="text-[11px] font-mono font-semibold uppercase tracking-wider text-amber-300/90 px-1">
                    Pending Friend Requests ({incomingRequests.length})
                  </h2>
                  <div className="space-y-2">
                    {incomingRequests.map((req) => (
                      <div
                        key={req.id}
                        className="p-3.5 rounded-xl bg-[#0b0f17]/80 border border-amber-500/25 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0">
                          <div className="text-sm font-mono font-semibold text-white truncate">
                            {req.sender_alias || "Peer Node"}
                          </div>
                          <div className="text-[11px] font-mono text-slate-400 truncate">
                            {req.sender_addr}
                          </div>
                        </div>
                        <div className="flex gap-2 flex-shrink-0">
                          <button
                            type="button"
                            onClick={() => handleAcceptRequest(req)}
                            className="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/40 text-emerald-300 text-xs font-mono font-bold uppercase cursor-pointer"
                          >
                            Accept
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDenyRequest(req)}
                            className="px-3 py-1.5 rounded-lg bg-white/[0.04] hover:bg-rose-500/20 border border-white/[0.1] hover:border-rose-400/40 text-slate-300 hover:text-rose-300 text-xs font-mono uppercase cursor-pointer"
                          >
                            Deny
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              )}

              {/* Recent Direct Messages */}
              <section className="space-y-2.5">
                <h2 className="text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-400 px-1">
                  Recent Direct Messages
                </h2>
                {contacts.length === 0 ? (
                  <div className="p-8 rounded-xl bg-[#0b0f17]/50 border border-dashed border-white/[0.1] text-center space-y-2">
                    <div className="text-sm font-mono text-slate-300">No peers connected yet</div>
                    <p className="text-xs text-slate-500">
                      Share your invite link or click <span className="text-cyan-300">+ Dial Peer</span> to start a private Tor v3 conversation.
                    </p>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {contacts.slice(0, 6).map((c) => {
                      const uCount = unreads[`dm:${c.pubkey}`] || unreads[`dm:${c.addr}`] || 0;
                      return (
                        <button
                          key={c.pubkey || c.addr}
                          type="button"
                          onClick={() => handleSelectContact(c)}
                          className="p-3.5 rounded-xl bg-[#0b0f17]/70 hover:bg-[#101622] border border-white/[0.07] hover:border-cyan-500/35 text-left flex items-center justify-between gap-3 transition-all cursor-pointer"
                        >
                          <div className="min-w-0">
                            <div className="text-sm font-mono font-semibold text-white truncate flex items-center gap-1">
                              {c.alias}
                              {renderDevBadge(c.pubkey)}
                            </div>
                            <div className="text-[11px] font-mono text-slate-500 truncate">
                              {c.status === "pending_outgoing" ? "Pending acceptance…" : "Direct Tor v3 DM"}
                            </div>
                          </div>
                          {uCount > 0 && (
                            <span className="px-2 py-0.5 rounded-full bg-cyan-500 text-slate-950 font-mono font-bold text-[10px] flex-shrink-0">
                              {uCount}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>
            </div>
          ) : (
            /* ACTIVE STREAM VIEW (DIRECT PEER OR MESH SWARM) */
            <>
              {/* Stream Header */}
              <div className="relative min-h-12 px-3 sm:px-5 py-2 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] bg-[#090c12]/60 backdrop-blur-md z-10 flex-shrink-0">
                {navMode === "dm" && activeContact ? (
                  <div className="flex flex-wrap items-center gap-2 sm:gap-3 min-w-0 flex-1">
                    <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 font-mono text-[10px] font-bold text-cyan-300 uppercase flex-shrink-0">
                      P2P CIRCUIT
                    </span>
                    <span className="font-bold text-sm text-white truncate flex items-center min-w-0">
                      {activeContact.alias}
                      {renderDevBadge(activeContact.pubkey)}
                    </span>
                    {activeContact.status === "pending_outgoing" && (
                      <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-400/40 font-mono text-[10px] font-bold text-amber-300 uppercase flex-shrink-0">
                        PENDING ACCEPTANCE
                      </span>
                    )}
                    <span className="text-xs font-mono text-slate-500 truncate hidden md:inline min-w-0">
                      [{activeContact.addr}]
                    </span>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-center gap-2 min-w-0 flex-1">
                    {activeDeck?.transport_mode === "ghost" ? (
                      <span
                        title="IP-hidden Tor v3 Onion Deck. Host and all members stay behind Arti onion circuits with zero DNS leaks. Text, roles, replies & reactions only."
                        className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-400/40 font-mono text-[10px] font-bold text-emerald-300 uppercase flex-shrink-0"
                      >
                        GHOST // IP-HIDDEN (TOR V3)
                      </span>
                    ) : (
                      <span
                        title="Direct iroh QUIC P2P Deck. Low latency for fast chat and future voice/screen-share, but direct QUIC connections can reveal your IP address to room peers."
                        className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-400/40 font-mono text-[10px] font-bold text-amber-300 uppercase flex-shrink-0"
                      >
                        LIVE // DIRECT QUIC (IP VISIBLE TO ROOM)
                      </span>
                    )}
                    <span className="font-mono font-bold text-sm text-white flex-shrink-0">
                      #{activeChannel}
                    </span>
                    <span className="text-xs font-mono text-slate-500 truncate">
                      // {activeDeck?.name}
                      {activeDeck?.description ? ` — ${activeDeck.description}` : ""}
                    </span>
                    {activeDeck && (
                      <>
                        {activeDeck.transport_mode === "live" ? (() => {
                          const defaultVoiceCh =
                            activeDeckPermSnap?.voice_channels?.[0] ||
                            activeDeck.voice_channels?.[0] ||
                            "voice-1";
                          const inThisVoice =
                            voiceSession?.deck_id === activeDeck.deck_id;
                          return (
                          <>
                          <button
                            type="button"
                            disabled={!inThisVoice && !myDeckPerms.connect_voice}
                            onClick={() => {
                              if (inThisVoice) {
                                handleLeaveVoice();
                              } else if (myDeckPerms.connect_voice) {
                                handleJoinVoice(activeDeck.deck_id, defaultVoiceCh);
                              }
                            }}
                            className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase flex-shrink-0 ${
                              !inThisVoice && !myDeckPerms.connect_voice
                                ? "bg-white/[0.02] border-white/[0.08] text-slate-600 cursor-not-allowed"
                                : inThisVoice
                                ? "bg-emerald-500/20 border-emerald-400/50 text-emerald-300 cursor-pointer"
                                : "bg-violet-500/15 hover:bg-violet-500/25 border-violet-400/40 text-violet-300 cursor-pointer"
                            }`}
                            title={
                              !inThisVoice && !myDeckPerms.connect_voice
                                ? "Locked: Missing Connect Voice permission"
                                : "Encrypted voice channel over direct iroh QUIC datagrams (Live Decks only)."
                            }
                          >
                            {!inThisVoice && !myDeckPerms.connect_voice
                              ? "🔒 VOICE"
                              : inThisVoice
                              ? `● #${voiceSession?.channel}`
                              : `🔊 JOIN #${defaultVoiceCh}`}
                          </button>
                          {inThisVoice && screenSharing && (
                            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-rose-500/20 border border-rose-400/50 text-[9px] font-mono font-bold text-rose-200 uppercase tracking-wider flex-shrink-0 animate-pulse">
                              <span className="w-1.5 h-1.5 rounded-full bg-rose-400 shadow-[0_0_6px_#fb7185]" />
                              SHARING SCREEN
                            </span>
                          )}
                          </>
                          );
                        })() : (
                          <span
                            className="px-2 py-0.5 rounded bg-emerald-950/40 border border-emerald-500/25 font-mono text-[9px] text-emerald-300/80 uppercase flex-shrink-0 hidden sm:inline"
                            title="Ghost Decks are strictly text-only to preserve Tor IP anonymity."
                          >
                            TEXT ONLY · TOR V3
                          </span>
                        )}
                        <button
                          type="button"
                          onClick={() => copyDeckInviteUri(activeDeck)}
                          className="px-2 py-0.5 rounded bg-cyan-500/10 hover:bg-cyan-500/20 border border-cyan-500/30 text-[10px] font-mono text-cyan-300 cursor-pointer flex-shrink-0"
                        >
                          {copiedDeckId === activeDeck.deck_id ? "✓ INVITE COPIED" : "COPY DECK URI"}
                        </button>
                        {activeDeck.is_host ? (
                          <button
                            type="button"
                            onClick={() => openEditDeckModal(activeDeck)}
                            className="px-2 py-0.5 rounded bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-[10px] font-mono text-amber-300 cursor-pointer flex-shrink-0"
                          >
                            EDIT DECK
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={deckMgmtBusy}
                            onClick={() => handleLeaveDeck(activeDeck.deck_id)}
                            className="px-2 py-0.5 rounded bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-[10px] font-mono text-rose-300 cursor-pointer flex-shrink-0"
                          >
                            LEAVE DECK
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => {
                            const nextOpen = !showMembersPopover;
                            setShowMembersPopover(nextOpen);
                            if (nextOpen && canModerateDeck) {
                              refreshBannedPubkeys(activeDeck.deck_id);
                            }
                          }}
                          className={`px-2 py-0.5 rounded border text-[10px] font-mono cursor-pointer transition-all flex-shrink-0 ${
                            showMembersPopover
                              ? "bg-violet-500/25 border-violet-400/50 text-violet-200"
                              : "bg-white/[0.04] hover:bg-white/[0.08] border-white/[0.1] text-slate-300"
                          }`}
                        >
                          MEMBERS ({currentDeckMembers.length})
                        </button>
                      </>
                    )}
                  </div>
                )}

                <button
                  onClick={() => setNavMode("deck")}
                  className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 cursor-pointer flex-shrink-0"
                >
                  [ESC // DECK]
                </button>

                {/* Deck Members & Moderation Popover */}
                {navMode === "server" && activeDeck && showMembersPopover && (
                  <div className="absolute right-3 top-full mt-1 w-[min(92vw,24rem)] max-w-[calc(100vw-2rem)] max-h-[min(70vh,24rem)] overflow-y-auto rounded-lg bg-[#0b0e15]/95 backdrop-blur-xl border border-violet-500/30 shadow-[0_16px_48px_rgba(0,0,0,0.85)] p-3 space-y-2 z-30 font-mono">
                    <div className="flex items-center justify-between pb-2 border-b border-white/[0.08]">
                      <span className="text-[10px] font-bold uppercase tracking-widest text-violet-300">
                        DECK ROSTER // {activeDeck.name}
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowMembersPopover(false)}
                        className="text-[10px] text-slate-400 hover:text-white cursor-pointer"
                      >
                        [×]
                      </button>
                    </div>
                    {currentDeckMembers.length === 0 ? (
                      <div className="text-[11px] text-slate-500 py-2">
                        No members synced yet.
                      </div>
                    ) : (
                      currentDeckMembers.map((mem) => {
                        const isSelf = canonPubkey(mem.pubkey) === canonPubkey(myPubkeyNormalized);
                        const canManageRolesHere =
                          myDeckPerms.manage_roles && !isSelf && mem.role !== "owner";
                        const canActOnTarget =
                          (canModerateDeck || canManageRolesHere) &&
                          !isSelf &&
                          roleRank(myDeckRole) > roleRank(mem.role);
                        const canAssignLegacyRole =
                          (myDeckRole === "owner" || myDeckRole === "admin") &&
                          !isSelf &&
                          roleRank(myDeckRole) > roleRank(mem.role);
                        const assignedRoles = getAssignedRolesForMember(activeDeckPermSnap, mem.pubkey);
                        const assignedIds = new Set(assignedRoles.map((r) => r.role_id));
                        const assignableRoles = (activeDeckPermSnap?.roles || []).filter(
                          (r) => r.role_id !== "owner" && r.role_id !== "member"
                        );
                        const memOverride = activeDeckPermSnap?.overrides.find(
                          (o) => canonPubkey(o.pubkey) === canonPubkey(mem.pubkey)
                        );
                        const isOverrideOpen = expandedOverridePubkey === canonPubkey(mem.pubkey);
                        const isMuted =
                          Boolean(mem.muted_until) &&
                          (mem.muted_until ?? 0) > Math.floor(Date.now() / 1000);

                        return (
                          <div
                            key={mem.pubkey}
                            className="p-2 rounded bg-black/50 border border-white/[0.06] space-y-1.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                                <span className="text-xs font-bold text-white truncate">
                                  {mem.alias}
                                </span>
                                <span
                                  className={`text-[9px] px-1.5 py-0.2 rounded border uppercase font-bold ${
                                    mem.role === "owner"
                                      ? "bg-amber-500/15 text-amber-300 border-amber-500/40"
                                      : mem.role === "admin"
                                      ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40"
                                      : mem.role === "mod"
                                      ? "bg-violet-500/15 text-violet-300 border-violet-500/40"
                                      : "bg-white/[0.05] text-slate-400 border-white/[0.1]"
                                  }`}
                                >
                                  {mem.role}
                                </span>
                                {assignedRoles.map((cr) => (
                                  <span
                                    key={cr.role_id}
                                    style={{
                                      color: cr.color,
                                      borderColor: `${cr.color}66`,
                                      backgroundColor: `${cr.color}1a`,
                                    }}
                                    className="text-[9px] px-1.5 py-0.2 rounded border uppercase font-bold"
                                  >
                                    {cr.name}
                                  </span>
                                ))}
                                {mem.banned && (
                                  <span className="text-[9px] px-1 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40">
                                    BANNED
                                  </span>
                                )}
                                {isMuted && (
                                  <span className="text-[9px] px-1 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40">
                                    MUTED
                                  </span>
                                )}
                              </div>
                              <span className="text-[9px] text-slate-500 flex-shrink-0">
                                {mem.pubkey.slice(0, 10)}...
                              </span>
                            </div>

                            {canManageRolesHere && assignableRoles.length > 0 && (
                              <div className="flex flex-wrap items-center gap-1 pt-1 border-t border-white/[0.05]">
                                <span className="text-[8px] text-slate-500 uppercase mr-1">Roles:</span>
                                {assignableRoles.map((r) => {
                                  const has = assignedIds.has(r.role_id);
                                  return (
                                    <button
                                      key={r.role_id}
                                      type="button"
                                      onClick={() =>
                                        handleToggleMemberCustomRole(
                                          activeDeck.deck_id,
                                          mem.pubkey,
                                          r.role_id,
                                          !has
                                        )
                                      }
                                      style={
                                        has
                                          ? {
                                              color: r.color,
                                              borderColor: r.color,
                                              backgroundColor: `${r.color}26`,
                                            }
                                          : undefined
                                      }
                                      className={`px-1.5 py-0.5 text-[9px] rounded border cursor-pointer transition-all ${
                                        has
                                          ? "font-bold"
                                          : "bg-white/[0.03] border-white/[0.08] text-slate-400 hover:text-white"
                                      }`}
                                    >
                                      {has ? "✓ " : "+ "}
                                      {r.name}
                                    </button>
                                  );
                                })}
                              </div>
                            )}

                            {(canActOnTarget || canManageRolesHere) && (
                              <div className="flex flex-wrap items-center gap-1 pt-1 border-t border-white/[0.05]">
                                {canAssignLegacyRole && (
                                  <>
                                    {myDeckRole === "owner" && mem.role !== "admin" && (
                                      <button
                                        type="button"
                                        onClick={() =>
                                          handleSetMemberRole(activeDeck.deck_id, mem.pubkey, "admin")
                                        }
                                        className="px-1.5 py-0.5 text-[9px] rounded bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 cursor-pointer"
                                      >
                                        +ADMIN
                                      </button>
                                    )}
                                    {mem.role !== "mod" && (
                                      <button
                                        type="button"
                                        onClick={() =>
                                          handleSetMemberRole(activeDeck.deck_id, mem.pubkey, "mod")
                                        }
                                        className="px-1.5 py-0.5 text-[9px] rounded bg-violet-500/15 hover:bg-violet-500/25 text-violet-300 border border-violet-500/30 cursor-pointer"
                                      >
                                        +MOD
                                      </button>
                                    )}
                                    {mem.role !== "member" && (
                                      <button
                                        type="button"
                                        onClick={() =>
                                          handleSetMemberRole(activeDeck.deck_id, mem.pubkey, "member")
                                        }
                                        className="px-1.5 py-0.5 text-[9px] rounded bg-white/[0.05] hover:bg-white/[0.1] text-slate-300 border border-white/[0.1] cursor-pointer"
                                      >
                                        DEMOTE
                                      </button>
                                    )}
                                  </>
                                )}
                                {canActOnTarget && myDeckPerms.timeout_members && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleModerateMember(
                                        activeDeck.deck_id,
                                        mem.pubkey,
                                        "timeout",
                                        300
                                      )
                                    }
                                    className="px-1.5 py-0.5 text-[9px] rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 cursor-pointer"
                                  >
                                    TIMEOUT 5M
                                  </button>
                                )}
                                {canActOnTarget && myDeckPerms.kick_members && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleModerateMember(activeDeck.deck_id, mem.pubkey, "kick")
                                    }
                                    className="px-1.5 py-0.5 text-[9px] rounded bg-orange-500/15 hover:bg-orange-500/25 text-orange-300 border border-orange-500/30 cursor-pointer"
                                  >
                                    KICK
                                  </button>
                                )}
                                {canActOnTarget && myDeckPerms.ban_members && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleModerateMember(
                                        activeDeck.deck_id,
                                        mem.pubkey,
                                        mem.banned ? "unban" : "ban"
                                      )
                                    }
                                    className="px-1.5 py-0.5 text-[9px] rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 cursor-pointer"
                                  >
                                    {mem.banned ? "UNBAN" : "BAN"}
                                  </button>
                                )}
                                {canManageRolesHere && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setExpandedOverridePubkey((prev) =>
                                        prev === canonPubkey(mem.pubkey) ? null : canonPubkey(mem.pubkey)
                                      )
                                    }
                                    className="px-1.5 py-0.5 text-[9px] rounded bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 cursor-pointer ml-auto"
                                  >
                                    {isOverrideOpen ? "HIDE OVERRIDES" : "OVERRIDES"}
                                  </button>
                                )}
                              </div>
                            )}

                            {canManageRolesHere && isOverrideOpen && (
                              <div className="mt-1 p-2 rounded bg-black/70 border border-white/[0.08] space-y-1">
                                <div className="text-[8px] text-slate-400 uppercase tracking-wider mb-1">
                                  Per-Member Permission Overrides (Deny beats Allow)
                                </div>
                                {PERMISSION_KEYS.map(({ key, label }) => {
                                  const state: "inherit" | "allow" | "deny" = memOverride?.deny[key]
                                    ? "deny"
                                    : memOverride?.allow[key]
                                    ? "allow"
                                    : "inherit";
                                  return (
                                    <div key={key} className="flex items-center justify-between gap-2 text-[9px]">
                                      <span className="text-slate-300 truncate">{label}</span>
                                      <div className="inline-flex rounded overflow-hidden border border-white/[0.1] flex-shrink-0">
                                        {(["deny", "inherit", "allow"] as const).map((m) => (
                                          <button
                                            key={m}
                                            type="button"
                                            onClick={() =>
                                              handleSetMemberPermOverride(
                                                activeDeck.deck_id,
                                                mem.pubkey,
                                                key,
                                                m
                                              )
                                            }
                                            className={`px-1.5 py-0.5 uppercase cursor-pointer ${
                                              state === m
                                                ? m === "allow"
                                                  ? "bg-emerald-500/30 text-emerald-200 font-bold"
                                                  : m === "deny"
                                                  ? "bg-rose-500/30 text-rose-200 font-bold"
                                                  : "bg-slate-600/40 text-white font-bold"
                                                : "bg-black/40 text-slate-500 hover:text-slate-300"
                                            }`}
                                          >
                                            {m === "inherit" ? "/" : m === "allow" ? "✓" : "✕"}
                                          </button>
                                        ))}
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        );
                      })
                    )}
                    {canModerateDeck && activeDeckBannedPubkeys.length > 0 && (
                      <div className="pt-2 border-t border-white/[0.08] space-y-1.5">
                        <div className="text-[9px] font-mono text-rose-400 uppercase tracking-wider">
                          BANNED PUBKEYS ({activeDeckBannedPubkeys.length})
                        </div>
                        {activeDeckBannedPubkeys.map((pk) => (
                          <div
                            key={pk}
                            className="flex items-center justify-between gap-2 px-2 py-1 rounded bg-rose-950/30 border border-rose-500/25 text-[10px] font-mono"
                          >
                            <span className="text-rose-200 truncate">{pk.slice(0, 20)}...</span>
                            <button
                              type="button"
                              onClick={() =>
                                handleModerateMember(activeDeck.deck_id, pk, "unban")
                              }
                              className="px-1.5 py-0.5 text-[9px] rounded bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 cursor-pointer flex-shrink-0"
                            >
                              UNBAN
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Signed Packet Stream */}
              {/* Live Deck Screen-Share & Video Stage (Discord-style self-preview + remote tiles) */}
              {navMode === "server" &&
                activeDeck &&
                activeDeck.transport_mode === "live" &&
                voiceSession?.deck_id === activeDeck.deck_id &&
                (() => {
                  const stageRemote = Object.values(remoteVideoFrames).filter(
                    (f) => f.deck_id === voiceSession.deck_id && f.channel === voiceSession.channel
                  );
                  const showSelf = screenSharing;
                  const selfFrame =
                    localScreenPreview && localScreenPreview.deck_id === voiceSession.deck_id
                      ? localScreenPreview
                      : null;
                  if (!showSelf && stageRemote.length === 0) return null;
                  return (
                    <div className="flex-shrink-0 border-b border-white/[0.08] bg-[#06080d]/95 px-3 sm:px-5 py-3">
                      <div className="flex items-center justify-between gap-2 mb-2 font-mono">
                        <div className="flex items-center gap-2 text-[10px] uppercase tracking-wider text-slate-300">
                          <span className="w-2 h-2 rounded-full bg-rose-400 animate-pulse shadow-[0_0_8px_#fb7185]" />
                          <span>LIVE STAGE // #{voiceSession.channel}</span>
                        </div>
                        {screenSharing && (
                          <button
                            type="button"
                            onClick={toggleScreenShare}
                            className="px-2.5 py-1 rounded bg-rose-500/20 hover:bg-rose-500/35 border border-rose-400/50 text-[10px] font-bold text-rose-200 uppercase cursor-pointer"
                          >
                            Stop Sharing
                          </button>
                        )}
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 max-w-5xl mx-auto">
                        {showSelf && (
                          <div className="relative rounded-lg overflow-hidden border border-rose-400/50 bg-black shadow-[0_0_20px_rgba(244,63,94,0.12)] min-h-[144px] flex items-center justify-center">
                            {selfFrame ? (
                              <img
                                src={`data:image/jpeg;base64,${selfFrame.data_b64}`}
                                alt="Your shared screen preview"
                                className="w-full max-h-60 object-contain bg-black"
                              />
                            ) : localScreenError ? (
                              <span className="px-4 text-center text-[11px] font-mono text-rose-300 break-words">
                                {localScreenError}
                              </span>
                            ) : (
                              <span className="text-[11px] font-mono text-slate-400 animate-pulse">
                                Capturing screen frame…
                              </span>
                            )}
                            <div className="absolute top-2 left-2 inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-black/80 border border-rose-400/50 text-[9px] font-mono font-bold text-rose-200 uppercase animate-pulse">
                              <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
                              YOU · SHARING SCREEN
                            </div>
                            <button
                              type="button"
                              onClick={toggleScreenShare}
                              className="absolute top-2 right-2 px-2 py-0.5 rounded bg-rose-600/90 hover:bg-rose-500 border border-rose-300/60 text-[9px] font-mono font-bold text-white uppercase cursor-pointer shadow-lg"
                            >
                              Stop Sharing
                            </button>
                          </div>
                        )}
                        {stageRemote.map((tile) => (
                          <div
                            key={`${tile.sender_pubkey}:${tile.kind}`}
                            className="relative rounded-lg overflow-hidden border border-cyan-500/35 bg-black"
                          >
                            <img
                              src={`data:image/jpeg;base64,${tile.data_b64}`}
                              alt={`${tile.sender_alias} ${tile.kind}`}
                              className="w-full max-h-60 object-contain bg-black"
                            />
                            <div className="absolute bottom-2 left-2 px-2 py-0.5 rounded bg-black/80 border border-white/[0.12] text-[9px] font-mono text-cyan-200 uppercase">
                              {tile.sender_alias} · {tile.kind}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })()}
              <div className="flex-1 overflow-y-auto px-3 sm:px-5 py-4 min-w-0">
                <div className="w-full max-w-5xl mx-auto space-y-3 min-w-0">
                {currentMessages.length === 0 ? (
                  <div className="h-full flex flex-col items-center justify-center text-center max-w-md mx-auto space-y-2 opacity-70">
                    <div className="w-10 h-10 rounded-full bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center font-mono text-cyan-300">
                      ⚡
                    </div>
                    <div className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider">
                      STREAM INITIALIZED // NO PACKETS YET
                    </div>
                    <p className="text-xs text-slate-500">
                      Packets transmitted in this stream are signed with your Ed25519 identity key.
                    </p>
                  </div>
                ) : (
                  currentMessages.map((m) => {
                    const isMe = m.sender_pubkey === myPubkeyNormalized;
                    const senderRole =
                      navMode === "server"
                        ? currentDeckMembers.find((mem) => mem.pubkey === m.sender_pubkey)?.role
                        : undefined;
                    const quotedMsg = m.reply_to_id
                      ? currentMessages.find((cand) => cand.id === m.reply_to_id)
                      : undefined;
                    const embed = parseEmbed(m.embed_json);
                    const msgReactions =
                      navMode === "server" ? deckReactions[m.id] || [] : [];
                    const reactionGroups = msgReactions.reduce<
                      Record<string, { count: number; byMe: boolean }>
                    >((acc, rx) => {
                      if (!acc[rx.emoji]) {
                        acc[rx.emoji] = { count: 0, byMe: false };
                      }
                      acc[rx.emoji].count += 1;
                      if (rx.pubkey === myPubkeyNormalized) {
                        acc[rx.emoji].byMe = true;
                      }
                      return acc;
                    }, {});
                    const canDeleteMsg =
                      navMode === "server" && (isMe || myDeckPerms.manage_messages);

                    return (
                      <div
                        key={m.id}
                        className={`group relative p-3.5 rounded-lg border backdrop-blur-md transition-all ${
                          isMe
                            ? "bg-cyan-950/15 border-cyan-500/25"
                            : "bg-[#0c1018]/80 border-white/[0.07]"
                        }`}
                      >
                        {/* Hover Action Bar */}
                        <div className="opacity-0 group-hover:opacity-100 transition-opacity absolute -top-2.5 right-3 flex items-center gap-1 bg-[#0b0e15] border border-white/[0.12] rounded-full px-2 py-0.5 shadow-lg z-10 font-mono text-[10px]">
                          {navMode === "server" &&
                            activeDeck &&
                            QUICK_EMOJIS.slice(0, 4).map((emo) => (
                              <button
                                key={`qh-${emo}`}
                                type="button"
                                onClick={() =>
                                  handleToggleReaction(
                                    activeDeck.deck_id,
                                    activeChannel,
                                    m.id,
                                    emo
                                  )
                                }
                                className="px-1 py-0.5 hover:bg-white/[0.1] rounded text-xs cursor-pointer"
                                title={`React with ${emo}`}
                              >
                                {emo}
                              </button>
                            ))}
                          <button
                            type="button"
                            onClick={() =>
                              setReplyingTo({
                                id: m.id,
                                sender_alias: m.sender_alias,
                                text: m.text,
                              })
                            }
                            className="px-1.5 py-0.5 text-slate-300 hover:text-cyan-300 cursor-pointer"
                          >
                            REPLY
                          </button>
                          {navMode === "server" && activeDeck && (
                            <button
                              type="button"
                              onClick={() =>
                                setReactionPickerForId((prev) =>
                                  prev === m.id ? null : m.id
                                )
                              }
                              className="px-1.5 py-0.5 text-slate-300 hover:text-violet-300 cursor-pointer"
                            >
                              REACT
                            </button>
                          )}
                          {canDeleteMsg && activeDeck && (
                            <button
                              type="button"
                              onClick={() =>
                                handleDeleteDeckMessage(
                                  activeDeck.deck_id,
                                  activeChannel,
                                  m.id
                                )
                              }
                              className="px-1.5 py-0.5 text-slate-400 hover:text-rose-400 cursor-pointer"
                            >
                              DELETE
                            </button>
                          )}
                        </div>

                        {/* Quick Emoji Picker */}
                        {navMode === "server" &&
                          activeDeck &&
                          reactionPickerForId === m.id && (
                            <div className="absolute right-3 top-6 flex items-center gap-1 bg-[#0b0e15] border border-violet-500/40 rounded-md px-2 py-1 shadow-xl z-20">
                              {QUICK_EMOJIS.map((emo) => (
                                <button
                                  key={emo}
                                  type="button"
                                  onClick={() =>
                                    handleToggleReaction(
                                      activeDeck.deck_id,
                                      activeChannel,
                                      m.id,
                                      emo
                                    )
                                  }
                                  className="px-1 py-0.5 hover:bg-white/[0.1] rounded text-sm cursor-pointer"
                                >
                                  {emo}
                                </button>
                              ))}
                            </div>
                          )}

                        {/* Quoted Reply Header */}
                        {m.reply_to_id && (
                          <div className="mb-1.5 pl-2.5 border-l-2 border-cyan-400/50 text-[11px] font-mono text-slate-400 truncate">
                            {quotedMsg ? (
                              <>
                                <span className="text-cyan-300 font-semibold">
                                  @{quotedMsg.sender_alias}
                                </span>
                                : {quotedMsg.text}
                              </>
                            ) : (
                              <span>Replying to [{m.reply_to_id.slice(0, 12)}...]</span>
                            )}
                          </div>
                        )}

                        <div className="flex items-center justify-between gap-2 mb-1">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span
                              className={`text-xs font-mono font-bold ${
                                isMe ? "text-cyan-300" : "text-slate-200"
                              }`}
                            >
                              {m.sender_alias}
                            </span>
                            {senderRole && senderRole !== "member" && (
                              <span
                                className={`px-1.5 py-0.2 text-[9px] font-mono font-bold uppercase rounded border ${
                                  senderRole === "owner"
                                    ? "bg-amber-500/15 text-amber-300 border-amber-500/40"
                                    : senderRole === "admin"
                                    ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40"
                                    : "bg-violet-500/15 text-violet-300 border-violet-500/40"
                                }`}
                              >
                                {senderRole}
                              </span>
                            )}
                            {navMode === "server" &&
                              activeDeck &&
                              getAssignedRolesForMember(activeDeckPermSnap, m.sender_pubkey || "").map((cr) => (
                                <span
                                  key={cr.role_id}
                                  style={{
                                    color: cr.color,
                                    borderColor: `${cr.color}66`,
                                    backgroundColor: `${cr.color}1a`,
                                  }}
                                  className="px-1.5 py-0.2 text-[9px] font-mono font-bold uppercase rounded border"
                                >
                                  {cr.name}
                                </span>
                              ))}
                            {renderDevBadge(m.sender_pubkey)}
                            {m.sender_pubkey && (
                              <span className="text-[10px] font-mono text-slate-500 ml-1">
                                [{m.sender_pubkey.slice(0, 14)}...]
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-2">
                            {m.kind === "dm" && isMe && m.status && (
                              <span
                                className={`text-[9px] font-mono font-bold uppercase px-1.5 py-0.5 rounded border ${
                                  m.status === "queued"
                                    ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
                                    : m.status === "delivered"
                                    ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/30"
                                    : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                                }`}
                              >
                                [{m.status.toUpperCase()}]
                              </span>
                            )}
                            {m.expires_at && (() => {
                              const expLabel = formatExpiryCountdown(m.expires_at);
                              if (!expLabel) return null;
                              return (
                                <span
                                  className="text-[9px] font-mono font-bold uppercase px-1.5 py-0.5 rounded border bg-amber-500/15 text-amber-300 border-amber-500/35"
                                  title="Burn-after-read / expiring message"
                                >
                                  ⏱ {expLabel}
                                </span>
                              );
                            })()}
                            <span className="text-[10px] font-mono text-slate-500">
                              {formatMessageTimestamp(m.timestamp)}
                            </span>
                          </div>
                        </div>

                        {(m.text.trim().length > 0 || !m.attachments || m.attachments.length === 0) && (
                          <p className="text-sm text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
                            {m.text}
                          </p>
                        )}

                        {/* Inline Discord-Style Attachments */}
                        {m.attachments && m.attachments.length > 0 && (
                          <div className="mt-2 space-y-2">
                            {m.attachments.map((att) => {
                              const ft = fileTransfers[att.transfer_id];
                              const localPath = att.local_path || ft?.saved_path || null;
                              const isImage = att.mime_type.startsWith("image/");
                              const isVideo = att.mime_type.startsWith("video/");
                              const mediaSrc =
                                localPreviewUrls[att.transfer_id] ||
                                (localPath && isTauri ? convertFileSrc(localPath) : null);
                              const pct =
                                ft && ft.total_bytes > 0
                                  ? Math.min(100, Math.round((ft.transferred_bytes / ft.total_bytes) * 100))
                                  : localPath
                                  ? 100
                                  : 0;
                              const isComplete = Boolean(localPath) || ft?.status === "completed";
                              const isError = ft?.status === "error";
                              const isActive = ft?.status === "active" && !isComplete;
                              const verified = Boolean(att.sha256_hex) || Boolean(ft?.sha256_verified);

                              if (isImage && mediaSrc) {
                                return (
                                  <div
                                    key={att.transfer_id}
                                    className="inline-block max-w-full sm:max-w-sm lg:max-w-md rounded-lg overflow-hidden border border-white/[0.1] bg-black/60"
                                  >
                                    <button
                                      type="button"
                                      onClick={() =>
                                        setLightboxAttachment({
                                          src: mediaSrc,
                                          fileName: att.file_name,
                                          sizeBytes: att.size_bytes,
                                          localPath,
                                        })
                                      }
                                      className="block relative group cursor-pointer max-w-full"
                                      title={`View ${att.file_name}`}
                                    >
                                      <img
                                        src={mediaSrc}
                                        alt={att.file_name}
                                        loading="lazy"
                                        className="max-w-full sm:max-w-sm lg:max-w-md max-h-72 object-contain block"
                                      />
                                      {isActive && (
                                        <div className="absolute inset-x-0 bottom-0 bg-black/75 px-2.5 py-1.5">
                                          <div className="h-1 rounded-full bg-white/15 overflow-hidden">
                                            <div
                                              className="h-full bg-cyan-400 transition-all"
                                              style={{ width: `${pct}%` }}
                                            />
                                          </div>
                                        </div>
                                      )}
                                    </button>
                                    <div className="px-2.5 py-1.5 border-t border-white/[0.08] flex items-center justify-between gap-3 text-[10px] font-mono">
                                      <span className="text-slate-300 truncate max-w-[180px]">
                                        {att.file_name} · {formatBytes(att.size_bytes)}
                                      </span>
                                      <div className="flex items-center gap-2 flex-shrink-0">
                                        {verified && <span className="text-emerald-400">SHA-256 ✓</span>}
                                        {isError && (
                                          <span className="text-rose-400 truncate max-w-[140px]">
                                            {ft?.error || "Error"}
                                          </span>
                                        )}
                                        {localPath && (
                                          <>
                                            <button
                                              type="button"
                                              onClick={() => openAttachment(localPath)}
                                              className="text-cyan-300 hover:text-cyan-200 cursor-pointer"
                                            >
                                              Open
                                            </button>
                                            <button
                                              type="button"
                                              onClick={() => revealAttachment(localPath)}
                                              className="text-slate-400 hover:text-white cursor-pointer"
                                            >
                                              Folder
                                            </button>
                                          </>
                                        )}
                                      </div>
                                    </div>
                                  </div>
                                );
                              }

                              if (isVideo && mediaSrc) {
                                return (
                                  <div
                                    key={att.transfer_id}
                                    className="w-full max-w-full sm:max-w-sm lg:max-w-md rounded-lg overflow-hidden border border-white/[0.1] bg-black/60"
                                  >
                                    <video
                                      src={mediaSrc}
                                      controls
                                      playsInline
                                      preload="metadata"
                                      className="w-full max-h-72 block bg-black"
                                    />
                                    <div className="px-2.5 py-1.5 border-t border-white/[0.08] flex items-center justify-between gap-3 text-[10px] font-mono">
                                      <span className="text-slate-300 truncate max-w-[190px]">
                                        {att.file_name} · {formatBytes(att.size_bytes)}
                                      </span>
                                      <div className="flex items-center gap-2 flex-shrink-0">
                                        {isActive && <span className="text-cyan-400">{pct}%</span>}
                                        {verified && !isActive && <span className="text-emerald-400">SHA-256 ✓</span>}
                                        {isError && (
                                          <span className="text-rose-400 truncate max-w-[140px]">
                                            {ft?.error || "Error"}
                                          </span>
                                        )}
                                        {localPath && (
                                          <>
                                            <button
                                              type="button"
                                              onClick={() => openAttachment(localPath)}
                                              className="text-cyan-300 hover:text-cyan-200 cursor-pointer"
                                            >
                                              Open
                                            </button>
                                            <button
                                              type="button"
                                              onClick={() => revealAttachment(localPath)}
                                              className="text-slate-400 hover:text-white cursor-pointer"
                                            >
                                              Folder
                                            </button>
                                          </>
                                        )}
                                      </div>
                                    </div>
                                  </div>
                                );
                              }

                              const iconLabel = isImage ? "IMG" : isVideo ? "VID" : att.mime_type === "application/pdf" ? "PDF" : "FILE";
                              return (
                                <div
                                  key={att.transfer_id}
                                  className="w-full max-w-full sm:max-w-md min-w-0 p-2.5 rounded-lg bg-black/55 border border-white/[0.1] flex flex-col gap-2"
                                >
                                  <div className="flex items-center gap-3">
                                    <div className="w-9 h-9 rounded-md bg-cyan-500/15 border border-cyan-500/35 flex items-center justify-center text-[10px] font-mono font-bold text-cyan-300 flex-shrink-0">
                                      {iconLabel}
                                    </div>
                                    <div className="min-w-0 flex-1">
                                      <div className="text-xs font-mono text-slate-100 truncate">
                                        {att.file_name}
                                      </div>
                                      <div className="text-[10px] font-mono text-slate-400 flex items-center gap-2">
                                        <span>{formatBytes(att.size_bytes)}</span>
                                        {verified && isComplete && (
                                          <span className="text-emerald-400">SHA-256 ✓</span>
                                        )}
                                        {isActive && (
                                          <span className="text-cyan-400">
                                            {pct}% · {formatBytes(ft?.transferred_bytes || 0)}
                                          </span>
                                        )}
                                        {isError && (
                                          <span className="inline-flex items-center gap-1.5 text-rose-400 truncate">
                                            <span className="truncate">{ft?.error || "Transfer failed"}</span>
                                            {failedFileRetries[att.transfer_id] && (
                                              <button
                                                type="button"
                                                onClick={() => {
                                                  const r = failedFileRetries[att.transfer_id];
                                                  if (r) {
                                                    void uploadStagedAttachment(
                                                      r.targetMode,
                                                      r.targetId,
                                                      r.channel,
                                                      r.messageId,
                                                      r.transferId,
                                                      r.staged,
                                                      r.stripExif
                                                    );
                                                  }
                                                }}
                                                className="px-1.5 py-0.5 rounded bg-rose-500/20 hover:bg-rose-500/35 border border-rose-400/40 text-[9px] font-bold uppercase text-rose-200 cursor-pointer flex-shrink-0"
                                              >
                                                Retry
                                              </button>
                                            )}
                                          </span>
                                        )}
                                        {!isActive && !isComplete && !isError && (
                                          <span className="text-amber-300">Waiting for transfer…</span>
                                        )}
                                      </div>
                                    </div>
                                    {localPath && (
                                      <div className="flex items-center gap-1.5 flex-shrink-0">
                                        <button
                                          type="button"
                                          onClick={() => openAttachment(localPath)}
                                          className="px-2 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/35 text-[10px] font-mono text-cyan-200 cursor-pointer"
                                        >
                                          Open
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() => revealAttachment(localPath)}
                                          className="px-2 py-1 rounded bg-white/[0.06] hover:bg-white/[0.12] border border-white/[0.12] text-[10px] font-mono text-slate-300 cursor-pointer"
                                        >
                                          Show in Folder
                                        </button>
                                      </div>
                                    )}
                                  </div>
                                  {(isActive || isError) && (
                                    <div className="h-1.5 rounded-full bg-white/[0.08] overflow-hidden">
                                      <div
                                        className={`h-full transition-all ${
                                          isError ? "bg-rose-500" : "bg-cyan-400"
                                        }`}
                                        style={{ width: `${Math.max(isError ? 100 : 4, pct)}%` }}
                                      />
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        )}

                        {/* Smoked-Glass OpenGraph Link Preview Card */}
                        {(() => {
                          const media = extractDirectMediaUrl(m.text);
                          if (!media) return null;
                          const blockedByPrivacy =
                            (navMode === "server" && activeDeck?.transport_mode === "ghost") ||
                            strictNoDnsIroh;
                          const unlocked = !blockedByPrivacy || Boolean(unlockedMediaUrls[media.url]);
                          if (!unlocked) {
                            return (
                              <button
                                type="button"
                                onClick={() =>
                                  setUnlockedMediaUrls((prev) => ({ ...prev, [media.url]: true }))
                                }
                                className="mt-2 px-3 py-2 rounded-lg bg-black/50 hover:bg-black/70 border border-amber-500/30 text-[11px] font-mono text-amber-300 text-left cursor-pointer max-w-md"
                              >
                                🔒 External media blocked to prevent IP leak — click to load
                                <div className="text-[10px] text-slate-500 truncate mt-0.5">
                                  {media.url}
                                </div>
                              </button>
                            );
                          }
                          return media.kind === "video" ? (
                            <video
                              src={media.url}
                              autoPlay
                              loop
                              muted
                              playsInline
                              controls
                              className="mt-2 max-w-full sm:max-w-sm lg:max-w-md max-h-72 rounded-lg border border-white/[0.1] bg-black/60"
                            />
                          ) : (
                            <img
                              src={media.url}
                              alt="Embedded media"
                              loading="lazy"
                              className="mt-2 max-w-full sm:max-w-sm lg:max-w-md max-h-72 rounded-lg border border-white/[0.1] bg-black/60 object-contain"
                            />
                          );
                        })()}

                        {embed && (
                          <a
                            href={embed.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="mt-2 block max-w-md p-2.5 rounded-md bg-black/45 hover:bg-black/65 border border-white/[0.09] border-l-2 border-l-cyan-400/70 transition-all"
                          >
                            {embed.site_name && (
                              <div className="text-[9px] font-mono uppercase tracking-wider text-cyan-400 mb-0.5">
                                {embed.site_name}
                              </div>
                            )}
                            {embed.title && (
                              <div className="text-xs font-semibold text-white line-clamp-1">
                                {embed.title}
                              </div>
                            )}
                            {embed.description && (
                              <div className="text-[11px] text-slate-400 line-clamp-2 mt-0.5">
                                {embed.description}
                              </div>
                            )}
                            <div className="text-[10px] font-mono text-slate-500 truncate mt-1">
                              {embed.url}
                            </div>
                          </a>
                        )}

                        {/* Reaction Pills */}
                        {navMode === "server" &&
                          activeDeck &&
                          Object.keys(reactionGroups).length > 0 && (
                            <div className="mt-2 flex flex-wrap gap-1.5">
                              {Object.entries(reactionGroups).map(([emoji, info]) => (
                                <button
                                  key={emoji}
                                  type="button"
                                  onClick={() =>
                                    handleToggleReaction(
                                      activeDeck.deck_id,
                                      activeChannel,
                                      m.id,
                                      emoji
                                    )
                                  }
                                  className={`px-2 py-0.5 rounded-full text-xs font-mono border transition-all cursor-pointer flex items-center gap-1 ${
                                    info.byMe
                                      ? "bg-violet-500/25 border-violet-400/50 text-violet-200"
                                      : "bg-white/[0.04] border-white/[0.1] text-slate-300 hover:bg-white/[0.08]"
                                  }`}
                                >
                                  <span>{emoji}</span>
                                  <span className="text-[10px]">{info.count}</span>
                                </button>
                              ))}
                            </div>
                          )}
                      </div>
                    );
                  })
                )}
                <div ref={messagesEndRef} />
                </div>
              </div>

              {/* Reply Banner */}
              {replyingTo && (
                <div className="px-4 py-2 border-t border-white/[0.07] bg-[#0b0f18]/90 flex items-center justify-between gap-3 text-xs font-mono">
                  <div className="truncate text-slate-300">
                    <span className="text-cyan-400 mr-1.5">REPLYING TO @{replyingTo.sender_alias}:</span>
                    <span className="text-slate-400">{replyingTo.text}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setReplyingTo(null)}
                    className="text-slate-400 hover:text-white cursor-pointer"
                  >
                    [×]
                  </button>
                </div>
              )}

              {/* Revoked Membership Banner */}
              {activeDeck && activeDeckRevocation && (
                <div className="mx-5 mt-3 px-4 py-3 rounded-lg bg-rose-950/70 border border-rose-500/40 flex items-center justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-xs font-mono font-bold text-rose-300 uppercase tracking-wider">
                      {activeDeckRevocation.action === "ban"
                        ? "⛔ YOU WERE BANNED FROM THIS DECK"
                        : "⚠ YOU WERE KICKED FROM THIS DECK"}
                    </div>
                    <div className="text-[11px] font-mono text-rose-200/80 truncate">
                      {activeDeckRevocation.reason}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={deckMgmtBusy}
                    onClick={() => handleLeaveDeck(activeDeck.deck_id)}
                    className="px-3 py-1.5 rounded bg-rose-500/25 hover:bg-rose-500/40 border border-rose-400/40 text-[10px] font-mono font-bold text-rose-100 uppercase cursor-pointer flex-shrink-0"
                  >
                    REMOVE DECK
                  </button>
                </div>
              )}

              {/* Packet Composer Input */}
              {activeDeck && activeDeckRevocation ? (
                <div className="p-4 border-t border-rose-500/30 bg-rose-950/30 backdrop-blur-md flex items-center justify-between gap-3">
                  <span className="text-xs font-mono text-rose-300">
                    COMPOSER DISABLED //{" "}
                    {activeDeckRevocation.action === "ban"
                      ? "You were permanently banned from this Deck."
                      : "You were kicked from this Deck."}
                  </span>
                </div>
              ) : (
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDraggingFile(true);
                }}
                onDragLeave={() => setIsDraggingFile(false)}
                onDrop={handleComposerDrop}
                className={`border-t transition-colors ${
                  isDraggingFile
                    ? "border-cyan-400 bg-cyan-950/30"
                    : "border-white/[0.07] bg-[#080a0f]/80"
                } backdrop-blur-md`}
              >
                {/* Compact Staged Attachment Preview Chip (sent with Enter / Send) */}
                {pendingAttachment && (
                  <div className="px-4 pt-2.5 flex items-center gap-2.5">
                    <div className="inline-flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg bg-black/60 border border-cyan-500/35 text-xs font-mono">
                      {pendingAttachment.previewUrl &&
                        (pendingAttachment.mimeType.startsWith("video/") ? (
                          <div className="w-8 h-8 rounded bg-violet-500/20 border border-violet-400/35 flex items-center justify-center text-[9px] text-violet-200">
                            VID
                          </div>
                        ) : (
                          <img
                            src={pendingAttachment.previewUrl}
                            alt="preview"
                            className="w-8 h-8 rounded object-cover border border-white/[0.1]"
                          />
                        ))}
                      <div className="min-w-0">
                        <div className="text-cyan-200 truncate max-w-[240px]">
                          {pendingAttachment.name}
                        </div>
                        <div className="text-[10px] text-slate-400 flex items-center gap-2">
                          <span>{formatBytes(pendingAttachment.size)} · Ready to send</span>
                          {pendingAttachment.mimeType.startsWith("image/") && (() => {
                            const isGhostStaged = navMode === "server" && activeDeck?.transport_mode === "ghost";
                            return (
                            <label
                              className={`inline-flex items-center gap-1 select-none ${
                                isGhostStaged ? "text-emerald-300/80 cursor-not-allowed" : "text-emerald-300 cursor-pointer"
                              }`}
                              title={isGhostStaged ? "EXIF stripping is always enforced on Ghost Decks" : "Strip image metadata (EXIF/tEXt/eXIf) before sending"}
                            >
                              <input
                                type="checkbox"
                                checked={isGhostStaged ? true : stripExifStaged}
                                disabled={isGhostStaged}
                                onChange={(e) => setStripExifStaged(e.target.checked)}
                                className="accent-emerald-400"
                              />
                              <span>STRIP EXIF</span>
                            </label>
                            );
                          })()}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={clearPendingAttachment}
                        className="text-slate-400 hover:text-rose-300 text-xs cursor-pointer px-1"
                        title="Remove attachment"
                      >
                        ×
                      </button>
                    </div>
                  </div>
                )}

                {/* Ephemeral Typing Indicator Bar (Obsidian Telemetry) */}
                {(() => {
                  const now = Date.now();
                  const prefix =
                    navMode === "dm" && activeContact?.pubkey
                      ? `dm:${canonPubkey(activeContact.pubkey)}`
                      : navMode === "server" && activeDeckId
                      ? `deck:${activeDeckId}:${activeChannel.toLowerCase()}:`
                      : "";
                  if (!prefix) return null;
                  const activeTypers = Object.entries(typingPeers)
                    .filter(([k, entry]) =>
                      entry.expiresAt > now && (navMode === "dm" ? k === prefix : k.startsWith(prefix))
                    )
                    .map(([, entry]) => entry.alias);
                  if (activeTypers.length === 0) return null;
                  const label =
                    activeTypers.length === 1
                      ? `${activeTypers[0]} is typing...`
                      : activeTypers.length === 2
                      ? `${activeTypers[0]}, ${activeTypers[1]} are typing...`
                      : `${activeTypers[0]}, ${activeTypers[1]} and ${activeTypers.length - 2} others are typing...`;
                  return (
                    <div className="px-4 pt-2 pb-0.5 flex items-center gap-2 text-[10px] font-mono text-cyan-300/80 tracking-wide">
                      <span className="inline-flex items-center gap-0.5" aria-hidden="true">
                        <span className="w-1 h-1 rounded-full bg-emerald-400 animate-bounce [animation-delay:0ms]" />
                        <span className="w-1 h-1 rounded-full bg-cyan-400 animate-bounce [animation-delay:120ms]" />
                        <span className="w-1 h-1 rounded-full bg-emerald-400 animate-bounce [animation-delay:240ms]" />
                      </span>
                      <span className="truncate">{label}</span>
                    </div>
                  );
                })()}

                <form
                  onSubmit={handleSendMessage}
                  className="p-3 sm:p-4 w-full max-w-5xl mx-auto flex items-center gap-2 sm:gap-3 min-w-0"
                >
                  <label
                    className={`px-2.5 py-2 rounded border font-mono text-[10px] uppercase tracking-wider ${
                      deckUploadAllowed
                        ? "bg-white/[0.03] hover:bg-white/[0.08] border-white/[0.08] text-cyan-400 cursor-pointer"
                        : "bg-white/[0.01] border-white/[0.05] text-slate-600 cursor-not-allowed opacity-60"
                    }`}
                    title={
                      deckUploadAllowed
                        ? "Attach file (up to 500 MB) — or paste / drag-and-drop"
                        : deckUploadDisabledReason
                    }
                  >
                    + FILE
                    <input
                      type="file"
                      className="hidden"
                      disabled={!deckUploadAllowed}
                      onChange={(e) => {
                        if (!deckUploadAllowed) return;
                        const f = e.target.files?.[0];
                        if (f) stageAttachmentFile(f);
                        e.currentTarget.value = "";
                      }}
                    />
                  </label>
                  <input
                    type="text"
                    value={inputText}
                    onChange={(e) => {
                      const next = e.target.value;
                      setInputText(next);
                      if (next.trim().length > 0) {
                        emitTyping(true);
                      } else {
                        emitTyping(false);
                      }
                    }}
                    onPaste={handleComposerPaste}
                    placeholder={
                      isDraggingFile
                        ? "Drop file to attach (max 500 MB)…"
                        : navMode === "dm" && activeContact
                        ? `Message ${activeContact.alias}… (Ctrl+K to switch, /shrug, /roll 1d20)`
                        : `Broadcast to #${activeChannel}… (Ctrl+K to switch, /shrug, /roll 1d20)`
                    }
                    className="flex-1 bg-black/50 border border-white/[0.1] rounded-md px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400 font-sans"
                  />
                  <select
                    value={messageExpirySecs}
                    onChange={(e) => setMessageExpirySecs(Number(e.target.value))}
                    title="Auto-expire message timer"
                    className={`px-2 py-2 rounded border font-mono text-[10px] uppercase cursor-pointer focus:outline-none ${
                      messageExpirySecs > 0
                        ? "bg-amber-500/15 border-amber-400/45 text-amber-300"
                        : "bg-white/[0.03] border-white/[0.08] text-slate-400"
                    }`}
                  >
                    <option value={0} className="bg-[#0b0e15] text-slate-300">⏱ Off</option>
                    <option value={30} className="bg-[#0b0e15] text-amber-300">⏱ 30s</option>
                    <option value={300} className="bg-[#0b0e15] text-amber-300">⏱ 5m</option>
                    <option value={3600} className="bg-[#0b0e15] text-amber-300">⏱ 1h</option>
                    <option value={86400} className="bg-[#0b0e15] text-amber-300">⏱ 24h</option>
                  </select>
                  <button
                    type="submit"
                    disabled={(!inputText.trim() && !pendingAttachment) || (Boolean(pendingAttachment) && fileTransferBusy)}
                    className={`px-5 py-2 rounded-md font-mono font-bold text-xs uppercase tracking-wider transition-all ${
                      (!inputText.trim() && !pendingAttachment) || (Boolean(pendingAttachment) && fileTransferBusy)
                        ? "bg-slate-700/60 text-slate-400 cursor-not-allowed"
                        : "bg-cyan-500 hover:bg-cyan-400 text-slate-950 cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.25)]"
                    }`}
                  >
                    {fileTransferBusy && pendingAttachment ? "SENDING…" : "SEND"}
                  </button>
                </form>
              </div>
              )}
            </>
          )}
        </main>
      </div>

      {/* MODAL: DIAL PEER URI */}
      {showAddContactModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={parseAndAddInvite}
            className="w-full max-w-md p-6 rounded-xl bg-[#0b0e15] border border-white/[0.12] shadow-2xl space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-mono font-bold text-white uppercase tracking-wider">
                + DIAL PEER CIRCUIT
              </h3>
              <button
                type="button"
                onClick={() => setShowAddContactModal(false)}
                className="text-xs font-mono text-slate-400 hover:text-white cursor-pointer"
              >
                [ESC]
              </button>
            </div>
            <div className="space-y-3">
              <div>
                <label className="text-[10px] font-mono text-slate-400 uppercase block mb-1">
                  CALLSIGN / ALIAS
                </label>
                <input
                  type="text"
                  value={manualAlias}
                  onChange={(e) => setManualAlias(e.target.value)}
                  placeholder="e.g. Lab Node / Friend"
                  className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-xs font-mono text-white"
                />
              </div>
              <div>
                <label className="text-[10px] font-mono text-slate-400 uppercase block mb-1">
                  NULLPOINT INVITE URI OR ONION ADDRESS
                </label>
                <input
                  type="text"
                  value={inviteInput}
                  onChange={(e) => setInviteInput(e.target.value)}
                  placeholder="nullpoint://ed25519_...@...onion"
                  className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-xs font-mono text-cyan-300"
                  required
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowAddContactModal(false)}
                className="px-3 py-1.5 rounded text-xs font-mono text-slate-400 hover:text-white cursor-pointer"
              >
                CANCEL
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 rounded bg-cyan-500 text-slate-950 font-mono font-bold text-xs uppercase cursor-pointer"
              >
                CONNECT CIRCUIT
              </button>
            </div>
          </form>
        </div>
      )}

      {/* MODAL: CREATE DECK */}
      {showCreateDeckModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateDeck}
            className="w-full max-w-xl p-6 rounded-xl bg-[#0b0e15] border border-white/[0.12] space-y-4"
          >
            <h3 className="text-sm font-mono font-bold text-white uppercase tracking-wider">
              + INITIALIZE NULLPOINT DECK
            </h3>

            {/* Transport Mode Picker */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setNewDeckMode("ghost")}
                className={`p-3 rounded-lg border text-left space-y-1.5 transition-all cursor-pointer ${
                  newDeckMode === "ghost"
                    ? "bg-emerald-500/15 border-emerald-400/60 shadow-[0_0_20px_rgba(16,185,129,0.18)]"
                    : "bg-black/40 border-white/[0.08] hover:border-white/20"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-bold text-emerald-300">
                    [GHOST DECK // TOR V3 ONION]
                  </span>
                  {newDeckMode === "ghost" && (
                    <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-emerald-400/20 text-emerald-200">
                      SELECTED
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-slate-300 leading-relaxed">
                  <span className="text-emerald-300 font-semibold">Maximum Anonymity:</span> 100% IP-hidden for host and all members. Zero DNS leaks. Text, roles, replies &amp; reactions only (no live voice/video).
                </p>
              </button>

              <button
                type="button"
                onClick={() => setNewDeckMode("live")}
                className={`p-3 rounded-lg border text-left space-y-1.5 transition-all cursor-pointer ${
                  newDeckMode === "live"
                    ? "bg-amber-500/15 border-amber-400/60 shadow-[0_0_20px_rgba(245,158,11,0.18)]"
                    : "bg-black/40 border-white/[0.08] hover:border-white/20"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-bold text-amber-300">
                    [LIVE DECK // IROH QUIC P2P]
                  </span>
                  {newDeckMode === "live" && (
                    <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-amber-400/20 text-amber-200">
                      SELECTED
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-slate-300 leading-relaxed">
                  <span className="text-amber-300 font-semibold">Low-Latency &amp; Media Ready:</span> Built for fast group chat and upcoming E2EE voice/screen-share. Warning: Direct QUIC connections can expose your IP address to the Deck host and room peers.
                </p>
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="text-[10px] font-mono text-slate-400 uppercase block mb-1">
                  DECK NAME
                </label>
                <input
                  type="text"
                  value={newDeckName}
                  onChange={(e) => setNewDeckName(e.target.value)}
                  placeholder="e.g. Obsidian Ops"
                  className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-xs font-mono text-white"
                  required
                />
              </div>
              <div>
                <label className="text-[10px] font-mono text-slate-400 uppercase block mb-1">
                  INITIAL CHANNELS (COMMA SEPARATED)
                </label>
                <input
                  type="text"
                  value={newDeckChannels}
                  onChange={(e) => setNewDeckChannels(e.target.value)}
                  placeholder="general, lobby"
                  className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-xs font-mono text-violet-200"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCreateDeckModal(false)}
                className="px-3 py-1.5 text-xs font-mono text-slate-400 cursor-pointer"
              >
                CANCEL
              </button>
              <button
                type="submit"
                className={`px-4 py-1.5 rounded font-mono font-bold text-xs uppercase cursor-pointer ${
                  newDeckMode === "ghost"
                    ? "bg-emerald-500 text-slate-950 hover:bg-emerald-400"
                    : "bg-amber-400 text-slate-950 hover:bg-amber-300"
                }`}
              >
                {newDeckMode === "ghost"
                  ? "LAUNCH GHOST DECK & COPY URI"
                  : "CREATE LIVE DECK & COPY URI"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* MODAL: JOIN DECK */}
      {showJoinDeckModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleJoinDeck}
            className="w-full max-w-lg p-6 rounded-xl bg-[#0b0e15] border border-white/[0.12] space-y-4"
          >
            <h3 className="text-sm font-mono font-bold text-white uppercase tracking-wider">
              + JOIN NULLPOINT DECK
            </h3>
            {joinDeckError && (
              <div className="p-2.5 rounded bg-rose-500/15 border border-rose-500/40 text-xs font-mono text-rose-300">
                {joinDeckError}
              </div>
            )}
            <div>
              <label className="text-[10px] font-mono text-slate-400 uppercase block mb-1">
                NULLPOINT DECK INVITE URI
              </label>
              <input
                type="text"
                value={joinDeckUri}
                onChange={(e) => setJoinDeckUri(e.target.value)}
                placeholder="nullpoint-deck://ghost/deck_...@...onion#..."
                className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-xs font-mono text-cyan-300"
                required
              />
            </div>

            {(() => {
              const preview = parseDeckInvitePreview(joinDeckUri);
              if (!preview) return null;
              if (preview.mode === "ghost") {
                return (
                  <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-400/40 space-y-1">
                    <div className="font-mono text-[11px] font-bold text-emerald-300">
                      TOR V3 GHOST DECK // 100% IP-HIDDEN
                    </div>
                    <p className="text-[11px] text-slate-300 leading-relaxed">
                      Zero clearnet IP or DNS exposure. This Deck dials{" "}
                      <span className="font-mono text-emerald-200 break-all">
                        {preview.hostEndpointId}
                      </span>{" "}
                      exclusively over embedded Arti Tor circuits.
                    </p>
                  </div>
                );
              }
              return (
                <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-400/50 space-y-1">
                  <div className="font-mono text-[11px] font-bold text-amber-300">
                    PRIVACY WARNING // LIVE IROH QUIC DECK
                  </div>
                  <p className="text-[11px] text-amber-100/90 leading-relaxed">
                    Direct <span className="font-mono text-amber-300">iroh</span> QUIC connections can
                    expose your real IP address to the Deck host and room peers. Only dial trusted rooms.
                  </p>
                </div>
              );
            })()}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowJoinDeckModal(false)}
                className="px-3 py-1.5 text-xs font-mono text-slate-400 cursor-pointer"
              >
                CANCEL
              </button>
              <button
                type="submit"
                disabled={joinDeckBusy}
                className="px-4 py-1.5 rounded bg-cyan-500 disabled:opacity-50 text-slate-950 font-mono font-bold text-xs uppercase cursor-pointer"
              >
                {joinDeckBusy
                  ? "SYNCING..."
                  : parseDeckInvitePreview(joinDeckUri)?.mode === "live"
                    ? "ACKNOWLEDGE IP RISK & JOIN"
                    : "DIAL OVER TOR & JOIN"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* MODAL: ADD DECK CHANNEL */}
      {showAddChannelModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const clean = newChannelName.trim().toLowerCase().replace(/\s+/g, "-");
              if (!clean || !activeDeckId) return;
              try {
                const updated = await invoke<VaultDeck>("add_deck_channel", {
                  deckId: activeDeckId,
                  channel: clean,
                });
                setDecks((prev) =>
                  prev.map((d) => (d.deck_id === updated.deck_id ? updated : d))
                );
                setNewChannelName("");
                setShowAddChannelModal(false);
                await handleSelectDeckChannel(updated.deck_id, clean);
              } catch (err) {
                pushToast({
                  title: "CHANNEL ERROR",
                  body: String(err),
                  kind: "server",
                });
              }
            }}
            className="w-full max-w-sm p-6 rounded-xl bg-[#0b0e15] border border-white/[0.12] space-y-4"
          >
            <h3 className="text-sm font-mono font-bold text-white uppercase tracking-wider">
              + ADD DECK CHANNEL
            </h3>
            <input
              type="text"
              value={newChannelName}
              onChange={(e) => setNewChannelName(e.target.value)}
              placeholder="channel-name"
              className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-xs font-mono text-white"
              required
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAddChannelModal(false)}
                className="px-3 py-1.5 text-xs font-mono text-slate-400 cursor-pointer"
              >
                CANCEL
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 rounded bg-violet-500 text-white font-mono font-bold text-xs uppercase cursor-pointer"
              >
                ADD
              </button>
            </div>
          </form>
        </div>
      )}

      {/* MODAL: DECK SETTINGS (GENERAL / ROLES / CHANNELS) */}
      {showEditDeckModal && editDeckId && (() => {
        const targetDeck = decks.find((d) => d.deck_id === editDeckId);
        const snap = deckPermissionsByDeck[editDeckId];
        const isLiveTarget = targetDeck?.transport_mode === "live";
        return (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveEditDeck}
            className="w-[min(94vw,42rem)] h-[min(86vh,720px)] max-w-full overflow-hidden flex flex-col p-4 sm:p-6 rounded-xl bg-[#0b0e15] border border-white/[0.12] space-y-4 font-mono"
          >
            <div className="flex items-center justify-between gap-2 flex-shrink-0">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider truncate">
                ⚙ DECK SETTINGS // {targetDeck?.name || editDeckName}
              </h3>
              <button
                type="button"
                onClick={() => setShowEditDeckModal(false)}
                className="text-xs text-slate-400 hover:text-white cursor-pointer flex-shrink-0"
              >
                [ESC]
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1 border-b border-white/[0.08] pb-2 flex-shrink-0">
              {(["general", "roles", "channels"] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setEditDeckTab(tab)}
                  className={`px-3 py-1.5 rounded text-[11px] uppercase font-bold cursor-pointer transition-all ${
                    editDeckTab === tab
                      ? "bg-violet-500/25 text-violet-200 border border-violet-400/50"
                      : "text-slate-400 hover:text-white border border-transparent"
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>

            <div className="flex-1 overflow-y-auto pr-1 space-y-3 text-xs">
              {editDeckTab === "general" && (
                <>
                  <div>
                    <label className="text-[10px] text-slate-400 uppercase block mb-1">
                      DECK NAME
                    </label>
                    <input
                      type="text"
                      value={editDeckName}
                      onChange={(e) => setEditDeckName(e.target.value)}
                      className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-white"
                      required
                    />
                  </div>
                  <div>
                    <label className="text-[10px] text-slate-400 uppercase block mb-1">
                      DESCRIPTION / MOTD
                    </label>
                    <textarea
                      rows={2}
                      value={editDeckDescription}
                      onChange={(e) => setEditDeckDescription(e.target.value)}
                      placeholder="Optional topic or room MOTD..."
                      className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.1] text-white resize-none"
                    />
                  </div>
                  <label className="flex items-center justify-between gap-3 p-3 rounded-lg bg-black/50 border border-white/[0.08] cursor-pointer">
                    <div>
                      <div className="text-xs font-bold text-white">Allow File Uploads</div>
                      <div className="text-[10px] text-slate-400">
                        Deck-wide switch. When disabled, non-owners cannot upload files even if granted by a role.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={editDeckAllowUploads}
                      onChange={(e) => setEditDeckAllowUploads(e.target.checked)}
                      className="w-4 h-4 accent-emerald-400 cursor-pointer"
                    />
                  </label>
                </>
              )}

              {editDeckTab === "roles" && (
                <div className="space-y-3">
                  <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                    {(snap?.roles || []).map((r) => (
                      <div
                        key={r.role_id}
                        className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-black/50 border border-white/[0.08]"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className="w-3 h-3 rounded-full flex-shrink-0 border border-white/20"
                            style={{ backgroundColor: r.color }}
                          />
                          <span className="font-bold truncate" style={{ color: r.color }}>
                            {r.name}
                          </span>
                          <span className="text-[9px] text-slate-500">pos {r.position}</span>
                        </div>
                        <div className="flex items-center gap-1.5 flex-shrink-0">
                          <button
                            type="button"
                            onClick={() => {
                              setRoleDraftId(r.role_id);
                              setRoleDraftName(r.name);
                              setRoleDraftColor(r.color);
                              setRoleDraftPosition(r.position);
                              setRoleDraftPerms({ ...r.permissions });
                            }}
                            className="px-2 py-0.5 rounded bg-white/[0.05] hover:bg-white/[0.1] border border-white/[0.1] text-[10px] text-cyan-300 cursor-pointer"
                          >
                            EDIT
                          </button>
                          {!BUILTIN_ROLE_IDS.has(r.role_id) && (
                            <button
                              type="button"
                              disabled={deckMgmtBusy}
                              onClick={() => handleDeleteRole(editDeckId, r.role_id)}
                              className="px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-[10px] text-rose-300 cursor-pointer"
                            >
                              DEL
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="p-3 rounded-lg bg-black/60 border border-violet-500/25 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-bold uppercase text-violet-300">
                        {roleDraftId ? "Edit Role" : "Create Custom Role"}
                      </span>
                      {roleDraftId && (
                        <button
                          type="button"
                          onClick={() => {
                            setRoleDraftId(null);
                            setRoleDraftName("");
                            setRoleDraftColor("#38bdf8");
                            setRoleDraftPosition(10);
                            setRoleDraftPerms({ ...DEFAULT_MEMBER_PERMS });
                          }}
                          className="text-[10px] text-slate-400 hover:text-white cursor-pointer"
                        >
                          [NEW]
                        </button>
                      )}
                    </div>
                    <div className="grid grid-cols-[1fr_auto_70px] gap-2 items-center">
                      <input
                        type="text"
                        value={roleDraftName}
                        onChange={(e) => setRoleDraftName(e.target.value)}
                        placeholder="Role name (e.g. DJ, VIP)..."
                        className="px-2.5 py-1.5 rounded bg-black/60 border border-white/[0.1] text-white"
                      />
                      <div className="flex items-center gap-1">
                        <input
                          type="color"
                          value={roleDraftColor}
                          onChange={(e) => setRoleDraftColor(e.target.value)}
                          className="w-7 h-7 rounded bg-transparent border border-white/[0.1] cursor-pointer"
                        />
                        <input
                          type="text"
                          value={roleDraftColor}
                          onChange={(e) => setRoleDraftColor(e.target.value)}
                          className="w-20 px-1.5 py-1 rounded bg-black/60 border border-white/[0.1] text-[10px] text-slate-200"
                        />
                      </div>
                      <input
                        type="number"
                        value={roleDraftPosition}
                        onChange={(e) => setRoleDraftPosition(Number(e.target.value) || 0)}
                        className="px-2 py-1.5 rounded bg-black/60 border border-white/[0.1] text-white text-[10px]"
                        title="Role sort position"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-1.5">
                      {PERMISSION_KEYS.map(({ key, label }) => (
                        <label
                          key={key}
                          className="flex items-center gap-2 px-2 py-1 rounded bg-white/[0.02] border border-white/[0.05] text-[10px] text-slate-200 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            disabled={roleDraftId === "owner"}
                            checked={roleDraftPerms[key]}
                            onChange={(e) =>
                              setRoleDraftPerms((prev) => ({
                                ...prev,
                                [key]: e.target.checked,
                              }))
                            }
                            className="accent-emerald-400 cursor-pointer"
                          />
                          <span>{label}</span>
                        </label>
                      ))}
                    </div>
                    <button
                      type="button"
                      disabled={deckMgmtBusy || !roleDraftName.trim()}
                      onClick={handleSaveRoleDraft}
                      className="w-full py-1.5 rounded bg-violet-500/25 hover:bg-violet-500/35 disabled:opacity-40 border border-violet-400/50 text-violet-100 text-[10px] font-bold uppercase cursor-pointer"
                    >
                      {roleDraftId ? "Save Role Changes" : "+ Create Role"}
                    </button>
                  </div>
                </div>
              )}

              {editDeckTab === "channels" && (
                <div className="space-y-4">
                  <div className="space-y-1.5">
                    <label className="text-[10px] text-slate-400 uppercase block">
                      TEXT CHANNELS ({editDeckChannels.length})
                    </label>
                    <div className="max-h-36 overflow-y-auto space-y-1.5 pr-1">
                      {editDeckChannels.map((ch, idx) => (
                        <div key={idx} className="flex items-center gap-1.5">
                          <span className="text-slate-500">#</span>
                          <input
                            type="text"
                            value={ch}
                            onChange={(e) => {
                              const val = e.target.value;
                              setEditDeckChannels((prev) =>
                                prev.map((item, i) => (i === idx ? val : item))
                              );
                            }}
                            className="flex-1 px-2 py-1 rounded bg-black/60 border border-white/[0.1] text-white"
                          />
                          <button
                            type="button"
                            disabled={editDeckChannels.length <= 1}
                            onClick={() =>
                              setEditDeckChannels((prev) => prev.filter((_, i) => i !== idx))
                            }
                            className="px-2 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 disabled:opacity-30 text-rose-300 border border-rose-500/30 cursor-pointer text-[10px]"
                            title="Remove text channel"
                          >
                            ✕
                          </button>
                        </div>
                      ))}
                    </div>
                    <div className="flex items-center gap-1.5 pt-1">
                      <input
                        type="text"
                        value={editNewChannelName}
                        onChange={(e) => setEditNewChannelName(e.target.value)}
                        placeholder="add-text-channel..."
                        className="flex-1 px-2.5 py-1.5 rounded bg-black/60 border border-white/[0.1] text-white"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          const clean = editNewChannelName
                            .trim()
                            .toLowerCase()
                            .replace(/\s+/g, "-");
                          if (!clean || editDeckChannels.includes(clean)) return;
                          setEditDeckChannels((prev) => [...prev, clean]);
                          setEditNewChannelName("");
                        }}
                        className="px-2.5 py-1.5 rounded bg-violet-500/20 hover:bg-violet-500/30 border border-violet-500/40 text-violet-200 cursor-pointer text-[10px]"
                      >
                        + ADD
                      </button>
                    </div>
                  </div>

                  {isLiveTarget && (
                    <div className="space-y-1.5 pt-2 border-t border-white/[0.08]">
                      <label className="text-[10px] text-emerald-400 uppercase block">
                        VOICE CHANNELS ({editDeckVoiceChannels.length})
                      </label>
                      <div className="max-h-36 overflow-y-auto space-y-1.5 pr-1">
                        {editDeckVoiceChannels.map((vc) => (
                          <div key={vc} className="flex items-center justify-between gap-1.5 px-2 py-1 rounded bg-black/60 border border-emerald-500/20">
                            <span className="text-emerald-200">🔊 {vc}</span>
                            <button
                              type="button"
                              disabled={editDeckVoiceChannels.length <= 1}
                              onClick={() => handleDeleteVoiceChannel(editDeckId, vc)}
                              className="px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 disabled:opacity-30 text-rose-300 border border-rose-500/30 cursor-pointer text-[10px]"
                              title="Remove voice channel"
                            >
                              ✕
                            </button>
                          </div>
                        ))}
                      </div>
                      <div className="flex items-center gap-1.5 pt-1">
                        <input
                          type="text"
                          value={editNewVoiceChannelName}
                          onChange={(e) => setEditNewVoiceChannelName(e.target.value)}
                          placeholder="gaming, music, lobby..."
                          className="flex-1 px-2.5 py-1.5 rounded bg-black/60 border border-emerald-500/20 text-white"
                        />
                        <button
                          type="button"
                          onClick={() => handleAddVoiceChannel(editDeckId, editNewVoiceChannelName)}
                          className="px-2.5 py-1.5 rounded bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/40 text-emerald-200 cursor-pointer text-[10px]"
                        >
                          + ADD VOICE
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="pt-2 border-t border-white/[0.08] flex items-center justify-between gap-2">
              {targetDeck?.is_host ? (
                !confirmDeleteDeck ? (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteDeck(true)}
                    className="px-3 py-1.5 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-300 text-xs cursor-pointer"
                  >
                    DELETE DECK
                  </button>
                ) : (
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={deckMgmtBusy}
                      onClick={() => handleDeleteDeck(editDeckId)}
                      className="px-2.5 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white font-bold text-[10px] cursor-pointer"
                    >
                      CONFIRM DELETE DECK
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteDeck(false)}
                      className="px-2 py-1 text-[10px] text-slate-400 cursor-pointer"
                    >
                      NO
                    </button>
                  </div>
                )
              ) : (
                <span className="text-[10px] text-slate-500">
                  Roles & settings sync live via host.
                </span>
              )}
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowEditDeckModal(false)}
                  className="px-3 py-1.5 text-xs text-slate-400 cursor-pointer"
                >
                  CANCEL
                </button>
                <button
                  type="submit"
                  disabled={deckMgmtBusy}
                  className="px-4 py-1.5 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs uppercase cursor-pointer"
                >
                  SAVE CHANGES
                </button>
              </div>
            </div>
          </form>
        </div>
        );
      })()}

      {/* MODAL: EXPORT / INSPECT IDENTITY KEYS */}
      {voiceSession && (() => {
        const myCp = canonPubkey(account?.pubkey || identity?.pubkey);
        const localMuted = voiceSession.muted || voiceSession.deafened;
        const localSpeaking = !localMuted && speakingPubkeys.has(myCp);
        const anySpeaking = speakingPubkeys.size > 0;
        return (
        <div
          className={`fixed bottom-4 right-4 z-40 w-80 p-3 rounded-xl bg-[#0b0f17]/95 backdrop-blur-xl border shadow-[0_12px_32px_rgba(0,0,0,0.8)] font-mono space-y-2 transition-all ${
            anySpeaking
              ? "border-emerald-400/75 shadow-[0_12px_32px_rgba(0,0,0,0.8),0_0_16px_rgba(52,211,153,0.18)]"
              : "border-emerald-400/40"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <span
                className={`w-2.5 h-2.5 rounded-full flex-shrink-0 transition-all ${
                  localSpeaking
                    ? "bg-emerald-400 ring-2 ring-emerald-400 shadow-[0_0_10px_#34d399] animate-pulse"
                    : localMuted
                    ? "bg-rose-400/80 ring-1 ring-rose-400/40"
                    : anySpeaking
                    ? "bg-emerald-400/80 ring-2 ring-emerald-400/50"
                    : "bg-emerald-500/70"
                }`}
              />
              <div className="min-w-0">
                <div className="text-[10px] font-bold text-emerald-300 uppercase tracking-wider truncate">
                  VOICE // #{voiceSession.channel}
                </div>
                <div className="text-[9px] text-slate-400 truncate">
                  {voiceSession.deafened
                    ? "DEAFENED · "
                    : voiceSession.muted
                    ? "MUTED · "
                    : ""}
                  E2EE iroh QUIC · {voiceSession.participants.length} peer(s)
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={handleLeaveVoice}
              className="px-2 py-1 rounded bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 text-[10px] uppercase cursor-pointer"
            >
              LEAVE
            </button>
          </div>
          {voiceMicError && (
            <div className="text-[10px] text-amber-300">{voiceMicError}</div>
          )}
          <div className="flex gap-2">
            <button
              type="button"
              onClick={handleToggleVoiceMute}
              className={`flex-1 py-1.5 rounded border text-[10px] font-bold uppercase cursor-pointer ${
                voiceSession.muted
                  ? "bg-rose-500/20 border-rose-400/40 text-rose-300"
                  : "bg-white/[0.05] hover:bg-white/[0.1] border-white/[0.1] text-slate-200"
              }`}
            >
              {voiceSession.muted ? "UNMUTE" : "MUTE"}
            </button>
            <button
              type="button"
              onClick={handleToggleVoiceDeafen}
              className={`flex-1 py-1.5 rounded border text-[10px] font-bold uppercase cursor-pointer ${
                voiceSession.deafened
                  ? "bg-amber-500/20 border-amber-400/40 text-amber-300"
                  : "bg-white/[0.05] hover:bg-white/[0.1] border-white/[0.1] text-slate-200"
              }`}
            >
              {voiceSession.deafened ? "UNDEAFEN" : "DEAFEN"}
            </button>
          </div>
          {(() => {
            const vDeck = decks.find((d) => d.deck_id === voiceSession.deck_id);
            const isGhostVoice = !vDeck || vDeck.transport_mode === "ghost";
            const snap = deckPermissionsByDeck[voiceSession.deck_id];
            const mems = deckMembers[voiceSession.deck_id] || [];
            const perms = resolveEffectivePermissions(vDeck, snap, mems, myPubkeyNormalized);
            const canStream = !isGhostVoice && perms.stream_video;
            const streamTip = isGhostVoice
              ? "Ghost Decks are strictly text-only"
              : !perms.stream_video
                ? "Missing Stream Video permission"
                : undefined;
            const remoteTiles = Object.values(remoteVideoFrames).filter(
              (f) => f.deck_id === voiceSession.deck_id && f.channel === voiceSession.channel
            );
            return (
              <>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={!canStream && !cameraOn}
                    onClick={toggleCameraShare}
                    title={streamTip || (cameraOn ? "Stop Camera" : "Share Camera (E2EE)")}
                    className={`flex-1 py-1.5 rounded border text-[10px] font-bold uppercase ${
                      cameraOn
                        ? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200 cursor-pointer"
                        : !canStream
                          ? "bg-white/[0.02] border-white/[0.06] text-slate-600 cursor-not-allowed"
                          : "bg-white/[0.05] hover:bg-white/[0.1] border-white/[0.1] text-slate-200 cursor-pointer"
                    }`}
                  >
                    {cameraOn ? "CAM ON" : "CAM"}
                  </button>
                  <button
                    type="button"
                    disabled={!canStream && !screenSharing}
                    onClick={toggleScreenShare}
                    title={streamTip || (screenSharing ? "Stop Screen Share" : "Share Screen (E2EE)")}
                    className={`flex-1 py-1.5 rounded border text-[10px] font-bold uppercase inline-flex items-center justify-center gap-1.5 ${
                      screenSharing
                        ? "bg-rose-500/20 border-rose-400/60 text-rose-200 cursor-pointer animate-pulse"
                        : !canStream
                          ? "bg-white/[0.02] border-white/[0.06] text-slate-600 cursor-not-allowed"
                          : "bg-white/[0.05] hover:bg-white/[0.1] border-white/[0.1] text-slate-200 cursor-pointer"
                    }`}
                  >
                    {screenSharing ? (
                      <>
                        <span className="w-1.5 h-1.5 rounded-full bg-rose-400 shadow-[0_0_6px_#fb7185]" />
                        <span>SHARING SCREEN</span>
                      </>
                    ) : (
                      "SCREEN"
                    )}
                  </button>
                </div>
                {(remoteTiles.length > 0 || screenSharing) && (
                  <div className="grid grid-cols-1 gap-1.5 pt-1">
                    {screenSharing && (
                      <div className="relative rounded-lg overflow-hidden border border-rose-400/50 bg-black min-h-[112px] flex items-center justify-center">
                        {localScreenPreview && localScreenPreview.deck_id === voiceSession.deck_id ? (
                          <img
                            src={`data:image/jpeg;base64,${localScreenPreview.data_b64}`}
                            alt="Your shared screen preview"
                            className="w-full h-36 object-contain bg-black"
                          />
                        ) : localScreenError ? (
                          <span className="px-2 text-center text-[9px] font-mono text-rose-300 break-words">
                            {localScreenError}
                          </span>
                        ) : (
                          <span className="text-[10px] font-mono text-slate-400 animate-pulse">
                            Capturing screen frame…
                          </span>
                        )}
                        <div className="absolute bottom-1 left-1.5 px-1.5 py-0.5 rounded bg-black/80 border border-rose-400/40 text-[9px] text-rose-200 uppercase">
                          YOU · SCREEN
                        </div>
                        <button
                          type="button"
                          onClick={toggleScreenShare}
                          className="absolute top-1 right-1.5 px-1.5 py-0.5 rounded bg-rose-600/90 hover:bg-rose-500 border border-rose-300/50 text-[8px] font-bold text-white uppercase cursor-pointer"
                        >
                          Stop Sharing
                        </button>
                      </div>
                    )}
                    {remoteTiles.map((tile) => (
                      <div
                        key={`${tile.sender_pubkey}:${tile.kind}`}
                        className="relative rounded-lg overflow-hidden border border-cyan-500/30 bg-black"
                      >
                        <img
                          src={`data:image/jpeg;base64,${tile.data_b64}`}
                          alt={`${tile.sender_alias} ${tile.kind}`}
                          className="w-full h-36 object-contain bg-black"
                        />
                        <div className="absolute bottom-1 left-1.5 px-1.5 py-0.5 rounded bg-black/75 border border-white/[0.1] text-[9px] text-cyan-200 uppercase">
                          {tile.sender_alias} · {tile.kind}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            );
          })()}
        </div>
        );
      })()}

      {/* CTRL+K QUICK SWITCHER */}
      {showQuickSwitcher && (() => {
        const q = quickSwitcherQuery.trim().toLowerCase();
        const items: Array<{ key: string; label: string; sub: string; run: () => void }> = [];
        for (const c of contacts) {
          items.push({
            key: `dm:${c.pubkey || c.addr}`,
            label: c.alias,
            sub: "Direct Message",
            run: () => handleSelectContact(c),
          });
        }
        for (const d of decks) {
          for (const ch of d.channels) {
            items.push({
              key: `deck:${d.deck_id}:${ch}`,
              label: `#${ch}`,
              sub: `${d.name} (${d.transport_mode.toUpperCase()})`,
              run: () => handleSelectDeckChannel(d.deck_id, ch),
            });
          }
        }
        const settingsTabs: Array<{ id: SettingsTabId; label: string }> = [
          { id: "account", label: "Settings: Account & Security" },
          { id: "audio", label: "Settings: Voice & Audio" },
          { id: "notifications", label: "Settings: Notifications" },
          { id: "system", label: "Settings: System & Tray" },
          { id: "linking", label: "Settings: Device Linking" },
          { id: "about", label: "Settings: About" },
        ];
        for (const st of settingsTabs) {
          items.push({
            key: `set:${st.id}`,
            label: st.label,
            sub: "Settings Hub",
            run: () => {
              setSettingsTab(st.id);
              setShowExportModal(true);
            },
          });
        }
        const filtered = q
          ? items.filter(
              (it) => it.label.toLowerCase().includes(q) || it.sub.toLowerCase().includes(q)
            )
          : items.slice(0, 12);
        const safeIdx = filtered.length > 0 ? Math.min(quickSwitcherIndex, filtered.length - 1) : 0;

        return (
          <div
            className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-start justify-center pt-[14vh] p-4"
            onMouseDown={(e) => {
              if (e.target === e.currentTarget) setShowQuickSwitcher(false);
            }}
          >
            <div className="w-full max-w-md rounded-xl bg-[#0b0e15] border border-cyan-500/35 shadow-2xl overflow-hidden font-mono">
              <input
                type="text"
                autoFocus
                value={quickSwitcherQuery}
                onChange={(e) => {
                  setQuickSwitcherQuery(e.target.value);
                  setQuickSwitcherIndex(0);
                }}
                onKeyDown={(e) => {
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    setQuickSwitcherIndex((i) => Math.min(filtered.length - 1, i + 1));
                  } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    setQuickSwitcherIndex((i) => Math.max(0, i - 1));
                  } else if (e.key === "Enter" && filtered[safeIdx]) {
                    e.preventDefault();
                    filtered[safeIdx].run();
                    setShowQuickSwitcher(false);
                  }
                }}
                placeholder="Jump to DM, Deck channel, or Settings tab… (Esc)"
                className="w-full px-4 py-3 bg-black/60 border-b border-white/[0.08] text-xs text-white placeholder-slate-500 focus:outline-none"
              />
              <div className="max-h-72 overflow-y-auto p-1.5 space-y-0.5">
                {filtered.length === 0 ? (
                  <div className="px-3 py-4 text-center text-xs text-slate-500">
                    No matching destinations.
                  </div>
                ) : (
                  filtered.map((it, idx) => (
                    <button
                      key={it.key}
                      type="button"
                      onClick={() => {
                        it.run();
                        setShowQuickSwitcher(false);
                      }}
                      className={`w-full px-3 py-2 rounded-lg text-left flex items-center justify-between gap-2 text-xs cursor-pointer ${
                        idx === safeIdx
                          ? "bg-cyan-500/20 text-cyan-200 border border-cyan-500/35"
                          : "text-slate-300 hover:bg-white/[0.05] border border-transparent"
                      }`}
                    >
                      <span className="truncate font-semibold">{it.label}</span>
                      <span className="text-[10px] text-slate-500 flex-shrink-0">{it.sub}</span>
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>
        );
      })()}

      <SettingsModal
        open={showExportModal}
        activeTab={settingsTab}
        onChangeTab={setSettingsTab}
        onClose={() => setShowExportModal(false)}
        logo={<NullPointLogo className="w-full h-full max-w-[32px] max-h-[32px]" />}
        appVersion={appVersion}
        account={account}
        identity={identity}
        irohEndpointId={irohEndpointId}
        strictNoDnsIroh={strictNoDnsIroh}
        privacySaving={privacySaving}
        onToggleStrictNoDns={handleToggleStrictNoDns}
        closeToTray={closeToTray}
        autostartEnabled={autostartEnabled}
        traySettingsSaving={traySettingsSaving}
        onToggleCloseToTray={handleToggleCloseToTray}
        onToggleAutostart={handleToggleAutostart}
        copiedKey={copiedKey}
        onCopyInvite={copyMyInvite}
        onOpenRestoreAuth={() => {
          setShowExportModal(false);
          setAuthTab("import");
          setUsernameInput(account?.username || "");
          setShowAuthModal(true);
        }}
        settings={appPrefs}
        onUpdateSettings={setAppPrefs}
        senderLinkUriInput={senderLinkUriInput}
        onChangeSenderLinkUri={setSenderLinkUriInput}
        senderLinkSasInfo={senderLinkSasInfo}
        senderLinkBusy={senderLinkBusy}
        senderLinkError={senderLinkError}
        senderLinkDone={senderLinkDone}
        linkNowMs={linkNowMs}
        onInitiateSenderLink={handleInitiateSenderLink}
        onConfirmSenderTransfer={handleConfirmSenderTransfer}
        onResetSenderLink={() => {
          setSenderLinkUriInput("");
          setSenderLinkSasInfo(null);
          setSenderLinkError("");
          setSenderLinkDone(false);
        }}
      />

      {/* INITIAL BOOT / LOADING SPLASH */}
      {!vaultChecked && (
        <div className="fixed inset-0 z-50 bg-[#050608]/95 backdrop-blur-md flex flex-col items-center justify-center gap-4 font-mono">
          <div className="relative">
            <NullPointLogo className="w-20 h-20 drop-shadow-[0_0_25px_rgba(6,182,212,0.55)] animate-pulse" />
          </div>
          <div className="text-xs font-bold tracking-widest text-white uppercase">
            NULLPOINT <span className="text-cyan-400">v{appVersion}</span>
          </div>
          <div className="text-[10px] text-cyan-400/80 uppercase tracking-widest">
            INITIALIZING ARGON2ID VAULT &amp; TOR ENGINE...
          </div>
        </div>
      )}

      {/* MODAL: ENCRYPTED VAULT UNLOCK / SIGNUP / RECOVERY */}
      {showAuthModal && (
        <div className="fixed inset-0 z-50 bg-black/90 backdrop-blur-md flex items-center justify-center p-4">
          <div
            className={`w-full ${
              authTab === "link" ? "max-w-lg" : "max-w-md"
            } p-6 rounded-xl bg-[#0b0e15] border border-cyan-500/30 shadow-2xl space-y-5 font-mono`}
          >
            <div className="flex items-start gap-4">
              <NullPointLogo className="w-14 h-14 drop-shadow-[0_0_18px_rgba(6,182,212,0.5)] flex-shrink-0" />
              <div>
                <div className="text-[10px] text-cyan-400 uppercase tracking-widest">
                  // ARGON2ID + CHACHA20-POLY1305 VAULT
                </div>
                <h2 className="text-lg font-bold text-white mt-1">
                  {authTab === "unlock"
                    ? "UNLOCK NULLPOINT"
                    : authTab === "new"
                    ? "CREATE ACCOUNT"
                    : authTab === "link"
                    ? "LINK EXISTING DEVICE (QR)"
                    : "RECOVER ACCOUNT"}
                </h2>
                <p className="text-[11px] text-slate-400 mt-1">
                  Zero central servers. Your password encrypts your private signing key locally and works with any password manager.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap gap-2 border-b border-white/[0.08] pb-2">
              {existingProfile && (
                <button
                  type="button"
                  onClick={() => {
                    setAuthError("");
                    setAuthTab("unlock");
                  }}
                  className={`px-3 py-1 rounded text-xs uppercase cursor-pointer ${
                    authTab === "unlock"
                      ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                      : "text-slate-400"
                  }`}
                >
                  UNLOCK
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setAuthError("");
                  setAuthTab("new");
                }}
                className={`px-3 py-1 rounded text-xs uppercase cursor-pointer ${
                  authTab === "new"
                    ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                    : "text-slate-400"
                }`}
              >
                NEW ACCOUNT
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthError("");
                  setAuthTab("import");
                }}
                className={`px-3 py-1 rounded text-xs uppercase cursor-pointer ${
                  authTab === "import"
                    ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                    : "text-slate-400"
                }`}
              >
                RECOVER
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthError("");
                  setAuthTab("link");
                  handleStartLinkReceiver();
                }}
                className={`px-3 py-1 rounded text-xs uppercase cursor-pointer ${
                  authTab === "link"
                    ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                    : "text-slate-400"
                }`}
              >
                LINK DEVICE (QR)
              </button>
            </div>

            {authError && (
              <div className="p-2.5 rounded bg-rose-500/15 border border-rose-500/40 text-xs text-rose-300">
                {authError}
              </div>
            )}

            {authTab === "unlock" && existingProfile && (
              <form onSubmit={handleUnlockAccount} className="space-y-3">
                <div className="p-3 rounded bg-black/50 border border-white/[0.08]">
                  <div className="text-[10px] text-slate-400 uppercase">LOCAL IDENTITY</div>
                  <div className="text-sm font-bold text-cyan-300 mt-0.5">
                    {existingProfile.account_tag}
                  </div>
                </div>
                <input
                  type="text"
                  name="username"
                  autoComplete="username"
                  value={existingProfile.username}
                  readOnly
                  className="hidden"
                />
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">
                    MASTER PASSWORD
                  </label>
                  <input
                    type="password"
                    name="password"
                    autoComplete="current-password"
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="Enter master password (or auto-fill)..."
                    className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                    required
                    autoFocus
                  />
                </div>
                <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={rememberOnDevice}
                    onChange={(e) => setRememberOnDevice(e.target.checked)}
                    className="accent-cyan-400"
                  />
                  Keep me signed in on this PC (OS Keyring)
                </label>
                <button
                  type="submit"
                  disabled={authBusy}
                  className="w-full py-2.5 rounded bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs uppercase tracking-wider cursor-pointer"
                >
                  {authBusy ? "DERIVING KEY (ARGON2ID)..." : "UNLOCK VAULT"}
                </button>
                {hwUnlockStatus?.enrolled && (
                  <button
                    type="button"
                    disabled={authBusy}
                    onClick={handleUnlockWithHardwareKey}
                    className="w-full py-2 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/40 disabled:opacity-50 text-emerald-200 font-bold text-[11px] uppercase tracking-wider cursor-pointer"
                  >
                    UNLOCK WITH {hwUnlockStatus.label || "YUBIKEY / FIDO2"}
                  </button>
                )}
              </form>
            )}

            {authTab === "new" && (
              <form onSubmit={handleCreateAccount} className="space-y-3">
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">
                    USERNAME
                  </label>
                  <input
                    type="text"
                    name="username"
                    autoComplete="username"
                    value={usernameInput}
                    onChange={(e) => setUsernameInput(e.target.value)}
                    placeholder="mvoorhies"
                    className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                    required
                  />
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">
                    MASTER PASSWORD (MIN 10 CHARS)
                  </label>
                  <input
                    type="password"
                    name="new-password"
                    autoComplete="new-password"
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="Use a password manager to generate..."
                    className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                    minLength={10}
                    required
                  />
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">
                    CONFIRM MASTER PASSWORD
                  </label>
                  <input
                    type="password"
                    name="confirm-password"
                    autoComplete="new-password"
                    value={confirmPasswordInput}
                    onChange={(e) => setConfirmPasswordInput(e.target.value)}
                    placeholder="Repeat password..."
                    className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                    minLength={10}
                    required
                  />
                </div>
                <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={rememberOnDevice}
                    onChange={(e) => setRememberOnDevice(e.target.checked)}
                    className="accent-cyan-400"
                  />
                  Keep me signed in on this PC (OS Keyring)
                </label>
                <button
                  type="submit"
                  disabled={authBusy}
                  className="w-full py-2.5 rounded bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs uppercase tracking-wider cursor-pointer"
                >
                  {authBusy ? "ENCRYPTING VAULT..." : "CREATE ENCRYPTED ACCOUNT"}
                </button>
              </form>
            )}

            {authTab === "import" && (
              <form onSubmit={handleImportAccount} className="space-y-3">
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">
                    RECOVERY KIT URI OR 12-WORD PHRASE
                  </label>
                  <textarea
                    value={secretKeyInput}
                    onChange={(e) => setSecretKeyInput(e.target.value)}
                    placeholder="Paste nullpoint-recovery://... token or 12 recovery words..."
                    rows={3}
                    className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-cyan-300"
                    required
                  />
                </div>
                {secretKeyInput.trim().startsWith("nullpoint-recovery://") && (
                  <div>
                    <label className="text-[10px] text-slate-400 uppercase block mb-1">
                      ORIGINAL RECOVERY PASSWORD
                    </label>
                    <input
                      type="password"
                      value={recoveryPasswordInput}
                      onChange={(e) => setRecoveryPasswordInput(e.target.value)}
                      placeholder="Password that encrypted this recovery kit..."
                      className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                      required
                    />
                  </div>
                )}
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">
                    DISPLAY USERNAME (OPTIONAL)
                  </label>
                  <input
                    type="text"
                    name="username"
                    autoComplete="username"
                    value={usernameInput}
                    onChange={(e) => setUsernameInput(e.target.value)}
                    placeholder="Leave blank to keep original username"
                    className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                  />
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 uppercase block mb-1">
                    NEW LOCAL MASTER PASSWORD (MIN 10 CHARS)
                  </label>
                  <input
                    type="password"
                    name="new-password"
                    autoComplete="new-password"
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="Set password for this device..."
                    className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                    minLength={10}
                    required
                  />
                </div>
                <button
                  type="submit"
                  disabled={authBusy}
                  className="w-full py-2.5 rounded bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs uppercase tracking-wider cursor-pointer"
                >
                  {authBusy ? "RESTORING IDENTITY..." : "RESTORE & LOCK VAULT"}
                </button>
              </form>
            )}

            {authTab === "link" && (
              <div className="space-y-3">
                {linkReceiverError && (
                  <div className="p-2.5 rounded bg-rose-500/15 border border-rose-500/40 text-xs text-rose-300">
                    {linkReceiverError}
                  </div>
                )}

                {linkReceiverBundle ? (
                  <form onSubmit={handleFinalizeLinkedVault} className="space-y-3">
                    <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-400/40 text-xs space-y-1">
                      <div className="font-bold text-emerald-300 uppercase">
                        ✓ ENCRYPTED VAULT RECEIVED ({linkReceiverBundle.account_tag})
                      </div>
                      <div className="text-[11px] text-slate-300">
                        {linkReceiverBundle.contacts_count} contacts ·{" "}
                        {linkReceiverBundle.messages_count} messages ·{" "}
                        {linkReceiverBundle.decks_count} decks
                      </div>
                    </div>
                    <div>
                      <label className="text-[10px] text-slate-400 uppercase block mb-1">
                        SET LOCAL MASTER PASSWORD (MIN 10 CHARS)
                      </label>
                      <input
                        type="password"
                        value={linkLocalPassword}
                        onChange={(e) => setLinkLocalPassword(e.target.value)}
                        placeholder="Encrypt imported vault on this device..."
                        className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                        minLength={10}
                        required
                      />
                    </div>
                    <div>
                      <label className="text-[10px] text-slate-400 uppercase block mb-1">
                        CONFIRM LOCAL MASTER PASSWORD
                      </label>
                      <input
                        type="password"
                        value={linkLocalPasswordConfirm}
                        onChange={(e) => setLinkLocalPasswordConfirm(e.target.value)}
                        placeholder="Repeat password..."
                        className="w-full px-3 py-2 rounded bg-black/60 border border-white/[0.12] text-xs text-white"
                        minLength={10}
                        required
                      />
                    </div>
                    <label className="flex items-center gap-2 text-[11px] text-amber-300 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={ephemeralLinkOnly}
                        onChange={(e) => setEphemeralLinkOnly(e.target.checked)}
                        className="accent-amber-400"
                      />
                      Ephemeral Session (RAM-only — do not write vault to disk)
                    </label>
                    <label
                      className={`flex items-center gap-2 text-[11px] cursor-pointer select-none ${
                        ephemeralLinkOnly ? "text-slate-500 opacity-60" : "text-slate-300"
                      }`}
                    >
                      <input
                        type="checkbox"
                        disabled={ephemeralLinkOnly}
                        checked={ephemeralLinkOnly ? false : rememberOnDevice}
                        onChange={(e) => setRememberOnDevice(e.target.checked)}
                        className="accent-cyan-400"
                      />
                      Keep me signed in on this PC (OS Keyring)
                    </label>
                    <button
                      type="submit"
                      disabled={linkReceiverBusy}
                      className="w-full py-2.5 rounded bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-xs uppercase tracking-wider cursor-pointer"
                    >
                      {linkReceiverBusy
                        ? "ENCRYPTING & UNLOCKING..."
                        : ephemeralLinkOnly
                          ? "OPEN RAM-ONLY SESSION"
                          : "ENCRYPT & ENTER NULLPOINT"}
                    </button>
                  </form>
                ) : linkReceiverSas ? (
                  <div className="p-4 rounded-lg bg-black/60 border border-emerald-400/40 text-center space-y-2">
                    <div className="text-[10px] text-emerald-400 uppercase tracking-widest">
                      COMPARE 6-DIGIT SAS CODE
                    </div>
                    <div className="text-3xl font-bold tracking-[0.22em] text-cyan-300 select-all">
                      {linkReceiverSas}
                    </div>
                    <p className="text-[11px] text-slate-300">
                      Confirm this exact code on your existing device (Settings → Link New Device) to authorize transfer.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {linkReceiver ? (
                      <>
                        <div className="flex flex-col items-center gap-3 p-4 rounded-lg bg-black/60 border border-white/[0.1]">
                          <div className="p-2 rounded-lg bg-white">
                            <QRCodeSVG
                              value={linkReceiver.link_uri}
                              size={168}
                              bgColor="#ffffff"
                              fgColor="#050608"
                              level="M"
                            />
                          </div>
                          <div className="flex items-center gap-2 text-[10px] uppercase">
                            <span className="px-2 py-0.5 rounded bg-violet-500/15 border border-violet-400/40 text-violet-300">
                              {linkReceiver.transport === "tor"
                                ? "TOR V3 EPHEMERAL"
                                : "LOCAL LOOPBACK"}
                            </span>
                            <span className="text-slate-400">
                              Expires in{" "}
                              {Math.max(
                                0,
                                Math.ceil((linkReceiver.expires_at_ms - linkNowMs) / 1000)
                              )}
                              s
                            </span>
                          </div>
                        </div>
                        <div className="space-y-1.5">
                          <div className="text-[10px] text-slate-400 uppercase">
                            OR PASTE THIS URI IN SETTINGS → LINK NEW DEVICE
                          </div>
                          <div className="flex gap-2">
                            <input
                              type="text"
                              readOnly
                              value={linkReceiver.link_uri}
                              className="flex-1 px-2.5 py-1.5 rounded bg-black/60 border border-white/[0.1] text-[10px] text-cyan-300 font-mono"
                            />
                            <button
                              type="button"
                              onClick={() => {
                                navigator.clipboard.writeText(linkReceiver.link_uri);
                                setLinkReceiverCopied(true);
                                setTimeout(() => setLinkReceiverCopied(false), 2000);
                              }}
                              className="px-2.5 py-1.5 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 text-[10px] uppercase cursor-pointer"
                            >
                              {linkReceiverCopied ? "COPIED" : "COPY"}
                            </button>
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={linkReceiverBusy}
                          onClick={handleStartLinkReceiver}
                          className="w-full py-2 rounded bg-white/[0.06] hover:bg-white/[0.1] border border-white/[0.1] text-slate-300 text-[11px] uppercase cursor-pointer"
                        >
                          {linkReceiverBusy ? "ROTATING KEY..." : "REGENERATE QR / URI"}
                        </button>
                      </>
                    ) : (
                      <div className="p-6 text-center text-xs text-slate-400">
                        {linkReceiverBusy
                          ? "Generating ephemeral X25519 keypair..."
                          : "Ready to initialize ephemeral pairing session."}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* MODAL: POST-SIGNUP 3-TIER BACKUP KIT (HARD TO LOSE, HARD TO HACK) */}
      {newRecoveryKit && (
        <div className="fixed inset-0 z-50 bg-black/90 backdrop-blur-md flex items-center justify-center p-4">
          <div className="w-full max-w-lg p-6 rounded-xl bg-[#0b0e15] border border-emerald-500/40 shadow-2xl space-y-4 font-mono">
            <div>
              <div className="text-[10px] text-emerald-400 uppercase tracking-widest">
                // ACCOUNT ENCRYPTED & READY
              </div>
              <h2 className="text-lg font-bold text-white mt-1">
                SAVE YOUR RECOVERY BACKUP ({newRecoveryKit.profile.account_tag})
              </h2>
              <p className="text-xs text-slate-300 mt-1">
                Because NullPoint has no central servers, nobody can reset your password for you. Save at least one backup below so you never lose your account:
              </p>
            </div>

            <div className="space-y-3">
              <div className="p-3 rounded bg-black/60 border border-white/[0.1] space-y-2">
                <div className="text-xs font-bold text-cyan-300">
                  1. Encrypted .npkey File (Safe for Cloud / USB)
                </div>
                <p className="text-[11px] text-slate-400">
                  Encrypted with Argon2id + ChaCha20-Poly1305. Useless to anyone without your master password.
                </p>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const saved = await invoke<string>("save_npkey_backup", {
                        username: newRecoveryKit.profile.username,
                        recoveryKitUri: newRecoveryKit.recovery_kit_uri,
                      });
                      setSavedBackupPath(saved);
                    } catch (e: any) {
                      alert(e.toString());
                    }
                  }}
                  className="px-3 py-1.5 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 text-xs cursor-pointer"
                >
                  {savedBackupPath ? `SAVED: ${savedBackupPath}` : "SAVE .NPKEY BACKUP TO DOCUMENTS"}
                </button>
              </div>

              <div className="p-3 rounded bg-cyan-950/30 border border-cyan-500/40 space-y-2">
                <div className="text-xs font-bold text-cyan-300">
                  2. 1-Click Save to Password Manager (1Password / Bitwarden / KeePassXC)
                </div>
                <p className="text-[11px] text-slate-300">
                  Saves directly to 1Password (if CLI is active) or exports a 1-click import CSV containing your username, password, and encrypted recovery kit.
                </p>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const res = await invoke<string>("save_to_password_manager", {
                          username: newRecoveryKit.profile.username,
                          accountTag: newRecoveryKit.profile.account_tag,
                          password: tempSignupSecret,
                          recoveryKitUri: newRecoveryKit.recovery_kit_uri,
                        });
                        setPmSaveStatus(
                          res === "1PASSWORD_DIRECT"
                            ? "SAVED DIRECTLY TO 1PASSWORD"
                            : `EXPORTED CSV: ${res} (Import & delete file)`
                        );
                      } catch (e: any) {
                        alert(e.toString());
                      }
                    }}
                    className="px-3 py-1.5 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs cursor-pointer"
                  >
                    {pmSaveStatus ? pmSaveStatus : "1-CLICK SAVE TO PASSWORD MANAGER"}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(newRecoveryKit.recovery_kit_uri);
                      setPmSaveStatus("COPIED RECOVERY TOKEN TO CLIPBOARD");
                    }}
                    className="px-3 py-1.5 rounded bg-white/10 hover:bg-white/15 border border-white/15 text-white text-xs cursor-pointer"
                  >
                    COPY TOKEN ONLY
                  </button>
                </div>
              </div>

              <div className="p-3 rounded bg-black/60 border border-white/[0.1] space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-amber-300">
                    3. Offline 12-Word Master Phrase
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowPhraseWords(!showPhraseWords)}
                    className="text-[11px] text-amber-400 underline cursor-pointer"
                  >
                    {showPhraseWords ? "HIDE WORDS" : "REVEAL WORDS"}
                  </button>
                </div>
                {showPhraseWords && (
                  <div className="p-2.5 rounded bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 select-all">
                    {newRecoveryKit.recovery_phrase}
                  </div>
                )}
              </div>
            </div>

            <button
              type="button"
              onClick={() => { setTempSignupSecret(""); setPmSaveStatus(null); setNewRecoveryKit(null); }}
              className="w-full py-2.5 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs uppercase tracking-wider cursor-pointer"
            >
              I HAVE SAVED MY BACKUP — ENTER NULLPOINT
            </button>
          </div>
        </div>
      )}
      {/* MODAL: IMAGE ATTACHMENT LIGHTBOX */}
      {lightboxAttachment && (
        <div
          className="fixed inset-0 z-[70] bg-black/90 backdrop-blur-md flex flex-col items-center justify-center p-6"
          onClick={() => setLightboxAttachment(null)}
        >
          <div
            className="max-w-[94vw] max-h-[88vh] flex flex-col items-center gap-3"
            onClick={(e) => e.stopPropagation()}
          >
            <img
              src={lightboxAttachment.src}
              alt={lightboxAttachment.fileName}
              className="max-w-full max-h-[75vh] object-contain rounded-lg border border-white/[0.15] shadow-2xl bg-black/60"
            />
            <div className="px-4 py-2 rounded-lg bg-[#0b0e15]/95 border border-white/[0.12] flex flex-wrap items-center justify-center gap-3 sm:gap-4 text-xs font-mono max-w-full">
              <span className="text-white truncate max-w-[320px]">{lightboxAttachment.fileName}</span>
              <span className="text-slate-400">{formatBytes(lightboxAttachment.sizeBytes)}</span>
              {lightboxAttachment.localPath && (
                <>
                  <button
                    type="button"
                    onClick={() => openAttachment(lightboxAttachment.localPath)}
                    className="text-cyan-300 hover:text-cyan-200 cursor-pointer"
                  >
                    Open
                  </button>
                  <button
                    type="button"
                    onClick={() => revealAttachment(lightboxAttachment.localPath)}
                    className="text-slate-300 hover:text-white cursor-pointer"
                  >
                    Show in Folder
                  </button>
                </>
              )}
              <button
                type="button"
                onClick={() => setLightboxAttachment(null)}
                className="text-slate-400 hover:text-white cursor-pointer ml-2"
              >
                [ESC] Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
