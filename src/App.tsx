import React, { useState, useEffect, useRef, useId } from "react";
import { invoke } from "@tauri-apps/api/core";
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
}

interface VoiceSessionInfo {
  deck_id: string;
  channel: string;
  muted: boolean;
  deafened: boolean;
  participants: VoiceParticipant[];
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
  const [speakingPeers, setSpeakingPeers] = useState<Record<string, number>>({});
  const [voiceMicError, setVoiceMicError] = useState("");
  const voiceAudioCtxRef = useRef<AudioContext | null>(null);
  const voiceNextPlayTimeRef = useRef<number>(0);
  const voiceMutedRef = useRef<boolean>(false);
  const voiceDeafenedRef = useRef<boolean>(false);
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
  const [revokedDecks, setRevokedDecks] = useState<
    Record<string, { action: string; reason: string }>
  >({});
  const [bannedPubkeysByDeck, setBannedPubkeysByDeck] = useState<Record<string, string[]>>({});
  const [showEditDeckModal, setShowEditDeckModal] = useState(false);
  const [editDeckId, setEditDeckId] = useState<string | null>(null);
  const [editDeckName, setEditDeckName] = useState("");
  const [editDeckDescription, setEditDeckDescription] = useState("");
  const [editDeckChannels, setEditDeckChannels] = useState<string[]>([]);
  const [editNewChannelName, setEditNewChannelName] = useState("");
  const [confirmDeleteDeck, setConfirmDeleteDeck] = useState(false);
  const [deckMgmtBusy, setDeckMgmtBusy] = useState(false);

  const navModeRef = useRef(navMode);
  const activeContactRef = useRef(activeContact);
  const activeDeckIdRef = useRef(activeDeckId);
  const activeChannelRef = useRef(activeChannel);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    navModeRef.current = navMode;
    activeContactRef.current = activeContact;
    activeDeckIdRef.current = activeDeckId;
    activeChannelRef.current = activeChannel;
  }, [navMode, activeContact, activeDeckId, activeChannel]);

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

  // Clear expired speaking ring indicators smoothly
  useEffect(() => {
    if (Object.keys(speakingPeers).length === 0) return;
    const id = setInterval(() => {
      const now = Date.now();
      setSpeakingPeers((prev) => {
        let changed = false;
        const next: Record<string, number> = {};
        for (const [k, exp] of Object.entries(prev)) {
          if (exp > now) next[k] = exp;
          else changed = true;
        }
        return changed ? next : prev;
      });
    }, 200);
    return () => clearInterval(id);
  }, [Object.keys(speakingPeers).length]);

  // Keep refs synced for Web Audio capture callback & persist nullpoint_settings
  useEffect(() => {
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
      if (e.code === targetCode) pttHeldRef.current = true;
    };
    const onUp = (e: KeyboardEvent) => {
      if (e.code === targetCode) pttHeldRef.current = false;
    };
    const onBlur = () => {
      pttHeldRef.current = false;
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
      });
      const u2 = await listen<VoiceAudioFrameEvent>("voice_audio_frame", (ev) => {
        if (!active || voiceDeafenedRef.current) return;
        const { sender_pubkey, pcm_b64, level } = ev.payload;
        if (level >= 8) {
          setSpeakingPeers((prev) => ({
            ...prev,
            [sender_pubkey]: Date.now() + 450,
          }));
        }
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
      unsubs.push(u1, u2);
    })();
    return () => {
      active = false;
      unsubs.forEach((fn) => fn());
    };
  }, []);

  // Capture microphone PCM16 (16kHz mono, 20ms / 320 samples) while joined to a Live Deck voice channel
  useEffect(() => {
    if (!isTauri || !voiceSession) return;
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
              setSpeakingPeers((prev) => ({
                ...prev,
                [myPub]: Date.now() + 450,
              }));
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
                const mems = await invoke<VaultDeckMember[]>("load_deck_members", {
                  deckId: vd.deck_id,
                }).catch(() => []);
                return [vd.deck_id, mems] as const;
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
      });
      await invoke("set_keyring_remember", {
        username: profile.username,
        password: linkLocalPassword,
        remember: rememberOnDevice,
      }).catch(() => {});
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
      setShowAuthModal(false);
      pushToast({
        title: "DEVICE LINKED",
        body: `Synced encrypted vault for ${profile.account_tag}.`,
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
      });
      setVoiceSession(info);
      setVoiceRosters((prev) => ({ ...prev, [deckId]: info.participants }));
      pushToast({
        title: "VOICE CONNECTED (E2EE)",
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
    try {
      await invoke("leave_voice_channel");
    } catch {
      // ignore
    }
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

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputText.trim() || !identity) return;

    const nowMs = Date.now();
    const messageId = generateId();
    const textToSend = inputText;
    const replyId = replyingTo?.id ?? null;

    setInputText("");
    setReplyingTo(null);

    let embedJson: string | null = null;
    if (isTauri) {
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

    if (navMode === "dm" && activeContact) {
      const targetAddr = (!activeContact.addr || activeContact.addr === "inbound_circuit")
        ? "127.0.0.1:9877"
        : activeContact.addr;

      const optimisticPacket: Packet = {
        kind: "dm",
        id: messageId,
        sender_pubkey: identity.pubkey,
        sender_alias: identity.alias,
        recipient_pubkey: activeContact.pubkey || "pending",
        text: textToSend,
        timestamp: String(nowMs),
        status: "queued",
        reply_to_id: replyId,
        embed_json: embedJson,
      };

      setMessages((prev) => [...prev, optimisticPacket]);

      if (isTauri) {
        await invoke("send_message", {
          id: messageId,
          peerPubkey: activeContact.pubkey || "pending",
          targetAddr,
          senderPubkey: identity.pubkey,
          senderAlias: identity.alias,
          content: textToSend,
          timestamp: nowMs,
          replyToId: replyId,
          embedJson,
        }).catch((err) => {
          pushToast({
            title: "VAULT OUTBOX ERROR",
            body: String(err),
            kind: "dm",
          });
        });
      }
    } else if (navMode === "server") {
      const deck = decks.find((d) => d.deck_id === activeDeckId);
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
            deckId: deck.deck_id,
            channel: activeChannel,
            content: textToSend,
            replyToId: replyId,
            embedJson,
          });
          setDeckMessages((prev) => {
            if (prev.some((m) => m.id === saved.id)) return prev;
            return [...prev, saved];
          });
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

  const openEditDeckModal = (deck: VaultDeck) => {
    setEditDeckId(deck.deck_id);
    setEditDeckName(deck.name);
    setEditDeckDescription(deck.description || "");
    setEditDeckChannels(deck.channels.length > 0 ? [...deck.channels] : ["general"]);
    setEditNewChannelName("");
    setConfirmDeleteDeck(false);
    setShowEditDeckModal(true);
  };

  const handleSaveEditDeck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editDeckId || !editDeckName.trim() || editDeckChannels.length === 0) return;
    setDeckMgmtBusy(true);
    try {
      const cleanedChannels = editDeckChannels
        .map((c) => c.trim().toLowerCase().replace(/\s+/g, "-"))
        .filter(Boolean);
      const updated = await invoke<VaultDeck>("update_deck_metadata", {
        deckId: editDeckId,
        name: editDeckName.trim(),
        description: editDeckDescription.trim(),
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
          }))
      : [];

  const isTorOnline = Boolean(identity?.onion_address);
  const activeDeck = decks.find((d) => d.deck_id === activeDeckId);
  const currentDeckMembers = activeDeckId ? deckMembers[activeDeckId] || [] : [];
  const myPubkeyNormalized = identity?.pubkey || account?.pubkey || "";
  const myDeckMember = currentDeckMembers.find((m) => m.pubkey === myPubkeyNormalized);
  const myDeckRole = myDeckMember?.role || (activeDeck?.is_host ? "owner" : "member");
  const canModerateDeck =
    navMode === "server" && ["owner", "admin", "mod"].includes(myDeckRole);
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
      <div className="absolute top-14 right-4 z-50 flex flex-col gap-2 max-w-sm pointer-events-none">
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
            <p className="text-xs text-slate-300 line-clamp-2 break-words">{toast.body}</p>
          </div>
        ))}
      </div>

      {/* TOP MINIMAL HEADER */}
      <header className="relative h-12 flex-shrink-0 px-4 flex items-center justify-between border-b border-white/[0.07] bg-[#080a0f]/85 backdrop-blur-md z-20">
        {/* Left: Brand & Compact Clickable Tor Status Pill */}
        <div className="flex items-center gap-3">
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
                {isTorOnline ? "Tor v3" : "Bootstrapping"}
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

        {/* Right: Single Clean Settings Gear Button */}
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
      </header>

      {/* MAIN WORKSPACE */}
      <div className="flex flex-1 min-h-0 overflow-hidden">
        {/* LEFT RAIL: UNIFIED CIRCUIT & SWARM DECK */}
        <aside className="w-72 flex-shrink-0 flex flex-col justify-between border-r border-white/[0.07] bg-[#090c12]/75 backdrop-blur-xl">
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
                          {d.is_host && (
                            <button
                              type="button"
                              onClick={() => openEditDeckModal(d)}
                              className="text-[10px] font-mono text-amber-300 hover:text-amber-200 cursor-pointer"
                              title="Edit or Delete Deck"
                            >
                              ✎
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => {
                              setActiveDeckId(d.deck_id);
                              setShowAddChannelModal(true);
                            }}
                            className="text-[10px] font-mono text-slate-400 hover:text-white cursor-pointer"
                            title="Add Deck Channel"
                          >
                            + CH
                          </button>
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

                      {!isGhost && (voiceRosters[d.deck_id] || []).length > 0 && (
                        <div className="mt-1 pl-2 space-y-1 border-l border-emerald-500/25">
                          <div className="text-[9px] font-mono text-emerald-400/80 uppercase px-1">
                            Voice Active ({(voiceRosters[d.deck_id] || []).length})
                          </div>
                          {(voiceRosters[d.deck_id] || []).map((vp) => {
                            const isSpeaking = (speakingPeers[vp.pubkey] || 0) > Date.now();
                            return (
                              <div
                                key={`${vp.pubkey}:${vp.channel}`}
                                className="flex items-center justify-between gap-1 px-1.5 py-0.5 rounded bg-white/[0.02] text-[10px] font-mono"
                              >
                                <span className="flex items-center gap-1.5 min-w-0">
                                  <span
                                    className={`w-2 h-2 rounded-full flex-shrink-0 transition-all ${
                                      isSpeaking
                                        ? "bg-emerald-400 ring-2 ring-emerald-400/60 shadow-[0_0_8px_#34d399]"
                                        : vp.muted || vp.deafened
                                        ? "bg-rose-400/70"
                                        : "bg-cyan-400/60"
                                    }`}
                                  />
                                  <span className="text-slate-200 truncate">{vp.alias}</span>
                                </span>
                                <span className="text-[8px] uppercase text-slate-500 flex-shrink-0">
                                  {vp.deafened ? "DEAF" : vp.muted ? "MUTED" : `#${vp.channel}`}
                                </span>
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
        <main className="flex-1 flex flex-col min-w-0 bg-[#050608]/60">
          {navMode === "deck" ? (
            /* CLEAN DECLUTTERED HOME SCREEN */
            <div className="flex-1 overflow-y-auto px-6 py-10 md:py-14 flex flex-col max-w-3xl mx-auto w-full gap-8">
              {/* Calm Greeting + Primary Actions */}
              <div className="flex flex-col items-center text-center gap-5 py-4">
                <NullPointLogo className="w-16 h-16 drop-shadow-[0_0_18px_rgba(6,182,212,0.4)]" />
                <div className="space-y-1.5">
                  <h1 className="text-2xl font-mono font-bold text-white tracking-tight inline-flex items-center justify-center">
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
              <div className="relative h-12 px-5 flex items-center justify-between border-b border-white/[0.07] bg-[#090c12]/60 backdrop-blur-md z-10">
                {navMode === "dm" && activeContact ? (
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 font-mono text-[10px] font-bold text-cyan-300 uppercase">
                      P2P CIRCUIT
                    </span>
                    <span className="font-bold text-sm text-white truncate flex items-center">
                      {activeContact.alias}
                      {renderDevBadge(activeContact.pubkey)}
                    </span>
                    {activeContact.status === "pending_outgoing" && (
                      <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-400/40 font-mono text-[10px] font-bold text-amber-300 uppercase flex-shrink-0">
                        PENDING ACCEPTANCE
                      </span>
                    )}
                    <span className="text-xs font-mono text-slate-500 truncate hidden sm:inline">
                      [{activeContact.addr}]
                    </span>
                  </div>
                ) : (
                  <div className="flex items-center gap-2.5 min-w-0">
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
                        {activeDeck.transport_mode === "live" ? (
                          <button
                            type="button"
                            onClick={() => {
                              const inThisVoice =
                                voiceSession?.deck_id === activeDeck.deck_id &&
                                voiceSession?.channel === activeChannel;
                              if (inThisVoice) {
                                handleLeaveVoice();
                              } else {
                                handleJoinVoice(activeDeck.deck_id, activeChannel);
                              }
                            }}
                            className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase cursor-pointer flex-shrink-0 ${
                              voiceSession?.deck_id === activeDeck.deck_id &&
                              voiceSession?.channel === activeChannel
                                ? "bg-emerald-500/20 border-emerald-400/50 text-emerald-300"
                                : "bg-violet-500/15 hover:bg-violet-500/25 border-violet-400/40 text-violet-300"
                            }`}
                            title="Encrypted voice channel over direct iroh QUIC datagrams (Live Decks only)."
                          >
                            {voiceSession?.deck_id === activeDeck.deck_id &&
                            voiceSession?.channel === activeChannel
                              ? "● IN VOICE"
                              : "🔊 JOIN VOICE"}
                          </button>
                        ) : (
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
                  className="text-[11px] font-mono text-slate-400 hover:text-cyan-300 cursor-pointer"
                >
                  [ESC // DECK]
                </button>

                {/* Deck Members & Moderation Popover */}
                {navMode === "server" && activeDeck && showMembersPopover && (
                  <div className="absolute right-4 top-12 w-96 max-h-96 overflow-y-auto rounded-lg bg-[#0b0e15]/95 backdrop-blur-xl border border-violet-500/30 shadow-[0_16px_48px_rgba(0,0,0,0.85)] p-3 space-y-2 z-30 font-mono">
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
                        const isSelf = mem.pubkey === myPubkeyNormalized;
                        const canActOnTarget =
                          canModerateDeck &&
                          !isSelf &&
                          roleRank(myDeckRole) > roleRank(mem.role);
                        const canAssignRole =
                          (myDeckRole === "owner" || myDeckRole === "admin") &&
                          !isSelf &&
                          roleRank(myDeckRole) > roleRank(mem.role);
                        const isMuted =
                          Boolean(mem.muted_until) &&
                          (mem.muted_until ?? 0) > Math.floor(Date.now() / 1000);

                        return (
                          <div
                            key={mem.pubkey}
                            className="p-2 rounded bg-black/50 border border-white/[0.06] space-y-1.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5 min-w-0">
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
                              <span className="text-[9px] text-slate-500">
                                {mem.pubkey.slice(0, 10)}...
                              </span>
                            </div>

                            {canActOnTarget && (
                              <div className="flex flex-wrap items-center gap-1 pt-1 border-t border-white/[0.05]">
                                {canAssignRole && (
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
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleModerateMember(activeDeck.deck_id, mem.pubkey, "kick")
                                  }
                                  className="px-1.5 py-0.5 text-[9px] rounded bg-orange-500/15 hover:bg-orange-500/25 text-orange-300 border border-orange-500/30 cursor-pointer"
                                >
                                  KICK
                                </button>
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
              <div className="flex-1 overflow-y-auto p-5 space-y-3">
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
                      navMode === "server" && (isMe || canModerateDeck);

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
                        <div className="opacity-0 group-hover:opacity-100 transition-opacity absolute -top-2.5 right-3 flex items-center gap-1 bg-[#0b0e15] border border-white/[0.12] rounded px-1.5 py-0.5 shadow-lg z-10 font-mono text-[10px]">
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
                            <span className="text-[10px] font-mono text-slate-500">
                              {formatMessageTimestamp(m.timestamp)}
                            </span>
                          </div>
                        </div>

                        <p className="text-sm text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
                          {m.text}
                        </p>

                        {/* Smoked-Glass OpenGraph Link Preview Card */}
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
              <form
                onSubmit={handleSendMessage}
                className="p-4 border-t border-white/[0.07] bg-[#080a0f]/80 backdrop-blur-md flex items-center gap-3"
              >
                <div className="px-2.5 py-2 rounded bg-white/[0.03] border border-white/[0.07] font-mono text-[10px] text-cyan-400 uppercase tracking-wider">
                  ED25519 // TX
                </div>
                <input
                  type="text"
                  value={inputText}
                  onChange={(e) => setInputText(e.target.value)}
                  placeholder={
                    navMode === "dm" && activeContact
                      ? `Transmit encrypted packet to ${activeContact.alias}...`
                      : `Broadcast signed packet to #${activeChannel}...`
                  }
                  className="flex-1 bg-black/50 border border-white/[0.1] rounded-md px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400 font-sans"
                />
                <button
                  type="submit"
                  className="px-5 py-2 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-mono font-bold text-xs uppercase tracking-wider transition-all cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.25)]"
                >
                  SEND
                </button>
              </form>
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

      {/* MODAL: EDIT & DELETE DECK */}
      {showEditDeckModal && editDeckId && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveEditDeck}
            className="w-full max-w-md p-6 rounded-xl bg-[#0b0e15] border border-white/[0.12] space-y-4 font-mono"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                ⚙ MANAGE HOST DECK
              </h3>
              <button
                type="button"
                onClick={() => setShowEditDeckModal(false)}
                className="text-xs text-slate-400 hover:text-white cursor-pointer"
              >
                [ESC]
              </button>
            </div>
            <div className="space-y-3 text-xs">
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
              <div className="space-y-1.5">
                <label className="text-[10px] text-slate-400 uppercase block">
                  CHANNELS ({editDeckChannels.length})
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
                        title="Remove channel"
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
                    placeholder="add-channel..."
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
            </div>
            <div className="pt-2 border-t border-white/[0.08] flex items-center justify-between gap-2">
              {!confirmDeleteDeck ? (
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
      )}

      {/* MODAL: EXPORT / INSPECT IDENTITY KEYS */}
      {voiceSession && (
        <div className="fixed bottom-4 right-4 z-40 w-80 p-3 rounded-xl bg-[#0b0f17]/95 backdrop-blur-xl border border-emerald-400/40 shadow-[0_12px_32px_rgba(0,0,0,0.8)] font-mono space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <span
                className={`w-2.5 h-2.5 rounded-full flex-shrink-0 ${
                  (speakingPeers[account?.pubkey || ""] || 0) > Date.now()
                    ? "bg-emerald-400 ring-2 ring-emerald-400/60 shadow-[0_0_10px_#34d399]"
                    : "bg-emerald-500/70"
                }`}
              />
              <div className="min-w-0">
                <div className="text-[10px] font-bold text-emerald-300 uppercase tracking-wider truncate">
                  VOICE // #{voiceSession.channel}
                </div>
                <div className="text-[9px] text-slate-400 truncate">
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
        </div>
      )}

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
                      disabled={linkReceiverBusy}
                      className="w-full py-2.5 rounded bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-xs uppercase tracking-wider cursor-pointer"
                    >
                      {linkReceiverBusy
                        ? "ENCRYPTING & UNLOCKING..."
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
    </div>
  );
}
