import React, { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  formatKeyCode,
  type NullPointSettings,
  type SoundPreset,
} from "../settings";
import { playNotificationSound, SOUND_PRESETS } from "../audio/sounds";

const isTauriEnv = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export type SettingsTabId =
  | "account"
  | "audio"
  | "notifications"
  | "system"
  | "linking"
  | "about";

interface DeviceLinkSasSummary {
  session_id: string;
  sas_code: string;
  peer_endpoint: string;
  transport: "tor" | "loopback";
  expires_at_ms: number;
}

export interface SettingsModalProps {
  open: boolean;
  activeTab: SettingsTabId;
  onChangeTab: (tab: SettingsTabId) => void;
  onClose: () => void;
  logo: React.ReactNode;
  appVersion: string;
  account: { username: string; pubkey: string; account_tag?: string; secret_key?: string } | null;
  identity: {
    local_port: number;
    pubkey: string;
    shareable_invite: string;
    onion_address?: string | null;
  } | null;
  irohEndpointId: string | null;
  strictNoDnsIroh: boolean;
  privacySaving: boolean;
  onToggleStrictNoDns: () => void;
  closeToTray: boolean;
  autostartEnabled: boolean;
  traySettingsSaving: boolean;
  onToggleCloseToTray: () => void;
  onToggleAutostart: () => void;
  copiedKey: boolean;
  onCopyInvite: () => void;
  onOpenRestoreAuth: () => void;
  settings: NullPointSettings;
  onUpdateSettings: (updater: (prev: NullPointSettings) => NullPointSettings) => void;
  // Device linking sender props
  senderLinkUriInput: string;
  onChangeSenderLinkUri: (v: string) => void;
  senderLinkSasInfo: DeviceLinkSasSummary | null;
  senderLinkBusy: boolean;
  senderLinkError: string;
  senderLinkDone: boolean;
  linkNowMs: number;
  onInitiateSenderLink: (e: React.FormEvent) => void;
  onConfirmSenderTransfer: () => void;
  onResetSenderLink: () => void;
}

const TABS: ReadonlyArray<{ id: SettingsTabId; label: string; badge?: string }> = [
  { id: "account", label: "Account & Security" },
  { id: "audio", label: "Voice & Audio" },
  { id: "notifications", label: "Notifications" },
  { id: "system", label: "System & Tray" },
  { id: "linking", label: "Device Linking" },
  { id: "about", label: "About" },
];

export default function SettingsModal(props: SettingsModalProps) {
  const {
    open,
    activeTab,
    onChangeTab,
    onClose,
    logo,
    appVersion,
    account,
    identity,
    irohEndpointId,
    strictNoDnsIroh,
    privacySaving,
    onToggleStrictNoDns,
    closeToTray,
    autostartEnabled,
    traySettingsSaving,
    onToggleCloseToTray,
    onToggleAutostart,
    copiedKey,
    onCopyInvite,
    onOpenRestoreAuth,
    settings,
    onUpdateSettings,
    senderLinkUriInput,
    onChangeSenderLinkUri,
    senderLinkSasInfo,
    senderLinkBusy,
    senderLinkError,
    senderLinkDone,
    linkNowMs,
    onInitiateSenderLink,
    onConfirmSenderTransfer,
    onResetSenderLink,
  } = props;

  const [audioInputs, setAudioInputs] = useState<Array<{ id: string; label: string }>>([]);
  const [audioOutputs, setAudioOutputs] = useState<Array<{ id: string; label: string }>>([]);
  const [audioBackendLabel, setAudioBackendLabel] = useState<"native" | "browser">("native");
  const [micTesting, setMicTesting] = useState(false);
  const [micLevel, setMicLevel] = useState(0);
  const [micTestError, setMicTestError] = useState("");
  const [capturingPtt, setCapturingPtt] = useState(false);
  const [copiedPub, setCopiedPub] = useState(false);

  // Blind Mailbox Relay state
  const [mailboxCfg, setMailboxCfg] = useState<{
    hosting_enabled: boolean;
    max_disk_bytes: number;
    ttl_seconds: number;
    trusted_relays: string[];
  }>({ hosting_enabled: false, max_disk_bytes: 67108864, ttl_seconds: 604800, trusted_relays: [] });
  const [mailboxStats, setMailboxStats] = useState<{ count: number; bytes: number }>({ count: 0, bytes: 0 });
  const [newRelayUri, setNewRelayUri] = useState("");
  const [mailboxBusy, setMailboxBusy] = useState(false);
  const [mailboxMsg, setMailboxMsg] = useState("");

  // Hardware Unlock (YubiKey / FIDO2) state
  const [hwStatus, setHwStatus] = useState<{
    feature_enabled: boolean;
    cli_available: boolean;
    enrolled: boolean;
    label: string | null;
  } | null>(null);
  const [hwLabel, setHwLabel] = useState("YubiKey 5");
  const [hwBusy, setHwBusy] = useState(false);
  const [hwMsg, setHwMsg] = useState("");

  // Single-track Updater state (About tab)
  const [updatePolicy, setUpdatePolicy] = useState<"notify" | "manual">("notify");
  const [updateBusy, setUpdateBusy] = useState(false);
  const [updateStatusMsg, setUpdateStatusMsg] = useState("");
  const [updateReleaseUrl, setUpdateReleaseUrl] = useState("");

  // Password Manager / Recovery Token Re-Export state
  const [recoveryPass, setRecoveryPass] = useState("");
  const [vaultLoginPass, setVaultLoginPass] = useState("");
  const [exportedToken, setExportedToken] = useState("");
  const [exportMsg, setExportMsg] = useState("");
  const [exportBusy, setExportBusy] = useState(false);

  // Device Subkeys & Revocation state
  const [deviceSubkeys, setDeviceSubkeys] = useState<
    Array<{
      device_id: string;
      owner_pubkey: string;
      device_name: string;
      device_pubkey: string;
      created_at: number;
      revoked_at?: number | null;
      master_sig: string;
      revocation_sig?: string | null;
    }>
  >([]);
  const [localDeviceId, setLocalDeviceId] = useState<string | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [deviceBusy, setDeviceBusy] = useState(false);
  const [deviceMsg, setDeviceMsg] = useState("");

  const loadAccountSecurityExtras = async () => {
    if (!isTauriEnv) return;
    try {
      const mStatus = await invoke<{
        config: typeof mailboxCfg;
        stored_count: number;
        stored_bytes: number;
      }>("get_mailbox_relay_status");
      setMailboxCfg(mStatus.config);
      setMailboxStats({ count: mStatus.stored_count, bytes: mStatus.stored_bytes });
    } catch {
      // ignore
    }
    try {
      const hw = await invoke<{
        feature_enabled: boolean;
        cli_available: boolean;
        enrolled: boolean;
        label: string | null;
      }>("get_hardware_unlock_status");
      setHwStatus(hw);
    } catch {
      // ignore
    }
  };

  const loadDeviceSubkeys = async () => {
    if (!isTauriEnv) return;
    try {
      const [list, myId] = await invoke<[typeof deviceSubkeys, string | null]>("list_device_subkeys");
      setDeviceSubkeys(list);
      setLocalDeviceId(myId);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (!open) return;
    if (activeTab === "account") {
      loadAccountSecurityExtras();
    } else if (activeTab === "linking") {
      loadDeviceSubkeys();
    }
  }, [open, activeTab]);

  const handleSaveMailboxConfig = async (nextCfg: typeof mailboxCfg) => {
    setMailboxBusy(true);
    setMailboxMsg("");
    try {
      const res = await invoke<{
        config: typeof mailboxCfg;
        stored_count: number;
        stored_bytes: number;
      }>("set_mailbox_relay_config", { config: nextCfg });
      setMailboxCfg(res.config);
      setMailboxStats({ count: res.stored_count, bytes: res.stored_bytes });
      setMailboxMsg("Mailbox relay settings saved.");
    } catch (e) {
      setMailboxMsg(String(e));
    } finally {
      setMailboxBusy(false);
    }
  };

  const handleSyncMailboxes = async () => {
    setMailboxBusy(true);
    setMailboxMsg("");
    try {
      const pulled = await invoke<number>("sync_trusted_mailboxes");
      setMailboxMsg(`Synced relays · pulled ${pulled} encrypted envelope${pulled === 1 ? "" : "s"}.`);
    } catch (e) {
      setMailboxMsg(String(e));
    } finally {
      setMailboxBusy(false);
    }
  };

  const handleEnrollHwKey = async () => {
    setHwBusy(true);
    setHwMsg("");
    try {
      const st = await invoke<NonNullable<typeof hwStatus>>("enroll_hardware_unlock", {
        label: hwLabel.trim() || "YubiKey / FIDO2",
      });
      setHwStatus(st);
      setHwMsg("Hardware unlock enrolled.");
    } catch (e) {
      setHwMsg(String(e));
    } finally {
      setHwBusy(false);
    }
  };

  const handleRemoveHwKey = async () => {
    setHwBusy(true);
    setHwMsg("");
    try {
      await invoke("remove_hardware_unlock");
      await loadAccountSecurityExtras();
      setHwMsg("Hardware unlock slot removed.");
    } catch (e) {
      setHwMsg(String(e));
    } finally {
      setHwBusy(false);
    }
  };

  const handleGenerateRecoveryToken = async () => {
    if (recoveryPass.length < 10) {
      setExportMsg("Enter a passphrase of at least 10 characters.");
      return;
    }
    setExportBusy(true);
    setExportMsg("");
    try {
      const tok = await invoke<string>("export_recovery_token", { exportPassword: recoveryPass });
      setExportedToken(tok);
      setExportMsg("Fresh encrypted recovery token generated.");
    } catch (e) {
      setExportMsg(String(e));
    } finally {
      setExportBusy(false);
    }
  };

  const handleRevokeDevice = async (deviceId: string) => {
    setDeviceBusy(true);
    setDeviceMsg("");
    try {
      await invoke("revoke_device_subkey", { deviceId });
      setConfirmRevokeId(null);
      await loadDeviceSubkeys();
      setDeviceMsg("Signed revocation notice broadcast to contacts & Decks.");
    } catch (e) {
      setDeviceMsg(String(e));
    } finally {
      setDeviceBusy(false);
    }
  };

  const handleRegisterCurrentDevice = async () => {
    setDeviceBusy(true);
    setDeviceMsg("");
    try {
      await invoke("register_current_device_subkey", { deviceName: null });
      await loadDeviceSubkeys();
      setDeviceMsg("Local Ed25519 device subkey certified by master identity.");
    } catch (e) {
      setDeviceMsg(String(e));
    } finally {
      setDeviceBusy(false);
    }
  };

  const micStreamRef = useRef<MediaStream | null>(null);
  const micCtxRef = useRef<AudioContext | null>(null);
  const micRafRef = useRef<number | null>(null);
  const nativeMicActiveRef = useRef<boolean>(false);

  const refreshDevices = async () => {
    // 1. Prefer native Rust `cpal` enumeration (works reliably with PipeWire / ALSA / WASAPI).
    if (isTauriEnv) {
      try {
        const res = await invoke<{ inputs: string[]; outputs: string[] }>("list_audio_devices");
        setAudioInputs(res.inputs.map((name) => ({ id: name, label: name })));
        setAudioOutputs(res.outputs.map((name) => ({ id: name, label: name })));
        setAudioBackendLabel("native");
        return;
      } catch {
        // fall through to browser fallback
      }
    }
    try {
      if (!navigator.mediaDevices?.enumerateDevices) return;
      const list = await navigator.mediaDevices.enumerateDevices();
      setAudioInputs(
        list
          .filter((d) => d.kind === "audioinput")
          .map((d, i) => ({ id: d.deviceId, label: d.label || `Microphone ${i + 1}` }))
      );
      setAudioOutputs(
        list
          .filter((d) => d.kind === "audiooutput")
          .map((d, i) => ({ id: d.deviceId, label: d.label || `Speaker ${i + 1}` }))
      );
      setAudioBackendLabel("browser");
    } catch {
      // ignore permission/device errors
    }
  };

  const stopMicTest = () => {
    if (nativeMicActiveRef.current && isTauriEnv) {
      nativeMicActiveRef.current = false;
      invoke("stop_mic_test").catch(() => {});
    }
    if (micRafRef.current !== null) {
      cancelAnimationFrame(micRafRef.current);
      micRafRef.current = null;
    }
    try {
      micCtxRef.current?.close().catch(() => {});
      micStreamRef.current?.getTracks().forEach((t) => t.stop());
    } catch {
      // ignore
    }
    micCtxRef.current = null;
    micStreamRef.current = null;
    setMicTesting(false);
    setMicLevel(0);
  };

  const startMicTest = async () => {
    setMicTestError("");
    stopMicTest();
    // 1. Try native Rust `cpal` mic test first.
    if (isTauriEnv) {
      try {
        await invoke("start_mic_test", {
          deviceName: settings.audio.inputDeviceId || null,
          inputVolume: settings.audio.inputVolume,
        });
        nativeMicActiveRef.current = true;
        setMicTesting(true);
        return;
      } catch (nativeErr: any) {
        setMicTestError(`Native mic fallback: ${nativeErr}`);
      }
    }
    // 2. Fallback to Web Audio `AnalyserNode` only if native `cpal` returned an error.
    try {
      const audioConstraint: MediaTrackConstraints = {
        noiseSuppression: settings.audio.noiseSuppression,
        echoCancellation: settings.audio.echoCancellation,
        autoGainControl: settings.audio.autoGainControl,
      };
      if (settings.audio.inputDeviceId) {
        audioConstraint.deviceId = { exact: settings.audio.inputDeviceId };
      }
      const stream = await navigator.mediaDevices.getUserMedia({ audio: audioConstraint });
      micStreamRef.current = stream;
      const ctx = new AudioContext();
      micCtxRef.current = ctx;
      const src = ctx.createMediaStreamSource(stream);
      const gain = ctx.createGain();
      gain.gain.value = settings.audio.inputVolume / 100;
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 256;
      src.connect(gain);
      gain.connect(analyser);
      const data = new Uint8Array(analyser.frequencyBinCount);
      setMicTesting(true);
      setMicTestError("");
      refreshDevices();

      const tick = () => {
        if (!micCtxRef.current) return;
        analyser.getByteTimeDomainData(data);
        let sumSq = 0;
        for (let i = 0; i < data.length; i++) {
          const norm = (data[i] - 128) / 128;
          sumSq += norm * norm;
        }
        const rms = Math.sqrt(sumSq / data.length);
        setMicLevel(Math.min(100, Math.round(rms * 350)));
        micRafRef.current = requestAnimationFrame(tick);
      };
      micRafRef.current = requestAnimationFrame(tick);
    } catch {
      setMicTestError("Microphone unavailable or permission denied.");
      setMicTesting(false);
    }
  };

  useEffect(() => {
    if (!isTauriEnv) return;
    let active = true;
    let unsub: (() => void) | undefined;
    listen<{ level: number; peak: number }>("mic_level", (ev) => {
      if (!active || !nativeMicActiveRef.current) return;
      setMicLevel(ev.payload.level);
    }).then((fn) => {
      if (!active) {
        fn();
      } else {
        unsub = fn;
      }
    });
    return () => {
      active = false;
      unsub?.();
    };
  }, []);

  useEffect(() => {
    if (!open) {
      setRecoveryPass("");
      setVaultLoginPass("");
      setExportedToken("");
      setExportMsg("");
    }
  }, [open]);

  useEffect(() => {
    if (open && activeTab === "about" && isTauriEnv) {
      invoke<string>("get_update_policy")
        .then((p) => setUpdatePolicy(p === "manual" ? "manual" : "notify"))
        .catch(() => {});
    }
    if (open && activeTab === "audio") {
      refreshDevices();
    } else {
      stopMicTest();
      setCapturingPtt(false);
    }
  }, [open, activeTab]);

  useEffect(() => {
    return () => stopMicTest();
  }, []);

  useEffect(() => {
    if (!capturingPtt) return;
    const onKeyDown = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.code === "Escape") {
        setCapturingPtt(false);
        return;
      }
      onUpdateSettings((prev) => ({
        ...prev,
        audio: { ...prev.audio, pttKey: e.code },
      }));
      setCapturingPtt(false);
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [capturingPtt, onUpdateSettings]);

  if (!open) return null;

  const updateAudio = (patch: Partial<NullPointSettings["audio"]>) => {
    onUpdateSettings((prev) => ({ ...prev, audio: { ...prev.audio, ...patch } }));
  };

  const updateNotifications = (patch: Partial<NullPointSettings["notifications"]>) => {
    onUpdateSettings((prev) => ({
      ...prev,
      notifications: { ...prev.notifications, ...patch },
    }));
  };

  const ToggleRow = ({
    label,
    description,
    checked,
    disabled,
    onToggle,
    activeColor = "cyan",
  }: {
    label: string;
    description?: string;
    checked: boolean;
    disabled?: boolean;
    onToggle: () => void;
    activeColor?: "cyan" | "emerald" | "amber";
  }) => {
    const activeCls =
      activeColor === "emerald"
        ? "bg-emerald-500/20 border-emerald-400/50 text-emerald-300"
        : activeColor === "amber"
        ? "bg-amber-500/20 border-amber-400/50 text-amber-300"
        : "bg-cyan-500/20 border-cyan-400/50 text-cyan-300";
    return (
      <div className="flex items-center justify-between gap-4 py-2.5 border-b border-white/[0.06] last:border-b-0">
        <div className="min-w-0">
          <div className="text-xs font-medium text-slate-100">{label}</div>
          {description && <div className="text-[11px] text-slate-400 mt-0.5">{description}</div>}
        </div>
        <button
          type="button"
          disabled={disabled}
          onClick={onToggle}
          className={`px-2.5 py-1 rounded border text-[10px] font-mono font-bold uppercase cursor-pointer transition-all flex-shrink-0 ${
            checked ? activeCls : "bg-white/[0.04] border-white/[0.12] text-slate-400"
          }`}
        >
          {checked ? "ON" : "OFF"}
        </button>
      </div>
    );
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          stopMicTest();
          onClose();
        }
      }}
    >
      <div className="w-[min(94vw,56rem)] h-[min(86vh,720px)] max-w-full rounded-2xl bg-[#090c12] border border-white/[0.1] shadow-[0_24px_80px_rgba(0,0,0,0.85)] overflow-hidden flex font-sans">
        {/* Left Navigation Sidebar */}
        <nav className="w-40 md:w-48 lg:w-52 flex-shrink-0 min-h-0 overflow-y-auto bg-[#07090e] border-r border-white/[0.07] p-3 md:p-4 flex flex-col justify-between gap-3">
          <div className="space-y-4">
            <div className="flex items-center gap-2.5 px-2 pt-1">
              {logo}
              <div className="min-w-0">
                <div className="text-xs font-mono font-bold tracking-widest text-white uppercase truncate">
                  SETTINGS
                </div>
                <div className="text-[10px] font-mono text-cyan-400/80">v{appVersion}</div>
              </div>
            </div>

            <div className="space-y-1">
              {TABS.map((t) => {
                const active = activeTab === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => onChangeTab(t.id)}
                    className={`w-full px-2.5 md:px-3 py-2 rounded-lg text-left text-xs font-mono transition-all cursor-pointer border leading-tight truncate ${
                      active
                        ? "bg-cyan-500/15 border-cyan-500/35 text-cyan-200 font-semibold"
                        : "bg-transparent border-transparent text-slate-400 hover:text-slate-200 hover:bg-white/[0.04]"
                    }`}
                  >
                    {t.label}
                  </button>
                );
              })}
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              stopMicTest();
              onClose();
            }}
            className="w-full py-2 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] border border-white/[0.1] text-[11px] font-mono text-slate-300 uppercase tracking-wider cursor-pointer flex-shrink-0"
          >
            Close [Esc]
          </button>
        </nav>

        {/* Right Content Panel */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0">
          <header className="min-h-14 py-2 px-4 sm:px-6 border-b border-white/[0.07] flex items-center justify-between gap-2 flex-shrink-0">
            <h2 className="text-sm font-mono font-bold uppercase tracking-wider text-white truncate">
              {TABS.find((t) => t.id === activeTab)?.label}
            </h2>
            <button
              type="button"
              onClick={() => {
                stopMicTest();
                onClose();
              }}
              className="text-xs font-mono text-slate-400 hover:text-white cursor-pointer flex-shrink-0"
            >
              [CLOSE]
            </button>
          </header>

          <div className="flex-1 overflow-y-auto p-4 sm:p-6 space-y-5 min-w-0">
            {/* ACCOUNT & SECURITY */}
            {activeTab === "account" && (
              <div className="space-y-4">
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-2">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                    Active Vault Identity
                  </div>
                  <div className="text-sm font-mono font-bold text-white">
                    {account?.account_tag || account?.username || "operator"}
                  </div>
                  <div className="text-[11px] font-mono text-emerald-300/90">
                    Vault encrypted at rest (Argon2id + ChaCha20-Poly1305)
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                      Shareable Tor v3 Invite URI
                    </span>
                    <button
                      type="button"
                      onClick={onCopyInvite}
                      className="px-2.5 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-[10px] font-mono text-cyan-300 uppercase cursor-pointer"
                    >
                      {copiedKey ? "✓ Copied" : "Copy URI"}
                    </button>
                  </div>
                  <div className="p-2.5 rounded bg-black/60 border border-white/[0.08] text-[11px] font-mono text-cyan-300 break-all select-all">
                    {identity?.shareable_invite || "Bootstrapping Tor Hidden Service..."}
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                      Ed25519 Public Key
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(account?.pubkey || identity?.pubkey || "");
                        setCopiedPub(true);
                        setTimeout(() => setCopiedPub(false), 1800);
                      }}
                      className="px-2 py-0.5 rounded bg-white/[0.05] hover:bg-white/[0.1] border border-white/[0.1] text-[10px] font-mono text-slate-300 uppercase cursor-pointer"
                    >
                      {copiedPub ? "✓ Copied" : "Copy"}
                    </button>
                  </div>
                  <div className="p-2.5 rounded bg-black/60 border border-white/[0.08] text-[11px] font-mono text-slate-300 break-all select-all">
                    {account?.pubkey || identity?.pubkey}
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-1 font-mono text-xs">
                  <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-2">
                    Transport & Privacy Diagnostics
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-white/[0.05]">
                    <span className="text-slate-400">Local UDP Port</span>
                    <span className="text-slate-200">{identity?.local_port ?? "—"}</span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-white/[0.05] gap-3">
                    <span className="text-slate-400">Tor Onion Address</span>
                    <span className="text-emerald-300 truncate max-w-[300px]">
                      {identity?.onion_address || "Bootstrapping…"}
                    </span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-white/[0.05] gap-3">
                    <span className="text-slate-400">iroh QUIC EndpointId</span>
                    <span className="text-violet-300 truncate max-w-[300px]">
                      {irohEndpointId || "Idle (Ghost-only)"}
                    </span>
                  </div>
                  <ToggleRow
                    label="Zero-DNS Strict iroh Mode"
                    description="Blocks clearnet DNS/Pkarr discovery for Live Decks. Link previews always route via Tor."
                    checked={strictNoDnsIroh}
                    disabled={privacySaving}
                    activeColor="emerald"
                    onToggle={onToggleStrictNoDns}
                  />
                  <ToggleRow
                    label="Strip EXIF on Live/DM Images"
                    description="Automatically removes JPEG/PNG EXIF, GPS, and comment metadata (always ON by default for Ghost Decks)."
                    checked={settings.privacy.stripExifDefaultLive}
                    activeColor="cyan"
                    onToggle={() =>
                      onUpdateSettings((prev) => ({
                        ...prev,
                        privacy: {
                          ...prev.privacy,
                          stripExifDefaultLive: !prev.privacy.stripExifDefaultLive,
                        },
                      }))
                    }
                  />
                </div>

                {/* BLIND STORE-AND-FORWARD MAILBOX RELAY */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3 font-mono text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] uppercase tracking-wider text-violet-300">
                      Blind Store-and-Forward Mailbox Relay
                    </span>
                    <button
                      type="button"
                      disabled={mailboxBusy}
                      onClick={handleSyncMailboxes}
                      className="px-2.5 py-1 rounded bg-violet-500/15 hover:bg-violet-500/25 border border-violet-500/35 text-[10px] text-violet-200 uppercase cursor-pointer disabled:opacity-50"
                    >
                      Sync Now
                    </button>
                  </div>
                  <p className="text-[11px] text-slate-400 font-sans">
                    Opt in to hold opaque E2EE envelopes tagged only with <code className="text-cyan-300">recipient_pubkey</code> (zero plaintext, zero sender IP/metadata, {Math.round(mailboxCfg.ttl_seconds / 86400)}d TTL auto-purge).
                  </p>
                  <ToggleRow
                    label="Host Blind Drop-Box on This Node"
                    description={`Disk used: ${(mailboxStats.bytes / 1024).toFixed(1)} KB / ${Math.round(mailboxCfg.max_disk_bytes / (1024 * 1024))} MB · ${mailboxStats.count} queued`}
                    checked={mailboxCfg.hosting_enabled}
                    disabled={mailboxBusy}
                    activeColor="emerald"
                    onToggle={() =>
                      handleSaveMailboxConfig({
                        ...mailboxCfg,
                        hosting_enabled: !mailboxCfg.hosting_enabled,
                      })
                    }
                  />
                  <div className="space-y-2 pt-1">
                    <div className="text-[10px] uppercase tracking-wider text-slate-400">
                      Trusted Peer Mailbox Relays (.onion)
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={newRelayUri}
                        onChange={(e) => setNewRelayUri(e.target.value)}
                        placeholder="abc...xyz.onion"
                        className="flex-1 px-2.5 py-1.5 rounded bg-black/60 border border-white/[0.1] text-[11px] text-cyan-300"
                      />
                      <button
                        type="button"
                        disabled={mailboxBusy || !newRelayUri.trim()}
                        onClick={() => {
                          const raw = newRelayUri.trim();
                          const stripped = raw
                            .replace(/^nullpoint-mailbox:\/\//i, "")
                            .replace(/^nullpoint:\/\//i, "")
                            .split(":")[0]
                            .toLowerCase();
                          if (!/^[a-z2-7]{56}\.onion$/.test(stripped) && !/^[a-z2-7]{16}\.onion$/.test(stripped)) {
                            setMailboxMsg("Invalid Tor v3 relay address. Expected a valid <56-char>.onion hostname.");
                            return;
                          }
                          handleSaveMailboxConfig({
                            ...mailboxCfg,
                            trusted_relays: [...mailboxCfg.trusted_relays, raw],
                          });
                          setNewRelayUri("");
                        }}
                        className="px-3 py-1.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-[10px] text-cyan-300 uppercase cursor-pointer disabled:opacity-50"
                      >
                        Add
                      </button>
                    </div>
                    {mailboxCfg.trusted_relays.length > 0 && (
                      <div className="space-y-1">
                        {mailboxCfg.trusted_relays.map((r) => (
                          <div
                            key={r}
                            className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-black/50 border border-white/[0.06] text-[10px]"
                          >
                            <span className="text-emerald-300 truncate">{r}</span>
                            <button
                              type="button"
                              onClick={() =>
                                handleSaveMailboxConfig({
                                  ...mailboxCfg,
                                  trusted_relays: mailboxCfg.trusted_relays.filter((x) => x !== r),
                                })
                              }
                              className="text-rose-400 hover:text-rose-300 uppercase cursor-pointer"
                            >
                              Remove
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                    {mailboxMsg && <div className="text-[10px] text-cyan-300">{mailboxMsg}</div>}
                  </div>
                </div>

                {/* HARDWARE UNLOCK (YUBIKEY / FIDO2) */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-2.5 font-mono text-xs">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] uppercase tracking-wider text-amber-300">
                      Hardware Unlock (YubiKey / FIDO2)
                    </span>
                    <span
                      className={`text-[10px] px-2 py-0.5 rounded border ${
                        hwStatus?.enrolled
                          ? "bg-emerald-500/15 border-emerald-400/40 text-emerald-300"
                          : "bg-white/[0.04] border-white/[0.1] text-slate-400"
                      }`}
                    >
                      {hwStatus?.enrolled ? `ENROLLED · ${hwStatus.label || "FIDO2"}` : hwStatus?.feature_enabled ? "READY" : "BUILD FLAG OFF"}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 font-sans">
                    Wrap the vault unlock key via FIDO2 <code className="text-amber-300">hmac-secret</code> so a hardware touch unlocks your vault without typing your password.
                    {!hwStatus?.feature_enabled && (
                      <> Compile with <code className="text-cyan-300">--features yubikey</code> (requires <code className="text-cyan-300">libfido2-tools</code>).</>
                    )}
                  </p>
                  {hwStatus?.enrolled ? (
                    <button
                      type="button"
                      disabled={hwBusy}
                      onClick={handleRemoveHwKey}
                      className="px-3 py-1.5 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-[10px] text-rose-300 uppercase cursor-pointer"
                    >
                      Remove Hardware Key Slot
                    </button>
                  ) : (
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={hwLabel}
                        onChange={(e) => setHwLabel(e.target.value)}
                        placeholder="YubiKey 5C NFC"
                        className="flex-1 px-2.5 py-1.5 rounded bg-black/60 border border-white/[0.1] text-[11px] text-slate-200"
                      />
                      <button
                        type="button"
                        disabled={hwBusy || !hwStatus?.feature_enabled || !hwStatus?.cli_available}
                        onClick={handleEnrollHwKey}
                        className="px-3 py-1.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-[10px] text-amber-300 uppercase cursor-pointer disabled:opacity-40"
                      >
                        Enroll Touch
                      </button>
                    </div>
                  )}
                  {hwMsg && <div className="text-[10px] text-amber-300">{hwMsg}</div>}
                </div>

                {/* PASSWORD MANAGER & ONE-CLICK ENCRYPTED RECOVERY EXPORT */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-2.5 font-mono text-xs">
                  <div className="text-[10px] uppercase tracking-wider text-cyan-300">
                    Password Manager &amp; Recovery Token Export
                  </div>
                  <p className="text-[11px] text-slate-400 font-sans">
                    Generate a fresh Argon2id + ChaCha20-Poly1305 encrypted <code className="text-cyan-300">nullpoint-recovery://</code> token anytime to save in Bitwarden, 1Password, KeePassXC, or Apple Passwords.
                  </p>
                  <div className="flex gap-2">
                    <input
                      type="password"
                      value={recoveryPass}
                      onChange={(e) => setRecoveryPass(e.target.value)}
                      placeholder="Export passphrase (min 10 chars)"
                      className="flex-1 px-2.5 py-1.5 rounded bg-black/60 border border-white/[0.1] text-[11px] text-slate-200"
                    />
                    <button
                      type="button"
                      disabled={exportBusy}
                      onClick={handleGenerateRecoveryToken}
                      className="px-3 py-1.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-[10px] text-cyan-300 uppercase cursor-pointer disabled:opacity-50"
                    >
                      Generate
                    </button>
                  </div>
                  {exportedToken && (
                    <div className="space-y-2">
                      <div className="p-2 rounded bg-black/60 border border-white/[0.08] text-[10px] text-emerald-300 break-all max-h-20 overflow-y-auto select-all">
                        {exportedToken}
                      </div>
                      <input
                        type="password"
                        value={vaultLoginPass}
                        onChange={(e) => setVaultLoginPass(e.target.value)}
                        placeholder="Optional: Vault login password for Password Manager export"
                        className="w-full px-2.5 py-1.5 rounded bg-black/60 border border-white/[0.1] text-[11px] text-slate-200"
                      />
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard.writeText(exportedToken);
                            setExportMsg("Recovery token copied to clipboard.");
                          }}
                          className="px-2.5 py-1 rounded bg-white/[0.06] hover:bg-white/[0.12] border border-white/[0.1] text-[10px] text-slate-200 uppercase cursor-pointer"
                        >
                          Copy Token
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            if (!isTauriEnv) return;
                            try {
                              const savedPath = await invoke<string>("save_npkey_backup", {
                                username: account?.username || "operator",
                                recoveryKitUri: exportedToken,
                              });
                              setExportMsg(`Saved .npkey → ${savedPath}`);
                            } catch (e) {
                              setExportMsg(String(e));
                            }
                          }}
                          className="px-2.5 py-1 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-[10px] text-emerald-300 uppercase cursor-pointer"
                        >
                          Save .npkey
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            if (!isTauriEnv) return;
                            try {
                              const res = await invoke<string>("save_to_password_manager", {
                                username: account?.username || "operator",
                                accountTag: account?.account_tag || account?.username || "operator",
                                password: vaultLoginPass,
                                recoveryKitUri: exportedToken,
                              });
                              setVaultLoginPass("");
                              setExportMsg(res);
                            } catch (e) {
                              setExportMsg(String(e));
                            }
                          }}
                          className="px-2.5 py-1 rounded bg-violet-500/15 hover:bg-violet-500/25 border border-violet-500/35 text-[10px] text-violet-200 uppercase cursor-pointer"
                        >
                          1-Click Password Manager
                        </button>
                      </div>
                    </div>
                  )}
                  {exportMsg && <div className="text-[10px] text-cyan-300 break-all">{exportMsg}</div>}
                </div>

                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={onOpenRestoreAuth}
                    className="px-4 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 font-mono text-xs uppercase cursor-pointer"
                  >
                    Restore / Switch Key Seed
                  </button>
                </div>
              </div>
            )}

            {/* VOICE & AUDIO */}
            {activeTab === "audio" && (
              <div className="space-y-4">
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                      Audio Devices ({audioBackendLabel === "native" ? "Native cpal" : "Browser fallback"})
                    </span>
                    <button
                      type="button"
                      onClick={refreshDevices}
                      className="text-[10px] font-mono text-cyan-300 hover:text-cyan-200 uppercase cursor-pointer"
                    >
                      Refresh
                    </button>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                        Input Device (Microphone)
                      </label>
                      <select
                        value={settings.audio.inputDeviceId}
                        onChange={(e) => updateAudio({ inputDeviceId: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg bg-black/60 border border-white/[0.12] text-xs text-white font-mono"
                      >
                        <option value="">System Default</option>
                        {audioInputs.map((d, i) => (
                          <option key={d.id || i} value={d.id}>
                            {d.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
                        Output Device (Speaker / Headphones)
                      </label>
                      <select
                        value={settings.audio.outputDeviceId}
                        onChange={(e) => updateAudio({ outputDeviceId: e.target.value })}
                        className="w-full px-3 py-2 rounded-lg bg-black/60 border border-white/[0.12] text-xs text-white font-mono"
                      >
                        <option value="">System Default</option>
                        {audioOutputs.map((d, i) => (
                          <option key={d.id || i} value={d.id}>
                            {d.label}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
                    <div>
                      <div className="flex justify-between text-[11px] font-mono mb-1">
                        <span className="text-slate-300">Input Volume</span>
                        <span className="text-cyan-300">{settings.audio.inputVolume}%</span>
                      </div>
                      <input
                        type="range"
                        min={0}
                        max={100}
                        value={settings.audio.inputVolume}
                        onChange={(e) => updateAudio({ inputVolume: Number(e.target.value) })}
                        className="w-full accent-cyan-400 cursor-pointer"
                      />
                    </div>
                    <div>
                      <div className="flex justify-between text-[11px] font-mono mb-1">
                        <span className="text-slate-300">Output Volume</span>
                        <span className="text-cyan-300">{settings.audio.outputVolume}%</span>
                      </div>
                      <input
                        type="range"
                        min={0}
                        max={100}
                        value={settings.audio.outputVolume}
                        onChange={(e) => updateAudio({ outputVolume: Number(e.target.value) })}
                        className="w-full accent-cyan-400 cursor-pointer"
                      />
                    </div>
                  </div>
                </div>

                {/* Live Mic Test Meter */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-medium text-slate-100">Mic Test & Level Meter</div>
                      <div className="text-[11px] text-slate-400">
                        Verify your microphone level and sensitivity threshold before joining a Live Deck.
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={micTesting ? stopMicTest : startMicTest}
                      className={`px-3 py-1.5 rounded-lg border text-[11px] font-mono font-bold uppercase cursor-pointer flex-shrink-0 ${
                        micTesting
                          ? "bg-rose-500/20 border-rose-400/40 text-rose-300"
                          : "bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-400/40 text-emerald-300"
                      }`}
                    >
                      {micTesting ? "Stop Test" : "Test Mic"}
                    </button>
                  </div>
                  <div className="relative h-4 rounded-full bg-black/70 border border-white/[0.1] overflow-hidden">
                    <div
                      className={`h-full transition-all duration-75 ${
                        micLevel >= settings.audio.vadThreshold
                          ? "bg-gradient-to-r from-emerald-500 to-cyan-400"
                          : "bg-slate-600"
                      }`}
                      style={{ width: `${micLevel}%` }}
                    />
                    {settings.audio.inputMode === "vad" && (
                      <div
                        className="absolute top-0 bottom-0 w-0.5 bg-amber-400"
                        style={{ left: `${Math.min(98, settings.audio.vadThreshold)}%` }}
                        title="Voice Activity Threshold"
                      />
                    )}
                  </div>
                  {micTestError && (
                    <div className="text-[11px] font-mono text-rose-300">{micTestError}</div>
                  )}
                </div>

                {/* Input Mode */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                    Input Mode
                  </div>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => updateAudio({ inputMode: "vad" })}
                      className={`flex-1 py-2 rounded-lg border text-xs font-mono font-bold uppercase cursor-pointer ${
                        settings.audio.inputMode === "vad"
                          ? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200"
                          : "bg-white/[0.03] border-white/[0.08] text-slate-400"
                      }`}
                    >
                      Voice Activity
                    </button>
                    <button
                      type="button"
                      onClick={() => updateAudio({ inputMode: "ptt" })}
                      className={`flex-1 py-2 rounded-lg border text-xs font-mono font-bold uppercase cursor-pointer ${
                        settings.audio.inputMode === "ptt"
                          ? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200"
                          : "bg-white/[0.03] border-white/[0.08] text-slate-400"
                      }`}
                    >
                      Push-to-Talk
                    </button>
                  </div>
                  {settings.audio.inputMode === "vad" ? (
                    <div>
                      <div className="flex justify-between text-[11px] font-mono mb-1">
                        <span className="text-slate-300">Sensitivity Threshold</span>
                        <span className="text-amber-300">{settings.audio.vadThreshold}</span>
                      </div>
                      <input
                        type="range"
                        min={1}
                        max={50}
                        value={settings.audio.vadThreshold}
                        onChange={(e) => updateAudio({ vadThreshold: Number(e.target.value) })}
                        className="w-full accent-amber-400 cursor-pointer"
                      />
                    </div>
                  ) : (
                    <div className="flex items-center justify-between gap-3 pt-1">
                      <span className="text-xs text-slate-300">Push-to-Talk Keybind</span>
                      <button
                        type="button"
                        onClick={() => setCapturingPtt(true)}
                        className={`px-3 py-1.5 rounded-lg border text-xs font-mono font-bold cursor-pointer ${
                          capturingPtt
                            ? "bg-amber-500/20 border-amber-400/50 text-amber-200 animate-pulse"
                            : "bg-black/60 border-white/[0.15] text-cyan-300 hover:border-cyan-400/40"
                        }`}
                      >
                        {capturingPtt ? "Press any key… (Esc cancels)" : formatKeyCode(settings.audio.pttKey)}
                      </button>
                    </div>
                  )}
                </div>

                {/* Audio Processing */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07]">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-1">
                    Audio Processing
                  </div>
                  <ToggleRow
                    label="Noise Suppression"
                    description="Reduces background fan and keyboard noise."
                    checked={settings.audio.noiseSuppression}
                    activeColor="emerald"
                    onToggle={() =>
                      updateAudio({ noiseSuppression: !settings.audio.noiseSuppression })
                    }
                  />
                  <ToggleRow
                    label="Echo Cancellation"
                    description="Prevents speaker playback from looping back into your mic."
                    checked={settings.audio.echoCancellation}
                    activeColor="emerald"
                    onToggle={() =>
                      updateAudio({ echoCancellation: !settings.audio.echoCancellation })
                    }
                  />
                  <ToggleRow
                    label="Auto Gain Control"
                    description="Smooths quiet and loud microphone input levels automatically."
                    checked={settings.audio.autoGainControl}
                    activeColor="emerald"
                    onToggle={() =>
                      updateAudio({ autoGainControl: !settings.audio.autoGainControl })
                    }
                  />
                </div>
              </div>
            )}

            {/* NOTIFICATIONS */}
            {activeTab === "notifications" && (
              <div className="space-y-4">
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07]">
                  <ToggleRow
                    label="Desktop OS Notifications"
                    description="Show native operating-system alerts when NullPoint is in the background."
                    checked={settings.notifications.desktopEnabled}
                    activeColor="cyan"
                    onToggle={() =>
                      updateNotifications({ desktopEnabled: !settings.notifications.desktopEnabled })
                    }
                  />
                </div>

                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                    Notification Sound (Offline Web Audio Synthesizer)
                  </div>
                  <div className="flex flex-wrap gap-2 items-center">
                    <select
                      value={settings.notifications.soundPreset}
                      onChange={(e) => {
                        const preset = e.target.value as SoundPreset;
                        updateNotifications({ soundPreset: preset });
                      }}
                      className="flex-1 min-w-[200px] px-3 py-2 rounded-lg bg-black/60 border border-white/[0.12] text-xs font-mono text-white"
                    >
                      {SOUND_PRESETS.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.label} — {p.description}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() =>
                        playNotificationSound(
                          settings.notifications.soundPreset,
                          settings.notifications.soundVolume
                        )
                      }
                      className="px-4 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs font-mono font-bold text-cyan-300 uppercase cursor-pointer"
                    >
                      Preview Sound
                    </button>
                  </div>
                  <div>
                    <div className="flex justify-between text-[11px] font-mono mb-1">
                      <span className="text-slate-300">Master Notification Volume</span>
                      <span className="text-cyan-300">{settings.notifications.soundVolume}%</span>
                    </div>
                    <input
                      type="range"
                      min={0}
                      max={100}
                      value={settings.notifications.soundVolume}
                      onChange={(e) =>
                        updateNotifications({ soundVolume: Number(e.target.value) })
                      }
                      className="w-full accent-cyan-400 cursor-pointer"
                    />
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07]">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mb-1">
                    Event Alerts
                  </div>
                  <ToggleRow
                    label="Direct Messages"
                    checked={settings.notifications.dmEnabled}
                    onToggle={() =>
                      updateNotifications({ dmEnabled: !settings.notifications.dmEnabled })
                    }
                  />
                  <ToggleRow
                    label="Friend Requests"
                    checked={settings.notifications.friendRequestEnabled}
                    onToggle={() =>
                      updateNotifications({
                        friendRequestEnabled: !settings.notifications.friendRequestEnabled,
                      })
                    }
                  />
                  <ToggleRow
                    label="Deck Mentions"
                    checked={settings.notifications.deckMentionEnabled}
                    onToggle={() =>
                      updateNotifications({
                        deckMentionEnabled: !settings.notifications.deckMentionEnabled,
                      })
                    }
                  />
                  <ToggleRow
                    label="Voice Join / Leave"
                    checked={settings.notifications.voiceJoinLeaveEnabled}
                    onToggle={() =>
                      updateNotifications({
                        voiceJoinLeaveEnabled: !settings.notifications.voiceJoinLeaveEnabled,
                      })
                    }
                  />
                </div>
              </div>
            )}

            {/* SYSTEM & TRAY */}
            {activeTab === "system" && (
              <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-2">
                <ToggleRow
                  label="Close window to system tray"
                  description="Keeps your Tor v3 hidden service and queued outbox online when you close the window."
                  checked={closeToTray}
                  disabled={traySettingsSaving}
                  onToggle={onToggleCloseToTray}
                />
                <ToggleRow
                  label="Launch minimized in system tray on login"
                  description="Starts NullPoint quietly with --minimized on OS login."
                  checked={autostartEnabled}
                  disabled={traySettingsSaving}
                  onToggle={onToggleAutostart}
                />
              </div>
            )}

            {/* DEVICE LINKING */}
            {activeTab === "linking" && (
              <div className="space-y-4 font-mono">
                {senderLinkError && (
                  <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs text-rose-300">
                    {senderLinkError}
                  </div>
                )}

                {senderLinkDone ? (
                  <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-400/40 space-y-3">
                    <div className="text-xs font-bold text-emerald-300 uppercase">
                      ✓ Encrypted Vault Transferred
                    </div>
                    <p className="text-xs text-slate-300 font-sans">
                      Set a local master password on your new device to complete linking. The ephemeral X25519 session key has been zeroized.
                    </p>
                    <button
                      type="button"
                      onClick={onResetSenderLink}
                      className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs uppercase cursor-pointer"
                    >
                      Link Another Device
                    </button>
                  </div>
                ) : !senderLinkSasInfo ? (
                  <form
                    onSubmit={onInitiateSenderLink}
                    className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3"
                  >
                    <div className="text-[10px] text-emerald-400 uppercase tracking-widest">
                      // Ephemeral X25519 + BLAKE3 6-Digit SAS
                    </div>
                    <p className="text-xs text-slate-300 font-sans">
                      On your new device, open Sign-In → <strong className="text-cyan-300">Link Existing Device (QR)</strong> and paste its pairing URI below.
                    </p>
                    <textarea
                      value={senderLinkUriInput}
                      onChange={(e) => onChangeSenderLinkUri(e.target.value)}
                      placeholder="nullpoint-pair://pair_...@..."
                      rows={3}
                      className="w-full px-3 py-2 rounded-lg bg-black/60 border border-white/[0.12] text-xs text-cyan-300 break-all"
                      required
                    />
                    <button
                      type="submit"
                      disabled={senderLinkBusy}
                      className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs uppercase tracking-wider cursor-pointer"
                    >
                      {senderLinkBusy ? "Performing X25519 Handshake…" : "Initiate Pairing"}
                    </button>
                  </form>
                ) : (
                  <div className="p-5 rounded-xl bg-black/60 border border-cyan-500/40 text-center space-y-3">
                    <div className="text-[10px] text-cyan-400 uppercase tracking-widest">
                      Verify 6-Digit SAS Code
                    </div>
                    <div className="text-3xl font-bold tracking-[0.22em] text-emerald-300 select-all">
                      {senderLinkSasInfo.sas_code}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Transport:{" "}
                      <span className="text-violet-300 uppercase">
                        {senderLinkSasInfo.transport === "tor"
                          ? "Tor v3 Ephemeral"
                          : "Local Loopback"}
                      </span>{" "}
                      · Expires in{" "}
                      {Math.max(
                        0,
                        Math.ceil((senderLinkSasInfo.expires_at_ms - linkNowMs) / 1000)
                      )}
                      s
                    </div>
                    <p className="text-xs text-amber-300/90 font-sans">
                      Confirm this exact code appears on your new device before transferring your Ed25519 seed, contacts, DMs, and Decks.
                    </p>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={onResetSenderLink}
                        className="flex-1 py-2 rounded-lg bg-white/[0.06] hover:bg-white/[0.1] border border-white/[0.1] text-slate-300 text-xs uppercase cursor-pointer"
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        disabled={senderLinkBusy}
                        onClick={onConfirmSenderTransfer}
                        className="flex-1 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-bold text-xs uppercase cursor-pointer"
                      >
                        {senderLinkBusy ? "Transferring…" : "Confirm & Transfer"}
                      </button>
                    </div>
                  </div>
                )}

                {/* LINKED DEVICES (ED25519 SUBKEY CERTIFICATES & REVOCATION) */}
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-cyan-300">
                        Linked Devices (Ed25519 Subkey Certificates)
                      </div>
                      <div className="text-[11px] text-slate-400 font-sans mt-0.5">
                        Your root <code className="text-emerald-300">.onion</code> identity stays unchanged when revoking a lost device subkey.
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={deviceBusy}
                      onClick={handleRegisterCurrentDevice}
                      className="px-2.5 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-[10px] text-cyan-300 uppercase cursor-pointer flex-shrink-0"
                    >
                      Certify This Device
                    </button>
                  </div>
                  {deviceMsg && <div className="text-[10px] text-cyan-300">{deviceMsg}</div>}
                  {deviceSubkeys.length === 0 ? (
                    <div className="p-3 rounded bg-black/40 border border-white/[0.06] text-[11px] text-slate-500">
                      No device subkey certificates recorded yet. Click “Certify This Device” to authorize this workstation.
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {deviceSubkeys.map((dev) => {
                        const isCurrent = dev.device_id === localDeviceId;
                        const isRevoked = Boolean(dev.revoked_at);
                        return (
                          <div
                            key={dev.device_id}
                            className={`p-3 rounded-lg border flex items-center justify-between gap-3 ${
                              isRevoked
                                ? "bg-rose-950/15 border-rose-500/25 opacity-75"
                                : "bg-black/50 border-white/[0.08]"
                            }`}
                          >
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="text-xs font-bold text-white truncate">
                                  {dev.device_name}
                                </span>
                                {isCurrent && (
                                  <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/35 text-[9px] text-cyan-300 uppercase">
                                    THIS DEVICE
                                  </span>
                                )}
                                <span
                                  className={`px-1.5 py-0.5 rounded border text-[9px] uppercase ${
                                    isRevoked
                                      ? "bg-rose-500/15 border-rose-500/40 text-rose-300"
                                      : "bg-emerald-500/15 border-emerald-400/40 text-emerald-300"
                                  }`}
                                >
                                  {isRevoked ? "REVOKED" : "ACTIVE"}
                                </span>
                              </div>
                              <div className="text-[10px] text-slate-400 truncate">
                                {dev.device_id} · pk:{dev.device_pubkey.slice(0, 12)}…
                              </div>
                              <div className="text-[9px] text-slate-500">
                                Certified {new Date(dev.created_at * 1000).toLocaleDateString()}
                                {isRevoked && dev.revoked_at
                                  ? ` · Revoked ${new Date(dev.revoked_at * 1000).toLocaleString()}`
                                  : ""}
                              </div>
                            </div>
                            {!isRevoked && (
                              confirmRevokeId === dev.device_id ? (
                                <div className="flex items-center gap-1.5 flex-shrink-0">
                                  <button
                                    type="button"
                                    disabled={deviceBusy}
                                    onClick={() => handleRevokeDevice(dev.device_id)}
                                    className="px-2 py-1 rounded bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold text-[10px] uppercase cursor-pointer"
                                  >
                                    Confirm
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmRevokeId(null)}
                                    className="px-2 py-1 rounded bg-white/[0.06] text-slate-300 text-[10px] uppercase cursor-pointer"
                                  >
                                    Cancel
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setConfirmRevokeId(dev.device_id)}
                                  className="px-2.5 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-[10px] text-rose-300 uppercase cursor-pointer flex-shrink-0"
                                >
                                  Revoke Device
                                </button>
                              )
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ABOUT */}
            {activeTab === "about" && (
              <div className="space-y-4">
                <div className="p-5 rounded-xl bg-white/[0.02] border border-white/[0.07] flex items-center gap-4">
                  <div className="w-14 h-14 flex-shrink-0">{logo}</div>
                  <div>
                    <div className="text-base font-mono font-bold text-white tracking-wider">
                      NULLPOINT <span className="text-cyan-400">v{appVersion}</span>
                    </div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      Zero-server, metadata-resistant P2P communication platform.
                    </div>
                  </div>
                </div>
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] space-y-3 font-mono">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-cyan-300">
                      Updates (Tor v3 · GitHub Releases)
                    </span>
                    <button
                      type="button"
                      disabled={updateBusy || !isTauriEnv}
                      onClick={async () => {
                        setUpdateBusy(true);
                        setUpdateStatusMsg("");
                        setUpdateReleaseUrl("");
                        try {
                          const res = await invoke<{
                            current_version: string;
                            latest_version: string;
                            update_available: boolean;
                            html_url: string;
                          }>("check_for_update", { force: true });
                          if (res.update_available) {
                            setUpdateStatusMsg(`Update available: v${res.latest_version} (current v${res.current_version}).`);
                            setUpdateReleaseUrl(res.html_url);
                          } else {
                            setUpdateStatusMsg(`Up to date (v${res.current_version}).`);
                          }
                        } catch (e) {
                          setUpdateStatusMsg(String(e));
                        } finally {
                          setUpdateBusy(false);
                        }
                      }}
                      className="px-3 py-1.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-[10px] font-bold text-cyan-200 uppercase cursor-pointer disabled:opacity-50"
                    >
                      {updateBusy ? "Checking…" : "Check for Updates"}
                    </button>
                  </div>
                  <div className="flex items-center justify-between gap-3 pt-1">
                    <div>
                      <div className="text-[11px] text-slate-200">Update Policy</div>
                      <div className="text-[10px] text-slate-400 font-sans">
                        {updatePolicy === "notify"
                          ? "Check quietly over Tor once connected and show a dismissible banner."
                          : "Manual only — never perform background update checks."}
                      </div>
                    </div>
                    <div className="inline-flex rounded border border-white/[0.1] overflow-hidden text-[10px] uppercase flex-shrink-0">
                      <button
                        type="button"
                        onClick={async () => {
                          setUpdatePolicy("notify");
                          if (isTauriEnv) {
                            await invoke("set_update_policy", { policy: "notify" }).catch(() => {});
                          }
                        }}
                        className={`px-2.5 py-1 cursor-pointer ${
                          updatePolicy === "notify"
                            ? "bg-emerald-500/20 text-emerald-200 font-bold"
                            : "bg-black/40 text-slate-400 hover:text-white"
                        }`}
                      >
                        Notify
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          setUpdatePolicy("manual");
                          if (isTauriEnv) {
                            await invoke("set_update_policy", { policy: "manual" }).catch(() => {});
                          }
                        }}
                        className={`px-2.5 py-1 cursor-pointer border-l border-white/[0.1] ${
                          updatePolicy === "manual"
                            ? "bg-amber-500/20 text-amber-200 font-bold"
                            : "bg-black/40 text-slate-400 hover:text-white"
                        }`}
                      >
                        Manual
                      </button>
                    </div>
                  </div>
                  {updateStatusMsg && (
                    <div className="p-2 rounded bg-black/50 border border-white/[0.08] text-[10px] text-slate-200 break-words flex items-center justify-between gap-2">
                      <span>{updateStatusMsg}</span>
                      {updateReleaseUrl && (
                        <a
                          href={updateReleaseUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-cyan-300 underline flex-shrink-0"
                        >
                          Open Release
                        </a>
                      )}
                    </div>
                  )}
                </div>
                <div className="p-4 rounded-xl bg-white/[0.02] border border-white/[0.07] text-xs text-slate-300 space-y-2 leading-relaxed">
                  <p>
                    Built with <strong>Tauri v2</strong>, <strong>Rust</strong>,{" "}
                    <strong>React 19</strong>, embedded <strong>Arti Tor v3</strong>,{" "}
                    <strong>iroh QUIC</strong>, and local{" "}
                    <strong>Argon2id + ChaCha20-Poly1305</strong> encrypted SQLite storage.
                  </p>
                  <p className="text-slate-400">
                    Zero cloud AI, zero telemetry, zero central servers. Human-architected with AI-assisted engineering; all cryptographic and transport boundaries are tested in source.
                  </p>
                  <p className="text-slate-400 font-mono text-[11px]">
                    License: AGPL-3.0-or-later · NullPoint brand &amp; logo assets copyright maintainer.
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
