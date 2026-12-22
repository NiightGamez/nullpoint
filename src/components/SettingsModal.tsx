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
      unsub = fn;
    });
    return () => {
      active = false;
      unsub?.();
    };
  }, []);

  useEffect(() => {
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
