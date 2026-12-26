export type SoundPreset = "telemetry" | "chime" | "pulse" | "sonar" | "classic" | "none";
export type InputMode = "vad" | "ptt";
export type VideoPreset = "480p15" | "720p15" | "720p30";
export type VideoCodec = "jpeg" | "webm";

export interface PrivacyPrefs {
  stripExifDefaultLive: boolean;
  videoPreset: VideoPreset;
  videoCodec: VideoCodec;
}

export interface AudioSettings {
  inputDeviceId: string;
  outputDeviceId: string;
  inputVolume: number; // 0..100
  outputVolume: number; // 0..100
  inputMode: InputMode;
  vadThreshold: number; // 1..50
  pttKey: string; // KeyboardEvent.code
  noiseSuppression: boolean;
  echoCancellation: boolean;
  autoGainControl: boolean;
}

export interface NotificationSettings {
  desktopEnabled: boolean;
  soundPreset: SoundPreset;
  soundVolume: number; // 0..100
  dmEnabled: boolean;
  friendRequestEnabled: boolean;
  deckMentionEnabled: boolean;
  voiceJoinLeaveEnabled: boolean;
}

export interface NullPointSettings {
  audio: AudioSettings;
  notifications: NotificationSettings;
  privacy: PrivacyPrefs;
}

export const SETTINGS_STORAGE_KEY = "nullpoint_settings";

export const DEFAULT_NULLPOINT_SETTINGS: NullPointSettings = {
  audio: {
    inputDeviceId: "",
    outputDeviceId: "",
    inputVolume: 100,
    outputVolume: 100,
    inputMode: "vad",
    vadThreshold: 6,
    pttKey: "Space",
    noiseSuppression: true,
    echoCancellation: true,
    autoGainControl: true,
  },
  notifications: {
    desktopEnabled: true,
    soundPreset: "telemetry",
    soundVolume: 65,
    dmEnabled: true,
    friendRequestEnabled: true,
    deckMentionEnabled: true,
    voiceJoinLeaveEnabled: true,
  },
  privacy: {
    stripExifDefaultLive: false,
    videoPreset: "720p15",
    videoCodec: "jpeg",
  },
};

const VALID_PRESETS: ReadonlySet<string> = new Set([
  "telemetry",
  "chime",
  "pulse",
  "sonar",
  "classic",
  "none",
]);

function clampNumber(val: unknown, min: number, max: number, fallback: number): number {
  if (typeof val !== "number" || !Number.isFinite(val)) return fallback;
  return Math.min(max, Math.max(min, Math.round(val)));
}

export function loadNullPointSettings(): NullPointSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_NULLPOINT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<{
      audio: Partial<AudioSettings>;
      notifications: Partial<NotificationSettings>;
      privacy: Partial<PrivacyPrefs>;
    }>;
    const a = parsed?.audio ?? {};
    const n = parsed?.notifications ?? {};
    const p = parsed?.privacy ?? {};
    const defA = DEFAULT_NULLPOINT_SETTINGS.audio;
    const defN = DEFAULT_NULLPOINT_SETTINGS.notifications;
    const defP = DEFAULT_NULLPOINT_SETTINGS.privacy;
    const preset: SoundPreset =
      typeof n.soundPreset === "string" && VALID_PRESETS.has(n.soundPreset)
        ? (n.soundPreset as SoundPreset)
        : defN.soundPreset;
    const inputMode: InputMode = n && a.inputMode === "ptt" ? "ptt" : "vad";
    return {
      audio: {
        inputDeviceId: typeof a.inputDeviceId === "string" ? a.inputDeviceId : defA.inputDeviceId,
        outputDeviceId: typeof a.outputDeviceId === "string" ? a.outputDeviceId : defA.outputDeviceId,
        inputVolume: clampNumber(a.inputVolume, 0, 100, defA.inputVolume),
        outputVolume: clampNumber(a.outputVolume, 0, 100, defA.outputVolume),
        inputMode,
        vadThreshold: clampNumber(a.vadThreshold, 1, 50, defA.vadThreshold),
        pttKey: typeof a.pttKey === "string" && a.pttKey.trim() ? a.pttKey : defA.pttKey,
        noiseSuppression:
          typeof a.noiseSuppression === "boolean" ? a.noiseSuppression : defA.noiseSuppression,
        echoCancellation:
          typeof a.echoCancellation === "boolean" ? a.echoCancellation : defA.echoCancellation,
        autoGainControl:
          typeof a.autoGainControl === "boolean" ? a.autoGainControl : defA.autoGainControl,
      },
      notifications: {
        desktopEnabled:
          typeof n.desktopEnabled === "boolean" ? n.desktopEnabled : defN.desktopEnabled,
        soundPreset: preset,
        soundVolume: clampNumber(n.soundVolume, 0, 100, defN.soundVolume),
        dmEnabled: typeof n.dmEnabled === "boolean" ? n.dmEnabled : defN.dmEnabled,
        friendRequestEnabled:
          typeof n.friendRequestEnabled === "boolean"
            ? n.friendRequestEnabled
            : defN.friendRequestEnabled,
        deckMentionEnabled:
          typeof n.deckMentionEnabled === "boolean"
            ? n.deckMentionEnabled
            : defN.deckMentionEnabled,
        voiceJoinLeaveEnabled:
          typeof n.voiceJoinLeaveEnabled === "boolean"
            ? n.voiceJoinLeaveEnabled
            : defN.voiceJoinLeaveEnabled,
      },
      privacy: {
        stripExifDefaultLive:
          typeof p.stripExifDefaultLive === "boolean"
            ? p.stripExifDefaultLive
            : defP.stripExifDefaultLive,
        videoPreset:
          p.videoPreset === "480p15" || p.videoPreset === "720p30" || p.videoPreset === "720p15"
            ? p.videoPreset
            : defP.videoPreset,
        videoCodec: p.videoCodec === "webm" ? "webm" : "jpeg",
      },
    };
  } catch {
    return DEFAULT_NULLPOINT_SETTINGS;
  }
}

export function saveNullPointSettings(settings: NullPointSettings): void {
  try {
    localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // ignore storage quota errors
  }
}

export function formatKeyCode(code: string): string {
  if (!code) return "Space";
  if (code === "Space") return "Space";
  if (code.startsWith("Key")) return code.slice(3);
  if (code.startsWith("Digit")) return code.slice(5);
  return code;
}
