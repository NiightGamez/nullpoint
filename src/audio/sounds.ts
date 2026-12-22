import type { NullPointSettings, SoundPreset } from "../settings";

export type NotificationEventType =
  | "dm"
  | "friend_request"
  | "deck_mention"
  | "voice_join"
  | "voice_leave";

export const SOUND_PRESETS: ReadonlyArray<{
  id: SoundPreset;
  label: string;
  description: string;
}> = [
  { id: "telemetry", label: "Telemetry Ping", description: "Subtle crisp emerald radar ping (default)" },
  { id: "chime", label: "Soft Chime", description: "Warm soft two-tone bell" },
  { id: "pulse", label: "Tactile Pulse", description: "Short low-frequency blip" },
  { id: "sonar", label: "Deep Sonar", description: "Gentle underwater echo ping" },
  { id: "classic", label: "Classic Pop", description: "Subtle quick click/pop" },
  { id: "none", label: "None (Muted)", description: "Silent notifications" },
];

let sharedCtx: AudioContext | null = null;

function getAudioContext(): AudioContext | null {
  if (typeof window === "undefined") return null;
  const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtx) return null;
  if (!sharedCtx || sharedCtx.state === "closed") {
    try {
      sharedCtx = new AudioCtx();
    } catch {
      return null;
    }
  }
  if (sharedCtx.state === "suspended") {
    sharedCtx.resume().catch(() => {});
  }
  return sharedCtx;
}

function playTone(
  ctx: AudioContext,
  type: OscillatorType,
  startFreq: number,
  endFreq: number,
  startOffset: number,
  duration: number,
  peakGain: number
) {
  const now = ctx.currentTime + startOffset;
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();
  osc.type = type;
  osc.frequency.setValueAtTime(startFreq, now);
  if (endFreq !== startFreq) {
    osc.frequency.exponentialRampToValueAtTime(Math.max(40, endFreq), now + duration);
  }
  gain.gain.setValueAtTime(0.0001, now);
  gain.gain.linearRampToValueAtTime(peakGain, now + Math.min(0.015, duration * 0.25));
  gain.gain.exponentialRampToValueAtTime(0.0001, now + duration);
  osc.connect(gain);
  gain.connect(ctx.destination);
  osc.start(now);
  osc.stop(now + duration + 0.02);
}

/**
 * Play one of the built-in offline Web Audio API notification presets.
 * `volume` is expected in `0..100`.
 */
export function playNotificationSound(preset: SoundPreset, volume = 65): void {
  if (preset === "none") return;
  const clamped = Math.min(100, Math.max(0, volume));
  if (clamped <= 0) return;
  const ctx = getAudioContext();
  if (!ctx) return;

  const amp = (clamped / 100) * 0.22;

  switch (preset) {
    case "telemetry": {
      playTone(ctx, "sine", 1046.5, 1046.5, 0, 0.14, amp * 0.85);
      playTone(ctx, "sine", 1567.98, 1567.98, 0.055, 0.22, amp * 0.55);
      break;
    }
    case "chime": {
      playTone(ctx, "triangle", 523.25, 523.25, 0, 0.34, amp * 0.85);
      playTone(ctx, "sine", 659.25, 659.25, 0.09, 0.42, amp * 0.7);
      break;
    }
    case "pulse": {
      playTone(ctx, "sine", 240, 155, 0, 0.13, amp * 1.1);
      playTone(ctx, "triangle", 480, 310, 0, 0.08, amp * 0.25);
      break;
    }
    case "sonar": {
      playTone(ctx, "sine", 880, 865, 0, 0.36, amp * 0.78);
      playTone(ctx, "sine", 880, 855, 0.22, 0.38, amp * 0.28);
      break;
    }
    case "classic": {
      playTone(ctx, "sine", 720, 420, 0, 0.075, amp * 0.95);
      break;
    }
  }
}

/**
 * Play an event-specific sound respecting user preset, volume, per-event toggle, and DND.
 */
export function playEventSound(
  eventType: NotificationEventType,
  settings: NullPointSettings,
  userStatus: string
): void {
  if (userStatus === "dnd") return;
  const n = settings.notifications;
  if (n.soundPreset === "none" || n.soundVolume <= 0) return;

  switch (eventType) {
    case "dm":
      if (!n.dmEnabled) return;
      playNotificationSound(n.soundPreset, n.soundVolume);
      break;
    case "friend_request":
      if (!n.friendRequestEnabled) return;
      playNotificationSound(n.soundPreset, n.soundVolume);
      break;
    case "deck_mention":
      if (!n.deckMentionEnabled) return;
      playNotificationSound(n.soundPreset, n.soundVolume);
      break;
    case "voice_join": {
      if (!n.voiceJoinLeaveEnabled) return;
      const ctx = getAudioContext();
      if (!ctx) return;
      const amp = (Math.min(100, Math.max(0, n.soundVolume)) / 100) * 0.18;
      playTone(ctx, "sine", 440, 587.33, 0, 0.12, amp);
      playTone(ctx, "sine", 587.33, 783.99, 0.07, 0.16, amp * 0.8);
      break;
    }
    case "voice_leave": {
      if (!n.voiceJoinLeaveEnabled) return;
      const ctx = getAudioContext();
      if (!ctx) return;
      const amp = (Math.min(100, Math.max(0, n.soundVolume)) / 100) * 0.16;
      playTone(ctx, "sine", 587.33, 392.0, 0, 0.16, amp);
      break;
    }
  }
}
