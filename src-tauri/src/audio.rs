use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{Sample, SampleFormat, Stream, StreamConfig};
use serde::Serialize;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

pub const TARGET_SAMPLE_RATE: u32 = 16_000;
pub const TARGET_FRAME_SAMPLES: usize = 320; // 20ms @ 16 kHz mono
pub const SPEAKING_HOLD_DURATION: Duration = Duration::from_millis(300);
pub const SPEAKING_MIN_EMIT_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Serialize)]
pub struct AudioDevicesInfo {
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MicLevelEvent {
    pub level: u8,
    pub peak: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalVoiceSpeakingEvent {
    pub deck_id: String,
    pub channel: String,
    pub pubkey: String,
    pub speaking: bool,
}

#[derive(Clone)]
pub struct VoiceSpeakingContext {
    pub app: AppHandle,
    pub deck_id: String,
    pub channel: String,
    pub pubkey: String,
}

#[derive(Debug, Clone)]
pub struct SpeakingTracker {
    speaking: bool,
    hold_until: Option<Instant>,
    last_emit: Option<Instant>,
    hold_duration: Duration,
    min_emit_interval: Duration,
}

impl Default for SpeakingTracker {
    fn default() -> Self {
        Self::new(SPEAKING_HOLD_DURATION, SPEAKING_MIN_EMIT_INTERVAL)
    }
}

impl SpeakingTracker {
    pub fn new(hold_duration: Duration, min_emit_interval: Duration) -> Self {
        Self {
            speaking: false,
            hold_until: None,
            last_emit: None,
            hold_duration,
            min_emit_interval,
        }
    }

    pub fn update(&mut self, active: bool, now: Instant) -> Option<bool> {
        let can_emit = self
            .last_emit
            .map(|t| now.saturating_duration_since(t) >= self.min_emit_interval)
            .unwrap_or(true);

        if active {
            self.hold_until = Some(now + self.hold_duration);
            if !self.speaking && can_emit {
                self.speaking = true;
                self.last_emit = Some(now);
                return Some(true);
            }
            return None;
        }

        if self.speaking {
            let expired = self.hold_until.map(|h| now >= h).unwrap_or(true);
            if expired && can_emit {
                self.speaking = false;
                self.hold_until = None;
                self.last_emit = Some(now);
                return Some(false);
            }
        }
        None
    }

    pub fn force_stop(&mut self, now: Instant) -> Option<bool> {
        self.hold_until = None;
        if self.speaking {
            self.speaking = false;
            self.last_emit = Some(now);
            return Some(false);
        }
        None
    }
}

fn emit_local_speaking(
    ctx: &Option<VoiceSpeakingContext>,
    local_speaking: &AtomicBool,
    speaking: bool,
) {
    local_speaking.store(speaking, Ordering::Relaxed);
    if let Some(c) = ctx {
        let _ = c.app.emit(
            "voice_speaking_update",
            LocalVoiceSpeakingEvent {
                deck_id: c.deck_id.clone(),
                channel: c.channel.clone(),
                pubkey: c.pubkey.clone(),
                speaking,
            },
        );
    }
}

#[derive(Clone)]
pub struct VoiceCaptureParams {
    pub device_name: Option<String>,
    pub input_volume: u8,
    pub input_mode: String, // "vad" | "ptt"
    pub vad_threshold: u8,
}

enum AudioCommand {
    StartMicTest {
        device_name: Option<String>,
        app: AppHandle,
    },
    StopMicTest,
    StartVoiceCapture {
        device_name: Option<String>,
        frame_tx: tokio::sync::mpsc::Sender<(Vec<u8>, u8)>,
        speaking_ctx: Option<VoiceSpeakingContext>,
    },
    StopVoiceCapture,
}

pub struct SharedAudioControls {
    pub input_volume: AtomicU8,
    pub vad_threshold: AtomicU8,
    pub ptt_mode: AtomicBool,
    pub ptt_active: AtomicBool,
    pub muted: AtomicBool,
}

impl Default for SharedAudioControls {
    fn default() -> Self {
        Self {
            input_volume: AtomicU8::new(100),
            vad_threshold: AtomicU8::new(6),
            ptt_mode: AtomicBool::new(false),
            ptt_active: AtomicBool::new(false),
            muted: AtomicBool::new(false),
        }
    }
}

pub struct AudioEngineState {
    tx: Mutex<mpsc::Sender<AudioCommand>>,
    pub controls: Arc<SharedAudioControls>,
    pub voice_active: Arc<AtomicBool>,
    pub local_speaking: Arc<AtomicBool>,
    active_speaking_ctx: Mutex<Option<VoiceSpeakingContext>>,
}

impl AudioEngineState {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<AudioCommand>();
        let controls = Arc::new(SharedAudioControls::default());
        let voice_active = Arc::new(AtomicBool::new(false));
        let local_speaking = Arc::new(AtomicBool::new(false));
        let ctrl_thread = controls.clone();
        let va_thread = voice_active.clone();
        let ls_thread = local_speaking.clone();

        // Dedicated thread owns non-Send `cpal::Stream` instances safely across all OSes.
        std::thread::Builder::new()
            .name("nullpoint-cpal".to_string())
            .spawn(move || {
                let mut _mic_stream: Option<Stream> = None;
                let mut _voice_stream: Option<Stream> = None;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        AudioCommand::StartMicTest { device_name, app } => {
                            let _ = _mic_stream.take();
                            match build_mic_test_stream(device_name.as_deref(), app, ctrl_thread.clone()) {
                                Ok(s) => {
                                    let _ = s.play();
                                    _mic_stream = Some(s);
                                }
                                Err(e) => eprintln!("[CPAL MIC TEST ERROR] {e}"),
                            }
                        }
                        AudioCommand::StopMicTest => {
                            let _ = _mic_stream.take();
                        }
                        AudioCommand::StartVoiceCapture {
                            device_name,
                            frame_tx,
                            speaking_ctx,
                        } => {
                            let _ = _voice_stream.take();
                            ls_thread.store(false, Ordering::Relaxed);
                            match build_voice_capture_stream(
                                device_name.as_deref(),
                                frame_tx,
                                ctrl_thread.clone(),
                                speaking_ctx,
                                ls_thread.clone(),
                            ) {
                                Ok(s) => {
                                    if s.play().is_ok() {
                                        va_thread.store(true, Ordering::Relaxed);
                                        _voice_stream = Some(s);
                                    } else {
                                        va_thread.store(false, Ordering::Relaxed);
                                    }
                                }
                                Err(e) => {
                                    eprintln!("[CPAL VOICE CAPTURE ERROR] {e}");
                                    va_thread.store(false, Ordering::Relaxed);
                                }
                            }
                        }
                        AudioCommand::StopVoiceCapture => {
                            let _ = _voice_stream.take();
                            va_thread.store(false, Ordering::Relaxed);
                            ls_thread.store(false, Ordering::Relaxed);
                        }
                    }
                }
            })
            .expect("Failed to spawn NullPoint audio thread");

        Self {
            tx: Mutex::new(tx),
            controls,
            voice_active,
            local_speaking,
            active_speaking_ctx: Mutex::new(None),
        }
    }

    pub fn update_controls(&self, input_volume: u8, input_mode: &str, vad_threshold: u8) {
        self.controls
            .input_volume
            .store(input_volume.min(100), Ordering::Relaxed);
        self.controls
            .vad_threshold
            .store(vad_threshold.clamp(1, 50), Ordering::Relaxed);
        self.controls
            .ptt_mode
            .store(input_mode.eq_ignore_ascii_case("ptt"), Ordering::Relaxed);
    }

    pub fn set_muted(&self, muted: bool) {
        self.controls.muted.store(muted, Ordering::Relaxed);
        if muted && self.local_speaking.swap(false, Ordering::Relaxed) {
            let ctx = self
                .active_speaking_ctx
                .lock()
                .ok()
                .and_then(|g| g.clone());
            emit_local_speaking(&ctx, &self.local_speaking, false);
        }
    }

    pub fn set_ptt_active(&self, active: bool) {
        self.controls.ptt_active.store(active, Ordering::Relaxed);
    }

    pub fn start_mic_test(
        &self,
        device_name: Option<String>,
        input_volume: Option<u8>,
        app: AppHandle,
    ) -> Result<(), String> {
        if let Some(vol) = input_volume {
            self.controls
                .input_volume
                .store(vol.min(100), Ordering::Relaxed);
        }
        // Validate device lookup synchronously so UI receives an immediate error if unavailable.
        let _ = find_input_device(device_name.as_deref())?;
        self.tx
            .lock()
            .map_err(|e| format!("Audio lock error: {e}"))?
            .send(AudioCommand::StartMicTest { device_name, app })
            .map_err(|e| format!("Audio command failed: {e}"))?;
        Ok(())
    }

    pub fn stop_mic_test(&self) -> Result<(), String> {
        self.tx
            .lock()
            .map_err(|e| format!("Audio lock error: {e}"))?
            .send(AudioCommand::StopMicTest)
            .map_err(|e| format!("Audio command failed: {e}"))?;
        Ok(())
    }

    pub fn start_voice_capture(
        &self,
        params: VoiceCaptureParams,
        frame_tx: tokio::sync::mpsc::Sender<(Vec<u8>, u8)>,
        speaking_ctx: Option<VoiceSpeakingContext>,
    ) -> Result<(), String> {
        // Validate device lookup synchronously so caller knows right away whether to fall back.
        let _ = find_input_device(params.device_name.as_deref())?;
        self.update_controls(params.input_volume, &params.input_mode, params.vad_threshold);
        self.controls.muted.store(false, Ordering::Relaxed);
        self.local_speaking.store(false, Ordering::Relaxed);
        if let Ok(mut guard) = self.active_speaking_ctx.lock() {
            *guard = speaking_ctx.clone();
        }
        self.tx
            .lock()
            .map_err(|e| format!("Audio lock error: {e}"))?
            .send(AudioCommand::StartVoiceCapture {
                device_name: params.device_name,
                frame_tx,
                speaking_ctx,
            })
            .map_err(|e| format!("Audio command failed: {e}"))?;
        Ok(())
    }

    pub fn stop_voice_capture(&self) {
        self.controls.ptt_active.store(false, Ordering::Relaxed);
        self.voice_active.store(false, Ordering::Relaxed);
        let prev_ctx = self
            .active_speaking_ctx
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if self.local_speaking.swap(false, Ordering::Relaxed) {
            emit_local_speaking(&prev_ctx, &self.local_speaking, false);
        }
        if let Ok(tx) = self.tx.lock() {
            let _ = tx.send(AudioCommand::StopVoiceCapture);
        }
    }
}

pub fn list_audio_devices_inner() -> Result<AudioDevicesInfo, String> {
    let host = cpal::default_host();
    let mut seen_in = HashSet::new();
    let mut inputs = Vec::new();
    if let Ok(devs) = host.input_devices() {
        for dev in devs {
            if let Ok(name) = dev.name() {
                let clean = name.trim().to_string();
                if !clean.is_empty() && seen_in.insert(clean.clone()) {
                    inputs.push(clean);
                }
            }
        }
    }

    let mut seen_out = HashSet::new();
    let mut outputs = Vec::new();
    if let Ok(devs) = host.output_devices() {
        for dev in devs {
            if let Ok(name) = dev.name() {
                let clean = name.trim().to_string();
                if !clean.is_empty() && seen_out.insert(clean.clone()) {
                    outputs.push(clean);
                }
            }
        }
    }

    Ok(AudioDevicesInfo { inputs, outputs })
}

fn find_input_device(device_name: Option<&str>) -> Result<cpal::Device, String> {
    let host = cpal::default_host();
    if let Some(target) = device_name.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(devs) = host.input_devices() {
            for dev in devs {
                if dev.name().map(|n| n.trim() == target).unwrap_or(false) {
                    return Ok(dev);
                }
            }
        }
    }
    host.default_input_device()
        .ok_or_else(|| "No native audio input device found.".to_string())
}

pub fn compute_rms_level(samples: &[f32]) -> u8 {
    if samples.is_empty() {
        return 0;
    }
    let sum_sq: f32 = samples.iter().map(|s| s * s).sum();
    let rms = (sum_sq / samples.len() as f32).sqrt();
    (rms * 350.0).round().clamp(0.0, 100.0) as u8
}

pub fn downmix_and_gain(data: &[f32], channels: usize, gain: f32, out: &mut Vec<f32>) {
    let ch = channels.max(1);
    for frame in data.chunks(ch) {
        let avg: f32 = frame.iter().copied().sum::<f32>() / frame.len() as f32;
        out.push((avg * gain).clamp(-1.0, 1.0));
    }
}

pub fn encode_pcm16_frame(samples: &[f32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        let clamped = s.clamp(-1.0, 1.0);
        let q = if clamped < 0.0 {
            (clamped * 32768.0) as i16
        } else {
            (clamped * 32767.0) as i16
        };
        bytes.extend_from_slice(&q.to_le_bytes());
    }
    bytes
}

struct ResamplerState {
    step: f64,
    pos: f64,
    pending: Vec<f32>,
}

impl ResamplerState {
    fn new(input_rate: u32, target_rate: u32) -> Self {
        let step = (input_rate.max(1) as f64) / (target_rate.max(1) as f64);
        Self {
            step,
            pos: 0.0,
            pending: Vec::with_capacity(TARGET_FRAME_SAMPLES * 2),
        }
    }

    fn push_mono(&mut self, mono: &[f32], mut on_frame: impl FnMut(&[f32])) {
        if mono.is_empty() {
            return;
        }
        let mut idx = self.pos;
        while idx < mono.len() as f64 {
            let i0 = idx.floor() as usize;
            let frac = (idx - i0 as f64) as f32;
            let s0 = mono[i0];
            let s1 = mono.get(i0 + 1).copied().unwrap_or(s0);
            self.pending.push(s0 + (s1 - s0) * frac);
            idx += self.step;
        }
        self.pos = idx - mono.len() as f64;
        while self.pending.len() >= TARGET_FRAME_SAMPLES {
            let chunk: Vec<f32> = self.pending.drain(..TARGET_FRAME_SAMPLES).collect();
            on_frame(&chunk);
        }
    }
}

fn build_mic_test_stream(
    device_name: Option<&str>,
    app: AppHandle,
    controls: Arc<SharedAudioControls>,
) -> Result<Stream, String> {
    let device = find_input_device(device_name)?;
    let supported = device
        .default_input_config()
        .map_err(|e| format!("Failed to read input config: {e}"))?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.into();
    let channels = config.channels as usize;
    let err_fn = |err| eprintln!("[CPAL MIC STREAM ERR] {err}");

    let mut last_emit = Instant::now();
    let mut peak: u8 = 0;
    let mut mono_buf = Vec::<f32>::with_capacity(2048);

    let mut process = move |samples: &[f32]| {
        let gain = controls.input_volume.load(Ordering::Relaxed) as f32 / 100.0;
        mono_buf.clear();
        downmix_and_gain(samples, channels, gain, &mut mono_buf);
        let level = compute_rms_level(&mono_buf);
        if level > peak {
            peak = level;
        }
        if last_emit.elapsed() >= Duration::from_millis(40) {
            let _ = app.emit("mic_level", MicLevelEvent { level, peak });
            peak = peak.saturating_sub(6).max(level);
            last_emit = Instant::now();
        }
    };

    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream(
            &config,
            move |data: &[f32], _| process(data),
            err_fn,
            None,
        ),
        SampleFormat::I16 => {
            let mut conv = Vec::<f32>::new();
            device.build_input_stream(
                &config,
                move |data: &[i16], _| {
                    conv.clear();
                    conv.extend(data.iter().map(|&s| f32::from_sample(s)));
                    process(&conv);
                },
                err_fn,
                None,
            )
        }
        SampleFormat::U16 => {
            let mut conv = Vec::<f32>::new();
            device.build_input_stream(
                &config,
                move |data: &[u16], _| {
                    conv.clear();
                    conv.extend(data.iter().map(|&s| f32::from_sample(s)));
                    process(&conv);
                },
                err_fn,
                None,
            )
        }
        other => return Err(format!("Unsupported sample format: {other:?}")),
    }
    .map_err(|e| format!("Failed to open mic test stream: {e}"))?;

    Ok(stream)
}

fn build_voice_capture_stream(
    device_name: Option<&str>,
    frame_tx: tokio::sync::mpsc::Sender<(Vec<u8>, u8)>,
    controls: Arc<SharedAudioControls>,
    speaking_ctx: Option<VoiceSpeakingContext>,
    local_speaking: Arc<AtomicBool>,
) -> Result<Stream, String> {
    let device = find_input_device(device_name)?;
    let supported = device
        .default_input_config()
        .map_err(|e| format!("Failed to read input config: {e}"))?;
    let sample_format = supported.sample_format();
    let config: StreamConfig = supported.into();
    let channels = config.channels as usize;
    let input_rate = config.sample_rate.0;
    let err_fn = |err| eprintln!("[CPAL VOICE STREAM ERR] {err}");

    let mut resampler = ResamplerState::new(input_rate, TARGET_SAMPLE_RATE);
    let mut mono_buf = Vec::<f32>::with_capacity(2048);
    let mut speaking_tracker = SpeakingTracker::default();

    let mut process = move |samples: &[f32]| {
        let now = Instant::now();
        if controls.muted.load(Ordering::Relaxed) {
            if let Some(false) = speaking_tracker.force_stop(now) {
                emit_local_speaking(&speaking_ctx, &local_speaking, false);
            }
            return;
        }
        let ptt_mode = controls.ptt_mode.load(Ordering::Relaxed);
        if ptt_mode && !controls.ptt_active.load(Ordering::Relaxed) {
            if let Some(false) = speaking_tracker.update(false, now) {
                emit_local_speaking(&speaking_ctx, &local_speaking, false);
            }
            return;
        }
        let gain = controls.input_volume.load(Ordering::Relaxed) as f32 / 100.0;
        let vad_thresh = controls.vad_threshold.load(Ordering::Relaxed);
        mono_buf.clear();
        downmix_and_gain(samples, channels, gain, &mut mono_buf);
        resampler.push_mono(&mono_buf, |frame| {
            let level = compute_rms_level(frame);
            let is_active = if ptt_mode {
                level >= 1
            } else {
                level >= vad_thresh
            };
            if let Some(speaking) = speaking_tracker.update(is_active, Instant::now()) {
                emit_local_speaking(&speaking_ctx, &local_speaking, speaking);
            }
            if !ptt_mode && level < vad_thresh {
                return;
            }
            let pcm = encode_pcm16_frame(frame);
            let _ = frame_tx.try_send((pcm, level));
        });
    };

    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream(
            &config,
            move |data: &[f32], _| process(data),
            err_fn,
            None,
        ),
        SampleFormat::I16 => {
            let mut conv = Vec::<f32>::new();
            device.build_input_stream(
                &config,
                move |data: &[i16], _| {
                    conv.clear();
                    conv.extend(data.iter().map(|&s| f32::from_sample(s)));
                    process(&conv);
                },
                err_fn,
                None,
            )
        }
        SampleFormat::U16 => {
            let mut conv = Vec::<f32>::new();
            device.build_input_stream(
                &config,
                move |data: &[u16], _| {
                    conv.clear();
                    conv.extend(data.iter().map(|&s| f32::from_sample(s)));
                    process(&conv);
                },
                err_fn,
                None,
            )
        }
        other => return Err(format!("Unsupported sample format: {other:?}")),
    }
    .map_err(|e| format!("Failed to open voice capture stream: {e}"))?;

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_downmix_gain_and_rms_clamping() {
        let stereo = vec![0.5, -0.1, 0.4, 0.4, 1.0, 1.0];
        let mut out = Vec::new();
        downmix_and_gain(&stereo, 2, 1.5, &mut out);
        assert_eq!(out.len(), 3);
        assert!((out[0] - 0.3).abs() < 1e-4);
        assert!((out[1] - 0.6).abs() < 1e-4);
        assert_eq!(out[2], 1.0); // clamped
        assert!(compute_rms_level(&out) > 0);
        assert_eq!(compute_rms_level(&[0.0; 16]), 0);
    }

    #[test]
    fn test_resampler_emits_16khz_20ms_pcm16_frames() {
        let mut r = ResamplerState::new(48_000, TARGET_SAMPLE_RATE);
        let input = vec![0.25f32; 960]; // 20ms @ 48 kHz
        let mut frames = Vec::new();
        r.push_mono(&input, |f| frames.push(encode_pcm16_frame(f)));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len(), TARGET_FRAME_SAMPLES * 2); // 640 bytes
    }

    #[test]
    fn test_speaking_tracker_hangover_and_rate_limit() {
        let mut tracker = SpeakingTracker::default();
        let t0 = Instant::now();

        // Transition false -> true immediately
        assert_eq!(tracker.update(true, t0), Some(true));
        // Repeated active updates do not re-emit
        assert_eq!(tracker.update(true, t0 + Duration::from_millis(50)), None);
        // Short pause (< 300ms hangover) keeps speaking state active
        assert_eq!(tracker.update(false, t0 + Duration::from_millis(200)), None);
        // Still within hangover of the last active frame (t0 + 50 + 300 = t0 + 350ms)
        assert_eq!(tracker.update(false, t0 + Duration::from_millis(340)), None);
        // Past hangover -> emits false
        assert_eq!(tracker.update(false, t0 + Duration::from_millis(360)), Some(false));
        // Rate limit (~5 Hz / 200ms) delays immediate re-activation
        assert_eq!(tracker.update(true, t0 + Duration::from_millis(420)), None);
        // Once min interval has elapsed, re-activation emits true
        assert_eq!(tracker.update(true, t0 + Duration::from_millis(570)), Some(true));
        // Force stop (mute/deafen/leave) always clears immediately
        assert_eq!(tracker.force_stop(t0 + Duration::from_millis(580)), Some(false));
        assert_eq!(tracker.force_stop(t0 + Duration::from_millis(590)), None);
    }
}
