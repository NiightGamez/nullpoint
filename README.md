<div align="center">
  <img src="public/nullpoint-icon.png" alt="NullPoint Emblem" width="128" height="128" />
  <h1>NullPoint</h1>
  <p><strong>Zero-server, metadata-resistant P2P communication platform powered by embedded Tor v3 (<code>arti</code>), <code>iroh</code> QUIC, and a local Argon2id + ChaCha20-Poly1305 cryptographic vault.</strong></p>
  <p><em>Current Release: v0.2.5 • License: AGPL-3.0-or-later</em></p>
</div>

---

NullPoint is a cross-platform (**Linux & Windows**) decentralized chat, community, and encrypted voice/video platform engineered to run without central login servers, hosted account databases, or third-party relays. Your device is your cryptographic node:

- **1:1 Direct Messages & Ghost Decks** route exclusively inside embedded **Tor v3 (`arti`)** hidden-service circuits with zero clearnet DNS leaks.
- **Live Decks** use authenticated **`iroh` QUIC** streams, datagrams (`0x56`), and dedicated uni-streams (`0x57`) for low-latency group chat, **E2EE voice channels**, and **E2EE camera/screen sharing** — with an explicit **Zero-DNS Strict Mode** toggle and clear IP-visibility warnings so users always know which transport trade-off they are choosing.

---

## Core Values & Architecture Principles

- **Zero Central Infrastructure:** No corporate servers, phone-number/email verification, telemetry pipelines, or central directories. Identities, contacts, messages, Decks, and outbox queues live strictly inside your local encrypted SQLite vault (`vault.db`).
- **Fail-Closed Anonymity & No Clearnet Leaks:**
  - Embedded **Arti** Tor v3 (`arti-client` 0.47) runs natively in-process with isolated `0700` state/cache directories — never shelling out to a system Tor daemon or leaking host DNS.
  - The **ARTI** status pill only turns green once the hidden service's `publisher` component actually reports `Running` / `DegradedReachable` (never while `Shutdown` or `Bootstrapping`).
  - Link previews (`fetch_link_preview`) and release update checks (`check_for_update`) route **exclusively over Tor circuits** with SSRF/private-IP blocking, strict TLS verification (`rustls` + `webpki-roots`), and bounded timeouts/size caps — failing closed instead of falling back to OS DNS/HTTP.
  - **Strict Zero-DNS `iroh` Mode** forces `RelayMode::Disabled` on Live Decks so zero clearnet relay DNS lookups occur unless explicitly opted out.
- **Explicit Privacy Trade-Offs:**
  - **Ghost Decks (`nullpoint-deck://ghost/...`):** Maximum anonymity — IP-hidden Tor v3 `.onion` circuits for host and every peer. **Strictly text-only** (voice/video/screen share are blocked in both backend and UI) with mandatory EXIF metadata stripping.
  - **Live Decks (`nullpoint-deck://live/...`):** Low-latency direct `iroh` QUIC P2P for fast group chat, **E2EE voice channels**, and **E2EE video/screen sharing**. **Warning:** direct QUIC connections can expose your IP address to the Deck host and room peers.
- **Self-Sovereign Identity:** Deterministic Ed25519 master keypairs encrypted at rest with Argon2id + ChaCha20-Poly1305, backed by `.npkey` recovery kits, `nullpoint-recovery://` re-export tokens, password-manager integration, 12-word BIP39 mnemonics, revocable device subkeys, and optional FIDO2/YubiKey hardware unlock.
- **Community-Safe Moderation:** Deck owners hold signed, host-enforced roles (`owner`, `admin`, `mod`, `member`), timeouts, kicks, and persistent Ed25519 bans without delegating authority to any central platform.

---

## Architecture & Topology

```text
                        ┌────────────────────────────────────┐
                        │     Local Device (NullPoint)       │
                        │  Tauri v2 • React 19 • Obsidian UI │
                        │  vault.db (Argon2id + ChaCha20)    │
                        │  [or RAM-only :memory: via QR]     │
                        └───────────────┬────────────────────┘
                                        │
        ┌───────────────────────────────┴───────────────────────────────┐
        │                                                               │
        ▼ (Anonymity-First / Text-Only)                                 ▼ (Low-Latency / Voice & Video)
┌───────────────────────────────┐                       ┌───────────────────────────────┐
│   Embedded Arti Tor v3        │                       │     iroh QUIC (v1.5) P2P      │
│  • 1:1 Signed Direct Messages │                       │  • Live Deck Chat & Files     │
│  • Ghost Decks (.onion)       │                       │  • Voice Datagrams (0x56)     │
│  • Blind Store-and-Forward    │                       │  • Video / Screen Uni (0x57)  │
│    Mailboxes (64 MiB / 7d TTL)│                       │  • strict_no_dns_iroh =>      │
│  • SSRF-Safe Link Previews    │                       │    RelayMode::Disabled        │
│  • Update Check (GitHub API)  │                       └───────────────┬───────────────┘
└───────────────┬───────────────┘                                       │
                ▼                                                       ▼
        Peer / Host .onion                                    Peer / Host EndpointId
     (3-Hop Encrypted Circuit)                            (Direct P2P / E2EE Streams)
```

---

## Current Features (v0.2.5)

### Identity, Encryption & Local Vault
- **Encrypted Vault (`vault.db`):** Bundled `rusqlite` SQLite storage encrypted with **Argon2id + ChaCha20-Poly1305**, WAL mode, non-destructive schema migrations, and zeroized secret buffers (`zeroize`).
- **3-Tier Recovery & OS Keyring:** Export encrypted `.npkey` backup kits, re-export `nullpoint-recovery://` tokens, 1-click Password Manager integration (1Password `op` CLI via stdin JSON with zero argv leaks, or `0o600` Unix CSV fallback), offline 12-word BIP39 mnemonic phrases, and opt-in OS Keyring auto-unlock (`keyring`, refused in ephemeral RAM-only sessions).
- **Device Subkeys & Revocation Notices:** Ed25519 per-device subkey certificates signed by your master identity with revocation broadcasts over DMs (including blind-mailbox fallback) and Decks (`DeviceRevoked`), enforced on inbound verification via `is_any_device_pubkey_revoked`.
- **Ephemeral RAM-Only QR Device Linking:** Pair a second device with X25519 ECDH + 90-second expiry + `BLAKE3` 6-digit SAS verification, optionally launching in **RAM-only mode (`Connection::open_in_memory()`)** that never writes the vault to disk and wipes on lock/exit.
- **Optional Hardware Unlock (`--features yubikey`):** Feature-gated `libfido2-tools` (`fido2-cred` / `fido2-assert` `hmac-secret`) key wrapping persisted in `hw_unlock_slot` — default builds require no `libfido2` dev headers.

### Networking & Dual-Mode Decks
- **Embedded Arti Tor v3 (`.onion`):** Deterministic `HsIdKeypair` hidden-service identity derived from your Ed25519 seed, signed 3-state friend handshakes (`pending_outgoing`, `incoming_request`, `accepted`), persisted SQLite outbox queue, and background retry worker.
- **Ghost Decks vs. Live Decks:** Ghost Decks (`nullpoint-deck://ghost/...`) run exclusively over Tor v3 with zero-DNS link previews, text-only enforcement, and mandatory EXIF stripping; Live Decks (`nullpoint-deck://live/...`) run over `iroh` QUIC with `strict_no_dns_iroh` (`RelayMode::Disabled`) and live circuit/RTT telemetry pills.
- **Blind Store-and-Forward Mailbox Relay:** Opt-in X25519 + ChaCha20-Poly1305 offline drop-box (`blind_mailbox` table, **64 MiB default cap**, **7-day TTL**, delete-on-pickup, clamped `created_at` timestamps) plus trusted `.onion` relays, Deck mailbox fallback (`deck_mailbox`, 2,000-row / 32 MiB cap), and standalone headless hosting (`--headless --mailbox-relay [--mailbox-max-mb <N>]`).
- **Single-Track Tor-Routed Updater:** Checks `https://api.github.com/repos/NiightGamez/nullpoint/releases/latest` over Tor v3 (`User-Agent: NullPoint-Update-Check`, `X-GitHub-Api-Version: 2026-03-10`) using `semver` (strictly rejecting downgrades and drafts/prereleases), with persisted `Notify` / `Manual only` policy, a dismissible top banner (`[v{latest} Available] [What's New] [Update & Restart] [Stay on Current]`), and a plain-text Obsidian Telemetry **What's New** modal.

### Messaging, Roles & Media
- **Signed Roles & Moderation:** Custom colored roles, multi-role OR merging, per-member `Allow` / `Deny` / `Inherit` overrides, Deck-wide **Allow File Uploads** switch, kick, ban (immediately deleting rows from `deck_member_roles` and `deck_member_overrides` and blocking via `banned_pubkeys`), unban, timeout, and message deletion.
- **Rich Chat & Keyboard-First Navigation:** Quoted replies (`j`/`k`/`r`/`Enter`/`Esc` + inline threading), emoji reactions (`deck_reactions`), burn-after-read expiring message timers (`expires_at` with 5-second background purge and live countdown badge), SSRF-safe Tor OpenGraph link previews, slash commands (`/shrug`, `/tableflip`, `/coinflip`, `/roll`, `/me`), and `Ctrl+K` quick switcher.
- **Hardened File Sharing (up to 500 MB):** **2 MiB chunked streaming uploads** (avoiding WebView OOMs on large files), out-of-order `FileOffer` / `FileComplete` attachment buffering and merging, RAII `.part` file cleanup (`PartFileGuard`), `create_new(true)` TOCTOU-safe downloads, Windows reserved-filename filtering, SHA-256 verification, retry controls, inline image/video previews & lightbox, and pure-Rust JPEG/PNG **EXIF/metadata stripping** (mandatory on Ghost Decks, toggleable on Live/DMs).
- **E2EE Voice, Video & Native Linux Screen Share:** Low-latency `0x56` voice datagrams (`cpal` native audio with VAD / Push-to-Talk, mute/deafen, speaking indicators) and separate **`0x57` QUIC uni-stream video & screen-share frames** (`nullpoint-live-video-v1`, `stream_video` permission enforced). Includes WebKitGTK `permission-request` handling and a **Linux native screen-share fallback** (`grim` / `spectacle` / `ffmpeg`) with live self-preview tile, pulsing **SHARING SCREEN** badge, **Stop Sharing** overlay, and 5-second frame watchdog.
- **Desktop Experience:** Native system tray with close-to-tray persistence, `--minimized` startup flag, OS login autostart toggle, original Obsidian Telemetry SVG/PNG icon set, native notifications with DND/keyword filters, and verified `[DEV]` badge pinning.

### Security Hardening
- **Strict Tauri Desktop CSP & Window Scoping:** Enforced CSP (`default-src`, `img-src`, `media-src`, `style-src`, `script-src`, `connect-src`, `object-src 'none'`, `frame-ancestors 'none'`) and `main`-only capability window scoping (`src-tauri/capabilities/default.json`).
- **Path Sandboxing:** `open_attachment_file` and `reveal_attachment_in_folder` canonicalize paths and strictly reject anything outside `download_dir()` or `<app_data_dir>/sent_attachments/`.
- **Authenticated Framing & Replay Protection:** Ed25519-signed `DirectMessage` (`sig_b64`), `PostMessage` (signing `attachments`, `expires_at`, and `embed_json`), and `CreateRole` / `UpdateRole` (signing `permissions`) payloads verified with `verify_strict`; immutable `owner_pubkey` pinning for Deck broadcasts; `pending_outgoing` + recipient/freshness validation for handshakes; AEAD header AAD + `seq` replay checking on live voice (`0x56`) and video (`0x57`) frames.
- **Bounded Concurrency & Resource Guards:** Concurrency semaphores and read/accept timeouts across Tor DM, Ghost Deck, inbound file stream, and `0x57` uni-stream accept loops; capped pending attachment buffers; `.onion`-only trusted relay enforcement; and `--show-recovery` gating for headless mnemonic output.

---

## Roadmap / TODO

### Up Next (Short Term)
- [ ] **Signed Self-Updating Binaries:** Add `tauri-plugin-updater` (>= 2.14.1, avoiding CVE-2026-95624 / CVE-2026-95625), generate a minisign keypair, store `TAURI_SIGNING_PRIVATE_KEY` in GitHub Secrets, and enable 1-click self-updates on `.AppImage` and `.exe`.
- [ ] **User-Space Linux Launcher (`nullpoint-launcher`):** Allow `.deb` / AUR installs to update inside `~/.local/share/nullpoint/` without `sudo` or terminal commands.
- [ ] **Live Two-Node Media Verification:** End-to-end verification of screen share, camera, and voice clarity across KDE Wayland, X11, and Windows.
- [ ] **Pre-Tag Release Audit:** Run `cargo audit` and `npm audit --omit=dev` on a networked machine before tagging releases.

### Future / Planned
- [ ] **Multi-Channel & Signed Rollback Picker:** Stable / beta tracks and signed downgrade/rollback UI once multiple release tracks exist.
- [ ] **Flatpak Packaging & CI:** Finalize and publish `flatpak/com.nullpoint.desktop.yml` and `.github/workflows/flatpak.yml`.
- [ ] **Full Device-Link Fidelity:** Include Deck roles, member overrides, `banned_pubkeys`, and `device_subkeys` in QR vault transfer bundles.
- [ ] **Codebase Decomposition & Lint Cleanup:** Split `src/App.tsx` and `src/components/SettingsModal.tsx` into smaller feature modules and address remaining `clippy` style warnings.
- [ ] **Android Companion Support:** Foreground service for background Tor node operation and mobile UX.

---

## Tech Stack

- **Desktop & Runtime:** Tauri v2 (`tauri` with `tray-icon` & `protocol-asset`, `tauri-plugin-autostart`, `tauri-plugin-notification`, Linux `webkit2gtk` 2.0.2 permission handler)
- **Backend & Networking:** Rust (Edition 2024), Tokio, `arti-client` `0.47` (Tor v3), `tor-hsservice` / `tor-hscrypto`, `iroh` `1` (QUIC P2P, datagrams, uni-streams), `cpal` (native audio), `tokio-rustls`, `rustls`, `webpki-roots`, `semver`, `bytes`
- **Cryptography & Storage:** `ed25519-dalek`, `x25519-dalek`, `blake3`, `argon2`, `chacha20poly1305`, `bip39`, `zeroize`, `rusqlite` `0.36` (bundled SQLite), `keyring`, optional `libfido2-tools` (`--features yubikey`)
- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Vite, `qrcode.react`, Web Audio API

---

## Getting Started

### System Prerequisites
- **Debian / Ubuntu (Linux):**
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libssl-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
  ```
  *(Optional for native Linux screen share fallback: `ffmpeg`, `grim`, or `spectacle`. Optional for hardware unlock: `fido2-tools` + build with `--features yubikey`.)*
- **Arch Linux:**
  ```bash
  sudo pacman -S --needed webkit2gtk-4.1 base-devel curl wget openssl gtk3 libayatana-appindicator librsvg
  ```
- **Windows 10 / 11:**
  - Install [Rust (`rustup`)](https://rustup.rs/), [Node.js LTS](https://nodejs.org/), and **Microsoft C++ Build Tools** (Desktop development with C++). WebView2 is pre-installed on Windows 10/11.

### Development, Verification & Builds
1. Install frontend dependencies:
   ```bash
   npm install
   ```
2. Run in development mode:
   ```bash
   npm run tauri dev
   ```
3. Run tests and checks:
   ```bash
   cargo check --manifest-path src-tauri/Cargo.toml
   cargo check --manifest-path src-tauri/Cargo.toml --features yubikey
   cargo test --manifest-path src-tauri/Cargo.toml
   npm run build
   ```
4. Headless Deck / Blind Mailbox Relay daemon:
   ```bash
   nullpoint --headless --create-deck my-deck --ghost
   nullpoint --headless --mailbox-relay --mailbox-max-mb 64
   # Pass --show-recovery on first run only if you want the 12-word phrase printed to stdout.
   ```
5. Build release bundles:
   - **Linux (`.AppImage` & `.deb`):**
     ```bash
     npm run build && npm run tauri build
     ```
   - **Windows (`.exe` NSIS installer):**
     ```powershell
     npm run build
     npm run tauri build -- --bundles nsis
     ```

---

## AI-Assisted Development Transparency

- **Zero Cloud AI / Zero Client Telemetry:** NullPoint never routes messages, contacts, keys, or metadata through external LLM APIs, analytics platforms, or remote inference services.
- **Human-Architected / AI-Assisted Engineering:** NullPoint's architecture, threat model, protocol trade-offs, and final reviews are directed by its human maintainer, built collaboratively with AI coding assistants to accelerate Rust/TypeScript implementation, auditing, refactoring, and automated testing. Every cryptographic boundary, fail-closed guarantee, and network invariant is inspected directly in source and covered by unit tests.
- **Future AI Stance:** Any future optional AI helpers would remain strictly opt-in, local/on-device only, and isolated from network egress.

---

## Contributing

Contributions that strengthen privacy, fail-closed guarantees, usability, and cross-platform reliability are welcome:

1. **Fork & Branch:** Open a focused branch per fix or feature. Keep commits small and clearly scoped.
2. **Respect Privacy Invariants:**
   - Never add clearnet fallbacks, telemetry, or external DNS lookups to Tor DM, link-preview, updater, or Ghost Deck code paths.
   - Keep **Ghost Decks** strictly text-only; voice/video features belong exclusively on **Live Decks**.
   - Never log or persist plaintext private keys, seeds, or vault passwords.
3. **Test Your Changes:** Add unit tests in `src-tauri/src/` for new cryptographic, vault, framing, or protocol logic, and ensure `cargo check`, `cargo test`, and `npm run build` pass before opening a pull request.
4. **Disclose AI Assistance:** Note in your PR description if AI tools assisted with drafting or refactoring, and verify that all changes were reviewed by a human.
5. **Security Reports:** Please report vulnerabilities responsibly by opening a private security advisory rather than posting exploit details publicly.

---

## Licensing & Brand Protection

This project is licensed under the **GNU Affero General Public License v3 (AGPLv3)** — see [LICENSE](LICENSE) for details.

**© 2026 Michael Voorhies. All Rights Reserved.**

- **Source Disclosure:** Any party modifying this software or offering it over a network must publish their complete corresponding source code under the identical AGPLv3 license.
- **Brand & Trademark Rights:** The "NullPoint" name, original Obsidian Telemetry SVG/PNG emblems (`src-tauri/icons/app-icon.svg`, `public/nullpoint-icon.png`), and official project branding are proprietary and copyrighted by Michael Voorhies. Independent forks or redistributions must remove the official NullPoint name and branding assets and clearly identify themselves as separate projects.
