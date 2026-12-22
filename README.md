<div align="center">
  <img src="public/nullpoint-icon.png" alt="NullPoint Emblem" width="128" height="128" />
  <h1>NullPoint</h1>
  <p><strong>Zero-server, metadata-resistant P2P communication platform powered by embedded Tor v3 (<code>arti</code>), <code>iroh</code> QUIC, and a local Argon2id + ChaCha20-Poly1305 cryptographic vault.</strong></p>
  <p><em>Current Release: v0.2.4 • License: AGPL-3.0-or-later</em></p>
</div>

---

NullPoint is a cross-platform (**Linux & Windows**) decentralized chat, community, and encrypted voice platform engineered to run without central login servers, hosted account databases, or third-party relays. Your device is your cryptographic node:

- **1:1 Direct Messages & Ghost Decks** route exclusively inside embedded **Tor v3 (`arti`)** hidden-service circuits with zero clearnet DNS leaks.
- **Live Decks** use authenticated **`iroh` QUIC** streams and datagrams for low-latency group chat and **E2EE voice channels** — with an explicit **Zero-DNS Strict Mode** toggle and clear IP-visibility warnings so users always know which transport trade-off they are choosing.

---

## Core Values & Architecture Principles

- **Zero Central Infrastructure:** No corporate servers, phone-number/email verification, telemetry pipelines, or central directories. Identities, contacts, messages, Decks, and outbox queues live strictly inside your local encrypted SQLite vault (`vault.db`).
- **Fail-Closed Anonymity & No Clearnet Leaks:**
  - Embedded **Arti** Tor v3 (`arti-client` 0.47) runs natively in-process with isolated `0700` state/cache directories — never shelling out to a system Tor daemon or leaking host DNS.
  - The **ARTI** status pill only turns green once the hidden service's `publisher` component actually reports `Running` / `DegradedReachable` (never while `Shutdown` or `Bootstrapping`).
  - Link previews (`fetch_link_preview`) are fetched **exclusively over Tor circuits** with SSRF/private-IP blocking, a 3-second timeout, and a 512 KB cap — failing closed instead of ever falling back to OS DNS/HTTP.
  - **Strict Zero-DNS `iroh` Mode** prevents Live Decks from touching clearnet DNS/Pkarr lookups unless explicitly opted out.
- **Explicit Privacy Trade-Offs:**
  - **Ghost Decks (`nullpoint-deck://ghost/...`):** Maximum anonymity — IP-hidden Tor v3 `.onion` circuits for host and every peer. **Strictly text-only** (voice is blocked in both backend and UI so Tor anonymity is never compromised).
  - **Live Decks (`nullpoint-deck://live/...`):** Low-latency direct `iroh` QUIC P2P for fast group chat and **E2EE voice channels**. **Warning:** direct QUIC connections can expose your IP address to the Deck host and room peers.
- **Self-Sovereign Identity:** Deterministic Ed25519 master keypairs encrypted at rest with Argon2id + ChaCha20-Poly1305, backed by `.npkey` recovery kits, password-manager export, 12-word BIP39 mnemonics, and ephemeral X25519 device linking.
- **Community-Safe Moderation:** Deck owners hold signed, host-enforced roles (`owner`, `admin`, `mod`, `member`), timeouts, kicks, and persistent Ed25519 bans without delegating authority to any central platform.

---

## Feature Overview

### Identity, Vault & Device Linking
- **Argon2id + ChaCha20-Poly1305 Vault (`vault.db`):** Bundled `rusqlite` SQLite storage with WAL mode, non-destructive migrations, and clean zeroized key handling (`zeroize`).
- **Deterministic Tor v3 `.onion` Identity:** Derives a persistent 56-character `.onion` hidden service keypair (`HsIdKeypair`) deterministically from your Ed25519 seed.
- **3-Tier Recovery & OS Keyring:** Export encrypted `.npkey` backup kits, 1-click Password Manager integration (1Password `op` CLI or universal `.csv`), offline 12-word BIP39 mnemonic phrases, and opt-in OS Keyring auto-unlock (`keyring`).
- **Ephemeral X25519 ECDH + 6-Digit SAS Device Linking:** Pair a second device directly from **Sign-In → Link Existing Device (QR)** and **Settings → Link New Device** using single-use X25519 keys, 90-second expiry, `BLAKE3`-derived `XXX-XXX` Short Authentication String verification, and ChaCha20-Poly1305 vault transfer over an ephemeral Tor v3 `.onion` service (with strictly loopback `127.0.0.1:0` fallback while Tor bootstraps).

### 1:1 Direct Messaging, Friend Requests & Blind Mailboxes
- **Embedded Tor v3 Direct Messages:** Native Arti rendezvous circuits with Ed25519 signature verification, persisted SQLite outbox queue, prefix-tolerant contact lookup, and a background retry worker with bounded per-peer timeouts.
- **Signed 3-State Friend Requests:** Explicit `pending_outgoing`, `incoming_request`, and `accepted` lifecycle with cryptographically signed `friend_request` and `friend_accept` handshakes.
- **Blind Deck Mailbox Fallback:** When direct `.onion` delivery fails for a `friend_request` or `friend_accept`, the sender encrypts the envelope to the recipient's public key (**X25519 + ChaCha20-Poly1305**) and drops it into any shared joined Deck (`mailbox_drop` / `mailbox_sync`). Hosts store envelopes with a **7-day TTL auto-purge** and **delete-on-pickup**, push real-time `mailbox_ready` wakeups to already-connected peers, and deliver queued envelopes automatically during Deck sync.

### Dual-Mode Decentralized Decks & E2EE Voice
- **Ghost Decks (Tor v3, Text-Only):** Dedicated per-Deck `RunningOnionService` with `ipt_mgr`/`publisher` monitoring, 60s circuit join budget, automatic transient-error retries, and hard voice blocking.
- **Live Decks (`iroh` QUIC P2P + E2EE Voice):** Direct `iroh` v1 QUIC streams with `?addr=` endpoint tickets, **Zero-DNS Strict Mode**, and low-latency **E2EE voice channels** (`join_voice_channel`, `leave_voice_channel`, `set_voice_mute`, `set_voice_deafen`) streaming `BLAKE3` + `ChaCha20-Poly1305` encrypted 16 kHz mono PCM16 datagrams with live speaking indicators and mute/deafen controls.
- **Custom Roles, Granular Permissions & Multi-Voice Channels:** Custom colored roles, multi-role OR merging, per-member `Allow` / `Deny` / `Inherit` overrides, Deck-wide **Allow File Uploads** switch, and multiple named voice channels per Live Deck (Ghost Decks remain strictly text-only).
- **Native Audio & Live Presence:** Cross-platform native `cpal` mic/output enumeration & capture (VAD / Push-to-Talk), active speaking indicators, and ephemeral typing indicators (zero persistence).
- **Discord-style Message Attachments (up to 500 MB):** Chunked P2P file transfers with SHA-256 verification, `Ctrl+V` / drag-and-drop staging with optional captions, inline image/video previews & lightbox, Open / Show in Folder actions, host-local/self-DM loopback handling, and privacy-gated external media embeds for Ghost Decks / Zero-DNS mode.
- **Signed Moderation & Rich Chat:** Host-enforced roles, timeouts, kicks, persistent `banned_pubkeys`, quote replies (`reply_to_id`), emoji reactions (`deck_reactions`), 500-message ring buffer + 7-day TTL pruning, and Tor-only OpenGraph link previews.
- **Headless Daemon Mode (`--headless`):** Run standalone CLI/VPS Deck hosts (`--create-deck <name> [--ghost]`) without a GUI window.

### Desktop Experience & Diagnostics
- **System Tray & Autostart:** Native tray icon backed by `app.default_window_icon()`, close-to-tray persistence so Tor hidden services stay online, `--minimized` startup flag, and OS login autostart toggle (`tauri-plugin-autostart`).
- **Obsidian Telemetry UI & Icon Set:** Original SVG emblem (`src-tauri/icons/app-icon.svg`) rasterized across desktop, Windows, macOS, Android, iOS, and tray icons; inline SVG branding in the Sign-In header and top telemetry bar; native notifications with DND/keyword filters; verified `[DEV]` badge pinning; and `PORT` env + ephemeral UDP port fallback (`bind_udp_with_fallback`).
- **UI & Polish:** Unified 6-tab Settings Hub, offline Web Audio notification presets, responsive window sizing (`min 820×560`), hover quick reactions, slash commands (`/shrug`, `/tableflip`, `/coinflip`, `/roll`, `/me`), and `Ctrl+K` quick switcher.

---

## AI Transparency Disclosure

- **Zero Cloud AI / Zero Client Telemetry:** NullPoint never routes messages, contacts, keys, or metadata through external LLM APIs, analytics platforms, or remote inference services.
- **Human-Architected / AI-Assisted Engineering:** NullPoint's architecture, threat model, protocol trade-offs, and final reviews are directed by its human maintainer, built collaboratively with AI coding assistants to accelerate Rust/TypeScript implementation, refactoring, and automated testing. Every cryptographic boundary, fail-closed guarantee, and network invariant is inspected directly in source and covered by unit tests.
- **Future AI Stance:** Any future optional AI helpers would remain strictly opt-in, local/on-device only, and isolated from network egress.

---

## Roadmap

- [x] **Encrypted Media & File Attachments:** Chunked E2EE/SHA-256-verified image/video/file attachments (up to 500 MB) attached directly to messages over Tor DMs and Decks with inline previews and Open / Show in Folder actions *(automatic EXIF stripping planned in a follow-up)*.
- [ ] **Video & Screen Sharing (Live Decks):** Opt-in E2EE camera and hardware-accelerated screen sharing over authenticated Live Deck QUIC sessions.
- [ ] **Revocable Device Subkeys:** Delegated per-device signing keys so linked devices can be individually revoked without rotating your root Ed25519 identity.
- [ ] **Federated Friend Blind Mailboxes:** Distributed offline caching across mutually trusted accepted friends when no shared Deck host is online.
- [ ] **Mobile & Hardware Unlock:** Android/iOS Tauri v2 Mobile builds and optional FIDO2/biometric vault unlocking.
- [ ] **Signed Releases & Package Automation:** Code-signed Windows NSIS `.exe` installers, `.AppImage` / `.deb` releases, and automated Arch AUR (`nullpoint-bin`) checksum updates.

---

## Tech Stack

- **Desktop & Runtime:** Tauri v2 (`tauri` with `tray-icon` & `protocol-asset`, `tauri-plugin-autostart`, `tauri-plugin-notification`)
- **Backend & Networking:** Rust (Edition 2024), Tokio, `arti-client` `0.47` (Tor v3), `tor-hsservice` / `tor-hscrypto`, `iroh` `1` (QUIC P2P + datagrams), `cpal` (native audio), `tokio-rustls`, `bytes`
- **Cryptography & Storage:** `ed25519-dalek`, `x25519-dalek`, `blake3`, `argon2`, `chacha20poly1305`, `bip39`, `zeroize`, `rusqlite` `0.36` (bundled SQLite), `keyring`
- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Vite, `qrcode.react`, Web Audio API

---

## Getting Started

### System Prerequisites
- **Debian / Ubuntu (Linux):**
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libssl-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev
  ```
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
   cargo test --manifest-path src-tauri/Cargo.toml
   npm run build
   ```
4. Build release bundles:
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

## Contributing

Contributions that strengthen privacy, fail-closed guarantees, usability, and cross-platform reliability are welcome:

1. **Fork & Branch:** Open a focused branch per fix or feature. Keep commits small and clearly scoped.
2. **Respect Privacy Invariants:**
   - Never add clearnet fallbacks, telemetry, or external DNS lookups to Tor DM, link-preview, or Ghost Deck code paths.
   - Keep **Ghost Decks** strictly text-only; voice/media features belong exclusively on **Live Decks**.
   - Never log or persist plaintext private keys, seeds, or vault passwords.
3. **Test Your Changes:** Add unit tests in `src-tauri/src/` for new cryptographic, vault, framing, or protocol logic, and ensure `cargo check`, `cargo test`, and `npm run build` pass before opening a pull request.
4. **Disclose AI Assistance:** Note in your PR description if AI tools assisted with drafting or refactoring, and verify that all changes were reviewed by a human.
5. **Security Reports:** Please report vulnerabilities responsibly by opening a private security advisory rather than posting exploit details publicly.

---

## License

This project is licensed under the **GNU Affero General Public License v3 (AGPLv3)** — see [LICENSE](LICENSE) for details.

### Copyleft & Brand Protection
- **Source Disclosure:** Any party modifying this software or offering it over a network must publish their complete corresponding source code under the identical AGPLv3 license.
- **Brand & Trademark Rights:** The "NullPoint" name, original Obsidian Telemetry SVG/PNG emblems (`src-tauri/icons/app-icon.svg`, `public/nullpoint-icon.png`), and official project branding are proprietary and copyrighted by the maintainer. Independent forks or redistributions must remove the official NullPoint name and branding assets and clearly identify themselves as separate projects.
