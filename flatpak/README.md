# NullPoint Flatpak Packaging

Because AUR registrations remain closed, NullPoint ships a Flatpak manifest targeting the Tauri v2 `.deb` release artifact with minimal sandbox permissions (`network`, `wayland`/`fallback-x11`, `pulseaudio` for PipeWire/Pulse, `dri`, `org.freedesktop.Notifications`, `org.freedesktop.secrets`, and `xdg-download`).

## Local Build & Install

```bash
# 1. Install the GNOME 47 runtime & SDK
flatpak install flathub org.gnome.Platform//47 org.gnome.Sdk//47

# 2. Build the Tauri .deb bundle first
npm run tauri build -- --bundles deb

# 3. Build the Flatpak repository and single-file bundle
flatpak-builder --force-clean --repo=flatpak-repo flatpak-build flatpak/com.nullpoint.desktop.yml
flatpak build-bundle flatpak-repo NullPoint.flatpak com.nullpoint.desktop

# 4. Install & run locally
flatpak install --user NullPoint.flatpak
flatpak run com.nullpoint.desktop
```
