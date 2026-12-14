# WireGuard Profile Manager

GUI tool for generating WireGuard client profiles for an existing WireGuard server (e.g. EdgeRouter X).

## Usage

Run the prebuilt binary for your platform (from Releases), or from source:

```bash
pip install cryptography qrcode
python3 wgprofile_gui.py
```

Generates a client directory containing:

| File | Purpose |
|------|---------|
| `<name>.conf` | Client config, ready to import on the client device |
| `<name>.png` | QR code for mobile WireGuard apps |
| `<name>.txt` | Server-side instructions (EdgeRouter CLI + GUI steps) |

A CLI is also available:

```bash
python3 wgprofile.py generate --server-public-key <KEY> --endpoint host:51820
python3 wgprofile.py list
```

## Building

Prebuilt Windows and Linux binaries are produced automatically by GitHub Actions
on tagged releases (`.github/workflows/build.yml`). To build locally:

```bash
pip install pyinstaller cryptography qrcode
pyinstaller --onefile --windowed --name wgprofile-gui wgprofile_gui.py
```