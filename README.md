# EazyConnect (Rust + CubeHash Edition)

EazyConnect is a Rust platform for LAN file synchronization, encrypted peer messaging, and hardware bridging. It uses **CubeHash** cellular cryptography, **XChaCha20-Poly1305**, **Ed25519 + X25519**, **TLS 1.3**, and Windows **DPAPI / TPM 2.0 / MachineGuid** hardware custody.

> Legacy Python prototype source (`v0.1.0`) remains preserved in the `v0.1.0` git tag.

## Documentation

- [Architecture Overview](docs/architecture.md) — 5-crate Rust workspace, CubeHash session lifecycle, signed UDP discovery, and REST / WebSocket routes.
- [Security Architecture & Threat Model](docs/security.md) — Hardware key custody, TOFU Ed25519 pinning, Argon2id/SHA-256 auth, E2E vault format, and blind relay guarantees.
- [CLI Reference](docs/cli-reference.md) — Complete options and subcommands for `eazyconnect-server` and `eazyconnect-client`.
- [Hardware & Peripheral Bridge](docs/hardware-bridge.md) — Windows DPAPI, TPM 2.0 CNG probe, `MachineGuid` lock, COM/Serial, USB, HID, and encrypted remote hardware bridging.
- [VPN & Dual-Homed Networks](docs/vpn-guide.md) — Mesh VPN setup (WireGuard, Tailscale, ZeroTier), Exit VPN LAN discovery bypass, persistent TLS pinning, and WSS auto-reconnect.
- [Changelog](CHANGELOG.md) — Release history and upgrade notes.

## Workspace Architecture

| Crate | Purpose |
| --- | --- |
| `crates/cubehash-core` | [CubeHash 1.0.3](https://github.com/hami9/cubehash/releases/tag/v1.0.3), the vendored cellular 3-cube cryptography engine |
| `crates/eazyconnect-hw` | Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`), TPM 2.0 CNG probe, Registry `MachineGuid` binding, Win32 adapter/VPN inspection, COM/Serial (`serialport`), USB (`nusb`), and Windows HID (`SetupAPI`/`HidD_*`) |
| `crates/eazyconnect-core` | Wire protocol (`RelayFrame`, 256-byte bucket-padded `EazyAppMessage` including chunked `FileChunk` transfers & `FileTransferAssembler`), Ed25519-signed UDP `37020` LAN discovery beacons, TLS 1.3 CA / SHA-256 pinning, `EZV1` E2E file vault envelopes, and `BLAKE3` delta manifest |
| `crates/eazyconnect-server` | Headless HTTPS + WSS Master Server, Argon2id user auth, Ed25519 TOFU device enrollment + invite gate, `BLAKE3` file storage host, zero-knowledge blind `/ws` relay, UDP discovery responder, and Windows startup task helper |
| `crates/eazyconnect-client` | Headless CLI client, E2E file vault & incremental folder sync, CubeHash E2E terminal `chat` & chunked P2P file sender (`send_e2e_file_bytes`), COM/USB/HID inspection & encrypted serial bridging, diagnostics, and Windows logon task helper |
| `crates/eazyconnect-ui` | Native responsive Discord-style Rust desktop chat UI (`eframe`/`egui`) with P2P CubeHash E2E file attachments (`+`), inline image previews & progress bar, automatic server discovery, TLS pinning & DPAPI enrollment, automatic E2E peer pairing, user profile popout, and Account / Theme / Connection settings |
| `installer/` | Simplified 3-card WPF prerequisite & deployment wizard ([EazyConnect-Setup.ps1](installer/EazyConnect-Setup.ps1), [Setup-EazyConnect.bat](Setup-EazyConnect.bat)) + Inno Setup 6 packager ([eazyconnect.iss](installer/eazyconnect.iss)) |

## Build & Verify

For Windows x64, download the **Setup EXE** from [Releases](https://github.com/hami9/eazyconnect/releases/latest). Select **Master** on the management PC and **Client** on the other PCs. Setup lets you choose the destination and desktop shortcuts and downloads the Microsoft Visual C++ runtime when needed.

Building from source requires the Rust toolchain (`cargo` / `rustc`, Rust 2021 edition).

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bins
```

Compiled release binaries are written to:

- `target/release/eazyconnect-server.exe`
- `target/release/eazyconnect-client.exe`
- `target/release/eazyconnect-ui.exe`

You can also run [Setup-EazyConnect.bat](Setup-EazyConnect.bat) on Windows to open the graphical prerequisite installer & setup wizard (auto-installing Visual C++ Runtime, Rust toolchain, Git, Inno Setup, firewall rules, shortcuts, and VPN setup hints).

## Quick Start

### 1. Start the Master Server (HTTPS + WSS + UDP 37020)

```powershell
eazyconnect-server --listen 0.0.0.0:8000 --invite-code TEAM-LAN-KEY
```

On first launch without `--admin-pass`, `eazyconnect-server` generates a random CSPRNG password in `<data-dir>/bootstrap-admin.txt` and prints its `TLS SHA-256 Pin` and `Master Ed25519` public key.

### 2. Discover & Enroll a Client

```powershell
eazyconnect-client discover
eazyconnect-client --master https://<master-host>:8000 --tls-pin <sha256-hex> enroll --invite-code TEAM-LAN-KEY
```

The enrolled private identity is stored DPAPI-sealed (`*.eazyconnect-id.json`) and the bearer session token is stored DPAPI-sealed inside `config.json`.

### 3. Admin Login & User Creation

```powershell
eazyconnect-client login admin <bootstrap-password>
eazyconnect-client create-user operator "StrongPass#2026"
```

### 4. Incremental BLAKE3 & E2E File Vault Sync

```powershell
eazyconnect-client sync .\shared-docs --e2e
eazyconnect-client list
eazyconnect-client download report.pdf .\out\report.pdf --e2e
```

With `--e2e`, files are encrypted client-side using hardware-bound HKDF + `XChaCha20-Poly1305` (`EZV1`) before upload; the server stores opaque ciphertext only.

### 5. CubeHash E2E Chat & Hardware Bridging

CubeHash 1.0.3 authenticates epoch changes and supports recovery after an acknowledgment goes missing. Upgrade the master first, then update both peers before pairing them again. The master keeps 1.0.3, 1.0.2, and earlier clients in separate wire compatibility groups.

## Master updates

On Windows x64, run the bundled updater from the folder containing `eazyconnect-server.exe`. Register it under the account that runs the master. The task checks daily while that account is signed in and stages the SHA-256-verified binary from the latest stable GitHub release under `%LOCALAPPDATA%\EazyConnect\updates`.

If Windows flags the script as downloaded, compare its SHA-256 with `SHA256SUMS.txt` from the official release, then run `Unblock-File -LiteralPath .\update-master.ps1`.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\update-master.ps1 -Register
```

The scheduled task leaves the master running. During maintenance, stop the master and its restart task, run the command below, then restart with the same options. The updater saves the previous executable alongside the new one. Pass `-CurrentVersion 0.3.0` on a 0.3.0 installation where `--version` is unavailable. Use `-MasterPath` when running the script from another folder.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\update-master.ps1 -Apply
```

Dependabot opens PRs for Cargo and GitHub Actions dependency updates from the repository configuration in `.github/dependabot.yml`.

```powershell
# Terminal E2E peer chat
eazyconnect-client chat --peer bob --psk shared-secret

# Local hardware inventory & COM serial I/O
eazyconnect-client hw list
eazyconnect-client hw serial list
eazyconnect-client hw serial send COM3 115200 "AT+INFO?"

# Expose local serial hardware over encrypted CubeHash WSS relay
eazyconnect-client hw serial bridge --port COM3 --baud 115200 --psk hw-secret
```

### 6. Diagnostics & Bilingual Profile (`en` / `fa`)

```powershell
eazyconnect-client profile set --name "Operator" --lang fa
eazyconnect-client diag --upload
```

### 7. Master network console

Run `cargo run -p eazyconnect-ui` or open EazyConnect Control Center. Enter the master address, open **Network**, and sign in with a master administrator account. For a self-signed certificate, enter the TLS SHA-256 pin printed by the master in the sign-in form.

The console refreshes every five seconds while open. It shows relay peers, device enrollment and access status, master uptime, and recent relay activity. **Block** disconnects an enrolled device and revokes its device token. After an administrator selects **Unblock**, the device can reconnect with its original identity. The desktop client renews its device token on reconnect if needed. CLI clients can run `eazyconnect-client enroll` to renew theirs.

## Public Repository Hygiene

Runtime secrets and state (`users.json`, `devices.json`, `tokens.json`, `config.json`, `sync-manifest.json`, `bootstrap-admin.txt`, `*.key`, `*.pem`, `*.sealed`, `*.keystore`, `*keystore*.json`, `*.eazyconnect-id.json`, `keystore/`, `data/`, `target/`) are excluded by `.gitignore`. Never commit generated runtime directories or keys to a public repository.
