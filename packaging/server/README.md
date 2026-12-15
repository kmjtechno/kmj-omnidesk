# KMJ OmniDesk Server-Side Setup (`omnidesk-relay` + Main Platform)

`omnidesk-relay` is a lightweight, near-zero-load **signaling registry + blind encrypted relay** server:
- **Signaling (`Register` / `Lookup`):** Maps `Device ID` (`KMJ-XXX-XXX-XXX`) to observed public IP + LAN IP for Direct P2P first.
- **Blind Relay (`RelayBind`):** Only forwards raw Noise-encrypted bytes when strict NAT blocks direct P2P. Never sees plaintext.

## 1. Build & Deploy `omnidesk-relay` on Linux VPS (`kmjtechno.com`)

```bash
git clone -b codex/omnidesk-latest-v7-20261204 https://github.com/kmjtechno/kmj-omnidesk.git
cd kmj-omnidesk
cargo build --release -p omnidesk-relay
sudo cp target/release/omnidesk-relay /usr/local/bin/omnidesk-relay
sudo cp packaging/server/omnidesk-relay.service /etc/systemd/system/omnidesk-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now omnidesk-relay
sudo ufw allow 21116/tcp
```

Verify status:
```bash
sudo systemctl status omnidesk-relay
```

## 2. KMJ Main Platform (`kmjtechno/kmj-main-platform`)

- Merge & deploy **PR #1389** (`codex/omnidesk-super-admin` — *Manage OmniDesk relay settings from Super Admin*) so `kmjtechno.com` exposes the Super Admin OmniDesk settings and Licensing Hub endpoints.
- Desktop clients connect to `kmjtechno.com:21116` by default (overrideable via `OMNIDESK_SIGNAL_SERVER`).
