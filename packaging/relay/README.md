# KMJ OmniDesk Zero-Cost Edge WSS Relay (Cloudflare Workers Free Tier)

Runs `cloudflare-worker.mjs` at **$0/month** on Cloudflare Workers Free Tier (TLS `wss://` on port `443`, zero VPS load, Ed25519 signed peer rendezvous).

## 1. Test Locally
```bash
node --test packaging/relay/cloudflare-worker.test.mjs
```

## 2. Deploy (`$0/month` Free Tier)
```bash
cd packaging/relay
npx wrangler login
npx wrangler secret put PILOT_PUBLIC_KEYS
# Enter space-separated 64-hex Ed25519 public keys of the two enrolled devices
npx wrangler deploy
```

## 3. Verify & Configure Main Platform
- Health check: `https://<your-worker>.workers.dev/healthz` → HTTP `204`
- Relay URL: `wss://<your-worker>.workers.dev/relay`
- Save `relay_enabled: true` and `relay_url: "wss://<your-worker>.workers.dev/relay"` in `https://kmjtechno.com/operator/omnidesk/relay`.
