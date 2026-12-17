# node-ws (VLESS + WebSocket only fork)

Fork of [eooce/node-ws](https://github.com/eooce/node-ws) (GPL-3.0, original author eooce).
This fork keeps **VLESS + WebSocket only** and adds:

- WebSocket early data: `max_early_data` / `early_data_header_name` (sing-box / Xray compatible)
- DoH resolver: `DOH_URL` (Google JSON API or RFC 8484, e.g. NextDNS)
- VLESS **XUDP** (UDP over TCP, `packet_encoding: xudp`, VLESS command=3 CommandMux)
- **Komari v2** monitoring client, pure Node.js (JSON-RPC 2.0 over WebSocket, no binary)
- Removed: Trojan, Shadowsocks, Nezha, AUTO_ACCESS

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `UUID` | `5efabea4-...` | VLESS UUID (change it) |
| `PORT` | `3000` | Listen port (Scaleway Serverless Containers set `PORT` automatically) |
| `DOMAIN` | — | Public domain (without `https://`), required for subscription to use TLS:443 |
| `WSPATH` | UUID first 8 | WebSocket path, no leading `/` (e.g. `api/v3/download.getFile`) |
| `SUB_PATH` | `sub` | Subscription path: `https://DOMAIN/${SUB_PATH}` |
| `NAME` | — | Node name prefix |
| `MAX_EARLY_DATA` | `2048` | Max WebSocket early data bytes (`0` disables) |
| `EARLY_DATA_HEADER_NAME` | `Sec-WebSocket-Protocol` | Header carrying early data |
| `DOH_URL` | `https://dns.google/resolve` | DoH endpoint. `.../resolve` → JSON API; other path → RFC 8484 (e.g. `https://dns.nextdns.io/1fffaa/Scaleway`) |
| `DOH_TIMEOUT_MS` | `3000` | DoH timeout |
| `DOH_MODE` | auto | `json` or `dns-message` (optional override) |
| `KOMARI_SERVER` | — | Komari URL (with `https://`); empty → Komari disabled |
| `KOMARI_TOKEN` | — | Komari node token |
| `KOMARI_INTERVAL` | `3000` | agent.report interval in ms |

## Run

```bash
npm install
UUID=11111111-1111-4111-8111-111111111111 DOMAIN=example.com WSPATH=api/v3/download.getFile node index.js
# subscription: https://example.com/sub
npm test
```

Docker: `node:20-alpine3.20`, copies `index.js`, `komari-v2.js`, `package.json`, exposes 3000.

## sing-box client example

```json
{
  "type": "vless",
  "server": "example.com",
  "server_port": 443,
  "uuid": "11111111-1111-4111-8111-111111111111",
  "tls": { "enabled": true, "server_name": "example.com" },
  "packet_encoding": "xudp",
  "transport": {
    "type": "ws",
    "path": "/api/v3/download.getFile",
    "headers": { "Host": "example.com" },
    "max_early_data": 2048,
    "early_data_header_name": "Sec-WebSocket-Protocol"
  }
}
```

## Notes

- The subscription (`/sub`) is base64 with one `vless://` link (`type=ws`, `ed=2048` when early data enabled).
- Only VLESS is supported. VLESS `command=1` TCP, `command=2` UDP and `command=3` CommandMux (XUDP) are handled.
- XUDP is the sing-box default `packet_encoding: xudp`; the fork implements VLESS CommandMux/XUDP frames so UDP traffic (DNS, etc.) works.
- Private/loopback/multicast targets are rejected (set `ALLOW_PRIVATE_TARGETS=1` only for local tests).
- Komari v2 client uses only `agent.basicInfo` and `agent.report`; `agent.exec` / terminal are intentionally not implemented.

## License

GPL-3.0 with the original author's additional terms — original author: eooce. See `LICENSE`.
