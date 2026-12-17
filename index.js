#!/usr/bin/env node
'use strict';

/**
 * node-ws — VLESS + WebSocket only fork
 *
 * Based on eooce/node-ws (GPL-3.0, original author eooce).
 * Changes:
 *   - VLESS + WS only (Trojan / Shadowsocks / Nezha removed)
 *   - WebSocket early data (max_early_data / early_data_header_name, sing-box compatible)
 *   - DoH resolver (DOH_URL, JSON API or RFC 8484)
 *   - VLESS XUDP (UDP over TCP, command=3 CommandMux / sing-box packet_encoding=xudp)
 *   - Komari v2 Node.js client (no binary)
 */

const os = require('os');
const http = require('http');
const fs = require('fs');
const net = require('net');
const dns = require('dns');
const dgram = require('dgram');
const path = require('path');
const { Buffer } = require('buffer');
const axios = require('axios');
const { WebSocket, WebSocketServer, createWebSocketStream } = require('ws');
const { KomariV2Client } = require('./komari-v2');

const VLESS_VERSION = 0;
const COMMAND_TCP = 1;
const COMMAND_UDP = 2;
const COMMAND_MUX = 3;

// ============================ 环境变量 ============================
const UUID = process.env.UUID || '5efabea4-f6d4-91fd-b8f0-17e004c89c60';
const DOMAIN = process.env.DOMAIN || 'your-domain.com';
const WSPATH = (process.env.WSPATH || UUID.slice(0, 8)).replace(/^\/+|\/+$/g, '');
const SUB_PATH = process.env.SUB_PATH || 'sub';
const NAME = process.env.NAME || '';
const PORT = Number(process.env.PORT) || 3000;
const MAX_EARLY_DATA = process.env.MAX_EARLY_DATA !== undefined
  ? Math.max(0, parseInt(process.env.MAX_EARLY_DATA, 10) || 0)
  : 2048;
const EARLY_DATA_HEADER_NAME = process.env.EARLY_DATA_HEADER_NAME || 'Sec-WebSocket-Protocol';
const DOH_URL = process.env.DOH_URL || 'https://dns.google/resolve';
const DOH_TIMEOUT_MS = Number(process.env.DOH_TIMEOUT_MS) || 3000;
const ALLOW_PRIVATE_TARGETS = process.env.ALLOW_PRIVATE_TARGETS === '1';

const uuidHex = UUID.replace(/-/g, '');
const uuidBytes = /^[0-9a-fA-F]{32}$/.test(uuidHex) ? Buffer.from(uuidHex, 'hex') : null;

let CurrentDomain = DOMAIN;
let Tls = 'tls';
let CurrentPort = 443;
let ISP = '';

// ============================ Blocklists ============================
const BLOCKED_DOMAINS = [
  'speedtest.net', 'fast.com', 'speedtest.cn', 'speed.cloudflare.com', 'speedof.me',
  'testmy.net', 'bandwidth.place', 'speed.io', 'librespeed.org', 'speedcheck.org'
];

function isBlockedDomain(host) {
  if (!host) return false;
  const h = host.toLowerCase();
  return BLOCKED_DOMAINS.some((b) => h === b || h.endsWith('.' + b));
}

function isPrivateAddress(host) {
  if (!host) return true;
  if (net.isIP(host) === 4) {
    const p = host.split('.').map(Number);
    return p[0] === 0 || p[0] === 10 || p[0] === 127 ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      p[0] >= 224;
  }
  if (net.isIP(host) === 6) {
    const h = host.toLowerCase();
    if (h === '::' || h === '::1') return true;
    if (h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80')) return true;
    if (h.startsWith('::ffff:')) return isPrivateAddress(h.slice(7));
    return false;
  }
  return false;
}

function isForbiddenTarget(host) {
  if (!host) return true;
  if (isBlockedDomain(host)) return true;
  if (!ALLOW_PRIVATE_TARGETS && isPrivateAddress(host)) return true;
  return false;
}

// ============================ 当前站点信息 ============================
async function getisp() {
  try {
    const res = await axios.get('https://api.ip.sb/geoip', { timeout: 3000, headers: { 'User-Agent': 'Mozilla/5.0' } });
    ISP = `${res.data.country_code}-${res.data.isp}`.replace(/ /g, '_');
  } catch (e) {
    try {
      const res2 = await axios.get('http://ip-api.com/json', { timeout: 3000, headers: { 'User-Agent': 'Mozilla/5.0' } });
      ISP = `${res2.data.countryCode}-${res2.data.org}`.replace(/ /g, '_');
    } catch (e2) {
      ISP = 'Unknown';
    }
  }
}

async function getip() {
  if (!DOMAIN || DOMAIN === 'your-domain.com') {
    try {
      const res = await axios.get('https://api-ipv4.ip.sb/ip', { timeout: 5000 });
      const ip = res.data.trim();
      CurrentDomain = ip; Tls = 'none'; CurrentPort = PORT;
    } catch (e) {
      console.error('Failed to get IP', e.message);
      CurrentDomain = 'change-your-domain.com'; Tls = 'tls'; CurrentPort = 443;
    }
  } else {
    CurrentDomain = DOMAIN; Tls = 'tls'; CurrentPort = 443;
  }
}

// ============================ DoH resolver ============================
const dohCache = new Map();

function buildDnsQuery(host) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(Math.floor(Math.random() * 65536), 0); // ID
  header.writeUInt16BE(0x0100, 2); // RD
  header.writeUInt16BE(1, 4);      // QDCOUNT
  const labels = host.split('.').filter(Boolean).map((l) => {
    const b = Buffer.from(l);
    return Buffer.concat([Buffer.from([b.length]), b]);
  });
  const q = Buffer.alloc(4);
  q.writeUInt16BE(1, 0); // QTYPE A
  q.writeUInt16BE(1, 2); // QCLASS IN
  return Buffer.concat([header, ...labels, Buffer.from([0]), q]);
}

function skipDnsName(buf, off) {
  while (true) {
    const l = buf[off];
    if (l === 0) return off + 1;
    if ((l & 0xc0) === 0xc0) return off + 2;
    off += 1 + l;
  }
}

function parseDnsMessageA(buf) {
  try {
    const qd = buf.readUInt16BE(4);
    const an = buf.readUInt16BE(6);
    let off = 12;
    for (let i = 0; i < qd; i++) { off = skipDnsName(buf, off); off += 4; }
    for (let i = 0; i < an; i++) {
      off = skipDnsName(buf, off);
      const type = buf.readUInt16BE(off);
      const rdlen = buf.readUInt16BE(off + 8);
      const rdata = off + 10;
      if (type === 1 && rdlen === 4) return `${buf[rdata]}.${buf[rdata + 1]}.${buf[rdata + 2]}.${buf[rdata + 3]}`;
      off = rdata + rdlen;
    }
  } catch (e) { /* ignore */ }
  return null;
}

async function dohLookupJson(host) {
  const u = new URL(DOH_URL);
  u.searchParams.set('name', host);
  u.searchParams.set('type', 'A');
  const res = await axios.get(u.toString(), { timeout: DOH_TIMEOUT_MS, headers: { Accept: 'application/dns-json' } });
  const data = res.data;
  if (data && data.Status === 0 && Array.isArray(data.Answer)) {
    const a = data.Answer.find((x) => x.type === 1);
    if (a && a.data) return a.data;
  }
  throw new Error('DoH JSON: no A answer');
}

async function dohLookupMessage(host) {
  const q = buildDnsQuery(host);
  const u = new URL(DOH_URL);
  u.searchParams.set('dns', q.toString('base64url'));
  const res = await axios.get(u.toString(), {
    timeout: DOH_TIMEOUT_MS,
    responseType: 'arraybuffer',
    headers: { Accept: 'application/dns-message' }
  });
  const ip = parseDnsMessageA(Buffer.from(res.data));
  if (!ip) throw new Error('DoH dns-message: no A answer');
  return ip;
}

async function resolveHost(host) {
  if (!host) throw new Error('empty host');
  if (net.isIP(host)) return host;
  const key = host.toLowerCase();
  const hit = dohCache.get(key);
  if (hit && hit.expire > Date.now()) return hit.ip;
  const dohPath = new URL(DOH_URL).pathname;
  const mode = process.env.DOH_MODE || (dohPath.endsWith('/resolve') ? 'json' : 'dns-message');
  try {
    const ip = mode === 'json' ? await dohLookupJson(host) : await dohLookupMessage(host);
    dohCache.set(key, { ip, expire: Date.now() + 60000 });
    return ip;
  } catch (e) {
    const r = await dns.promises.lookup(host, { family: 4 });
    return r.address;
  }
}

// ============================ VLESS request parsing ============================
function parseVlessRequest(msg, expectedUuid = uuidBytes) {
  if (!msg) return null;
  if (!Buffer.isBuffer(msg)) msg = Buffer.from(msg);
  if (msg.length < 18 || msg[0] !== VLESS_VERSION) return null;
  const id = msg.subarray(1, 17);
  if (!expectedUuid || !id.equals(expectedUuid)) return null;
  const addonsLen = msg[17];
  let pos = 18;
  if (pos + addonsLen > msg.length) return null;
  pos += addonsLen; // we do not need the addons (flow is not supported on ws anyway)
  if (pos >= msg.length) return null;
  const command = msg[pos++];

  if (command === COMMAND_MUX) {
    // CommandMux: no destination in the VLESS header; XUDP frames carry it per packet.
    return { command, addonsLen, payload: msg.subarray(pos) };
  }
  if (pos + 2 > msg.length) return null;
  const port = msg.readUInt16BE(pos); pos += 2;
  if (pos >= msg.length) return null;
  const atyp = msg[pos++];
  let host;
  if (atyp === 1) {
    if (pos + 4 > msg.length) return null;
    host = `${msg[pos]}.${msg[pos + 1]}.${msg[pos + 2]}.${msg[pos + 3]}`; pos += 4;
  } else if (atyp === 2) {
    if (pos >= msg.length) return null;
    const len = msg[pos++];
    if (pos + len > msg.length) return null;
    host = msg.subarray(pos, pos + len).toString(); pos += len;
  } else if (atyp === 3) {
    if (pos + 16 > msg.length) return null;
    const groups = [];
    for (let i = 0; i < 16; i += 2) groups.push(msg.readUInt16BE(pos + i).toString(16));
    host = groups.join(':'); pos += 16;
  } else {
    return null;
  }
  return { command, addonsLen, port, atyp, host, payload: msg.subarray(pos) };
}

// ============================ early data ============================
function decodeEarlyDataHeader(value, max = MAX_EARLY_DATA) {
  if (!value || max <= 0) return null;
  let v = Array.isArray(value) ? value[0] : value;
  if (typeof v !== 'string' || !v) return null;
  v = v.split(',')[0].trim();
  try {
    const b = Buffer.from(v, 'base64url');
    if (!b.length || b.length > max) return null;
    return b;
  } catch (e) {
    return null;
  }
}

// ============================ ByteSource ============================
class ByteSource {
  constructor(stream, initial = Buffer.alloc(0)) {
    this._iter = stream[Symbol.asyncIterator]();
    this._buf = Buffer.from(initial);
    this._done = false;
  }
  async _more() {
    if (this._done) throw new Error('eof');
    const { value, done } = await this._iter.next();
    if (done) { this._done = true; throw new Error('eof'); }
    this._buf = Buffer.concat([this._buf, Buffer.from(value)]);
  }
  async readExact(n) {
    while (this._buf.length < n) await this._more();
    const out = this._buf.subarray(0, n);
    this._buf = this._buf.subarray(n);
    return out;
  }
  async readU16() { const b = await this.readExact(2); return b.readUInt16BE(0); }
}

// ============================ TCP ============================
function handleTcpConnection(ws, req) {
  if (isForbiddenTarget(req.host)) { ws.close(); return; }
  ws.send(Buffer.from([VLESS_VERSION, 0]));
  const duplex = createWebSocketStream(ws);
  duplex.on('error', () => {});
  let currentSocket = null;
  const connectTo = (ip) => {
    const socket = net.connect({ host: ip, port: req.port });
    currentSocket = socket;
    socket.once('connect', () => {
      if (req.payload && req.payload.length) socket.write(req.payload);
      duplex.pipe(socket).pipe(duplex);
    });
    socket.on('error', () => {});
    return socket;
  };
  ws.on('close', () => { if (currentSocket) try { currentSocket.destroy(); } catch (e) {} });
  resolveHost(req.host).then((ip) => {
    if (!ALLOW_PRIVATE_TARGETS && isPrivateAddress(ip)) { ws.close(); return; }
    connectTo(ip);
  }).catch(() => connectTo(req.host));
}

// ============================ VLESS UDP (cmd=2) ============================
function handleUdpConnection(ws, req) {
  if (isForbiddenTarget(req.host)) { ws.close(); return; }
  ws.send(Buffer.from([VLESS_VERSION, 0]));
  const stream = createWebSocketStream(ws);
  const src = new ByteSource(stream, req.payload);
  let socket = null;
  (async () => {
    try {
      const ip = net.isIP(req.host) ? req.host : await resolveHost(req.host);
      if (isForbiddenTarget(ip)) { ws.close(); return; }
      socket = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4');
      socket.on('message', (data) => {
        const h = Buffer.alloc(2); h.writeUInt16BE(data.length);
        if (ws.readyState === WebSocket.OPEN) ws.send(Buffer.concat([h, data]));
      });
      socket.on('error', () => { try { ws.close(); } catch (e) {} });
      while (true) {
        const len = await src.readU16();
        const data = await src.readExact(len);
        socket.send(data, req.port, ip);
      }
    } catch (e) { /* stream closed */ }
    finally { if (socket) try { socket.close(); } catch (e) {} }
  })();
  ws.on('close', () => { if (socket) try { socket.close(); } catch (e) {} });
}

// ============================ VLESS XUDP (cmd=3 CommandMux) ============================
function parseXudpAddress(buf, off) {
  const port = buf.readUInt16BE(off); off += 2;
  const family = buf[off++]; // 1=IPv4, 3=IPv6, 2=Domain (sing-vmess AddressSerializer)
  let host;
  if (family === 1) {
    host = `${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}`; off += 4;
  } else if (family === 3) {
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':'); off += 16;
  } else if (family === 2) {
    const len = buf[off++];
    host = buf.subarray(off, off + len).toString(); off += len;
  } else {
    throw new Error('bad xudp family: ' + family);
  }
  return { host, port, family };
}

function encodeXudpAddress(host, port) {
  const ipv = net.isIP(host);
  let fam, addr;
  if (ipv === 4) { fam = 1; addr = Buffer.from(host.split('.').map(Number)); }
  else if (ipv === 6) {
    fam = 3; addr = Buffer.alloc(16);
    const g = host.split(':');
    for (let i = 0; i < 8; i++) addr.writeUInt16BE(parseInt(g[i] || '0', 16), i * 2);
  } else { fam = 2; const h = Buffer.from(host); addr = Buffer.concat([Buffer.from([h.length]), h]); }
  const b = Buffer.alloc(2 + 1 + addr.length);
  b.writeUInt16BE(port, 0); b[2] = fam; addr.copy(b, 3);
  return b;
}

function buildXudpReply(host, port, data) {
  const addr = encodeXudpAddress(host, port);
  const meta = Buffer.alloc(5 + addr.length);
  meta.writeUInt16BE(0, 0); // session id 0 (XUDP)
  meta[2] = 2; // status Keep
  meta[3] = 1; // option Data
  meta[4] = 2; // network UDP
  addr.copy(meta, 5);
  const out = Buffer.alloc(2 + meta.length + 2 + data.length);
  out.writeUInt16BE(meta.length, 0);
  meta.copy(out, 2);
  out.writeUInt16BE(data.length, 2 + meta.length);
  data.copy(out, 2 + meta.length + 2);
  return out;
}

function handleXudpConnection(ws, req) {
  ws.send(Buffer.from([VLESS_VERSION, 0]));
  const stream = createWebSocketStream(ws);
  const src = new ByteSource(stream, req.payload);
  const sockets = new Map(); // 4/6 -> dgram socket
  let lastDest = null;

  const getSocket = (family) => {
    if (sockets.has(family)) return sockets.get(family);
    const s = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
    s.on('message', (data, rinfo) => {
      if (ws.readyState !== WebSocket.OPEN) return;
      try { ws.send(buildXudpReply(rinfo.address, rinfo.port, data)); } catch (e) {}
    });
    s.on('error', () => { try { ws.close(); } catch (e) {} });
    sockets.set(family, s);
    return s;
  };

  const sendOne = async (dest, data) => {
    if (!dest) return;
    if (isBlockedDomain(dest.host)) return;
    try {
      let ip = dest.host;
      if (!net.isIP(ip)) ip = await resolveHost(ip);
      if (!ALLOW_PRIVATE_TARGETS && isPrivateAddress(ip)) return;
      const fam = net.isIPv6(ip) ? 6 : 4;
      getSocket(fam).send(data, dest.port, ip);
    } catch (e) { /* ignore bad destination */ }
  };

  (async () => {
    try {
      while (true) {
        let mb;
        try { mb = await src.readExact(2); } catch (e) { break; }
        const metaLen = mb.readUInt16BE(0);
        if (metaLen < 4 || metaLen > 65535) break;
        const meta = await src.readExact(metaLen);
        const status = meta[2];
        const option = meta[3];
        let network = 0;
        let dest = null;
        if (metaLen > 4) {
          network = meta[4];
          dest = parseXudpAddress(meta, 5);
          lastDest = dest;
        }
        let data = Buffer.alloc(0);
        if (option & 1) {
          const len = await src.readU16();
          data = len ? await src.readExact(len) : data;
        }
        if (option & 2) break;
        if (status === 3) break; // End
        if (status === 4 || status === 0) continue; // KeepAlive
        if (status !== 1 && status !== 2) break;
        if (network !== 0 && network !== 2) break;
        if (!dest) dest = lastDest;
        if (status === 1 || status === 2) await sendOne(dest, data);
      }
    } catch (e) { /* stream error */ }
    finally {
      for (const s of sockets.values()) try { s.close(); } catch (e) {}
      try { ws.close(); } catch (e) {}
    }
  })();

  ws.on('close', () => { for (const s of sockets.values()) try { s.close(); } catch (e) {} });
}

// ============================ VLESS request dispatch ============================
function dispatchVless(ws, msg) {
  const req = parseVlessRequest(msg);
  if (!req) { ws.close(); return; }
  if (req.command === COMMAND_TCP) return handleTcpConnection(ws, req);
  if (req.command === COMMAND_UDP) return handleUdpConnection(ws, req);
  if (req.command === COMMAND_MUX) return handleXudpConnection(ws, req);
  ws.close();
}

// ============================ HTTP server ============================
function buildVlessSubscription() {
  const namePart = NAME ? `${NAME}-${ISP || 'node'}` : (ISP || 'node');
  const tlsParam = Tls === 'tls' ? 'tls' : 'none';
  let url = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=${encodeURIComponent('/' + WSPATH)}`;
  if (MAX_EARLY_DATA > 0) url += `&ed=${MAX_EARLY_DATA}`;
  url += `#${encodeURIComponent(namePart)}`;
  return Buffer.from(url).toString('base64');
}

function requestPathname(req) {
  try { return new URL(req.url || '/', 'http://localhost').pathname; } catch (e) { return ''; }
}

function createHttpServer() {
  return http.createServer(async (req, res) => {
    try {
      const p = requestPathname(req);
      if (p === '/') {
        const filePath = path.join(__dirname, 'index.html');
        fs.readFile(filePath, 'utf8', (err, content) => {
          if (err) { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('Hello world!'); return; }
          res.writeHead(200, { 'Content-Type': 'text/html' }); res.end(content);
        });
        return;
      }
      if (p === '/' + SUB_PATH) {
        await getisp(); await getip();
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(buildVlessSubscription() + '\n');
        return;
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('Not Found\n');
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'text/plain' }); res.end('Internal Server Error\n');
    }
  });
}

function attachWebSocket(httpServer) {
  const wss = new WebSocketServer({ server: httpServer });
  wss.on('connection', (ws, req) => {
    if (requestPathname(req) !== '/' + WSPATH) { ws.close(); return; }
    let early = null;
    if (MAX_EARLY_DATA > 0) {
      const raw = req.headers[EARLY_DATA_HEADER_NAME.toLowerCase()];
      early = decodeEarlyDataHeader(raw);
      if (raw && !early) { ws.close(1008, 'bad early data'); return; }
    }
    if (early) { dispatchVless(ws, early); return; }
    ws.once('message', (msg) => dispatchVless(ws, Buffer.from(msg)));
    ws.on('error', () => {});
  });
  return wss;
}

function startServer() {
  const httpServer = createHttpServer();
  attachWebSocket(httpServer);
  httpServer.listen(PORT, () => {
    console.log(`node-ws (VLESS+WS) listening on ${PORT}, path=/${WSPATH}`);
    if (KOMARI_SERVER && KOMARI_TOKEN) {
      try { new KomariV2Client({ server: KOMARI_SERVER, token: KOMARI_TOKEN, interval: KOMARI_INTERVAL }).start(); }
      catch (e) { console.error('[komari] start error:', e.message); }
    }
  });
}

const KOMARI_SERVER = process.env.KOMARI_SERVER || '';
const KOMARI_TOKEN = process.env.KOMARI_TOKEN || '';
const KOMARI_INTERVAL = Number(process.env.KOMARI_INTERVAL) || 3000;

if (require.main === module) startServer();

module.exports = {
  parseVlessRequest,
  decodeEarlyDataHeader,
  parseXudpAddress,
  buildXudpReply,
  encodeXudpAddress,
  isPrivateAddress,
  isBlockedDomain,
  buildDnsQuery,
  parseDnsMessageA,
  resolveHost,
  buildVlessSubscription,
  createHttpServer,
  attachWebSocket,
  startServer,
  getip,
  getisp
};
