'use strict';

process.env.UUID = '11111111-1111-4111-8111-111111111111';
process.env.DOMAIN = 'example.com';
process.env.WSPATH = 'api/v3/download.getFile';
process.env.MAX_EARLY_DATA = '2048';
process.env.ALLOW_PRIVATE_TARGETS = '1';
process.env.DOH_URL = 'https://dns.google/resolve';

const test = require('node:test');
const assert = require('node:assert');
const dgram = require('dgram');
const http = require('http');
const net = require('net');
const { WebSocket } = require('ws');

const mod = require('../index.js');
const UB = Buffer.from(process.env.UUID.replace(/-/g, ''), 'hex');

function buildHeader(command, addons = Buffer.alloc(0)) {
  return Buffer.concat([Buffer.from([0]), UB, Buffer.from([addons.length]), addons, Buffer.from([command])]);
}

function buildTcp(host = '1.2.3.4', port = 443, payload = Buffer.from('hi')) {
  let addr;
  if (net.isIP(host) === 4) addr = Buffer.concat([Buffer.from([1]), Buffer.from(host.split('.').map(Number))]);
  else if (net.isIP(host) === 6) {
    const b = Buffer.alloc(16); host.split(':').forEach((g, i) => b.writeUInt16BE(parseInt(g || '0', 16), i * 2));
    addr = Buffer.concat([Buffer.from([3]), b]);
  } else { const h = Buffer.from(host); addr = Buffer.concat([Buffer.from([2, h.length]), h]); }
  const p = Buffer.alloc(2); p.writeUInt16BE(port, 0);
  return Buffer.concat([buildHeader(1), p, addr, payload]);
}

function buildMux(payload = Buffer.alloc(0)) { return Buffer.concat([buildHeader(3), payload]); }

function xudpFrame(host, port, data, status = 1) {
  const addr = mod.encodeXudpAddress(host, port);
  const meta = Buffer.alloc(5 + addr.length);
  meta.writeUInt16BE(0, 0); meta[2] = status; meta[3] = 1; meta[4] = 2;
  addr.copy(meta, 5);
  const out = Buffer.alloc(2 + meta.length + 2 + data.length);
  out.writeUInt16BE(meta.length, 0); meta.copy(out, 2);
  out.writeUInt16BE(data.length, 2 + meta.length); data.copy(out, 2 + meta.length + 2);
  return out;
}

function waitMessage(ws, timeout = 2000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('timeout waiting message')), timeout);
    ws.once('message', (data) => { clearTimeout(t); resolve(Buffer.from(data)); });
  });
}

function waitOpen(ws) { return new Promise((resolve, reject) => { ws.once('open', resolve); ws.once('error', reject); }); }

test('parseVlessRequest TCP ipv4', () => {
  const p = mod.parseVlessRequest(buildTcp('1.2.3.4', 443, Buffer.from('abc')));
  assert.equal(p.command, 1); assert.equal(p.port, 443); assert.equal(p.host, '1.2.3.4');
  assert.equal(p.payload.toString(), 'abc');
});

test('parseVlessRequest TCP domain and ipv6', () => {
  const p = mod.parseVlessRequest(buildTcp('example.com', 8443));
  assert.equal(p.host, 'example.com'); assert.equal(p.port, 8443);
  const p6 = mod.parseVlessRequest(buildTcp('2001:db8:0:0:0:0:0:1', 80));
  assert.ok(net.isIP(p6.host) === 6);
});

test('parseVlessRequest rejects invalid', () => {
  const good = buildTcp();
  const wrongUuid = Buffer.from(good); wrongUuid[1] ^= 0xff;
  assert.equal(mod.parseVlessRequest(wrongUuid), null);
  assert.equal(mod.parseVlessRequest(good.subarray(0, 10)), null);
  assert.equal(mod.parseVlessRequest(BuildBad()), null);
  function BuildBad() { const b = Buffer.from(good); b[0] = 1; return b; }
});

test('parseVlessRequest command 3 (mux) has no destination', () => {
  const p = mod.parseVlessRequest(buildMux(Buffer.from('xyz')));
  assert.equal(p.command, 3); assert.equal(p.payload.toString(), 'xyz');
});

test('early data base64url decode and limits', () => {
  const b = Buffer.from('hello early data');
  const s = b.toString('base64url');
  assert.deepEqual(mod.decodeEarlyDataHeader(s, 100), b);
  assert.equal(mod.decodeEarlyDataHeader(s, 5), null);
  assert.equal(mod.decodeEarlyDataHeader('', 100), null);
});

test('XUDP address encode/parse roundtrip + reply frame', () => {
  const a = mod.encodeXudpAddress('1.2.3.4', 53);
  const p = mod.parseXudpAddress(a, 0);
  assert.equal(p.host, '1.2.3.4'); assert.equal(p.port, 53); assert.equal(p.family, 1);
  const d = mod.encodeXudpAddress('example.com', 443);
  assert.equal(mod.parseXudpAddress(d, 0).host, 'example.com');
  const f = mod.buildXudpReply('1.2.3.4', 53, Buffer.from('xy'));
  assert.equal(f.readUInt16BE(0), 5 + 7);
  assert.equal(f[4], 2); assert.equal(f[5], 1); assert.equal(f[6], 2);
  assert.equal(mod.parseXudpAddress(f, 7).port, 53);
  assert.equal(f.subarray(2 + f.readUInt16BE(0) + 2).toString(), 'xy');
});

test('private address detection', () => {
  assert.equal(mod.isPrivateAddress('127.0.0.1'), true);
  assert.equal(mod.isPrivateAddress('10.1.2.3'), true);
  assert.equal(mod.isPrivateAddress('192.168.1.1'), true);
  assert.equal(mod.isPrivateAddress('8.8.8.8'), false);
  assert.equal(mod.isPrivateAddress('::1'), true);
});

test('DNS query builder and response parser', () => {
  const q = mod.buildDnsQuery('example.com');
  assert.equal(q.readUInt16BE(4), 1);
  const resp = Buffer.concat([q, Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])]);
  resp.writeUInt16BE(1, 6); // ANCOUNT
  assert.equal(mod.parseDnsMessageA(resp), '1.2.3.4');
});

test('buildVlessSubscription has only vless ws with ed', () => {
  const s = Buffer.from(mod.buildVlessSubscription(), 'base64').toString();
  assert.ok(s.startsWith('vless://'));
  assert.ok(s.includes('type=ws'));
  assert.ok(s.includes('path=%2Fapi%2Fv3%2Fdownload.getFile'));
  assert.ok(s.includes('ed=2048'));
  assert.ok(!s.includes('trojan://'));
  assert.equal((s.match(/vless:\/\//g) || []).length, 1);
});

test('integration: early data header handshake', async () => {
  const srv = mod.createHttpServer(); const wss = mod.attachWebSocket(srv);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const req = buildTcp('127.0.0.1', 1, Buffer.from('x'));
  const token = req.toString('base64url');
  const ws = new WebSocket(`ws://127.0.0.1:${port}/${process.env.WSPATH}`, [token]);
  const msg = await waitMessage(ws);
  assert.deepEqual([...msg.subarray(0, 2)], [0, 0]);
  ws.close(); wss.close(); srv.close();
});

test('integration: normal first message handshake', async () => {
  const srv = mod.createHttpServer(); const wss = mod.attachWebSocket(srv);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const ws = new WebSocket(`ws://127.0.0.1:${port}/${process.env.WSPATH}`);
  await waitOpen(ws);
  ws.send(buildTcp('127.0.0.1', 1, Buffer.from('x')));
  const msg = await waitMessage(ws);
  assert.deepEqual([...msg.subarray(0, 2)], [0, 0]);
  ws.close(); wss.close(); srv.close();
});

test('integration: XUDP UDP echo roundtrip', async () => {
  const echo = dgram.createSocket('udp4');
  echo.on('message', (m, r) => echo.send(m, r.port, r.address));
  await new Promise((r) => echo.bind(0, '127.0.0.1', r));
  const eport = echo.address().port;

  const srv = mod.createHttpServer(); const wss = mod.attachWebSocket(srv);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;

  const ws = new WebSocket(`ws://127.0.0.1:${port}/${process.env.WSPATH}`);
  await waitOpen(ws);
  const data = Buffer.from('xudp-ping');
  const frame = xudpFrame('127.0.0.1', eport, data, 1);
  ws.send(buildMux(frame));
  const first = await waitMessage(ws); // [0,0] handshake
  assert.deepEqual([...first.subarray(0, 2)], [0, 0]);
  const reply = await waitMessage(ws);
  const metaLen = reply.readUInt16BE(0);
  assert.equal(reply[4], 2); // Keep
  assert.equal(reply[5], 1); // Data
  assert.equal(reply[6], 2); // UDP
  const dst = mod.parseXudpAddress(reply, 7);
  assert.equal(dst.port, eport);
  const dl = reply.readUInt16BE(2 + metaLen);
  assert.equal(reply.subarray(2 + metaLen + 2, 2 + metaLen + 2 + dl).toString(), 'xudp-ping');
  ws.close(); wss.close(); srv.close(); echo.close();
});
