'use strict';

/**
 * Komari v2 Node.js client (official protocol v2 parameter compatible)
 *
 * Implements the official Komari Agent v2 JSON-RPC 2.0 surface:
 *   Agent -> Server : agent.report / agent.basicInfo / agent.pingResult /
 *                     agent.taskResult / agent.file.result /
 *                     agent.startupConfig.result / agent.event
 *   Server -> Agent : agent.exec / agent.ping / agent.terminal.request /
 *                     agent.file / agent.startupConfig / agent.message /
 *                     agent.event / agent.switchVersion
 *
 * Terminal WebSocket: ws(s)://<server>/api/clients/terminal?token=<token>&id=<request_id>
 *   - binary frames = terminal data (stdin/stdout, passed through)
 *   - text frames   = control JSON: heartbeat / resize / ready / abort / terminate
 *
 * Security: remote exec and terminal can be disabled with KOMARI_DISABLE_WEB_SSH=1.
 */

const os = require('os');
const fs = require('fs');
const net = require('net');
const http = require('http');
const https = require('https');
const path = require('path');
const { spawn, execFile } = require('child_process');
const axios = require('axios');
const { WebSocket } = require('ws');

let nodePty = null;
try { nodePty = require('@homebridge/node-pty-prebuilt-multiarch'); } catch (e) { nodePty = null; }

const AGENT_VERSION = 'node-ws-komari/0.2.0';

function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }

function readCpuTimes() {
  let idle = 0, total = 0;
  for (const c of os.cpus()) {
    const t = c.times;
    const sum = t.user + t.nice + t.sys + t.idle + t.irq;
    total += sum; idle += t.idle;
  }
  return { idle, total };
}

function parseMeminfo() {
  try {
    const s = fs.readFileSync('/proc/meminfo', 'utf8');
    const get = (key) => {
      const m = s.match(new RegExp('^' + key + ':\\s+(\\d+)\\s+kB\\s*$', 'm'));
      return m ? Number(m[1]) * 1024 : 0;
    };
    return { total: get('MemTotal'), available: get('MemAvailable'), swapTotal: get('SwapTotal'), swapFree: get('SwapFree') };
  } catch (e) {
    return null;
  }
}

// cgroup v2 helpers: containers (e.g. Scaleway Serverless) expose the real
// memory quota in /sys/fs/cgroup/memory.max instead of /proc/meminfo (which
// reports the host). These are used in preference to host-wide values.
const CGROUP = '/sys/fs/cgroup';

function readText(file) {
  try { return fs.readFileSync(file, 'utf8'); } catch (e) { return null; }
}

function cgroupMemory() {
  // cgroup v2: memory.max / memory.current
  const maxRaw = readText(`${CGROUP}/memory.max`);
  const curRaw = readText(`${CGROUP}/memory.current`);
  if (maxRaw !== null && curRaw !== null) {
    const maxS = maxRaw.trim();
    let limit = maxS === 'max' ? 0 : Number(maxS);
    const current = Number(curRaw.trim());
    if (!Number.isFinite(limit) || !Number.isFinite(current)) return null;
    // A near-infinite v1-style sentinel or a limit above host RAM means unbounded.
    const host = os.totalmem();
    if (limit > 0 && limit >= host) limit = 0;
    return { limit, current, hasLimit: limit > 0, version: 2 };
  }
  // cgroup v1: memory.limit_in_bytes / memory.usage_in_bytes
  const lim1 = readText(`${CGROUP}/memory/memory.limit_in_bytes`);
  const use1 = readText(`${CGROUP}/memory/memory.usage_in_bytes`);
  if (lim1 !== null && use1 !== null) {
    let limit = Number(lim1.trim());
    const current = Number(use1.trim());
    if (!Number.isFinite(limit) || !Number.isFinite(current)) return null;
    const host = os.totalmem();
    // v1 uses a giant sentinel (e.g. 9223372036854771712) when unlimited.
    if (limit <= 0 || limit >= host) limit = 0;
    return { limit, current, hasLimit: limit > 0, version: 1 };
  }
  return null;
}

function cgroupCpuMax() {
  const raw = readText(`${CGROUP}/cpu.max`);
  if (!raw) return null;
  const parts = raw.trim().split(/\s+/);
  if (parts.length < 2) return null;
  const quota = Number(parts[0]), period = Number(parts[1]);
  if (!Number.isFinite(quota) || !Number.isFinite(period) || period <= 0) return null;
  return { quota, period };
}

function detectVirtualization() {
  // 1) standard container markers
  if (fs.existsSync('/.dockerenv')) return 'docker';
  if (fs.existsSync('/run/.containerenv')) return 'container';
  const cg = readText('/proc/self/cgroup') || '';
  const lc = cg.toLowerCase();
  if (/(docker|cri-containerd|containerd|kubepods|libpod|podman|crio-|lxc)/.test(lc)) {
    if (/kubepods/.test(lc)) return 'kubernetes';
    if (/(docker|cri-containerd|containerd)/.test(lc)) return 'docker';
    if (/(libpod|podman)/.test(lc)) return 'podman';
    if (/lxc/.test(lc)) return 'lxc';
    return 'container';
  }
  // 2) virtiofs root is characteristic of Firecracker/Scaleway sandboxes,
  //    which expose no docker markers but are definitely containers.
  if (isVirtioFsRoot()) return 'container';
  // Note: a finite cgroup memory limit alone is NOT sufficient to infer a
  // container (systemd-run/CI can set limits on ordinary processes), so we
  // deliberately avoid that broad heuristic for portability.
  return 'none';
}

function effectiveMemory() {
  // Prefer the cgroup quota/usage; fall back to host /proc/meminfo.
  const cm = cgroupMemory();
  if (cm && cm.hasLimit) {
    return {
      total: cm.limit,
      used: Math.max(0, cm.current),
      available: Math.max(0, cm.limit - cm.current),
      source: 'cgroup'
    };
  }
  const m = parseMeminfo();
  if (m && m.total > 0) {
    return { total: m.total, used: Math.max(0, m.total - m.available), available: m.available, source: 'meminfo' };
  }
  return { total: os.totalmem(), used: os.totalmem() - os.freemem(), available: os.freemem(), source: 'os' };
}

function rootFsType() {
  try {
    const mounts = fs.readFileSync('/proc/mounts', 'utf8').split('\n');
    for (const line of mounts) {
      const f = line.split(/\s+/);
      if (f[1] === '/' && f[2]) return f[2];
    }
  } catch (e) {}
  return '';
}
function isVirtioFsRoot() { return rootFsType() === 'virtiofs'; }

// Cache for container disk usage scanning. virtiofs stat is very slow
// (~15s to walk /), so scanning runs in the background and never blocks
// the report loop; callers get the last completed value (0 until first done).
let _diskUsageCache = { at: 0, used: 0 };
let _diskScanRunning = false;
const VIRTUAL_ROOTS = new Set(['/proc', '/sys', '/dev']);

function scanDirUsage(dir) {
  let total = 0;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return 0; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    try {
      if (e.isSymbolicLink()) { total += (fs.lstatSync(p).blocks || 0) * 512; continue; }
      if (e.isDirectory()) {
        if (VIRTUAL_ROOTS.has(p)) continue;
        total += scanDirUsage(p);
      } else {
        total += (fs.statSync(p).blocks || 0) * 512;
      }
    } catch (e) { /* skip inaccessible */ }
  }
  return total;
}

function containerDiskUsed(maxAgeMs = 300000) {
  const now = Date.now();
  if (!_diskScanRunning && (!_diskUsageCache.at || now - _diskUsageCache.at >= maxAgeMs)) {
    _diskScanRunning = true;
    setImmediate(() => {
      let used = 0;
      try { used = scanDirUsage('/'); } catch (e) { used = _diskUsageCache.used; }
      _diskUsageCache = { at: Date.now(), used };
      _diskScanRunning = false;
    });
  }
  return _diskUsageCache.used;
}

function getDiskInfo() {
  // KOMARI_DISK_TOTAL lets the operator override with a known quota (bytes).
  const envTotal = Number(process.env.KOMARI_DISK_TOTAL);
  if (Number.isFinite(envTotal) && envTotal > 0) {
    return { total: Math.round(envTotal), used: 0 };
  }
  try {
    const st = fs.statfsSync('/');
    if (isVirtioFsRoot()) {
      // Scaleway Serverless (sandbox v1) mounts '/' as a shared virtiofs
      // partition. statfs total/used describe the HOST, not the container.
      // Scan real file usage (excluding virtual fs) and combine with the
      // available space so total - used == writable allowance.
      const used = containerDiskUsed();
      const avail = st.bavail * st.bsize;
      return { total: Math.round(used + avail), used: Math.round(used) };
    }
    const total = st.blocks * st.bsize;
    const used = (st.blocks - st.bfree) * st.bsize;
    return { total: Math.round(total), used: Math.max(0, Math.round(used)) };
  } catch (e) {
    return { total: 0, used: 0 };
  }
}

function readNetDev() {
  try {
    const lines = fs.readFileSync('/proc/net/dev', 'utf8').split('\n').slice(2);
    let rx = 0, tx = 0;
    for (const line of lines) {
      const i = line.indexOf(':');
      if (i < 0) continue;
      const name = line.slice(0, i).trim();
      if (name === 'lo') continue;
      const f = line.slice(i + 1).trim().split(/\s+/);
      rx += Number(f[0]) || 0;
      tx += Number(f[8]) || 0;
    }
    return { rx, tx };
  } catch (e) {
    return null;
  }
}

function countConnections() {
  let tcp = 0, udp = 0;
  for (const [f, kind] of [['/proc/net/tcp', 'tcp'], ['/proc/net/tcp6', 'tcp'], ['/proc/net/udp', 'udp'], ['/proc/net/udp6', 'udp']]) {
    try {
      const n = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).length - 1;
      if (kind === 'tcp') tcp += Math.max(0, n); else udp += Math.max(0, n);
    } catch (e) { /* not linux or not available */ }
  }
  return { tcp, udp };
}

function countProcesses() {
  try { return fs.readdirSync('/proc').filter((x) => /^\d+$/.test(x)).length; } catch (e) { return 0; }
}

const IPV4_ENDPOINTS = [
  'https://api-ipv4.ip.sb/ip',
  'https://ipv4.icanhazip.com',
  'https://api.ipify.org?format=json',
  'https://www.visa.cn/cdn-cgi/trace',
  'https://www.qualcomm.cn/cdn-cgi/trace'
];
const IPV6_ENDPOINTS = [
  'https://api6.ipify.org?format=json',
  'https://ipv6.icanhazip.com',
  'https://v6.ip.zxinc.org/info.php?type=json',
  'http://api-ipv6.ip.sb/geoip'
];

function httpGetText(url, family, timeout = 3500) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch (e) { reject(e); return; }
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.get(u, { family, timeout, headers: { 'User-Agent': 'curl/8.0.1' } }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { if (body.length < 4096) body += d; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

function extractIp(text, family) {
  const re = family === 4
    ? /(?:\d{1,3}\.){3}\d{1,3}/g
    : /[0-9a-fA-F:]{2,}/g;
  const matches = String(text || '').match(re) || [];
  for (const m of matches) if (net.isIP(m) === family) return m;
  return '';
}

async function getPublicIp(family) {
  const endpoints = family === 4 ? IPV4_ENDPOINTS : IPV6_ENDPOINTS;
  for (const ep of endpoints) {
    try {
      const r = await httpGetText(ep, family);
      if (r.status >= 200 && r.status < 300) {
        const ip = extractIp(r.body, family);
        if (ip) return ip;
      }
    } catch (e) { /* try next */ }
  }
  return '';
}

async function getPublicIPs() {
  const [ipv4, ipv6] = await Promise.all([getPublicIp(4), getPublicIp(6)]);
  return { ipv4, ipv6 };
}

function collectBasicInfo(ipv4 = '', ipv6 = '') {
  const cpus = os.cpus();
  const mem = effectiveMemory();
  const disk = getDiskInfo();
  const arch = { x64: 'amd64', arm64: 'arm64', arm: 'arm' }[process.arch] || process.arch;
  return {
    arch,
    cpu_cores: cpus.length,
    cpu_physical_cores: cpus.length,
    cpu_name: cpus[0] ? cpus[0].model : '',
    disk_total: disk.total,
    gpu_name: '',
    ipv4,
    ipv6,
    mem_total: mem.total,
    os: `${os.type()} ${os.release()}`,
    kernel_version: os.release(),
    swap_total: parseMeminfo() ? parseMeminfo().swapTotal : 0,
    version: AGENT_VERSION,
    virtualization: detectVirtualization()
  };
}

class ReportCollector {
  constructor() {
    this._cpuPrev = null;
    this._netPrev = null;
  }
  cpuUsage() {
    const cur = readCpuTimes();
    if (!this._cpuPrev) { this._cpuPrev = cur; return 0; }
    const dt = cur.total - this._cpuPrev.total;
    const di = cur.idle - this._cpuPrev.idle;
    this._cpuPrev = cur;
    if (dt <= 0) return 0;
    const u = ((dt - di) / dt) * 100;
    return Math.min(100, Math.max(0, Math.round(u * 10) / 10));
  }
  netRates() {
    const cur = readNetDev();
    const now = Date.now();
    if (!cur) return { up: 0, down: 0, totalUp: 0, totalDown: 0 };
    let up = 0, down = 0;
    if (this._netPrev) {
      const dt = (now - this._netPrev.t) / 1000;
      if (dt > 0) {
        up = Math.max(0, Math.round((cur.tx - this._netPrev.tx) / dt));
        down = Math.max(0, Math.round((cur.rx - this._netPrev.rx) / dt));
      }
    }
    this._netPrev = { t: now, tx: cur.tx, rx: cur.rx };
    return { up, down, totalUp: cur.tx, totalDown: cur.rx };
  }
  collect() {
    const mem = effectiveMemory();
    const disk = getDiskInfo();
    const load = os.loadavg();
    const net = this.netRates();
    const conn = countConnections();
    const cpus = os.cpus();
    const cpu = { usage: this.cpuUsage() };
    if (cpus.length) { cpu.name = cpus[0].model || ''; cpu.cores = cpus.length; }
    return {
      cpu,
      ram: { total: mem.total, used: mem.used },
      swap: (() => { const pm = parseMeminfo(); return { total: pm ? pm.swapTotal : 0, used: pm ? Math.max(0, pm.swapTotal - pm.swapFree) : 0 }; })(),
      load: { load1: Math.min(1000, Math.max(0, load[0] || 0)), load5: Math.max(0, load[1] || 0), load15: Math.max(0, load[2] || 0) },
      disk: { total: disk.total, used: disk.used },
      network: net,
      connections: conn,
      uptime: Math.floor(os.uptime()),
      process: countProcesses(),
      message: ''
    };
  }
}

// ============================ agent.exec / ping ============================

function runShellCommand(command, timeoutMs = 30000) {
  return new Promise((resolve) => {
    const isWin = process.platform === 'win32';
    let child;
    try {
      child = isWin
        ? spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', command], { windowsHide: true })
        : spawn('sh', ['-c', command]);
    } catch (e) { resolve({ result: e.message, exitCode: -1 }); return; }
    const out = [], err = [];
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch (e) {} }, timeoutMs);
    child.stdout.on('data', (d) => out.push(d));
    child.stderr.on('data', (d) => err.push(d));
    child.on('error', (e) => { clearTimeout(timer); resolve({ result: e.message, exitCode: -1 }); });
    child.on('close', (code) => {
      clearTimeout(timer);
      let result = Buffer.concat(out).toString('utf8');
      const se = Buffer.concat(err).toString('utf8');
      if (se) result = result ? result + '\n' + se : se;
      result = result.replace(/\r\n/g, '\n');
      if (timedOut) result = (result ? result + '\n' : '') + 'timeout';
      resolve({ result, exitCode: code === null ? -1 : code });
    });
  });
}

function splitHostPort(target, defaultPort = 80) {
  let host = String(target || '').trim();
  let port = defaultPort;
  if (host.startsWith('[')) {
    const m = /^\[(.*)\](?::(\d+))?$/.exec(host);
    if (m) { host = m[1]; if (m[2]) port = Number(m[2]) || defaultPort; return { host, port }; }
  }
  if (host.split(':').length === 2) {
    const i = host.lastIndexOf(':');
    port = Number(host.slice(i + 1)) || defaultPort;
    host = host.slice(0, i);
  }
  return { host, port };
}

function doTcpPing(target, timeout = 3000) {
  return new Promise((resolve) => {
    const { host, port } = splitHostPort(target, 80);
    const start = Date.now();
    const socket = net.connect({ host, port });
    let done = false;
    const finish = (v) => { if (done) return; done = true; try { socket.destroy(); } catch (e) {} resolve(v); };
    socket.setTimeout(timeout, () => finish(-1));
    socket.once('connect', () => finish(Date.now() - start));
    socket.once('error', () => finish(-1));
  });
}

async function doHttpPing(target, timeout = 3000) {
  let url = String(target || '');
  if (!/^https?:\/\//i.test(url)) url = 'http://' + url;
  const start = Date.now();
  try {
    const res = await axios.get(url, { timeout, validateStatus: () => true, maxRedirects: 0 });
    const ms = Date.now() - start;
    return (res.status >= 200 && res.status < 400) ? ms : -1;
  } catch (e) { return -1; }
}

function doIcmpPing(target, timeout = 3000) {
  return new Promise((resolve) => {
    const host = splitHostPort(target, 80).host.replace(/^\[|\]$/g, '');
    try {
      execFile('ping', ['-c', '1', '-W', String(Math.max(1, Math.ceil(timeout / 1000))), host], { timeout: timeout + 500 }, (err, stdout) => {
        if (err) return resolve(-1);
        const m = /time[=<]\s*([\d.]+)\s*ms/i.exec(stdout || '');
        resolve(m ? Math.round(Number(m[1])) : -1);
      });
    } catch (e) { resolve(-1); }
  });
}

async function runPing(type, target) {
  if (type === 'tcp') return doTcpPing(target);
  if (type === 'http') return doHttpPing(target);
  if (type === 'icmp') return doIcmpPing(target);
  return -1;
}

// ============================ agent.file helpers ============================

function describeFile(full) {
  const lstat = fs.lstatSync(full);
  const isSymlink = lstat.isSymbolicLink();
  let st = lstat, target = '';
  if (isSymlink) { try { st = fs.statSync(full); target = fs.readlinkSync(full); } catch (e) {} }
  const mode = st.mode;
  return {
    name: path.basename(full), path: full, is_dir: st.isDirectory(), is_symlink: isSymlink,
    size: st.size, mode: (mode & 0o7777).toString(8), mode_octal: (mode & 0o7777).toString(8).padStart(4, '0'),
    uid: st.uid || 0, gid: st.gid || 0, owner: String(st.uid || 0), group: String(st.gid || 0),
    modified_at: new Date(st.mtimeMs).toISOString(), ...(target ? { target } : {})
  };
}

function uploadPartPath(targetPath, uploadId) {
  const target = String(targetPath || '');
  const name = path.basename(target) || 'upload';
  return path.join(path.dirname(target), '.' + name + '.komari-upload-' + uploadId + '.part');
}

async function fileOperation(op, args, client) {
  const a = args || {};
  const p = a.path ? String(a.path) : '';
  switch (op) {
    case 'list': {
      const dir = p || '.';
      return fs.readdirSync(dir).map((n) => describeFile(path.join(dir, n)));
    }
    case 'list_roots': return [{ name: '/', path: '/' }];
    case 'stat': return describeFile(p);
    case 'create': fs.writeFileSync(p, ''); return { created: true, size: 0 };
    case 'mkdir': fs.mkdirSync(p, { recursive: true, mode: a.mode ? parseInt(String(a.mode), 8) : 0o755 }); return { created: true };
    case 'delete': fs.rmSync(p, { recursive: true, force: false }); return { deleted: true };
    case 'move': fs.renameSync(String(a.source), String(a.destination)); return { moved: true };
    case 'copy': fs.cpSync(String(a.source), String(a.destination), { recursive: true }); return { copied: true };
    case 'chmod': fs.chmodSync(p, parseInt(String(a.mode || '644'), 8)); return { changed: true };
    case 'chown': if (a.uid !== undefined) fs.chownSync(p, Number(a.uid), Number(a.gid || -1)); return { changed: true };
    case 'download_stream': return client._downloadStream(a);
    case 'upload_stream': return client._uploadStream(a);
    case 'upload_commit': return client._commitUpload(a);
    case 'upload_cancel': return client._cancelUpload(a);
    default: throw new Error('unsupported file operation: ' + op);
  }
}

// ============================ Komari v2 client ============================

class KomariV2Client {
  constructor(opts) {
    if (!opts || !opts.server || !opts.token) throw new Error('KOMARI_SERVER and KOMARI_TOKEN are required');
    let server = String(opts.server).replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(server)) server = 'https://' + server;
    this.server = server;
    this.token = opts.token;
    this.interval = Number(opts.interval) > 0 ? Number(opts.interval) : 3000;
    this.infoInterval = Number(opts.infoInterval) > 0 ? Number(opts.infoInterval) : 300000;
    this.infoRetryInterval = Number(opts.infoRetryInterval) > 0 ? Number(opts.infoRetryInterval) : 10000;
    this.reconnectInterval = Number(opts.reconnectInterval) > 0 ? Number(opts.reconnectInterval) : 5000;
    this.pingInterval = Number(opts.pingInterval) > 0 ? Number(opts.pingInterval) : 30000;
    this.disableWebSsh = opts.disableWebSsh === true || opts.disableWebSsh === 'true' || process.env.KOMARI_DISABLE_WEB_SSH === '1';
    this.log = opts.log || console;
    this.resolvePublicIPs = typeof opts.resolvePublicIPs === 'function' ? opts.resolvePublicIPs : getPublicIPs;
    this.rpcUrl = `${this.server}/api/clients/v2/rpc?token=${encodeURIComponent(this.token)}`;
    this.wsUrl = this.rpcUrl.replace(/^http/i, 'ws');
    this.ws = null;
    this.running = false;
    this.collector = new ReportCollector();
    this._reportTimer = null;
    this._infoTimer = null;
    this._pingTimer = null;
    this._reconnectTimer = null;
    this._ackEventIds = [];
    this._terminalDials = new Set();
    this._terminalSessions = new Map();
    this._uploadSessions = new Map();
    this._infoRetryTimer = null;
    this._basicInfoSent = false;
    this._basicInfoInFlight = false;
    this._terminalLogAt = 0;
  }

  start() {
    if (this.running) return;
    this.running = true;
    this._sendBasicInfo();
    this._reportTimer = setInterval(() => this._sendReport(), this.interval);
    this._infoTimer = setInterval(() => this._sendBasicInfo(), this.infoInterval);
    this._pingTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.ping();
    }, this.pingInterval);
    this._connect();
  }

  stop() {
    this.running = false;
    for (const t of [this._reportTimer, this._infoTimer, this._pingTimer, this._reconnectTimer]) if (t) clearInterval(t);
    this._reportTimer = this._infoTimer = this._pingTimer = this._reconnectTimer = null;
    if (this._infoRetryTimer) clearTimeout(this._infoRetryTimer);
    this._infoRetryTimer = null;
    for (const id of [...this._terminalSessions.keys()]) this._endTerminalSession(id, true);
    if (this.ws) try { this.ws.close(); } catch (e) {}
    this.ws = null;
  }

  _connect() {
    if (!this.running) return;
    const ws = new WebSocket(this.wsUrl, { handshakeTimeout: 10000 });
    this.ws = ws;
    ws.on('open', () => {
      this.log.log('[komari] connected');
      if (!this._basicInfoSent) this._sendBasicInfo();
    });
    ws.on('message', (data) => this._onMessage(data));
    ws.on('error', () => {});
    ws.on('close', () => {
      if (this.ws === ws) this.ws = null;
      if (!this.running) return;
      if (!this._reconnectTimer) {
        this._reconnectTimer = setTimeout(() => {
          this._reconnectTimer = null;
          this._connect();
        }, this.reconnectInterval);
        if (this._reconnectTimer.unref) this._reconnectTimer.unref();
      }
    });
  }

  async _post(payload) {
    const res = await axios.post(this.rpcUrl, JSON.stringify(payload), {
      timeout: 10000,
      headers: { 'Content-Type': 'application/json' }
    });
    return res.data;
  }

  /** Reply/notification: use the active WS if available, else POST. */
  async _notify(method, params) {
    const payload = { jsonrpc: '2.0', method, params, id: null };
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      try { this.ws.send(JSON.stringify(payload)); return; } catch (e) {}
    }
    try { await this._post(payload); } catch (e) {}
  }

  async _sendBasicInfo() {
    if (this._basicInfoInFlight) return;
    this._basicInfoInFlight = true;
    try {
      let ipv4 = '', ipv6 = '';
      try { const ips = await this.resolvePublicIPs(); ipv4 = (ips && ips.ipv4) || ''; ipv6 = (ips && ips.ipv6) || ''; } catch (e) {}
      await this._post({ jsonrpc: '2.0', method: 'agent.basicInfo', params: { info: collectBasicInfo(ipv4, ipv6) }, id: 'basic-1' });
      this._basicInfoSent = true;
      if (this._infoRetryTimer) { clearTimeout(this._infoRetryTimer); this._infoRetryTimer = null; }
    } catch (e) {
      let detail = '';
      try { if (e && e.response && e.response.data) detail = ' ' + JSON.stringify(e.response.data).slice(0, 300); } catch (e2) {}
      this.log.error('[komari] basicInfo failed:', e.message + detail);
      if (this.running && !this._infoRetryTimer) {
        this._infoRetryTimer = setTimeout(() => {
          this._infoRetryTimer = null;
          this._sendBasicInfo();
        }, this.infoRetryInterval);
        if (this._infoRetryTimer.unref) this._infoRetryTimer.unref();
      }
    } finally {
      this._basicInfoInFlight = false;
    }
  }

  _sendReport() {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    try {
      const params = { report: this.collector.collect() };
      if (this._ackEventIds.length) { params.ack_event_ids = [...this._ackEventIds]; this._ackEventIds = []; }
      this.ws.send(JSON.stringify({ jsonrpc: '2.0', method: 'agent.report', params, id: null }));
    } catch (e) { /* ignore */ }
  }

  _onMessage(data) {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch (e) { return; }
    if (!msg || typeof msg !== 'object' || typeof msg.method !== 'string') return;
    const p = msg.params || {};
    let handled = true;
    switch (msg.method) {
      case 'agent.exec': this._handleExec(p).catch(() => {}); break;
      case 'agent.ping': this._handlePing(p).catch(() => {}); break;
      case 'agent.terminal.request': this._handleTerminalRequest(p); break;
      case 'agent.file': this._handleFileOperation(p).catch(() => {}); break;
      case 'agent.startupConfig': this._handleStartupConfig(p).catch(() => {}); break;
      case 'agent.switchVersion': this.log.log('[komari] switchVersion is not supported by node-ws fork:', p.version || ''); break;
      case 'agent.message': this.log.log('[komari] message:', p.message || p.type || ''); break;
      case 'agent.event': this.log.log('[komari] event:', p.type || ''); break;
      default: handled = false;
    }
    if (handled && msg.id !== undefined && msg.id !== null && msg.id !== '') this._ackEventIds.push(String(msg.id));
  }

  async _handleExec(params) {
    const taskId = String(params.task_id || '');
    if (!taskId) return;
    const finishedAt = new Date().toISOString();
    if (this.disableWebSsh) {
      await this._notify('agent.taskResult', { task_id: taskId, result: 'Remote control is disabled.', exit_code: -1, finished_at: finishedAt });
      return;
    }
    const command = String(params.command === undefined ? '' : params.command);
    if (!command.trim()) {
      await this._notify('agent.taskResult', { task_id: taskId, result: 'No command provided', exit_code: 0, finished_at: finishedAt });
      return;
    }
    const r = await runShellCommand(command);
    await this._notify('agent.taskResult', { task_id: taskId, result: r.result, exit_code: r.exitCode, finished_at: new Date().toISOString() });
  }

  async _handlePing(params) {
    let value = -1;
    try { value = await runPing(String(params.ping_type || ''), String(params.ping_target || '')); } catch (e) { value = -1; }
    await this._notify('agent.pingResult', {
      task_id: params.ping_task_id,
      ping_type: params.ping_type,
      value: Number.isFinite(value) ? Math.round(value) : -1,
      finished_at: new Date().toISOString()
    });
  }

  async _handleFileOperation(params) {
    const result = { uuid: params.uuid || '', request_id: params.request_id || '', ok: false };
    if (this.disableWebSsh) {
      result.error = 'Remote control is disabled.';
    } else try {
      result.result = await fileOperation(String(params.op || ''), params.args || {}, this);
      result.ok = true;
    } catch (e) { result.error = String(e && e.message ? e.message : e); }
    await this._notify('agent.file.result', result);
  }

  _transferUrl(transferId, transferToken) {
    const base = this.server.replace(/\/+$/, '');
    const u = new URL(`${base}/api/clients/transfer/${encodeURIComponent(transferId)}`);
    u.searchParams.set('token', this.token);
    u.searchParams.set('transfer_token', transferToken);
    return u.toString();
  }

  _downloadStream(args) {
    return new Promise((resolve, reject) => {
      const transferId = String(args.transfer_id || '');
      const transferToken = String(args.transfer_token || '');
      const p = String(args.path || '');
      const offset = Number(args.offset);
      const length = Number(args.length);
      if (!transferId || !transferToken) return reject(new Error('download_stream: transfer_id and transfer_token are required'));
      if (!p) return reject(new Error('download_stream: path is required'));
      if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(length) || length <= 0) return reject(new Error('download_stream: invalid range'));
      let st;
      try { st = fs.statSync(p); } catch (e) { return reject(new Error('download_stream: stat failed: ' + e.message)); }
      if (st.isDirectory()) return reject(new Error('download_stream: cannot download a directory'));
      if (offset > st.size || offset + length > st.size) return reject(new Error(`download_stream: range ${offset}+${length} exceeds ${st.size}`));
      if (args.file_size !== undefined && Number(args.file_size) > 0 && st.size !== Number(args.file_size)) return reject(new Error('download_stream: file changed while opening stream'));
      let u;
      try { u = new URL(this._transferUrl(transferId, transferToken)); } catch (e) { return reject(e); }
      const mod = u.protocol === 'https:' ? https : http;
      const headers = {
        'Content-Type': 'application/octet-stream', 'Accept': 'application/json', 'Accept-Encoding': 'identity',
        'Content-Length': String(length),
        'X-Komari-Transfer-ID': transferId, 'X-Komari-Transfer-Token': transferToken,
        'X-Komari-Transfer-Offset': String(offset), 'X-Komari-Transfer-Length': String(length)
      };
      if (args.file_size !== undefined && Number(args.file_size) > 0) headers['Content-Range'] = `bytes ${offset}-${offset + length - 1}/${Number(args.file_size)}`;
      const req = mod.request(u, { method: 'POST', headers }, (res) => {
        let body = '';
        res.on('data', (d) => { if (body.length < 4096) body += d; });
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) return reject(new Error(`download_stream: file transfer endpoint returned ${res.statusCode}: ${String(body).trim()}`));
          resolve({ sent: length });
        });
      });
      req.on('error', (e) => reject(new Error('download_stream: ' + e.message)));
      const rs = fs.createReadStream(p, { start: offset, end: offset + length - 1 });
      rs.on('error', (e) => { try { req.destroy(e); } catch (e2) {} reject(new Error('download_stream: ' + e.message)); });
      rs.pipe(req);
    });
  }

  _uploadStream(args) {
    return new Promise((resolve, reject) => {
      try {
        const uploadId = String(args.upload_id || '');
        const p = String(args.path || '');
        const offset = Number(args.offset);
        const chunkIndex = Number(args.chunk_index);
        const chunkCount = Number(args.chunk_count);
        const totalSize = Number(args.total_size);
        const chunkSize = Number(args.chunk_size);
        const transferId = String(args.transfer_id || '');
        const transferToken = String(args.transfer_token || '');
        if (!uploadId || !p || !transferId || !transferToken) throw new Error('upload_stream: missing upload_id/path/transfer credentials');
        if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(chunkSize) || chunkSize <= 0 || !Number.isInteger(totalSize) || totalSize <= 0 || !Number.isInteger(chunkCount) || chunkCount <= 0) throw new Error('upload_stream: invalid metadata');
        if (chunkCount !== Math.ceil(totalSize / chunkSize)) throw new Error('upload_stream: chunk_count does not match total_size');
        if (chunkIndex < 0 || chunkIndex >= chunkCount || offset !== chunkIndex * chunkSize) throw new Error('upload_stream: invalid chunk offset');
        const expected = Math.min(chunkSize, totalSize - offset);
        if (expected <= 0) throw new Error('upload_stream: invalid chunk size');
        let st = this._uploadSessions.get(uploadId);
        if (args.first === true || args.first === 'true') {
          if (!st) {
            const partPath = uploadPartPath(p, uploadId);
            fs.mkdirSync(path.dirname(partPath), { recursive: true });
            fs.closeSync(fs.openSync(partPath, 'w', 0o600));
            st = { partPath, targetPath: p, totalSize, chunkSize, chunkCount, parts: new Set() };
            this._uploadSessions.set(uploadId, st);
          }
        } else if (!st) {
          throw new Error('unknown upload session');
        }
        if (st.targetPath !== p) throw new Error('upload_stream: target path does not match session');
        if (st.totalSize !== totalSize) throw new Error('upload_stream: total_size does not match session');
        if (st.chunkSize !== chunkSize) throw new Error('upload_stream: chunk_size does not match session');
        if (st.chunkCount !== chunkCount) throw new Error('upload_stream: chunk_count does not match session');
        const u = new URL(this._transferUrl(transferId, transferToken));
        const mod = u.protocol === 'https:' ? https : http;
        const req = mod.request(u, {
          method: 'POST',
          headers: {
            'Accept': 'application/octet-stream', 'Accept-Encoding': 'identity', 'Content-Length': '0',
            'X-Komari-Transfer-ID': transferId, 'X-Komari-Transfer-Token': transferToken,
            'X-Komari-Transfer-Offset': String(offset), 'X-Komari-Transfer-Length': String(expected)
          }
        }, (res) => {
          if (res.statusCode < 200 || res.statusCode >= 300) {
            let body = '';
            res.on('data', (d) => { if (body.length < 4096) body += d; });
            res.on('end', () => reject(new Error(`upload_stream: file transfer endpoint returned ${res.statusCode}: ${body.trim()}`)));
            return;
          }
          let fd;
          try { fd = fs.openSync(st.partPath, 'r+'); } catch (e) { res.resume(); reject(new Error('upload_stream: open part file failed: ' + e.message)); return; }
          let pos = offset, received = 0, done = false;
          const fail = (err) => {
            if (done) return;
            done = true;
            try { fs.closeSync(fd); } catch (e) {}
            reject(err);
          };
          res.on('data', (chunk) => {
            if (done) return;
            try { fs.writeSync(fd, chunk, 0, chunk.length, pos); pos += chunk.length; received += chunk.length; }
            catch (e) { fail(new Error('upload_stream: write failed: ' + e.message)); try { res.destroy(); } catch (e2) {} }
          });
          res.on('end', () => {
            if (done) return;
            done = true;
            try { fs.fsyncSync(fd); fs.closeSync(fd); } catch (e) { return reject(new Error('upload_stream: sync failed: ' + e.message)); }
            if (received !== expected) return reject(new Error(`upload_stream: received ${received} of ${expected} bytes`));
            st.parts.add(chunkIndex);
            resolve({ received, offset: offset + received });
          });
          res.on('error', (e) => fail(new Error('upload_stream: stream error: ' + e.message)));
        });
        req.on('error', (e) => reject(new Error('upload_stream: ' + e.message)));
        req.end();
      } catch (e) { reject(e); }
    });
  }

  async _commitUpload(args) {
    const uploadId = String(args.upload_id || '');
    const p = String(args.path || '');
    const totalSize = Number(args.total_size);
    const chunkSize = Number(args.chunk_size);
    const chunkCount = Number(args.chunk_count);
    if (!uploadId) throw new Error('upload_id is required');
    if (!p) throw new Error('upload path is required');
    if (!Number.isInteger(totalSize) || totalSize <= 0 || !Number.isInteger(chunkCount) || chunkCount <= 0) throw new Error('chunk_count and total_size are required');
    if (!Number.isInteger(chunkSize) || chunkSize <= 0) throw new Error('chunk_size is invalid');
    const st = this._uploadSessions.get(uploadId);
    if (!st) throw new Error('unknown upload session');
    if (st.targetPath !== p) throw new Error('upload target path does not match session');
    if (st.totalSize !== totalSize) throw new Error('upload total size does not match session');
    if (st.chunkSize !== chunkSize) throw new Error('upload chunk size does not match session');
    if (st.chunkCount !== chunkCount) throw new Error('upload chunk count does not match session');
    if (st.parts.size !== chunkCount) throw new Error(`upload incomplete: received ${st.parts.size} of ${chunkCount} chunks`);
    const partInfo = fs.statSync(st.partPath);
    if (partInfo.size < totalSize) throw new Error(`upload part file is ${partInfo.size} bytes, want ${totalSize}`);
    if (partInfo.size > totalSize) fs.truncateSync(st.partPath, totalSize);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let targetStat = null;
    try { targetStat = fs.statSync(p); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    if (targetStat) {
      if (targetStat.isDirectory()) throw new Error('cannot replace a directory with a file');
      fs.chmodSync(st.partPath, targetStat.mode & 0o777);
    } else {
      fs.chmodSync(st.partPath, 0o644);
    }
    fs.renameSync(st.partPath, p);
    this._uploadSessions.delete(uploadId);
    return { received: totalSize, final: true, offset: totalSize };
  }

  async _cancelUpload(args) {
    const uploadId = String(args.upload_id || '');
    if (!uploadId) throw new Error('upload_id is required');
    const st = this._uploadSessions.get(uploadId);
    const partPath = st ? st.partPath : (args.path ? uploadPartPath(String(args.path), uploadId) : '');
    if (st) this._uploadSessions.delete(uploadId);
    if (partPath) { try { fs.rmSync(partPath, { force: true }); } catch (e) {} }
    return { cancelled: true };
  }

  async _handleStartupConfig(params) {
    const requestId = String(params.request_id || '');
    if (!requestId) return;
    const config = {
      endpoint: this.server, token: this.token,
      interval: this.interval / 1000, info_report_interval: this.infoInterval / 60000,
      reconnect_interval: this.reconnectInterval / 1000, ping_interval: this.pingInterval / 1000,
      disable_web_ssh: this.disableWebSsh, version: AGENT_VERSION
    };
    await this._notify('agent.startupConfig.result', { request_id: requestId, config });
  }

  _terminalUrl(requestId) {
    const base = this.server.replace(/^http/i, 'ws').replace(/\/$/, '');
    return `${base}/api/clients/terminal?token=${encodeURIComponent(this.token)}&id=${encodeURIComponent(requestId)}`;
  }

  _handleTerminalRequest(params) {
    const id = String(params.request_id || '').trim();
    if (!id || this.disableWebSsh || this._terminalDials.has(id)) return;
    this._terminalDials.add(id);
    const retentionSec = Number(params.retention_seconds) > 0 ? Math.min(86400, Math.max(10, Number(params.retention_seconds))) : 1800;
    this._terminalDialLoop(id, retentionSec, params.shell_integration !== false)
      .catch(() => {})
      .finally(() => this._terminalDials.delete(id));
  }

  _dialTerminalWs(id) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this._terminalUrl(id), { handshakeTimeout: 15000 });
      ws.once('open', () => resolve(ws));
      ws.once('error', (err) => {
        const m = /Unexpected server response: (\d+)/.exec(String(err && err.message));
        if (m && [404, 401, 403, 410].includes(Number(m[1]))) err.permanent = true;
        reject(err);
      });
    });
  }

  async _terminalDialLoop(id, retentionSec, shellIntegration) {
    const deadline = Date.now() + retentionSec * 1000;
    while (Date.now() < deadline) {
      let ws;
      try { ws = await this._dialTerminalWs(id); }
      catch (e) {
        if (e && e.permanent) { this._endTerminalSession(id, false); return; }
        if (Date.now() - this._terminalLogAt > 60000) {
          this._terminalLogAt = Date.now();
          this.log.error('[komari] terminal dial failed:', e && e.message ? e.message : e);
        }
        await delay(this._terminalSessions.has(id) ? 2000 : 15000);
        continue;
      }
      let sess = this._terminalSessions.get(id);
      if (!sess) sess = this._createTerminalSession(id, shellIntegration);
      sess.ws = ws;
      this._attachTerminalSocket(sess, ws);
      await new Promise((resolve) => ws.once('close', resolve));
      if (sess.closed) return;
      sess.ws = null;
      await delay(2000);
    }
    if (this._terminalSessions.has(id)) this._endTerminalSession(id, true);
  }

  _createTerminalSession(id, shellIntegration) {
    const isWin = process.platform === 'win32';
    const shell = isWin ? (process.env.ComSpec || 'powershell.exe') : (process.env.SHELL || '/bin/sh');
    if (nodePty) {
      try {
        const p = nodePty.spawn(shell, [], {
          name: 'xterm-256color', cols: 80, rows: 24, cwd: process.cwd(),
          env: { ...process.env, TERM: process.env.TERM || 'xterm-256color' }
        });
        const sess = { id, pty: p, child: null, ws: null, closed: false, shellIntegration: !!shellIntegration, shell, args: [], cols: 80, rows: 24 };
        p.onData((d) => {
          if (sess.ws && sess.ws.readyState === WebSocket.OPEN) {
            try { sess.ws.send(Buffer.from(d, 'utf8'), { binary: true }); } catch (e) {}
          }
        });
        p.onExit(() => { if (!sess.closed) this._endTerminalSession(id, true); });
        this._terminalSessions.set(id, sess);
        return sess;
      } catch (e) {
        this.log.error('[komari] pty spawn failed, fallback to pipe:', e && e.message ? e.message : e);
      }
    }
    const args = isWin ? ['-NoLogo'] : ['-i'];
    const child = spawn(shell, args, { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, TERM: process.env.TERM || 'xterm-256color' } });
    const sess = { id, pty: null, child, ws: null, closed: false, shellIntegration: !!shellIntegration, shell, args };
    const out = (d) => { if (sess.ws && sess.ws.readyState === WebSocket.OPEN) { try { sess.ws.send(d, { binary: true }); } catch (e) {} } };
    child.stdout.on('data', out); child.stderr.on('data', out);
    child.on('error', () => { if (!sess.closed) this._endTerminalSession(id, true); });
    child.on('exit', () => { if (!sess.closed) this._endTerminalSession(id, true); });
    this._terminalSessions.set(id, sess);
    return sess;
  }

  _attachTerminalSocket(sess, ws) {
    const pid = sess.pty ? (sess.pty.pid || 0) : (sess.child ? sess.child.pid || 0 : 0);
    try {
      ws.send(JSON.stringify({ type: 'meta', meta: { pid, shell: sess.shell, cmdline: sess.shell + ' ' + sess.args.join(' '), cwd: process.cwd(), shell_integration: sess.shellIntegration } }));
    } catch (e) {}
    const writeInput = (buf) => {
      try {
        if (sess.pty) sess.pty.write(buf.toString('utf8'));
        else if (sess.child && sess.child.stdin) sess.child.stdin.write(buf);
      } catch (e) {}
    };
    ws.on('message', (data, isBinary) => {
      if (sess.closed) return;
      if (isBinary) { writeInput(Buffer.from(data)); return; }
      const txt = Buffer.from(data).toString('utf8');
      let ctrl = null;
      try { ctrl = JSON.parse(txt); } catch (e) {}
      if (ctrl && typeof ctrl.type === 'string') {
        if (ctrl.type === 'resize') {
          sess.cols = ctrl.cols; sess.rows = ctrl.rows;
          if (sess.pty && ctrl.cols > 0 && ctrl.rows > 0) { try { sess.pty.resize(ctrl.cols, ctrl.rows); } catch (e) {} }
        } else if (ctrl.type === 'heartbeat') {
          if (ctrl.id) try { ws.send(JSON.stringify({ type: 'heartbeat', id: ctrl.id })); } catch (e) {}
        } else if (ctrl.type === 'terminate' || ctrl.type === 'close') {
          this._endTerminalSession(sess.id, false);
        }
        // abort / ready / unknown: 前向兼容忽略
        return;
      }
      writeInput(Buffer.from(txt));
    });
  }

  _endTerminalSession(id, notifyTerminate) {
    const sess = this._terminalSessions.get(id);
    if (!sess) return;
    sess.closed = true;
    this._terminalSessions.delete(id);
    if (notifyTerminate && sess.ws && sess.ws.readyState === WebSocket.OPEN) {
      try { sess.ws.send(JSON.stringify({ type: 'terminate' })); } catch (e) {}
    }
    if (sess.pty) {
      try { sess.pty.kill(); } catch (e) {}
    } else if (sess.child) {
      try { sess.child.stdin.end(); } catch (e) {}
      try { sess.child.kill('SIGTERM'); } catch (e) {}
    }
    try { if (sess.ws) sess.ws.close(); } catch (e) {}
  }

}

module.exports = { KomariV2Client, collectBasicInfo, ReportCollector, runShellCommand, runPing, fileOperation, describeFile, cgroupMemory, cgroupCpuMax, detectVirtualization, effectiveMemory, getDiskInfo, rootFsType, isVirtioFsRoot, containerDiskUsed };
