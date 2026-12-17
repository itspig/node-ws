'use strict';

/**
 * Komari v2 Node.js client
 *
 * Protocol: JSON-RPC 2.0 over WebSocket (GET /api/clients/v2/rpc?token=...) and
 * HTTP POST for agent.basicInfo. Only the monitoring subset is implemented:
 *   agent.basicInfo  (POST, params.info)
 *   agent.report     (WS, params.report, every interval)
 *   agent.pingResult (optional reply to agent.ping)
 * It never implements agent.exec / terminal / file features.
 */

const os = require('os');
const fs = require('fs');
const net = require('net');
const axios = require('axios');
const { WebSocket } = require('ws');

const AGENT_VERSION = 'node-ws-komari/0.1.0';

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

function getDiskInfo() {
  try {
    const st = fs.statfsSync('/');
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

function collectBasicInfo() {
  const cpus = os.cpus();
  const mem = parseMeminfo();
  const disk = getDiskInfo();
  const arch = { x64: 'amd64', arm64: 'arm64', arm: 'arm' }[process.arch] || process.arch;
  return {
    arch,
    cpu_cores: cpus.length,
    cpu_physical_cores: cpus.length,
    cpu_name: cpus[0] ? cpus[0].model : '',
    disk_total: disk.total,
    gpu_name: '',
    ipv4: '',
    ipv6: '',
    mem_total: os.totalmem(),
    os: `${os.type()} ${os.release()}`,
    kernel_version: os.release(),
    swap_total: mem ? mem.swapTotal : 0,
    version: AGENT_VERSION,
    virtualization: ''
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
    const mem = parseMeminfo();
    const disk = getDiskInfo();
    const load = os.loadavg();
    const net = this.netRates();
    const conn = countConnections();
    return {
      cpu: { usage: this.cpuUsage() },
      ram: { total: mem ? mem.total : os.totalmem(), used: mem ? Math.max(0, mem.total - mem.available) : os.totalmem() - os.freemem() },
      swap: { total: mem ? mem.swapTotal : 0, used: mem ? Math.max(0, mem.swapTotal - mem.swapFree) : 0 },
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

function tcpPing(host, port, timeout = 3000) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const s = net.connect({ host, port });
    let done = false;
    const finish = (ok) => {
      if (done) return; done = true;
      try { s.destroy(); } catch (e) {}
      resolve(ok ? (Date.now() - t0) : 0);
    };
    s.setTimeout(timeout, () => finish(false));
    s.once('connect', () => finish(true));
    s.once('error', () => finish(false));
  });
}

class KomariV2Client {
  constructor(opts) {
    if (!opts || !opts.server || !opts.token) throw new Error('KOMARI_SERVER and KOMARI_TOKEN are required');
    let server = String(opts.server).replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(server)) server = 'https://' + server;
    this.server = server;
    this.token = opts.token;
    this.interval = Number(opts.interval) > 0 ? Number(opts.interval) : 3000;
    this.infoInterval = Number(opts.infoInterval) > 0 ? Number(opts.infoInterval) : 300000;
    this.reconnectInterval = Number(opts.reconnectInterval) > 0 ? Number(opts.reconnectInterval) : 5000;
    this.pingInterval = Number(opts.pingInterval) > 0 ? Number(opts.pingInterval) : 30000;
    this.log = opts.log || console;
    this.rpcUrl = `${this.server}/api/clients/v2/rpc?token=${encodeURIComponent(this.token)}`;
    this.wsUrl = this.rpcUrl.replace(/^http/i, 'ws');
    this.ws = null;
    this.running = false;
    this.collector = new ReportCollector();
    this._reportTimer = null;
    this._infoTimer = null;
    this._pingTimer = null;
    this._reconnectTimer = null;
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
    if (this.ws) try { this.ws.close(); } catch (e) {}
    this.ws = null;
  }

  _connect() {
    if (!this.running) return;
    const ws = new WebSocket(this.wsUrl, { handshakeTimeout: 10000 });
    this.ws = ws;
    ws.on('open', () => { this.log.log('[komari] connected'); });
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

  async _sendBasicInfo() {
    try {
      await this._post({ jsonrpc: '2.0', method: 'agent.basicInfo', params: { info: collectBasicInfo() }, id: 'basic-1' });
    } catch (e) {
      this.log.error('[komari] basicInfo failed:', e.message);
    }
  }

  _sendReport() {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    try {
      const payload = { jsonrpc: '2.0', method: 'agent.report', params: { report: this.collector.collect() }, id: null };
      this.ws.send(JSON.stringify(payload));
    } catch (e) { /* ignore */ }
  }

  _onMessage(data) {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch (e) { return; }
    if (!msg || typeof msg !== 'object') return;
    if (msg.method === 'agent.ping' && msg.params) this._handlePing(msg.params).catch(() => {});
    // agent.exec / terminal / file are intentionally ignored (report-only client)
  }

  async _handlePing(params) {
    let value = 0;
    try {
      const target = String(params.ping_target || '');
      const i = target.lastIndexOf(':');
      if (i > 0) value = await tcpPing(target.slice(0, i), Number(target.slice(i + 1)) || 0);
    } catch (e) { value = 0; }
    try {
      await this._post({
        jsonrpc: '2.0', method: 'agent.pingResult',
        params: { task_id: params.ping_task_id, ping_type: params.ping_type, value, finished_at: new Date().toISOString() },
        id: null
      });
    } catch (e) { /* ignore */ }
  }
}

module.exports = { KomariV2Client, collectBasicInfo, ReportCollector };
