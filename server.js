// ============================================================
// LAN Hub v4.1 — your offline room network
// One app, zero internet needed, zero npm packages to install:
//   Home     — live widgets: devices, storage, activity, unread
//   Devices  — live network scanner + registry, device details,
//              latency & port tools, Wake-on-LAN, router control
//   Chat     — global messages, private 1:1 DMs, custom rooms,
//              replies, reactions, edit/delete/pin, typing,
//              voice notes, search, photos/files/movies
//   Files    — folders, drag & drop, resumable uploads, previews,
//              share links with expiry, storage bar
//   Settings — server name, PINs, scan interval, retention,
//              export/backup/restore, audit log
//
// PC setup: install Node.js 18 or newer, then run:
//                 node server.js
// Windows users can also double-click start-windows.bat.
// macOS/Linux users can run ./start-mac-linux.sh.
// Termux setup:   pkg install nodejs iproute2 inetutils
//                 termux-wake-lock
//                 node server.js
// Then open the printed address on any device on the same Wi-Fi.
// Optional router control needs Python +:
//                 pip install tplinkrouterc6u
// ============================================================
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const dns = require('dns');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const { execFile } = require('child_process');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DATA_FILE = path.join(__dirname, 'messages.json');
const DEVICES_FILE = path.join(__dirname, 'devices.json');
const ROOMS_FILE = path.join(__dirname, 'rooms.json');
const FILES_FILE = path.join(__dirname, 'files.json');
const SHARES_FILE = path.join(__dirname, 'shares.json');
const SETTINGS_FILE = path.join(__dirname, 'settings.json');
const AUDIT_FILE = path.join(__dirname, 'audit.json');
const ACTIVITY_FILE = path.join(__dirname, 'activity.json');
const SPEED_FILE = path.join(__dirname, 'speed.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const UPLOAD_TMP = path.join(__dirname, 'uploads_tmp');
const MAX_MESSAGES_PER_ROOM = 500;
const MAX_BODY = 30 * 1024 * 1024;  // 30 MB per JSON request
const MAX_IMAGE = 8 * 1024 * 1024;   // 8 MB per photo (base64 fallback)
const MAX_FILE = 2 * 1024 * 1024 * 1024; // 2 GB per file (chunked upload)
const CHUNK_SIZE = 5 * 1024 * 1024;  // client chunk size (must match client)
const CHUNK_MAX = 8 * 1024 * 1024;   // 8 MB per chunk

if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });
if (!fs.existsSync(UPLOAD_TMP)) fs.mkdirSync(UPLOAD_TMP, { recursive: true });
try {
  fs.readdirSync(UPLOAD_TMP).forEach(f => { try { fs.unlinkSync(path.join(UPLOAD_TMP, f)); } catch (e) {} });
} catch (e) {}

// ---- JSON stores ----
function readJson(file, fallback) {
  try { if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {}
  return fallback;
}
function writeJson(file, obj) {
  try { fs.writeFileSync(file, JSON.stringify(obj)); } catch (e) {}
}

let settings = Object.assign(
  { serverName: 'LAN Hub', roomPinHash: null, adminPinHash: null, scanIntervalSec: 120, retentionDays: 0, routerHost: null, routerPassword: null },
  readJson(SETTINGS_FILE, {})
);
function saveSettings() { writeJson(SETTINGS_FILE, settings); }

let messages = readJson(DATA_FILE, []);
if (!Array.isArray(messages)) messages = [];
let nextId = messages.reduce((m, x) => Math.max(m, x.id || 0), 0) + 1;
function saveMessages() { writeJson(DATA_FILE, messages); }

let registry = readJson(DEVICES_FILE, {});
if (!registry || typeof registry !== 'object') registry = {};
function saveRegistry() { writeJson(DEVICES_FILE, registry); }

let customRooms = readJson(ROOMS_FILE, []);
if (!Array.isArray(customRooms)) customRooms = [];
function saveRooms() { writeJson(ROOMS_FILE, customRooms); }

let filesMeta = readJson(FILES_FILE, { folders: ['General'], files: {} });
if (!filesMeta || typeof filesMeta !== 'object') filesMeta = { folders: ['General'], files: {} };
if (!Array.isArray(filesMeta.folders)) filesMeta.folders = ['General'];
if (!filesMeta.files || typeof filesMeta.files !== 'object') filesMeta.files = {};
function saveFilesMeta() { writeJson(FILES_FILE, filesMeta); }

let shares = readJson(SHARES_FILE, {});
if (!shares || typeof shares !== 'object') shares = {};
function saveShares() { writeJson(SHARES_FILE, shares); }

let auditLog = readJson(AUDIT_FILE, []);
if (!Array.isArray(auditLog)) auditLog = [];
function addAudit(actor, action, detail) {
  auditLog.push({ t: Date.now(), actor: actor || 'unknown', action, detail: detail || '' });
  if (auditLog.length > 500) auditLog = auditLog.slice(-500);
  writeJson(AUDIT_FILE, auditLog);
}

let activity = readJson(ACTIVITY_FILE, []);
if (!Array.isArray(activity)) activity = [];
function addActivity(type, text) {
  activity.push({ t: Date.now(), type, text });
  if (activity.length > 200) activity = activity.slice(-200);
  writeJson(ACTIVITY_FILE, activity);
}

let speedHistory = readJson(SPEED_FILE, []);
if (!Array.isArray(speedHistory)) speedHistory = [];
function saveSpeed() { writeJson(SPEED_FILE, speedHistory); }

const uploadsInProgress = {}; // uploadId -> { tmpPath, received, total, name, size }

// ---- Auth (PINs, SHA-256 hashes, in-memory tokens) ----
const tokens = new Map(); // token -> { kind: 'room'|'admin', exp }
function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function makeToken(kind) {
  const t = crypto.randomBytes(16).toString('hex');
  tokens.set(t, { kind, exp: Date.now() + 24 * 3600 * 1000 });
  return t;
}
function getToken(req) {
  const h = req.headers['x-hub-token'];
  if (h) return String(h);
  try { const u = new URL(req.url, 'http://x'); return u.searchParams.get('token') || ''; } catch (e) { return ''; }
}
function tokenKind(tok) {
  const t = tokens.get(tok);
  if (!t) return null;
  if (Date.now() > t.exp) { tokens.delete(tok); return null; }
  return t.kind;
}
// Returns the token kind ('room'/'admin'/'open') or sends 401 and returns null.
function authRoom(req, res) {
  if (!settings.roomPinHash) return 'open';
  const k = tokenKind(getToken(req));
  if (k === 'room' || k === 'admin') return k;
  sendJson(res, 401, { error: 'auth-required' });
  return null;
}
// True when the caller is an admin. If no admin PIN is set, everyone is admin.
function isAdminReq(req) {
  if (!settings.adminPinHash) return true;
  return tokenKind(getToken(req)) === 'admin';
}
function requireAdmin(req, res) {
  if (isAdminReq(req)) return true;
  sendJson(res, 401, { error: 'admin-required' });
  return false;
}

// ---- Presence & live events (SSE) ----
const users = new Map(); // clientId -> { clientId, name, lastSeen }
const sseClients = new Map(); // clientId -> Set of SSE response objects
const typing = {}; // room -> Map clientId -> { name, t }

function dmRoom(a, b) { const s = [a, b].sort(); return 'dm:' + s[0] + ':' + s[1]; }
function roomExists(id) { return customRooms.some(r => r.id === id); }
function canSeeRoom(clientId, room) {
  if (!room || room === 'global') return true;
  if (room.indexOf('dm:') === 0) {
    const parts = room.split(':');
    return parts[1] === clientId || parts[2] === clientId;
  }
  if (room.indexOf('room:') === 0) return roomExists(room);
  return false;
}

function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function sseSend(clientId, event) {
  const set = sseClients.get(clientId);
  if (!set) return;
  const line = 'data: ' + JSON.stringify(event) + '\n\n';
  set.forEach(res => { try { res.write(line); } catch (e) {} });
}
function broadcastAll(event) {
  sseClients.forEach((set, cid) => sseSend(cid, event));
}
function broadcastToRoom(room, event) {
  if (!room || room === 'global' || room.indexOf('room:') === 0) {
    broadcastAll(event);
  } else if (room.indexOf('dm:') === 0) {
    const parts = room.split(':');
    sseSend(parts[1], event);
    sseSend(parts[2], event);
  }
}
function broadcastMessage(msg) {
  broadcastToRoom(msg.room || 'global', { type: 'message', message: msg });
}

// Forget users who stopped sending heartbeats
setInterval(() => {
  const now = Date.now();
  users.forEach((u, id) => { if (now - u.lastSeen > 60000) users.delete(id); });
}, 30000);

// ---- MAC vendor lookup (first 6 hex digits of the MAC address) ----
const OUI = {
  '001632': 'Samsung', '0021D6': 'Samsung', '34C731': 'Samsung', '5C514F': 'Samsung',
  '60D819': 'Samsung', '78D6F0': 'Samsung', '8CB4A7': 'Samsung', 'A0CBFD': 'Samsung',
  'BC8A56': 'Samsung', 'D0B1D6': 'Samsung', 'E4E0C5': 'Samsung', 'F4D1A6': 'Samsung',
  '001B63': 'Apple', '002436': 'Apple', '3C0754': 'Apple', '68AB1E': 'Apple',
  '78CA33': 'Apple', '8C8FE2': 'Apple', 'A4B893': 'Apple', 'C82A14': 'Apple',
  'D49A20': 'Apple', 'F0B4D2': 'Apple', 'F4F15A': 'Apple', '001E52': 'Apple',
  '04FE7F': 'Xiaomi', '1868CB': 'Xiaomi', '28E33E': 'Xiaomi', '34CE00': 'Xiaomi',
  '64CC2E': 'Xiaomi', '7C1DD3': 'Xiaomi', '98FA9B': 'Xiaomi', 'A8A6C9': 'Xiaomi',
  'F0B429': 'Xiaomi', '001E10': 'Huawei', '0419D8': 'Huawei', '0C37DC': 'Huawei',
  '245B33': 'Huawei', '48A9D2': 'Huawei', '5C3C27': 'Huawei', 'AC853D': 'Huawei',
  'E8CD2D': 'Huawei', '0021D5': 'Oppo', '3CB7A6': 'Oppo', '7C1C4E': 'Oppo',
  'A0F3C1': 'Oppo', '1C3ADE': 'Vivo', '9C28BF': 'Vivo', 'D4B9C9': 'Vivo',
  '002268': 'Realme', '7CC2C6': 'Realme', 'B4A8FA': 'Realme', '0CB2B7': 'OnePlus',
  '9C2B3D': 'OnePlus', 'E4F0D4': 'OnePlus', '48D6D5': 'Google', '3C5AB4': 'Google',
  'F4F5D8': 'Google', '001A11': 'Google', '0C47C9': 'Amazon', '40B4CD': 'Amazon',
  '44E49A': 'Amazon', '84D6D0': 'Amazon', 'A0C9A0': 'Amazon', 'FC65DE': 'Amazon',
  '0013A3': 'TP-Link', '14CC20': 'TP-Link', '50C7BF': 'TP-Link', '60E327': 'TP-Link',
  '98DAA4': 'TP-Link', 'C0C9E3': 'TP-Link', 'E4C3A5': 'TP-Link',
  '001E2A': 'Netgear', '28C68A': 'Netgear', '6CB0CE': 'Netgear', 'B04E26': 'Netgear',
  '001D60': 'Asus', '08BEE8': 'Asus', '2C56DC': 'Asus', 'AC220B': 'Asus',
  '0015E9': 'D-Link', '00265A': 'D-Link', '5CD998': 'D-Link', 'C8D3A3': 'D-Link',
  '000C29': 'VMware', '000569': 'VMware', '001C14': 'VMware', '005056': 'VMware',
  '00163E': 'HP', '3C1F2C': 'HP', 'A0B3CC': 'HP', 'B4B52F': 'HP',
  '0024E8': 'Dell', '5C26A0': 'Dell', 'A4BB6D': 'Dell', 'F8B156': 'Dell',
  '00236E': 'Lenovo', '5435C2': 'Lenovo', 'A46D5B': 'Lenovo', 'E8B4AE': 'Lenovo',
  '001B21': 'Intel', '3C6278': 'Intel', '5C517E': 'Intel', '7C2A31': 'Intel',
  'A4C3F0': 'Intel', 'D8FC93': 'Intel', 'F8F1B6': 'Intel', '001E8C': 'Intel',
  '001B11': 'Realtek', '00E04C': 'Realtek', '52B4E7': 'Realtek', 'C0A5DD': 'Realtek',
  '0010C6': 'Hon Hai (Foxconn)', '002267': 'Hon Hai (Foxconn)', 'ACDE48': 'Hon Hai (Foxconn)',
  '0019C5': 'Sony', '2C4D79': 'Sony', 'AC9B0A': 'Sony', '001E3D': 'LG',
  '203A07': 'LG', 'C8D7B0': 'LG', '001A7D': 'Microsoft', '7C1E52': 'Microsoft',
  'DCEF09': 'Microsoft', '001BB5': 'Motorola', '14E523': 'Motorola', 'E8B4C8': 'Motorola',
  '001D6A': 'Nokia', '2C5BA8': 'Nokia', '8C2FA0': 'Nokia', '001A8A': 'HTC',
  'D8B36F': 'HTC', '001E7A': 'ZTE', '8C71F8': 'ZTE', '0016E0': 'TCL',
  '0021D8': 'TCL', '000E08': 'Philips', '001F3F': 'Philips', '0021B7': 'Roku',
  'D8A928': 'Roku', '00044B': 'Nvidia', '001EAA': 'Nvidia', 'B827EB': 'Raspberry Pi',
  'DCA632': 'Raspberry Pi', 'E45F01': 'Raspberry Pi', '24A160': 'Espressif',
  '30AEA4': 'Espressif', '3C71BF': 'Espressif', '84F3EB': 'Espressif',
  'A4CF12': 'Espressif', 'D8A01D': 'Espressif', '001B44': 'SanDisk',
  '000FE2': 'Garmin', '001BFD': 'Fitbit', '6C2995': 'Fitbit'
};

function vendorFromMac(mac) {
  if (!mac) return null;
  const oui = mac.replace(/:/g, '').slice(0, 6).toUpperCase();
  return OUI[oui] || null;
}

// ---- Local network helpers ----
const IS_WINDOWS = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';
const IS_TERMUX = process.platform === 'android' || !!process.env.TERMUX_VERSION;

function getLanCandidates() {
  const nets = os.networkInterfaces();
  const candidates = [];
  for (const name of Object.keys(nets)) {
    for (const n of nets[name] || []) {
      if (n.family !== 'IPv4' || n.internal) continue;
      let score = 0;
      const parts = n.address.split('.').map(Number);
      if (parts[0] === 192 && parts[1] === 168) score += 70;
      else if (parts[0] === 10) score += 55;
      else if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) score += 50;
      if (parts[0] === 169 && parts[1] === 254) score -= 100;
      if (/wi-?fi|wlan|^wl\d|ethernet|^eth\d*$|^en\d+$/i.test(name)) score += 25;
      if (/virtual|vmware|virtualbox|vethernet|wsl|hyper-v|docker|tailscale|loopback|bluetooth/i.test(name)) score -= 90;
      if (/^(rmnet|ccmni|tun|p2p|dummy)/i.test(name)) score -= 120; // Android mobile data, not the LAN
      if (!n.mac || n.mac === '00:00:00:00:00:00') score -= 20;
      candidates.push({ iface: name, ip: n.address, netmask: n.netmask, mac: n.mac, score });
    }
  }
  candidates.sort((a, b) => b.score - a.score);
  return candidates;
}

function getLanInfo() {
  return getLanCandidates()[0] || null;
}

function ipToInt(ip) { return ip.split('.').reduce((a, o) => ((a << 8) + parseInt(o, 10)) >>> 0, 0) >>> 0; }
function intToIp(i) { return [(i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255].join('.'); }

function subnetHosts(ip, netmask) {
  const ipInt = ipToInt(ip), maskInt = ipToInt(netmask);
  const net = (ipInt & maskInt) >>> 0;
  const broadcast = (net | (~maskInt >>> 0)) >>> 0;
  const total = broadcast - net - 1;
  const hosts = [];
  const max = Math.min(total, 512);
  for (let i = 1; i <= max; i++) hosts.push(intToIp(net + i));
  return { network: intToIp(net), broadcast: intToIp(broadcast), hosts, total };
}

function execTimeout(cmd, args, ms) {
  return new Promise(resolve => {
    execFile(cmd, args, { timeout: ms, windowsHide: true }, (err, stdout) => resolve(err ? '' : (stdout || '')));
  });
}

async function getGateway() {
  if (IS_WINDOWS) {
    const out = await execTimeout('route', ['print', '-4'], 3000);
    const routes = [];
    const re = /^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$/gm;
    let m;
    while ((m = re.exec(out)) !== null) routes.push({ gateway: m[1], metric: parseInt(m[3], 10) });
    routes.sort((a, b) => a.metric - b.metric);
    if (routes.length) return routes[0].gateway;
  } else if (IS_MAC) {
    const out = await execTimeout('route', ['-n', 'get', 'default'], 3000);
    const m = out.match(/gateway:\s*(\d+\.\d+\.\d+\.\d+)/i);
    if (m) return m[1];
  } else {
    const out = await execTimeout('ip', ['route'], 2000);
    const m = out.match(/default via (\d+\.\d+\.\d+\.\d+)/);
    if (m) return m[1];
  }
  const info = getLanInfo();
  if (info) { const s = subnetHosts(info.ip, info.netmask); return s.hosts[0] || null; }
  return null;
}

let ssidCache = null;
let ssidCheckedAt = 0;
async function getSsid() {
  if (Date.now() - ssidCheckedAt < 60000) return ssidCache;
  ssidCheckedAt = Date.now();
  ssidCache = null;
  if (IS_WINDOWS) {
    const out = await execTimeout('netsh', ['wlan', 'show', 'interfaces'], 3000);
    const m = out.match(/^\s*SSID\s*:\s*(.+?)\s*$/m);
    if (m) ssidCache = m[1].trim();
  } else if (IS_MAC) {
    for (const iface of ['en0', 'en1']) {
      const out = await execTimeout('networksetup', ['-getairportnetwork', iface], 3000);
      const m = out.match(/Current Wi-Fi Network:\s*(.+)/i);
      if (m) { ssidCache = m[1].trim(); break; }
    }
  } else {
    const out = await execTimeout('iwgetid', ['-r'], 2000);
    if (out.trim()) ssidCache = out.trim();
    if (!ssidCache) {
      const termuxOut = await execTimeout('termux-wifi-connectioninfo', [], 2000);
      try { ssidCache = JSON.parse(termuxOut).ssid || null; } catch (e) { ssidCache = null; }
    }
  }
  return ssidCache;
}

function lanIp() {
  const info = getLanInfo();
  return info ? info.ip : 'localhost';
}

function pingArgs(count, timeoutSec, ip) {
  if (IS_WINDOWS) return ['-n', String(count), '-w', String(timeoutSec * 1000), ip];
  if (IS_MAC) return ['-c', String(count), '-W', String(timeoutSec * 1000), ip];
  return ['-c', String(count), '-W', String(timeoutSec), ip];
}

function parsePingTimes(out) {
  const samples = [];
  const re = /time([=<])([\d.]+)\s*ms/gi;
  let m;
  while ((m = re.exec(out || '')) !== null) {
    const value = parseFloat(m[2]);
    samples.push(m[1] === '<' ? Math.max(0.1, value / 2) : value);
  }
  return samples;
}

// ---- Network scan: ping sweep + ARP table + reverse DNS ----
function pingHost(ip) {
  return new Promise(resolve => {
    execFile('ping', pingArgs(1, 1, ip), { timeout: 2500, windowsHide: true }, (err, stdout) => {
      // Windows ping can return success for an ICMP "unreachable" reply,
      // so a real reply (with TTL) is the reliable sign that a host is up.
      resolve(/ttl\s*=/i.test(stdout || ''));
    });
  });
}

async function pingSweep(hosts) {
  const alive = [];
  // Android/Termux has a low phantom-process limit, so keep only a few
  // ping child processes alive there. A PC can comfortably run more.
  const CONC = IS_TERMUX ? 6 : 32;
  for (let i = 0; i < hosts.length; i += CONC) {
    const batch = hosts.slice(i, i + CONC);
    const results = await Promise.all(batch.map(async h => ({ ip: h, up: await pingHost(h) })));
    results.forEach(r => { if (r.up) alive.push(r.ip); });
  }
  return alive;
}

function normalizeMac(mac) {
  const parts = String(mac || '').toLowerCase().split(/[:-]/);
  if (parts.length !== 6) return null;
  return parts.map(p => p.padStart(2, '0')).join(':');
}

function parseArpText(out, map) {
  (out || '').split('\n').forEach(line => {
    const m = line.match(/(\d+\.\d+\.\d+\.\d+).*?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})/);
    if (!m) return;
    const mac = normalizeMac(m[2]);
    if (!mac) return;
    if (mac === 'ff:ff:ff:ff:ff:ff' || mac.indexOf('01:00:5e:') === 0 || mac.indexOf('33:33:') === 0) return;
    map[m[1]] = mac;
  });
}

async function readArp() {
  const map = {};
  if (!IS_WINDOWS && !IS_MAC) {
    const out = await execTimeout('ip', ['neigh'], 3000);
    out.split('\n').forEach(line => {
      const m = line.match(/(\d+\.\d+\.\d+\.\d+).*?lladdr\s+([0-9a-fA-F:]{17})/);
      if (m) map[m[1]] = m[2].toLowerCase();
    });
    if (Object.keys(map).length) return map;
  }
  const out = await execTimeout('arp', ['-a'], 3000);
  parseArpText(out, map);
  return map;
}

function reverseLookup(ip) {
  return Promise.race([
    dns.promises.reverse(ip).then(h => h[0] || null).catch(() => null),
    new Promise(r => setTimeout(() => r(null), 800))
  ]);
}

function guessType(d) {
  const v = (d.vendor || '').toLowerCase();
  const h = (d.hostname || '').toLowerCase();
  const both = h + ' ' + v;
  if (d.isGateway) return 'router';
  if (d.isSelf) return 'server';
  if (/iphone|ipad|galaxy|pixel|redmi|android|phone|mobile|oppo|vivo|realme|oneplus|huawei|xiaomi|honor|samsung/.test(both)) return 'phone';
  if (/tv|roku|firetv|chromecast|androidtv|smart-tv/.test(both)) return 'tv';
  if (/laptop|macbook|thinkpad|notebook|desktop|pc-|dell|hp |lenovo|asus|acer|intel|raspberry|nvidia/.test(both)) return 'computer';
  if (/printer|epson|canon|brother/.test(both)) return 'printer';
  return 'unknown';
}

// ---- Device registry (persisted, keyed by MAC) ----
let deviceCache = { scanning: false, lastScan: null, devices: [], scanMs: 0 };

function mergeDevices(devices, gw, info) {
  const now = Date.now();
  const seenMacs = new Set();
  devices.forEach(d => {
    const mac = (d.mac || '').toLowerCase();
    if (!mac) return; // MAC-less entries stay in the live list only
    seenMacs.add(mac);
    const prev = registry[mac];
    if (!prev) {
      registry[mac] = {
        ip: d.ip, mac, vendor: d.vendor, hostname: d.hostname,
        name: '', trusted: false, notes: '',
        firstSeen: now, lastSeen: now, online: true, history: [{ t: now, online: true }]
      };
      addActivity('device-joined', 'New device joined: ' + (d.hostname || d.vendor || d.ip) + ' (' + d.ip + ')');
      broadcastAll({ type: 'device-joined', device: registry[mac] });
    } else {
      const wasOnline = prev.online;
      prev.ip = d.ip;
      prev.vendor = d.vendor || prev.vendor;
      prev.hostname = d.hostname || prev.hostname;
      prev.lastSeen = now;
      prev.online = true;
      if (!wasOnline) {
        prev.history.push({ t: now, online: true });
        addActivity('device-joined', (prev.name || prev.hostname || prev.ip) + ' came back online');
      }
    }
    if (registry[mac].history.length > 100) registry[mac].history = registry[mac].history.slice(-100);
  });
  Object.keys(registry).forEach(mac => {
    const r = registry[mac];
    if (!seenMacs.has(mac) && r.online) {
      r.online = false;
      r.history.push({ t: now, online: false });
      if (r.history.length > 100) r.history = r.history.slice(-100);
      addActivity('device-left', (r.name || r.hostname || r.ip) + ' went offline');
    }
  });
  saveRegistry();
}

async function scanNetwork() {
  if (deviceCache.scanning) return deviceCache;
  const info = getLanInfo();
  if (!info) return deviceCache;
  deviceCache.scanning = true;
  const started = Date.now();
  try {
    const { hosts } = subnetHosts(info.ip, info.netmask);
    let alive, arp, gw;
    if (IS_TERMUX) {
      // Run sequentially so ping, ip neigh, and ip route do not stack
      // child processes against Android's phantom-process limit.
      alive = await pingSweep(hosts);
      arp = await readArp();
      gw = await getGateway();
    } else {
      [alive, arp, gw] = await Promise.all([pingSweep(hosts), readArp(), getGateway()]);
    }
    const ips = new Set([...alive, ...Object.keys(arp)]);
    const others = [...ips].filter(ip => ip !== info.ip);
    const found = await Promise.all(others.map(async ip => {
      const mac = arp[ip] || null;
      const vendor = vendorFromMac(mac);
      const hostname = await reverseLookup(ip);
      const d = { ip, mac, vendor, hostname, isGateway: ip === gw, isSelf: false, lastSeen: Date.now() };
      d.type = guessType(d);
      return d;
    }));
    const self = {
      ip: info.ip, mac: info.mac, vendor: vendorFromMac(info.mac),
      hostname: os.hostname(), isGateway: info.ip === gw, isSelf: true, lastSeen: Date.now()
    };
    self.type = guessType(self);
    mergeDevices([...found, self], gw, info);
    // Live list = registry entries (with live flags) + MAC-less discoveries
    const live = Object.keys(registry).map(mac => {
      const r = registry[mac];
      const d = Object.assign({}, r, { isGateway: r.ip === gw, isSelf: r.ip === info.ip });
      d.type = guessType(d);
      return d;
    });
    found.forEach(d => { if (!d.mac) live.push(d); });
    live.sort((a, b) => String(a.ip).localeCompare(String(b.ip), undefined, { numeric: true }));
    deviceCache = { scanning: false, lastScan: Date.now(), devices: live, scanMs: Date.now() - started };
  } catch (e) {
    deviceCache.scanning = false;
  }
  return deviceCache;
}

let scanTimer = null;
function startScanTimer() {
  if (scanTimer) clearInterval(scanTimer);
  const sec = Math.min(300, Math.max(5, parseInt(settings.scanIntervalSec, 10) || 120));
  scanTimer = setInterval(() => { scanNetwork(); }, sec * 1000);
}
function maybeScan(force) {
  const stale = !deviceCache.lastScan || (Date.now() - deviceCache.lastScan > 60000);
  if (force || stale) scanNetwork();
  return deviceCache;
}

// ---- Device tools: latency, port scan, Wake-on-LAN ----
function pingDevice(ip) {
  return new Promise(resolve => {
    execFile('ping', pingArgs(10, 1, ip), { timeout: 15000, windowsHide: true }, (err, stdout) => {
      const samples = parsePingTimes(stdout);
      const avg = samples.length ? samples.reduce((a, b) => a + b, 0) / samples.length : null;
      resolve({
        ok: samples.length > 0, samples,
        avg: avg === null ? null : Math.round(avg * 10) / 10,
        min: samples.length ? Math.min.apply(null, samples) : null,
        max: samples.length ? Math.max.apply(null, samples) : null,
        loss: 10 - samples.length
      });
    });
  });
}

const PORT_SERVICES = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 53: 'DNS', 80: 'HTTP', 139: 'NetBIOS', 443: 'HTTPS', 445: 'SMB', 548: 'AFP', 631: 'IPP', 8080: 'HTTP-alt', 8443: 'HTTPS-alt', 3389: 'RDP', 5900: 'VNC', 8000: 'HTTP-alt', 9000: 'HTTP-alt' };
function scanPorts(ip) {
  const ports = Object.keys(PORT_SERVICES).map(Number);
  return Promise.all(ports.map(p => new Promise(resolve => {
    const sock = new net.Socket();
    let done = false;
    const finish = open => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch (e) {}
      resolve({ port: p, service: PORT_SERVICES[p], open });
    };
    sock.setTimeout(500);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    try { sock.connect(p, ip); } catch (e) { finish(false); }
  }))).then(results => ({ ok: true, open: results.filter(r => r.open) }));
}

function sendWol(mac) {
  return new Promise(resolve => {
    const clean = String(mac || '').replace(/[^0-9a-fA-F]/g, '');
    if (clean.length !== 12) return resolve({ ok: false, error: 'bad mac' });
    const macBytes = Buffer.from(clean, 'hex');
    const packet = Buffer.alloc(6 + 16 * 6);
    packet.fill(0xFF, 0, 6);
    for (let i = 0; i < 16; i++) macBytes.copy(packet, 6 + i * 6);
    const sock = dgram.createSocket('udp4');
    const targets = ['255.255.255.255'];
    const info = getLanInfo();
    if (info) { const s = subnetHosts(info.ip, info.netmask); targets.push(s.broadcast); }
    sock.on('error', e => { try { sock.close(); } catch (e2) {} resolve({ ok: false, error: String(e) }); });
    sock.bind(() => {
      try { sock.setBroadcast(true); } catch (e) {}
      let sent = 0;
      let failed = null;
      targets.forEach(t => {
        sock.send(packet, 0, packet.length, 9, t, err => {
          if (err) failed = err;
          sent++;
          if (sent >= targets.length) {
            try { sock.close(); } catch (e) {}
            resolve({ ok: !failed, error: failed ? String(failed) : undefined });
          }
        });
      });
    });
  });
}

// ---- Network health & speed test ----
async function checkHealth() {
  const gw = await getGateway();
  let gatewayRtt = null;
  if (gw) {
    const out = await execTimeout('ping', pingArgs(1, 2, gw), 4000);
    const samples = parsePingTimes(out);
    if (samples.length) gatewayRtt = samples[0];
  }
  let dnsOk = false;
  try { await dns.promises.resolve('google.com'); dnsOk = true; } catch (e) {}
  let ping8888 = null;
  const out2 = await execTimeout('ping', pingArgs(1, 2, '8.8.8.8'), 4000);
  const samples2 = parsePingTimes(out2);
  if (samples2.length) ping8888 = samples2[0];
  return { gatewayRtt, internet: { dnsOk, ping8888 } };
}

function runSpeedTest() {
  return new Promise(resolve => {
    const start = Date.now();
    let bytes = 0;
    let done = false;
    const finish = result => { if (!done) { done = true; resolve(result); } };
    const req = https.get('https://speed.cloudflare.com/__down?bytes=20000000', { timeout: 30000 }, res => {
      res.on('data', c => { bytes += c.length; });
      res.on('end', () => {
        const secs = (Date.now() - start) / 1000;
        const mbps = Math.round((bytes * 8 / secs / 1e6) * 10) / 10;
        const entry = { t: Date.now(), mbps };
        speedHistory.push(entry);
        if (speedHistory.length > 20) speedHistory = speedHistory.slice(-20);
        saveSpeed();
        finish({ ok: true, mbps, bytes, history: speedHistory });
      });
      res.on('error', e => finish({ ok: false, error: String(e.message || e) }));
    });
    req.on('timeout', () => { try { req.destroy(); } catch (e) {} finish({ ok: false, error: 'timeout' }); });
    req.on('error', e => finish({ ok: false, error: String(e.message || e) }));
  });
}

// ---- Retention cleanup (messages older than N days + orphaned files) ----
function runRetention() {
  const days = parseInt(settings.retentionDays, 10) || 0;
  if (!days || days <= 0) return;
  const cutoff = Date.now() - days * 86400000;
  const before = messages.length;
  messages = messages.filter(m => {
    const t = new Date(m.time).getTime();
    return isNaN(t) || t > cutoff;
  });
  if (messages.length !== before) saveMessages();
  const refs = new Set();
  messages.forEach(m => { if (m.file && m.file.url) refs.add(m.file.url); if (m.image) refs.add(m.image); });
  Object.keys(shares).forEach(t => refs.add(shares[t].url));
  listUploads().forEach(f => {
    if (!refs.has(f.url)) {
      try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(f.url))); } catch (e) {}
      delete filesMeta.files[f.url];
    }
  });
  saveFilesMeta();
}

// ---- Router control (shells out to router.py) ----
function runRouter(cmd, extraArgs) {
  return new Promise(async resolve => {
    const host = settings.routerHost || (await getGateway());
    const pw = settings.routerPassword;
    if (!host || !pw) return resolve({ ok: false, error: 'router-not-configured', hint: 'Enter the router host and admin password in Settings.' });
    const scriptArgs = ['router.py', cmd, '--host', host, '--password', pw].concat(extraArgs || []);
    // Windows Python is usually "py" or "python"; macOS/Linux usually "python3".
    const candidates = IS_WINDOWS
      ? [{ command: 'py', prefix: ['-3'] }, { command: 'python', prefix: [] }, { command: 'python3', prefix: [] }]
      : [{ command: 'python3', prefix: [] }, { command: 'python', prefix: [] }];
    let index = 0;
    const tryNext = () => {
      const candidate = candidates[index++];
      if (!candidate) {
        return resolve({ ok: false, error: 'router-not-setup', hint: 'Install Python, then run: pip install tplinkrouterc6u' });
      }
      execFile(candidate.command, candidate.prefix.concat(scriptArgs), { timeout: 15000, cwd: __dirname, windowsHide: true }, (err, stdout, stderr) => {
        let parsed = null;
        try { parsed = JSON.parse(stdout); } catch (e) {}
        if (parsed) return resolve(parsed);
        if (err && err.code === 'ENOENT') return tryNext();
        resolve({ ok: false, error: 'router-not-setup', hint: 'pip install tplinkrouterc6u — ' + String((stderr || 'router.py failed')).slice(0, 200) });
      });
    };
    tryNext();
  });
}

// ---- Files: metadata + storage ----
const MIME = {
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png',
  '.gif': 'image/gif', '.webp': 'image/webp', '.bmp': 'image/bmp', '.avif': 'image/avif',
  '.pdf': 'application/pdf', '.txt': 'text/plain', '.md': 'text/markdown', '.json': 'application/json',
  '.zip': 'application/zip', '.mp3': 'audio/mpeg', '.ogg': 'audio/ogg', '.wav': 'audio/wav', '.m4a': 'audio/mp4',
  '.mp4': 'video/mp4', '.webm': 'video/webm', '.mov': 'video/quicktime',
  '.m4v': 'video/x-m4v', '.mkv': 'video/x-matroska', '.avi': 'video/x-msvideo',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.apk': 'application/vnd.android.package-archive'
};

function kindFromType(type, name) {
  if (type.indexOf('image/') === 0) return 'image';
  if (type.indexOf('video/') === 0) return 'video';
  if (type.indexOf('audio/') === 0) return 'audio';
  if (name && /\.pdf$/i.test(name)) return 'pdf';
  return 'file';
}

function listUploads() {
  try {
    return fs.readdirSync(UPLOAD_DIR)
      .map(f => {
        const full = path.join(UPLOAD_DIR, f);
        const st = fs.statSync(full);
        if (!st.isFile()) return null;
        const ext = path.extname(f).toLowerCase();
        const type = MIME[ext] || 'application/octet-stream';
        const orig = f.split('-').slice(2).join('-') || f;
        const url = '/uploads/' + f;
        const meta = filesMeta.files[url] || {};
        return {
          name: meta.name || orig, url, size: st.size, mtime: st.mtimeMs,
          kind: meta.kind || kindFromType(type, orig),
          folder: meta.folder || 'General', uploader: meta.uploader || null
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.mtime - a.mtime);
  } catch (e) { return []; }
}

function getStorage() {
  let uploadsBytes = 0;
  try {
    fs.readdirSync(UPLOAD_DIR).forEach(f => {
      try { uploadsBytes += fs.statSync(path.join(UPLOAD_DIR, f)).size; } catch (e) {}
    });
  } catch (e) {}
  return new Promise(resolve => {
    // fs.statfs works on Windows, macOS and Linux in modern Node.js.
    try {
      const st = fs.statfsSync(UPLOAD_DIR);
      return resolve({
        uploadsBytes,
        freeBytes: Number(st.bavail) * Number(st.bsize),
        totalBytes: Number(st.blocks) * Number(st.bsize)
      });
    } catch (e) {}
    execFile('df', ['-k', UPLOAD_DIR], { timeout: 3000, windowsHide: true }, (err, stdout) => {
      let freeBytes = null, totalBytes = null;
      if (!err && stdout) {
        const lines = stdout.trim().split('\n');
        const last = lines[lines.length - 1].split(/\s+/);
        if (last.length >= 4 && !isNaN(parseInt(last[1], 10))) {
          totalBytes = parseInt(last[1], 10) * 1024;
          freeBytes = parseInt(last[3], 10) * 1024;
        }
      }
      resolve({ uploadsBytes, freeBytes, totalBytes });
    });
  });
}

function origNameOf(storedName) {
  return storedName.split('-').slice(2).join('-') || storedName;
}

const HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');

// ==================== HTTP routing ====================

function parseBody(req, maxBytes) {
  maxBytes = maxBytes || MAX_BODY;
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooBig = false;
    req.on('data', c => {
      total += c.length;
      if (total > maxBytes) { tooBig = true; return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooBig) return reject(new Error('body-too-large'));
      resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}
async function parseJsonBody(req) {
  const buf = await parseBody(req);
  if (!buf.length) return {};
  try { return JSON.parse(buf.toString('utf8')); } catch (e) { return null; }
}
function escHtml(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function safeFileName(name) {
  return String(name || 'file').replace(/[\/\\?%*:|"<>]/g, '_').replace(/^\.+/, '').slice(0, 120) || 'file';
}
function serveFile(res, filePath, opts) {
  opts = opts || {};
  return new Promise(resolve => {
    fs.stat(filePath, (err, st) => {
      if (err || !st.isFile()) { sendJson(res, 404, { error: 'not-found' }); return resolve(false); }
      const ext = path.extname(filePath).toLowerCase();
      const type = MIME[ext] || 'application/octet-stream';
      const range = opts.req && opts.req.headers.range;
      if (range) {
        const m = range.match(/bytes=(\d*)-(\d*)/);
        if (m) {
          let start = m[1] ? parseInt(m[1], 10) : 0;
          let end = m[2] ? parseInt(m[2], 10) : st.size - 1;
          if (isNaN(start)) start = 0;
          if (isNaN(end) || end >= st.size) end = st.size - 1;
          if (start > end || start >= st.size) {
            res.writeHead(416, { 'Content-Range': 'bytes */' + st.size });
            res.end();
            return resolve(true);
          }
          const headers = {
            'Content-Type': type, 'Accept-Ranges': 'bytes',
            'Content-Range': 'bytes ' + start + '-' + end + '/' + st.size,
            'Content-Length': end - start + 1
          };
          if (opts.attachment) headers['Content-Disposition'] = 'attachment; filename="' + (opts.filename || path.basename(filePath)).replace(/"/g, '') + '"';
          res.writeHead(206, headers);
          fs.createReadStream(filePath, { start, end }).pipe(res);
          return resolve(true);
        }
      }
      const headers = { 'Content-Type': type, 'Accept-Ranges': 'bytes', 'Content-Length': st.size };
      if (opts.attachment) headers['Content-Disposition'] = 'attachment; filename="' + (opts.filename || path.basename(filePath)).replace(/"/g, '') + '"';
      res.writeHead(200, headers);
      fs.createReadStream(filePath).pipe(res);
      resolve(true);
    });
  });
}
function actorOf(body) { return (body && (body.name || body.clientId)) || 'admin'; }

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x');
    const p = u.pathname;
    const method = req.method;

    // ---- public pages ----
    if (p === '/' && method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(HTML);
      return;
    }
    if (p === '/manifest.json' && method === 'GET') {
      sendJson(res, 200, {
        name: settings.serverName || 'LAN Hub', short_name: 'LAN Hub',
        start_url: '/', display: 'standalone', background_color: '#0f172a', theme_color: '#0d9488',
        icons: [{ src: '/icon.svg', sizes: '512x512', type: 'image/svg+xml', purpose: 'any' }]
      });
      return;
    }
    if (p === '/icon.svg' && method === 'GET') {
      const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0d9488"/><stop offset="1" stop-color="#4f46e5"/></linearGradient></defs><rect width="512" height="512" rx="110" fill="url(#g)"/><text x="256" y="330" font-family="Arial, sans-serif" font-size="190" font-weight="bold" fill="#ffffff" text-anchor="middle">LH</text></svg>';
      res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
      res.end(svg);
      return;
    }
    // ---- public share links ----
    if (p.indexOf('/s/') === 0 && method === 'GET') {
      const token = p.slice(3);
      const sh = shares[token];
      if (!sh || Date.now() > sh.expiresAt) { sendJson(res, 404, { error: 'link-expired' }); return; }
      const filePath = path.join(UPLOAD_DIR, path.basename(sh.url || ''));
      await serveFile(res, filePath, { req, attachment: true, filename: origNameOf(path.basename(sh.url || '')) });
      return;
    }
    // ---- public auth endpoints ----
    if (p === '/api/settings-public' && method === 'GET') {
      sendJson(res, 200, { pinRequired: !!settings.roomPinHash, adminPinSet: !!settings.adminPinHash, serverName: settings.serverName || 'LAN Hub' });
      return;
    }
    if (p === '/api/auth' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body) { sendJson(res, 400, { error: 'bad-json' }); return; }
      const kind = body.kind === 'admin' ? 'admin' : 'room';
      const hash = kind === 'admin' ? settings.adminPinHash : settings.roomPinHash;
      if (!hash) { sendJson(res, 200, { token: null, ok: true, note: 'no pin set' }); return; }
      if (body.pin && sha256(body.pin) === hash) {
        sendJson(res, 200, { token: makeToken(kind), kind });
      } else {
        sendJson(res, 401, { error: 'wrong-pin' });
      }
      return;
    }
    // ---- SSE live events (token via query string) ----
    if (p === '/api/events' && method === 'GET') {
      if (settings.roomPinHash && !authRoom(req, res)) return;
      const clientId = u.searchParams.get('clientId') || 'anon';
      res.writeHead(200, {
        'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache',
        'Connection': 'keep-alive', 'X-Accel-Buffering': 'no'
      });
      res.write(': connected\n\n');
      if (!sseClients.has(clientId)) sseClients.set(clientId, new Set());
      sseClients.get(clientId).add(res);
      const hb = setInterval(() => { try { res.write(': hb\n\n'); } catch (e) {} }, 25000);
      req.on('close', () => {
        clearInterval(hb);
        const set = sseClients.get(clientId);
        if (set) { set.delete(res); if (!set.size) sseClients.delete(clientId); }
      });
      return;
    }
    // ---- uploads (auth-gated when a room PIN is set) ----
    if (p.indexOf('/uploads/') === 0 && method === 'GET') {
      if (settings.roomPinHash && !authRoom(req, res)) return;
      const filePath = path.join(UPLOAD_DIR, decodeURIComponent(p.slice(9)));
      if (!filePath.startsWith(UPLOAD_DIR)) { sendJson(res, 403, { error: 'forbidden' }); return; }
      await serveFile(res, filePath, { req });
      return;
    }
    // ---- everything else under /api requires a room token when a PIN is set ----
    if (p.indexOf('/api/') === 0) {
      if (settings.roomPinHash && !authRoom(req, res)) return;
    } else if (p.indexOf('/api/') !== 0) {
      sendJson(res, 404, { error: 'not-found' });
      return;
    }

    // ==================== devices ====================
    if (p === '/api/network' && method === 'GET') {
      const info = getLanInfo();
      const sub = info ? subnetHosts(info.ip, info.netmask) : null;
      const gw = await getGateway();
      const ssid = await getSsid();
      sendJson(res, 200, {
        ip: info ? info.ip : null, netmask: info ? info.netmask : null,
        network: sub ? sub.network : null, broadcast: sub ? sub.broadcast : null,
        gateway: gw, ssid, totalHosts: sub ? sub.hosts.length : 0
      });
      return;
    }
    if (p === '/api/devices' && method === 'GET') {
      maybeScan(false);
      sendJson(res, 200, { devices: deviceCache.devices, scanning: deviceCache.scanning, lastScan: deviceCache.lastScan, scanMs: deviceCache.scanMs });
      return;
    }
    if (p === '/api/devices/scan' && method === 'POST') {
      maybeScan(true);
      sendJson(res, 200, { ok: true, scanning: true });
      return;
    }
    if (p === '/api/devices/update' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.mac || !registry[body.mac]) { sendJson(res, 404, { error: 'device-not-found' }); return; }
      const d = registry[body.mac];
      if (body.name !== undefined) d.name = String(body.name).slice(0, 40);
      if (body.trusted !== undefined) d.trusted = !!body.trusted;
      if (body.notes !== undefined) d.notes = String(body.notes).slice(0, 200);
      saveRegistry();
      // Patch the cached live list too, so the next GET shows the edit
      // immediately instead of waiting for the next background scan.
      (deviceCache.devices || []).forEach(cd => {
        if ((cd.mac || '').toLowerCase() === body.mac.toLowerCase()) {
          cd.name = d.name; cd.trusted = d.trusted; cd.notes = d.notes;
        }
      });
      sendJson(res, 200, { ok: true, device: d });
      return;
    }
    if (p === '/api/devices/ping' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.ip) { sendJson(res, 400, { error: 'ip-required' }); return; }
      sendJson(res, 200, await pingDevice(body.ip));
      return;
    }
    if (p === '/api/devices/ports' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.ip) { sendJson(res, 400, { error: 'ip-required' }); return; }
      sendJson(res, 200, await scanPorts(body.ip));
      return;
    }
    if (p === '/api/devices/wol' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.mac) { sendJson(res, 400, { error: 'mac-required' }); return; }
      sendJson(res, 200, await sendWol(body.mac));
      return;
    }

    // ==================== health & speed ====================
    if (p === '/api/health' && method === 'GET') {
      sendJson(res, 200, await checkHealth());
      return;
    }
    if (p === '/api/speedtest' && method === 'GET') {
      sendJson(res, 200, { history: speedHistory });
      return;
    }
    if (p === '/api/speedtest' && method === 'POST') {
      sendJson(res, 200, await runSpeedTest());
      return;
    }

    // ==================== presence / users / rooms ====================
    if (p === '/api/presence' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.clientId) { sendJson(res, 400, { error: 'clientId-required' }); return; }
      users.set(body.clientId, { clientId: body.clientId, name: (body.name || 'Guest').slice(0, 30), lastSeen: Date.now() });
      sendJson(res, 200, { ok: true });
      return;
    }
    if (p === '/api/users' && method === 'GET') {
      const me = u.searchParams.get('clientId') || '';
      const now = Date.now();
      const list = [];
      users.forEach((usr, id) => {
        if (id !== me && now - usr.lastSeen < 60000) list.push(usr);
      });
      sendJson(res, 200, { users: list });
      return;
    }
    if (p === '/api/rooms' && method === 'GET') {
      const clientId = u.searchParams.get('clientId') || '';
      const rooms = {};
      const lastOf = room => {
        for (let i = messages.length - 1; i >= 0; i--) {
          if ((messages[i].room || 'global') === room) return messages[i];
        }
        return null;
      };
      const g = lastOf('global');
      if (g) rooms['global'] = g;
      messages.forEach(m => {
        const r = m.room || 'global';
        if (r.indexOf('dm:') === 0 && canSeeRoom(clientId, r)) rooms[r] = m;
      });
      customRooms.forEach(r => {
        const lm = lastOf(r.id);
        if (lm) rooms[r.id] = lm;
      });
      sendJson(res, 200, { rooms, custom: customRooms });
      return;
    }
    if (p === '/api/rooms-create' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.name || !body.clientId) { sendJson(res, 400, { error: 'name-required' }); return; }
      const room = {
        id: 'room:' + crypto.randomBytes(6).toString('hex'),
        name: String(body.name).slice(0, 40),
        createdBy: body.clientId, createdAt: Date.now()
      };
      customRooms.push(room);
      saveRooms();
      addActivity('room-created', (body.name || 'Someone') + ' created room #' + room.name);
      addAudit(actorOf(body), 'room-create', '#' + room.name);
      sendJson(res, 200, { ok: true, room });
      return;
    }
    if (p.indexOf('/api/rooms/') === 0 && method === 'DELETE') {
      if (!requireAdmin(req, res)) return;
      const id = decodeURIComponent(p.slice('/api/rooms/'.length));
      const idx = customRooms.findIndex(r => r.id === id);
      if (idx === -1) { sendJson(res, 404, { error: 'room-not-found' }); return; }
      const name = customRooms[idx].name;
      customRooms.splice(idx, 1);
      saveRooms();
      messages = messages.filter(m => (m.room || 'global') !== id);
      saveMessages();
      addAudit('admin', 'room-delete', '#' + name);
      broadcastAll({ type: 'room-deleted', id });
      sendJson(res, 200, { ok: true });
      return;
    }
    if (p === '/api/typing' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.clientId || !body.room) { sendJson(res, 400, { error: 'bad-request' }); return; }
      broadcastToRoom(body.room, { type: 'typing', room: body.room, clientId: body.clientId, name: body.name || 'Someone' });
      sendJson(res, 200, { ok: true });
      return;
    }

    // ==================== messages ====================
    if (p === '/api/messages' && method === 'GET') {
      const room = u.searchParams.get('room') || 'global';
      const clientId = u.searchParams.get('clientId') || '';
      const since = parseInt(u.searchParams.get('since') || '0', 10) || 0;
      const pinnedOnly = u.searchParams.get('pinned') === '1';
      if (!canSeeRoom(clientId, room)) { sendJson(res, 403, { error: 'forbidden' }); return; }
      let list = messages.filter(m => (m.room || 'global') === room);
      if (pinnedOnly) list = list.filter(m => m.pinned);
      else list = list.filter(m => m.id > since);
      sendJson(res, 200, { messages: list });
      return;
    }
    if (p === '/api/messages' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (body === null) { sendJson(res, 400, { error: 'bad-json' }); return; }
      if (!body.clientId) { sendJson(res, 400, { error: 'clientId-required' }); return; }
      const room = body.room || 'global';
      if (!canSeeRoom(body.clientId, room)) { sendJson(res, 403, { error: 'forbidden' }); return; }
      if (body.image && body.image.length > MAX_IMAGE * 1.4) { sendJson(res, 413, { error: 'image-too-large' }); return; }
      const msg = {
        id: nextId++, room, from: body.clientId,
        name: (body.name || 'Guest').slice(0, 30),
        text: String(body.text || '').slice(0, 4000),
        image: body.image || null, file: body.file || null,
        replyTo: body.replyTo || null,
        reactions: {}, edited: false, deleted: false, pinned: false,
        time: new Date().toISOString()
      };
      messages.push(msg);
      const inRoom = messages.filter(m => (m.room || 'global') === room);
      if (inRoom.length > MAX_MESSAGES_PER_ROOM) {
        const drop = inRoom.slice(0, inRoom.length - MAX_MESSAGES_PER_ROOM).map(m => m.id);
        messages = messages.filter(m => drop.indexOf(m.id) === -1);
      }
      saveMessages();
      if (msg.file) addActivity('file-shared', msg.name + ' shared ' + (msg.file.name || 'a file'));
      else if (msg.image) addActivity('file-shared', msg.name + ' shared a photo');
      broadcastMessage(msg);
      sendJson(res, 200, { ok: true, message: msg });
      return;
    }
    const msgAction = p.match(/^\/api\/messages\/(\d+)\/(react|edit|delete|pin)$/);
    if (msgAction && method === 'POST') {
      const id = parseInt(msgAction[1], 10);
      const action = msgAction[2];
      const body = await parseJsonBody(req);
      if (body === null) { sendJson(res, 400, { error: 'bad-json' }); return; }
      const msg = messages.find(m => m.id === id);
      if (!msg) { sendJson(res, 404, { error: 'message-not-found' }); return; }
      const room = msg.room || 'global';
      if (!canSeeRoom(body.clientId || '', room)) { sendJson(res, 403, { error: 'forbidden' }); return; }
      const ALLOWED_EMOJIS = ['❤️', '👍', '😂', '😮', '😢', '🔥'];
      if (action === 'react') {
        if (!body.clientId || ALLOWED_EMOJIS.indexOf(body.emoji) === -1) { sendJson(res, 400, { error: 'bad-emoji' }); return; }
        if (!msg.reactions) msg.reactions = {};
        const list = msg.reactions[body.emoji] || [];
        const i = list.indexOf(body.clientId);
        if (i === -1) list.push(body.clientId); else list.splice(i, 1);
        if (list.length) msg.reactions[body.emoji] = list; else delete msg.reactions[body.emoji];
      } else if (action === 'edit') {
        if (msg.from !== body.clientId) { sendJson(res, 403, { error: 'not-sender' }); return; }
        if (msg.deleted) { sendJson(res, 400, { error: 'message-deleted' }); return; }
        msg.text = String(body.text || '').slice(0, 4000);
        msg.edited = true;
      } else if (action === 'delete') {
        const admin = isAdminReq(req);
        if (msg.from !== body.clientId && !admin) { sendJson(res, 403, { error: 'not-allowed' }); return; }
        msg.deleted = true;
        msg.text = ''; msg.image = null; msg.file = null;
        msg.reactions = {};
        addAudit(actorOf(body), 'message-delete', 'msg ' + msg.id + ' in ' + room);
      } else if (action === 'pin') {
        msg.pinned = !msg.pinned;
      }
      saveMessages();
      broadcastToRoom(room, { type: 'message-updated', message: msg });
      sendJson(res, 200, { ok: true, message: msg });
      return;
    }

    // ==================== chunked upload ====================
    if (p === '/api/upload/status' && method === 'GET') {
      const uploadId = u.searchParams.get('uploadId') || '';
      const st = uploadsInProgress[uploadId];
      sendJson(res, 200, { received: st ? st.received.size : 0, total: st ? st.total : 0 });
      return;
    }
    if (p === '/api/upload' && method === 'POST') {
      const uploadId = u.searchParams.get('uploadId') || '';
      const index = parseInt(u.searchParams.get('index') || '0', 10) || 0;
      const total = parseInt(u.searchParams.get('total') || '1', 10) || 1;
      const name = u.searchParams.get('name') || 'file';
      const uploader = u.searchParams.get('uploader') || '';
      if (!uploadId || !/^[A-Za-z0-9_-]+$/.test(uploadId)) { sendJson(res, 400, { error: 'bad-uploadId' }); return; }
      if (index < 0 || index >= total || total > 500) { sendJson(res, 400, { error: 'bad-chunk' }); return; }
      let st = uploadsInProgress[uploadId];
      if (!st) {
        st = { tmpPath: path.join(UPLOAD_TMP, uploadId + '.part'), received: new Set(), total, name, uploader, size: 0 };
        uploadsInProgress[uploadId] = st;
        try { fs.writeFileSync(st.tmpPath, Buffer.alloc(0)); } catch (e) {}
      }
      if (st.total !== total) { sendJson(res, 400, { error: 'total-mismatch' }); return; }
      const chunk = await parseBody(req, CHUNK_MAX + 1024);
      if (chunk.length > MAX_FILE) { sendJson(res, 413, { error: 'file-too-large' }); return; }
      const fd = fs.openSync(st.tmpPath, 'r+');
      try { fs.writeSync(fd, chunk, 0, chunk.length, index * CHUNK_SIZE); } finally { fs.closeSync(fd); }
      st.received.add(index);
      st.size = Math.max(st.size, index * CHUNK_SIZE + chunk.length);
      if (st.size > MAX_FILE) {
        try { fs.unlinkSync(st.tmpPath); } catch (e) {}
        delete uploadsInProgress[uploadId];
        sendJson(res, 413, { error: 'file-too-large' });
        return;
      }
      if (st.received.size >= total) {
        const safe = safeFileName(st.name);
        const stored = Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '-' + safe;
        const dest = path.join(UPLOAD_DIR, stored);
        try { fs.renameSync(st.tmpPath, dest); } catch (e) { sendJson(res, 500, { error: 'save-failed' }); return; }
        delete uploadsInProgress[uploadId];
        const url = '/uploads/' + stored;
        const ext = path.extname(stored).toLowerCase();
        const fileRec = { url, name: st.name.slice(0, 120), size: st.size, kind: kindFromType(MIME[ext] || '', st.name), folder: 'General', uploader: st.uploader || null };
        filesMeta.files[url] = fileRec;
        saveFilesMeta();
        addActivity('file-shared', 'File shared: ' + fileRec.name);
        sendJson(res, 200, { ok: true, done: true, file: fileRec });
        return;
      }
      sendJson(res, 200, { ok: true, received: st.received.size, total });
      return;
    }

    // ==================== files & folders ====================
    if (p === '/api/files' && method === 'GET') {
      sendJson(res, 200, { files: listUploads(), folders: filesMeta.folders || ['General'] });
      return;
    }
    if (p === '/api/folders' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.name) { sendJson(res, 400, { error: 'name-required' }); return; }
      const name = String(body.name).slice(0, 30);
      if (!filesMeta.folders) filesMeta.folders = ['General'];
      if (filesMeta.folders.indexOf(name) === -1) filesMeta.folders.push(name);
      saveFilesMeta();
      sendJson(res, 200, { ok: true, folders: filesMeta.folders });
      return;
    }
    if (p === '/api/files/move' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.url || !body.folder) { sendJson(res, 400, { error: 'bad-request' }); return; }
      const folder = String(body.folder).slice(0, 30);
      const f = listUploads().find(x => x.url === body.url);
      if (!f) { sendJson(res, 404, { error: 'file-not-found' }); return; }
      if (!filesMeta.folders) filesMeta.folders = ['General'];
      if (filesMeta.folders.indexOf(folder) === -1) filesMeta.folders.push(folder);
      filesMeta.files[body.url] = Object.assign({}, filesMeta.files[body.url] || {}, { folder });
      saveFilesMeta();
      sendJson(res, 200, { ok: true });
      return;
    }
    if (p === '/api/files/rename' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.url || !body.name) { sendJson(res, 400, { error: 'bad-request' }); return; }
      const oldPath = path.join(UPLOAD_DIR, path.basename(body.url));
      if (!fs.existsSync(oldPath)) { sendJson(res, 404, { error: 'file-not-found' }); return; }
      const oldMeta = filesMeta.files[body.url] || {};
      const stored = path.basename(body.url);
      const prefix = stored.split('-').slice(0, 2).join('-') + '-';
      const newStored = prefix + safeFileName(body.name);
      const newPath = path.join(UPLOAD_DIR, newStored);
      try { fs.renameSync(oldPath, newPath); } catch (e) { sendJson(res, 500, { error: 'rename-failed' }); return; }
      const newUrl = '/uploads/' + newStored;
      const newName = String(body.name).slice(0, 120);
      filesMeta.files[newUrl] = Object.assign({}, oldMeta, { name: newName });
      delete filesMeta.files[body.url];
      saveFilesMeta();
      let changed = 0;
      messages.forEach(m => {
        if (m.file && m.file.url === body.url) { m.file.url = newUrl; m.file.name = newName; changed++; }
        if (m.image === body.url) { m.image = newUrl; changed++; }
      });
      if (changed) saveMessages();
      sendJson(res, 200, { ok: true, url: newUrl });
      return;
    }
    if (p === '/api/files/delete' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.url) { sendJson(res, 400, { error: 'bad-request' }); return; }
      const f = listUploads().find(x => x.url === body.url);
      if (!f) { sendJson(res, 404, { error: 'file-not-found' }); return; }
      const admin = isAdminReq(req);
      if (f.uploader && f.uploader !== (body.clientId || '') && !admin) { sendJson(res, 403, { error: 'not-allowed' }); return; }
      try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(body.url))); } catch (e) {}
      delete filesMeta.files[body.url];
      saveFilesMeta();
      let changed = 0;
      messages.forEach(m => {
        if (m.file && m.file.url === body.url) {
          m.file = null;
          if (!m.text && !m.image) { m.deleted = true; m.reactions = {}; }
          changed++;
        }
        if (m.image === body.url) {
          m.image = null;
          if (!m.text && !m.file) { m.deleted = true; m.reactions = {}; }
          changed++;
        }
      });
      if (changed) saveMessages();
      addAudit(actorOf(body), 'file-delete', body.url);
      sendJson(res, 200, { ok: true });
      return;
    }
    if (p === '/api/storage' && method === 'GET') {
      sendJson(res, 200, await getStorage());
      return;
    }

    // ==================== share links ====================
    if (p === '/api/share' && method === 'POST') {
      const body = await parseJsonBody(req);
      if (!body || !body.url) { sendJson(res, 400, { error: 'bad-request' }); return; }
      const f = listUploads().find(x => x.url === body.url);
      if (!f) { sendJson(res, 404, { error: 'file-not-found' }); return; }
      const admin = isAdminReq(req);
      if (f.uploader && f.uploader !== (body.clientId || '') && !admin) { sendJson(res, 403, { error: 'not-allowed' }); return; }
      const hours = Math.max(1, Math.min(24 * 30, parseInt(body.hours, 10) || 24));
      const token = crypto.randomBytes(12).toString('hex');
      shares[token] = { url: body.url, expiresAt: Date.now() + hours * 3600 * 1000, createdBy: body.clientId || 'admin' };
      saveShares();
      sendJson(res, 200, { ok: true, token, link: '/s/' + token, expiresAt: shares[token].expiresAt });
      return;
    }

    // ==================== settings / pins / audit / activity ====================
    if (p === '/api/settings' && method === 'GET') {
      sendJson(res, 200, {
        serverName: settings.serverName, scanIntervalSec: settings.scanIntervalSec,
        retentionDays: settings.retentionDays, routerHost: settings.routerHost || '',
        roomPinSet: !!settings.roomPinHash, adminPinSet: !!settings.adminPinHash
      });
      return;
    }
    if (p === '/api/settings' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await parseJsonBody(req);
      if (body === null) { sendJson(res, 400, { error: 'bad-json' }); return; }
      if (body.serverName !== undefined) settings.serverName = String(body.serverName).slice(0, 40) || 'LAN Hub';
      if (body.scanIntervalSec !== undefined) {
        settings.scanIntervalSec = Math.max(5, Math.min(300, parseInt(body.scanIntervalSec, 10) || 120));
        startScanTimer();
      }
      if (body.retentionDays !== undefined) settings.retentionDays = Math.max(0, parseInt(body.retentionDays, 10) || 0);
      if (body.routerHost !== undefined) settings.routerHost = String(body.routerHost).trim();
      if (body.routerPassword !== undefined && body.routerPassword) settings.routerPassword = String(body.routerPassword);
      saveSettings();
      addAudit(actorOf(body), 'settings-change', 'server settings updated');
      sendJson(res, 200, { ok: true });
      return;
    }
    if (p === '/api/settings/pin' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await parseJsonBody(req);
      if (!body || (body.kind !== 'room' && body.kind !== 'admin')) { sendJson(res, 400, { error: 'bad-kind' }); return; }
      if (body.kind === 'room') settings.roomPinHash = body.pin ? sha256(body.pin) : null;
      else settings.adminPinHash = body.pin ? sha256(body.pin) : null;
      saveSettings();
      addAudit(actorOf(body), 'pin-change', body.kind + ' PIN ' + (body.pin ? 'set' : 'cleared'));
      sendJson(res, 200, { ok: true });
      return;
    }
    if (p === '/api/audit' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      sendJson(res, 200, { audit: auditLog });
      return;
    }
    if (p === '/api/activity' && method === 'GET') {
      sendJson(res, 200, { activity });
      return;
    }

    // ==================== export / backup / restore ====================
    if (p === '/api/export' && method === 'GET') {
      const room = u.searchParams.get('room') || 'global';
      const format = u.searchParams.get('format') || 'json';
      if (room.indexOf('dm:') === 0) { sendJson(res, 403, { error: 'forbidden' }); return; }
      const list = messages.filter(m => (m.room || 'global') === room);
      const fname = 'lan-hub-' + room.replace(/[^A-Za-z0-9]/g, '_') + '-' + new Date().toISOString().slice(0, 10);
      if (format === 'html') {
        let html = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>LAN Hub export — ' + escHtml(room) + '</title></head><body><h1>LAN Hub — ' + escHtml(room) + '</h1><p>Exported ' + new Date().toLocaleString() + ' · ' + list.length + ' messages</p>';
        list.forEach(m => {
          html += '<p><b>' + escHtml(m.name) + '</b> <small>' + escHtml(m.time) + '</small><br>' + escHtml(m.deleted ? '(deleted)' : (m.text || '')) + (m.file ? ' <i>[' + escHtml(m.file.name || 'file') + ']</i>' : '') + (m.image ? ' <i>[photo]</i>' : '') + '</p>';
        });
        html += '</body></html>';
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Disposition': 'attachment; filename="' + fname + '.html"' });
        res.end(html);
      } else {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="' + fname + '.json"' });
        res.end(JSON.stringify({ room, exportedAt: new Date().toISOString(), messages: list }, null, 2));
      }
      return;
    }
    if (p === '/api/backup' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      saveMessages(); saveRegistry(); saveRooms(); saveFilesMeta(); saveShares(); saveSettings();
      const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 16);
      const tmpPath = path.join(os.tmpdir(), 'lan-hub-backup-' + stamp + '.tar.gz');
      const tarFlags = IS_WINDOWS ? [] : ['--no-same-owner', '--no-same-permissions'];
      execFile('tar', tarFlags.concat(['-czf', tmpPath, '-C', __dirname, 'messages.json', 'devices.json', 'rooms.json', 'files.json', 'shares.json', 'settings.json', 'uploads']), { timeout: 60000, windowsHide: true }, (err) => {
        if (err) {
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="lan-hub-backup-' + stamp + '.json"' });
          res.end(JSON.stringify({ bundle: 'json', messages, devices: registry, rooms: customRooms, files: filesMeta, shares, settings: { serverName: settings.serverName, scanIntervalSec: settings.scanIntervalSec, retentionDays: settings.retentionDays } }, null, 2));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/gzip', 'Content-Disposition': 'attachment; filename="lan-hub-backup-' + stamp + '.tar.gz"' });
        const stream = fs.createReadStream(tmpPath);
        stream.pipe(res);
        stream.on('end', () => { try { fs.unlinkSync(tmpPath); } catch (e) {} });
        stream.on('error', () => { try { res.end(); } catch (e) {} });
      });
      return;
    }
    if (p === '/api/restore' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await parseJsonBody(req);
      if (!body || !body.file) { sendJson(res, 400, { error: 'file-required' }); return; }
      const filePath = path.join(UPLOAD_DIR, path.basename(body.file));
      if (!fs.existsSync(filePath) || !/\.tar\.gz$/i.test(filePath)) { sendJson(res, 400, { error: 'not-a-backup' }); return; }
      const tarFlags = IS_WINDOWS ? [] : ['--no-same-owner', '--no-same-permissions'];
      execFile('tar', tarFlags.concat(['-xzf', filePath, '-C', __dirname]), { timeout: 60000, windowsHide: true }, (err) => {
        if (err) { sendJson(res, 500, { error: 'restore-failed', detail: String(err.message || err).slice(0, 200) }); return; }
        messages = readJson(DATA_FILE, []);
        nextId = messages.reduce((m, x) => Math.max(m, x.id || 0), 0) + 1;
        registry = readJson(DEVICES_FILE, {});
        customRooms = readJson(ROOMS_FILE, []);
        filesMeta = readJson(FILES_FILE, { folders: ['General'], files: {} });
        shares = readJson(SHARES_FILE, {});
        auditLog = readJson(AUDIT_FILE, []);
        activity = readJson(ACTIVITY_FILE, []);
        speedHistory = readJson(SPEED_FILE, []);
        settings = Object.assign({ serverName: 'LAN Hub', roomPinHash: null, adminPinHash: null, scanIntervalSec: 120, retentionDays: 0, routerHost: '', routerPassword: '' }, readJson(SETTINGS_FILE, {}));
        startScanTimer();
        addAudit('admin', 'restore', 'backup restored from ' + path.basename(filePath));
        sendJson(res, 200, { ok: true });
      });
      return;
    }

    // ==================== router control (admin only) ====================
    if (p === '/api/router/status' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      sendJson(res, 200, await runRouter('status', []));
      return;
    }
    if (p === '/api/router/blocked' && method === 'GET') {
      if (!requireAdmin(req, res)) return;
      sendJson(res, 200, await runRouter('blocked', []));
      return;
    }
    if (p === '/api/router/block' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await parseJsonBody(req);
      if (!body || !body.mac) { sendJson(res, 400, { error: 'mac-required' }); return; }
      const args = ['--mac', body.mac];
      if (body.name) args.push('--name', body.name);
      const result = await runRouter('block', args);
      if (result.ok) {
        addAudit(actorOf(body), 'router-block', body.mac + (body.name ? ' (' + body.name + ')' : ''));
        addActivity('block', 'Blocked device ' + (body.name || body.mac) + ' at the router');
      }
      sendJson(res, 200, result);
      return;
    }
    if (p === '/api/router/unblock' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await parseJsonBody(req);
      if (!body || !body.mac) { sendJson(res, 400, { error: 'mac-required' }); return; }
      const result = await runRouter('unblock', ['--mac', body.mac]);
      if (result.ok) {
        addAudit(actorOf(body), 'router-unblock', body.mac);
        addActivity('block', 'Unblocked device ' + body.mac + ' at the router');
      }
      sendJson(res, 200, result);
      return;
    }
    if (p === '/api/router/reboot' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await parseJsonBody(req);
      const result = await runRouter('reboot', []);
      if (result.ok) addAudit(actorOf(body || {}), 'router-reboot', 'router reboot requested');
      sendJson(res, 200, result);
      return;
    }
    if (p === '/api/router/guest' && method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const body = await parseJsonBody(req);
      if (!body || body.enable === undefined) { sendJson(res, 400, { error: 'enable-required' }); return; }
      const result = await runRouter('guest', ['--enable', body.enable ? 'on' : 'off']);
      if (result.ok) addAudit(actorOf(body), 'router-guest', 'guest Wi-Fi ' + (body.enable ? 'on' : 'off'));
      sendJson(res, 200, result);
      return;
    }

    sendJson(res, 404, { error: 'not-found' });
  } catch (e) {
    try { sendJson(res, 500, { error: 'server-error', detail: String(e.message || e).slice(0, 300) }); } catch (e2) {}
  }
});

server.listen(PORT, HOST, () => {
  console.log('LAN Hub v4.1 running at http://localhost:' + PORT);
  // Print every usable address, not just the best-scoring one: with a
  // USB-tethered phone (192.168.42.x) plus another adapter, the tether
  // address is the one the phone needs, and it may not score highest.
  const seen = new Set();
  for (const c of getLanCandidates()) {
    if (c.score < 0 || seen.has(c.ip)) continue;
    seen.add(c.ip);
    const label = c.ip.startsWith('192.168.42.')
      ? 'On your USB-tethered phone, open'
      : 'On another device (' + c.iface + '), open';
    console.log(label + ' http://' + c.ip + ':' + PORT);
  }
  console.log('Devices scan every ' + (settings.scanIntervalSec || 120) + 's. Keep this window open. Press Ctrl+C to stop.');
  startScanTimer();
  maybeScan(true);
});
setInterval(runRetention, 24 * 3600 * 1000);
runRetention();
