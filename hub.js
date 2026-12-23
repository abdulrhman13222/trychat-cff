/* TryChat core for Cloudflare Workers + Durable Objects.
   One Durable Object ("main") holds every WebSocket, the matching queue and the small database.
   Only Web APIs are used here, so the same file is also tested in Node (see test-hub.mjs). */
const MAX_TEXT = 500, MAX_IMG = 450 * 1024, MAX_SIGNAL = 20 * 1024, MAX_FRAME = 700 * 1024;
const enc = new TextEncoder();
async function sha(s) { const b = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s))); return b; }
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const shaHex = async s => hex(await sha(s));
const lead = h => { let z = 0; for (const b of h) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; } return z; };
const now = () => Date.now();
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));

export class HubCore {
  constructor(env = {}, storage = null) {
    this.env = env; this.storage = storage;
    this.SALT = env.PID_SALT || 'change-this-salt'; this.ADMIN_KEY = env.ADMIN_KEY || '';
    this.POW_BITS = env.POW_BITS !== undefined && env.POW_BITS !== '' ? +env.POW_BITS : 14;
    this.DEMO_PREMIUM = env.DEMO_PREMIUM === '1'; this.FILTER_LINKS = env.FILTER_LINKS !== '0';
    this.MAX_CONN_PER_IP = +env.MAX_CONN_PER_IP || 8; this.AUTO_BAN_REPORTS = +env.AUTO_BAN_REPORTS || 3; this.AUTO_BAN_HOURS = +env.AUTO_BAN_HOURS || 24;
    this.MOD_URL = env.MODERATION_URL || ''; this.MOD_CLOSED = env.MODERATION_FAIL_CLOSED === '1';
    this.db = { blocks: {}, users: {}, bans: {}, premium: {}, repc: {}, reports: [] };
    this.uidByPid = {}; this.clients = new Map(); this.waiting = []; this.ipConns = new Map(); this.started = now(); this.saveT = null;
    this.badRe = null;
    if (env.BADWORDS) { const w = String(env.BADWORDS).split(',').map(s => s.trim()).filter(Boolean).map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')); if (w.length) this.badRe = new RegExp('(' + w.join('|') + ')', 'gi'); }
  }
  async load() {
    if (!this.storage) return; const d = await this.storage.get('db');
    if (d) for (const k in this.db) if (d[k]) this.db[k] = d[k];
    Object.keys(this.db.users).forEach(u => this.uidByPid[this.db.users[u].pid] = u);
  }
  save() { if (!this.storage || this.saveT) return; this.saveT = setTimeout(() => { this.saveT = null; this.storage.put('db', this.db).catch(() => {}); }, 1500); }
  async flush() { if (this.storage) { clearTimeout(this.saveT); this.saveT = null; await this.storage.put('db', this.db); } }
  pidOf(uid) { return shaHex(this.SALT + uid).then(h => h.slice(0, 16)); }
  /* ---- bans / premium ---- */
  activeBan(key) { const b = this.db.bans[key]; if (!b) return null; if (b.until < now()) { delete this.db.bans[key]; this.save(); return null; } return b; }
  banUid(uid, hours, reason) {
    const b = { until: now() + hours * 3600e3, reason: String(reason || '').slice(0, 100) }; this.db.bans[uid] = b;
    const u = this.db.users[uid]; if (u && u.ip) this.db.bans['ip:' + u.ip] = b; this.save();
    const c = this.clients.get(uid); if (c) { c.send({ type: 'banned', until: b.until, reason: b.reason }); c.close(); }
  }
  premiumOf(uid) { const p = this.db.premium[uid]; if (!p) return null; if (p.until < now()) { delete this.db.premium[uid]; this.save(); return null; } return p; }
  /* ---- filters ---- */
  cleanText(t) {
    if (this.FILTER_LINKS) t = t.replace(/(https?:\/\/|www\.)\S+/gi, '[link]');
    if (this.badRe) t = t.replace(this.badRe, m => '*'.repeat(m.length));
    return t;
  }
  async imageAllowed(dataUrl) {
    if (!this.MOD_URL) return true;
    try { const r = await fetch(this.MOD_URL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ image: dataUrl }), signal: AbortSignal.timeout(4000) }); const j = await r.json(); return j.ok !== false; }
    catch (e) { return !this.MOD_CLOSED; }
  }
  /* ---- matching ---- */
  compatible(a, b) {
    if (a === b || a.uid === b.uid) return false;
    if (a.f.ctype !== b.f.ctype) return false;
    if (a.f.target !== 'ALL' && a.f.target !== b.f.cc) return false;
    if (b.f.target !== 'ALL' && b.f.target !== a.f.cc) return false;
    if (a.f.want !== 'any' && a.f.want !== b.f.g) return false;
    if (b.f.want !== 'any' && b.f.want !== a.f.g) return false;
    const bl = this.db.blocks; if ((bl[a.uid] || []).includes(b.pid) || (bl[b.uid] || []).includes(a.pid)) return false;
    return true;
  }
  tryMatch(me) {
    let best = -1, bs = -1;
    this.waiting.forEach((o, i) => { if (!o.open || !this.compatible(me, o)) return; const s = (o.f.lang === me.f.lang ? 2 : 0) + (me.f.target !== 'ALL' ? 1 : 0); if (s > bs) { best = i; bs = s; } });
    if (best < 0) return false; this.pair(me, this.waiting.splice(best, 1)[0]); return true;
  }
  pair(a, b) {
    const room = rnd(8), shared = { log: [] };
    a.peer = b; b.peer = a; a.room = b.room = shared; a.sig = b.sig = 0;
    a.send({ type: 'matched', room, cc: b.f.hide ? '' : b.f.cc, av: b.f.av, pid: b.pid, init: true });
    b.send({ type: 'matched', room, cc: a.f.hide ? '' : a.f.cc, av: a.f.av, pid: a.pid, init: false });
  }
  broadcastOnline() { const n = this.clients.size; this.clients.forEach(c => c.send({ type: 'online', n })); }
  /* ---- socket entry point ---- */
  attach(ws, ip) {
    const iph = ip || '?'; if ((this.ipConns.get(iph) || 0) >= this.MAX_CONN_PER_IP) { try { ws.close(1013, 'busy'); } catch (e) {} return null; }
    this.ipConns.set(iph, (this.ipConns.get(iph) || 0) + 1);
    return new Peer(this, ws, iph);
  }
  /* ---- admin / http-ish API ---- */
  adminOk(k) { return !!this.ADMIN_KEY && typeof k === 'string' && k === this.ADMIN_KEY; }
  async admin(act, method, body, key) {
    if (!this.adminOk(key)) return [401, { error: 'unauthorized' }];
    const db = this.db;
    if (act === 'stats') return [200, { online: this.clients.size, waiting: this.waiting.length, users: Object.keys(db.users).length, bans: Object.keys(db.bans).length, premium: Object.keys(db.premium).length, uptime: Math.round((now() - this.started) / 1000) }];
    if (act === 'reports') return [200, db.reports.slice(-100).reverse()];
    if (act === 'bans') return [200, Object.keys(db.bans).filter(k => this.activeBan(k)).map(k => ({ id: k, ...db.bans[k] }))];
    if (method !== 'POST') return [405, {}];
    const b = body || {};
    if (act === 'ban') { const uid = this.uidByPid[b.pid]; if (!uid) return [404, { error: 'unknown pid' }]; this.banUid(uid, Math.max(1, +b.hours || 24), b.reason || 'admin'); return [200, { ok: 1 }]; }
    if (act === 'unban') { delete db.bans[String(b.id)]; const u = db.users[String(b.id)]; if (u) delete db.bans['ip:' + u.ip]; this.save(); return [200, { ok: 1 }]; }
    if (act === 'premium') { const uid = this.uidByPid[b.pid]; if (!uid) return [404, { error: 'unknown pid' }]; db.premium[uid] = { plan: +b.days >= 300 ? 'yearly' : 'monthly', until: now() + Math.max(1, +b.days || 30) * 86400e3 }; this.save(); const c = this.clients.get(uid); if (c) c.send({ type: 'premium', premium: db.premium[uid] }); return [200, { ok: 1 }]; }
    return [404, {}];
  }
}

class Peer {
  constructor(core, ws, ip) {
    this.c = core; this.ws = ws; this.ip = ip; this.open = true; this.uid = null; this.pid = null; this.peer = null; this.room = null; this.f = null;
    this.hits = []; this.sig = 0; this.nonce = null; this.chain = Promise.resolve();
    this.iph = null; this.iphP = core.pidOf('ip' + this.ip);
    ws.addEventListener('message', e => {
      const d = e.data; if (typeof d !== 'string') return; if (d.length > MAX_FRAME) return this.close();
      this.chain = this.chain.then(() => this.onText(d)).catch(() => {});
    });
    ws.addEventListener('close', () => this.onClose()); ws.addEventListener('error', () => this.onClose());
    this.chain = this.chain.then(async () => { this.iph = await this.iphP; const b = this.c.activeBan('ip:' + this.iph); if (b) { this.send({ type: 'banned', until: b.until, reason: b.reason }); this.close(); } });
  }
  send(o) { if (!this.open) return; try { this.ws.send(JSON.stringify(o)); } catch (e) {} }
  fail(code) { this.send({ type: 'error', code, fatal: true }); this.close(); }
  close() { if (!this.open) return; try { this.ws.close(1000); } catch (e) {} this.onClose(); }
  onClose() {
    if (!this.open) return; this.open = false; const c = this.c;
    const n = (c.ipConns.get(this.ip) || 1) - 1; if (n <= 0) c.ipConns.delete(this.ip); else c.ipConns.set(this.ip, n);
    c.waiting = c.waiting.filter(w => w !== this); this.leaveRoom(true);
    if (this.uid && c.clients.get(this.uid) === this) { c.clients.delete(this.uid); c.broadcastOnline(); }
  }
  leaveRoom(notify) { const p = this.peer; this.peer = null; this.room = null; if (!p) return; if (p.peer === this) { p.peer = null; p.room = null; if (notify) p.send({ type: 'left' }); } }
  rateOk() { const t = now(); this.hits = this.hits.filter(x => t - x < 10000); if (this.hits.length >= 30) return false; this.hits.push(t); return true; }
  async onText(txt) {
    let m; try { m = JSON.parse(txt); } catch (e) { return; }
    if (!m || typeof m.type !== 'string' || !this.open) return;
    if (m.type === 'hello') return this.hello(m);
    if (!this.uid) return;
    if (m.type === 'signal') {
      if (!this.peer || ++this.sig > 300) return;
      if (JSON.stringify(m.data || null).length > MAX_SIGNAL) return;
      return this.peer.send({ type: 'signal', data: m.data });
    }
    if (!this.rateOk()) return this.send({ type: 'error', code: 'rate' });
    const c = this.c;
    switch (m.type) {
      case 'queue': return this.queue(m);
      case 'cancel': c.waiting = c.waiting.filter(w => w !== this); return;
      case 'leave': return this.leaveRoom(true);
      case 'typing': if (this.peer) this.peer.send({ type: 'typing', on: !!m.on }); return;
      case 'msg': return this.msg(m);
      case 'block': return this.block();
      case 'unblock': c.db.blocks[this.uid] = (c.db.blocks[this.uid] || []).filter(p => p !== String(m.pid)); c.save(); return;
      case 'report': return this.report(m);
      case 'subscribe': return this.subscribe(m);
      case 'cancelsub': delete c.db.premium[this.uid]; c.save(); return this.send({ type: 'premium', premium: null });
    }
  }
  async hello(m) {
    if (this.uid) return; const c = this.c, db = c.db;
    const uid = String(m.uid || ''), key = String(m.key || '');
    if (!/^[a-z0-9-]{8,64}$/i.test(uid) || !/^[a-f0-9]{32,64}$/.test(key)) return this.fail('bad_hello');
    if (m.adult !== true) return this.fail('adult_required');
    const kh = await shaHex(key); let u = db.users[uid];
    if (u && u.kh !== kh) return this.fail('auth');
    if (!u) {
      if (c.POW_BITS > 0) {
        let solved = false;
        if (this.nonce && m.pow != null && typeof m.pow === 'string' && m.pow.length <= 24) solved = lead(await sha(this.nonce + m.pow)) >= c.POW_BITS;
        if (!solved) { this.nonce = rnd(8); return this.send({ type: 'challenge', nonce: this.nonce, bits: c.POW_BITS }); }
        this.nonce = null;
      }
      if (db.users[uid]) return this.fail('auth');
      const pid = await c.pidOf(uid);
      u = db.users[uid] = { kh, pid, ip: this.iph, adult: true, first: now(), seen: now() }; c.uidByPid[pid] = uid;
    }
    u.ip = this.iph; u.seen = now(); c.save();
    const b = c.activeBan(uid) || c.activeBan('ip:' + this.iph);
    if (b) { this.send({ type: 'banned', until: b.until, reason: b.reason }); return this.close(); }
    const old = c.clients.get(uid); if (old && old !== this) old.close();
    this.uid = uid; this.pid = u.pid; c.clients.set(uid, this);
    this.send({ type: 'hello', pid: this.pid, online: c.clients.size, premium: c.premiumOf(uid) }); c.broadcastOnline();
  }
  queue(m) {
    const c = this.c, f = m.f || {}, cc = x => /^[A-Z]{2}$/.test(x) ? x : '';
    this.leaveRoom(true); c.waiting = c.waiting.filter(w => w !== this);
    this.f = {
      cc: cc(f.cc), hide: !!f.hide, av: Math.max(0, Math.min(30, f.av | 0)),
      g: ['male', 'female'].includes(f.g) ? f.g : 'none', target: f.target === 'ALL' ? 'ALL' : (cc(f.target) || 'ALL'),
      want: ['male', 'female'].includes(f.want) && c.premiumOf(this.uid) ? f.want : 'any',
      lang: String(f.lang || '').slice(0, 8), ctype: ['text', 'image', 'voice', 'video'].includes(f.ctype) ? f.ctype : 'text'
    };
    this.send({ type: 'queued' });
    if (!c.tryMatch(this)) c.waiting.push(this);
  }
  async msg(m) {
    const c = this.c, peer = this.peer, room = this.room; if (!peer) return; const out = { type: 'msg', t: now() };
    if (typeof m.img === 'string') {
      if (m.img.length > MAX_IMG || !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(m.img)) return;
      if (!(await c.imageAllowed(m.img))) return this.send({ type: 'error', code: 'image_rejected' });
      if (this.peer !== peer) return; out.img = m.img;
    } else if (typeof m.text === 'string') {
      const t = c.cleanText(m.text.trim().slice(0, MAX_TEXT)); if (!t) return; out.text = t; if (m.sticker) out.sticker = true;
      if (room) { room.log.push({ p: this.pid, t: out.t, text: t.slice(0, 200) }); if (room.log.length > 15) room.log.shift(); }
    } else return;
    peer.send(out);
  }
  block() { const c = this.c; if (!this.peer) return; const l = c.db.blocks[this.uid] || (c.db.blocks[this.uid] = []); if (!l.includes(this.peer.pid)) l.push(this.peer.pid); c.save(); this.leaveRoom(true); }
  report(m) {
    const c = this.c; if (!this.peer) return; const target = this.peer;
    const row = { ts: new Date().toISOString(), reporter: this.pid, reported: target.pid, reason: String(m.reason || '').slice(0, 20), details: String(m.details || '').slice(0, 500), snapshot: this.room ? this.room.log.slice() : [] };
    c.db.reports.push(row); if (c.db.reports.length > 300) c.db.reports.shift(); this.send({ type: 'ack', of: 'report' });
    const arr = (c.db.repc[target.pid] || []).filter(r => now() - r.ts < 86400e3); if (!arr.some(r => r.by === this.pid)) arr.push({ ts: now(), by: this.pid }); c.db.repc[target.pid] = arr; c.save();
    if (arr.length >= c.AUTO_BAN_REPORTS) c.banUid(target.uid, c.AUTO_BAN_HOURS, 'auto: multiple reports');
  }
  subscribe(m) {
    const c = this.c; if (!c.DEMO_PREMIUM) return this.send({ type: 'error', code: 'payment_not_configured' });
    const plan = m.plan === 'yearly' ? 'yearly' : 'monthly'; c.db.premium[this.uid] = { plan, until: now() + (plan === 'yearly' ? 365 : 30) * 86400e3 }; c.save();
    this.send({ type: 'premium', premium: c.db.premium[this.uid] });
  }
}
