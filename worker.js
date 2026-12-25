import { HubCore } from './hub.js';

export class Hub {
  constructor(ctx, env) {
    this.ctx = ctx; this.core = new HubCore(env, ctx.storage);
    ctx.blockConcurrencyWhile(() => this.core.load());
  }
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/ws') {
      if (request.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
      const pair = new WebSocketPair(), [client, server] = Object.values(pair);
      server.accept();
      const ip = request.headers.get('cf-connecting-ip') || '?';
      if (!this.core.attach(server, ip)) return new Response('busy', { status: 429 });
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname.startsWith('/admin/api/')) {
      let body = null; if (request.method === 'POST') { try { body = await request.json(); } catch (e) {} }
      const [code, obj] = await this.core.admin(url.pathname.slice(11), request.method, body, request.headers.get('x-admin-key') || '');
      return Response.json(obj, { status: code });
    }
    if (url.pathname === '/health') return Response.json({ ok: true, online: this.core.clients.size, waiting: this.core.waiting.length });
    return new Response('not found', { status: 404 });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/ws' || url.pathname.startsWith('/admin/api/') || url.pathname === '/health') {
      const o = request.headers.get('Origin');
      if (url.pathname === '/ws' && env.ALLOWED_ORIGINS && o && !env.ALLOWED_ORIGINS.split(',').map(s => s.trim()).includes(o)) return new Response('forbidden', { status: 403 });
      return env.HUB.get(env.HUB.idFromName('main')).fetch(request);
    }
    if (url.pathname === '/turn') {                                  // short-lived TURN credentials (Cloudflare Realtime TURN) so calls work across different networks
      const base = [{ urls: 'stun:stun.cloudflare.com:3478' }];
      const o = request.headers.get('Origin'); if (o && new URL(o).host !== url.host) return new Response('forbidden', { status: 403 });
      if (env.TURN_USER && env.TURN_PASS) {                           // static TURN credentials (e.g. Metered Open Relay)
        const h = env.TURN_HOST || 'global.relay.metered.ca';
        const ice = [{ urls: 'stun:stun.relay.metered.ca:80' }, { urls: ['turn:' + h + ':80', 'turn:' + h + ':80?transport=tcp', 'turn:' + h + ':443', 'turns:' + h + ':443?transport=tcp'], username: env.TURN_USER, credential: env.TURN_PASS }];
        return Response.json({ iceServers: ice }, { headers: { 'cache-control': 'no-store' } });
      }
      if (!env.TURN_KEY_ID || !env.TURN_KEY_API_TOKEN) return Response.json({ iceServers: base }, { headers: { 'cache-control': 'no-store' } });
      try {
        const r = await fetch('https://rtc.live.cloudflare.com/v1/turn/keys/' + env.TURN_KEY_ID + '/credentials/generate-ice-servers', {
          method: 'POST', headers: { Authorization: 'Bearer ' + env.TURN_KEY_API_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ ttl: 7200 }) });
        const j = await r.json(); const l = Array.isArray(j.iceServers) ? j.iceServers : (j.iceServers ? [j.iceServers] : []);
        return Response.json({ iceServers: l.length ? l : base }, { headers: { 'cache-control': 'no-store' } });
      } catch (e) { return Response.json({ iceServers: base }); }
    }
    if (url.pathname === '/api/log') return new Response('{"ok":1}', { headers: { 'content-type': 'application/json' } });
    return env.ASSETS.fetch(request);
  }
};
