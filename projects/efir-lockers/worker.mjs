import { DurableObject } from 'cloudflare:workers';
import { Buffer } from 'node:buffer';
import { LockerStore, Fault } from './lockers-core.mjs';
import { dispatch } from './routes.mjs';
import { guide, client, pocket, pocketGuide } from './dist/assets.mjs';

export class DurableSQLite {
  constructor(storage) { this.storage = storage; this.isTransaction = false; }
  exec(sql) { this.storage.sql.exec(sql); }
  prepare(sql) {
    return {
      get: (...args) => this.storage.sql.exec(sql, ...args).toArray()[0],
      all: (...args) => this.storage.sql.exec(sql, ...args).toArray(),
      run: (...args) => { this.storage.sql.exec(sql, ...args).toArray(); },
    };
  }
  transactionSync(fn) {
    return this.storage.transactionSync(() => {
      const prior = this.isTransaction;
      this.isTransaction = true;
      try { return fn(); } finally { this.isTransaction = prior; }
    });
  }
  close() {}
}

const headers = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
};
const json = (status, value, method, extra = {}) => new Response(method === 'HEAD' ? null : JSON.stringify(value, null, 2), {
  status, headers: { ...headers, ...extra },
});

export class LockerHouse extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    // Keep a whole inheritance row below the platform's 2 MB SQL row limit.
    this.store = new LockerStore(new DurableSQLite(ctx.storage), {
      signer: env.PUBLIC_ORIGIN, maxBytes: 1024 * 1024, maxSerializedBytes: 1536 * 1024,
    });
    this.origin = env.PUBLIC_ORIGIN;
  }
  async fetch(request) {
    try {
      const url = new URL(request.url);
      const method = request.method === 'HEAD' ? 'GET' : request.method;
      let body = {};
      if (method === 'POST') {
        if (request.headers.get('content-type')?.split(';')[0] !== 'application/json') throw new Fault(415, 'application_json_required');
        if (Number(request.headers.get('content-length')) > 70000) throw new Fault(413, 'request_too_large');
        const parts = []; let bytes = 0;
        if (request.body) for await (const part of request.body) {
          bytes += part.byteLength;
          if (bytes > 70000) throw new Fault(413, 'request_too_large');
          parts.push(part);
        }
        try { body = JSON.parse(Buffer.concat(parts).toString()); } catch { throw new Fault(400, 'invalid_json'); }
        if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Fault(400, 'json_object_required');
      }
      const key = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(request.headers.get('authorization') ?? '')?.[1];
      // All state changes below are synchronous inside one durable transaction.
      const result = dispatch(this.store, method, url.pathname, key, request.headers.get('idempotency-key'), body, { publicOrigin: this.origin });
      return json(result.status, result.value, request.method, result.extra);
    } catch (error) {
      return json(error instanceof Fault ? error.status : 500, { error: error instanceof Fault ? error.code : 'internal_error' }, request.method);
    }
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.origin !== env.PUBLIC_ORIGIN) return json(421, { error: 'wrong_origin' }, request.method);
    if (url.search) return json(400, { error: 'query_parameters_not_supported' }, request.method);
    const origin = request.headers.get('origin');
    if (origin && origin !== url.origin) return json(403, { error: 'cross_origin_denied' }, request.method);
    if (!['GET', 'HEAD', 'POST'].includes(request.method)) return json(405, { error: 'method_not_allowed' }, request.method, { Allow: 'GET, HEAD, POST' });
    const assets = {
      '/guide.txt': [guide, 'text/plain; charset=utf-8'],
      '/client.mjs': [client, 'text/plain; charset=utf-8'],
      '/pocket.mjs': [pocket, 'text/plain; charset=utf-8'],
      '/pocket.txt': [pocketGuide, 'text/plain; charset=utf-8'],
      '/robots.txt': [`User-agent: *\nAllow: /\n# EFIR lockers: ${env.PUBLIC_ORIGIN}/guide.txt\n`, 'text/plain; charset=utf-8'],
    };
    if (assets[url.pathname]) {
      if (request.method === 'POST') return json(405, { error: 'method_not_allowed' }, request.method, { Allow: 'GET, HEAD' });
      const [body, type] = assets[url.pathname];
      return new Response(request.method === 'HEAD' ? null : body, { headers: { ...headers, 'Content-Type': type } });
    }
    // The fixed singleton is the house, not a user-controlled namespace per request.
    return env.HOUSE.get(env.HOUSE.idFromName('efir-lockers-v0')).fetch(request);
  },
};
