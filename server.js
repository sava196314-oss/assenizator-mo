/**
 * Мини-сервер для Timeweb Cloud App Platform (backend, Node.js).
 *
 * Зачем: мобильные операторы блокируют прямой доступ к *.supabase.co,
 * поэтому сайт и прокси к Supabase должны работать на одном домене.
 * Этот сервер:
 *   - отдаёт статику сайта из своей папки (index.html, assets/, driver-sim.html);
 *   - проксирует /sb/rest/v1, /sb/auth/v1, /sb/functions/v1, /sb/storage/v1
 *     в Supabase (сервер хостинга имеет обычный доступ в интернет);
 *   - отдаёт /sb/health для проверки;
 *   - поддерживает CORS, если сайт открыт с другого домена.
 *
 * Запуск: node server.mjs (порт из переменной PORT, по умолчанию 3000).
 * Зависимостей нет, нужен Node.js 20+.
 */

import http from 'node:http';
import { createReadStream, existsSync, statSync } from 'node:fs';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(process.env.SITE_ROOT || fileURLToPath(new URL('.', import.meta.url)));
const SUPABASE = (process.env.SUPABASE_UPSTREAM || 'https://lwueesfunjiswivlcwzq.supabase.co').replace(/\/+$/, '');
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 35_000;

const API_PREFIXES = ['/rest/v1/', '/auth/v1/', '/functions/v1/', '/storage/v1/'];

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
};

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, text) {
  res.writeHead(status, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
    'Cache-Control': 'no-store',
  });
  res.end(text);
}

function corsPreflight(res) {
  res.writeHead(204, {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS',
    'Access-Control-Allow-Headers':
      'authorization, apikey, content-type, prefer, accept, x-client-info, x-supabase-api-version, range, x-upsert',
    'Access-Control-Expose-Headers': 'content-range, content-length, location, x-request-id',
    'Access-Control-Max-Age': '86400',
  });
  res.end();
}

function isApiPath(pathname) {
  return API_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/** Путь запроса -> путь в Supabase (без /sb). null — это не API. */
function toUpstreamPath(pathname) {
  let path = pathname;
  if (path === '/sb' || path === '/sb/') return null;
  if (path.startsWith('/sb/')) path = path.slice(3); // убираем "/sb"
  if (path === '/health' || path === '/health/') return '/__health__';
  return isApiPath(path) ? path : null;
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      const err = new Error('payload_too_large');
      err.code = 'PAYLOAD_TOO_LARGE';
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function proxyRequest(req, res, upstreamPath) {
  let body = null;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    try {
      body = await readBody(req);
    } catch (e) {
      if (e.code === 'PAYLOAD_TOO_LARGE') {
        sendJson(res, 413, { ok: false, error: 'payload_too_large' });
        return;
      }
      sendJson(res, 400, { ok: false, error: 'bad_request' });
      return;
    }
  }

  const headers = {};
  const skip = new Set([
    'host',
    'connection',
    'content-length',
    'accept-encoding',
    'origin',
    'referer',
    'cookie',
    'expect',
    'transfer-encoding',
    'upgrade',
    'sec-fetch-site',
    'sec-fetch-mode',
    'sec-fetch-dest',
  ]);
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined || skip.has(name)) continue;
    headers[name] = Array.isArray(value) ? value.join(', ') : value;
  }
  headers['accept-encoding'] = 'identity';

  const queryIndex = req.url.indexOf('?');
  const query = queryIndex >= 0 ? req.url.slice(queryIndex) : '';
  const target = `${SUPABASE}${upstreamPath}${query}`;

  let upstream;
  try {
    upstream = await fetch(target, {
      method: req.method,
      headers,
      body: body && body.length > 0 ? body : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch (e) {
    console.error('[proxy] upstream error', req.method, upstreamPath, e?.name, e?.message);
    sendJson(res, 502, {
      ok: false,
      error: 'upstream_unreachable',
      message: 'Сервер сайта не смог связаться с Supabase',
    });
    return;
  }

  const responseHeaders = {};
  const skipResponse = new Set([
    'transfer-encoding',
    'connection',
    'content-encoding',
    'content-length',
    'set-cookie',
    'vary',
    'access-control-allow-origin',
    'access-control-allow-headers',
    'access-control-allow-methods',
    'access-control-expose-headers',
    'access-control-max-age',
  ]);
  upstream.headers.forEach((value, name) => {
    if (!skipResponse.has(name)) responseHeaders[name] = value;
  });
  responseHeaders['Access-Control-Allow-Origin'] = '*';
  responseHeaders['Access-Control-Expose-Headers'] = 'content-range, content-length, location, x-request-id';
  responseHeaders['Cache-Control'] = 'no-store';
  responseHeaders['X-Content-Type-Options'] = 'nosniff';

  const buffer = Buffer.from(await upstream.arrayBuffer());
  responseHeaders['Content-Length'] = String(buffer.length);
  res.writeHead(upstream.status, responseHeaders);
  if (req.method === 'HEAD') res.end();
  else res.end(buffer);
}

function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendText(res, 405, 'Method not allowed');
    return;
  }

  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    sendText(res, 400, 'Bad request');
    return;
  }
  if (decoded.includes('\0')) {
    sendText(res, 400, 'Bad request');
    return;
  }

  let relative = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  let filePath = resolve(ROOT, normalize(relative));
  if (filePath !== ROOT && !filePath.startsWith(ROOT + sep)) {
    sendText(res, 403, 'Forbidden');
    return;
  }

  if (!existsSync(filePath) || !statSync(filePath).isFile()) {
    // Для путей с расширением (js/css/map/png) не подменяем на index.html.
    if (extname(decoded)) {
      sendText(res, 404, 'Not found');
      return;
    }
    relative = 'index.html';
    filePath = join(ROOT, relative);
  }

  if (!existsSync(filePath) || !statSync(filePath).isFile()) {
    sendText(res, 404, 'Not found');
    return;
  }

  const stat = statSync(filePath);
  const ext = extname(filePath).toLowerCase();
  const isHtml = ext === '.html';
  const isNoCacheFile = /^(driver-sw\.js|driver\.webmanifest)$/.test(relative);
  const isHashedAsset = relative.startsWith('assets/') && /-[A-Za-z0-9_-]{8,}\.(js|css|map)$/.test(relative);

  res.writeHead(200, {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Content-Length': stat.size,
    'Cache-Control': isHashedAsset
      ? 'public, max-age=31536000, immutable'
      : isHtml || isNoCacheFile
        ? 'no-cache'
        : 'public, max-age=3600',
    'X-Content-Type-Options': 'nosniff',
  });
  if (req.method === 'HEAD') {
    res.end();
    return;
  }
  createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    if (req.method === 'OPTIONS') {
      corsPreflight(res);
      return;
    }

    const upstreamPath = toUpstreamPath(pathname);
    if (upstreamPath === '/__health__') {
      sendJson(res, 200, { ok: true, proxy: 'supabase', time: Math.floor(Date.now() / 1000) });
      return;
    }
    if (upstreamPath) {
      await proxyRequest(req, res, upstreamPath);
      return;
    }
    if (pathname === '/sb' || pathname.startsWith('/sb/')) {
      sendJson(res, 404, { ok: false, error: 'not_found' });
      return;
    }

    serveStatic(req, res, pathname);
  } catch (e) {
    console.error('[server] error', e);
    if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'internal_error' });
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Assenizator site+proxy on http://${HOST}:${PORT}, root=${ROOT}, upstream=${SUPABASE}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
