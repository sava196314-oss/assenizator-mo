/**
 * Cloudflare Pages — advanced mode (_worker.js).
 *
 * Зачем: сайт статический (Preact + Vite), а /sb/* — это same-origin прокси
 * к Supabase (мобильные операторы иногда блокируют *.supabase.co).
 * Раньше это делал Node.js-сервер на Timeweb Cloud (платно), теперь:
 *   - статику отдаёт CDN Cloudflare Pages через env.ASSETS;
 *   - /sb/rest|auth|functions|storage/v1/* проксирует этот Worker;
 *   - /sb/health возвращает {"ok":true,"proxy":"supabase",...}.
 *
 * Тариф Cloudflare Pages + Workers — бесплатный (лимит 100 000 запросов/сутки).
 * Секреты не хранятся: apikey/Authorization приходят от клиента как есть.
 * Переменная окружения (необязательно): SUPABASE_UPSTREAM.
 */

const DEFAULT_SUPABASE_UPSTREAM = 'https://lwueesfunjiswivlcwzq.supabase.co';
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB — как в старом Node/PHP прокси
const UPSTREAM_TIMEOUT_MS = 35_000;

const API_PREFIXES = ['/rest/v1/', '/auth/v1/', '/functions/v1/', '/storage/v1/'];
const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

// Служебные файлы из старого репозитория Timeweb — не отдаём наружу.
const HIDDEN_PATHS = new Set([
  '/server.js',
  '/package.json',
  '/sb/index.php',
  '/sb/.htaccess',
  '/_worker.js',
  '/_headers',
]);

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS',
  'Access-Control-Allow-Headers':
    'authorization, apikey, content-type, prefer, accept, x-client-info, x-supabase-api-version, range, x-upsert',
  'Access-Control-Expose-Headers': 'content-range, content-length, location, x-request-id',
  'Access-Control-Max-Age': '86400',
};

const SKIP_REQUEST_HEADERS = new Set([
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

const SKIP_RESPONSE_HEADERS = new Set([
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

function jsonResponse(status, payload, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Access-Control-Allow-Origin': '*',
      ...extraHeaders,
    },
  });
}

function notFoundText() {
  return new Response('Not found', {
    status: 404,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function toUpstreamPath(pathname) {
  if (pathname === '/sb' || pathname === '/sb/') return null;
  if (!pathname.startsWith('/sb/')) return null;
  const path = pathname.slice(3); // убираем "/sb"
  if (path === '/health' || path === '/health/') return '/health';
  return API_PREFIXES.some((prefix) => path.startsWith(prefix)) ? path : null;
}

async function handleProxy(request, env, url) {
  const method = (request.method || 'GET').toUpperCase();

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const upstreamPath = toUpstreamPath(url.pathname);

  if (upstreamPath === '/health') {
    return jsonResponse(200, {
      ok: true,
      proxy: 'supabase',
      time: Math.floor(Date.now() / 1000),
    });
  }

  if (!upstreamPath) {
    return jsonResponse(404, {
      ok: false,
      error: 'not_found',
      message: 'Разрешены только пути Supabase API',
    });
  }

  if (!ALLOWED_METHODS.has(method)) {
    return jsonResponse(405, { ok: false, error: 'method_not_allowed' });
  }

  const declaredLength = Number(request.headers.get('content-length') || 0);
  if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_BYTES) {
    return jsonResponse(413, { ok: false, error: 'payload_too_large' });
  }

  let body;
  if (method !== 'GET' && method !== 'HEAD') {
    try {
      const buffer = await request.arrayBuffer();
      if (buffer.byteLength > MAX_BODY_BYTES) {
        return jsonResponse(413, { ok: false, error: 'payload_too_large' });
      }
      body = buffer.byteLength > 0 ? buffer : undefined;
    } catch {
      return jsonResponse(400, { ok: false, error: 'bad_request' });
    }
  }

  const headers = new Headers();
  request.headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (SKIP_REQUEST_HEADERS.has(lower)) return;
    if (lower.startsWith('cf-') || lower.startsWith('x-forwarded-') || lower === 'x-real-ip') return;
    headers.set(name, value);
  });
  headers.set('accept-encoding', 'identity');

  const upstreamBase = String((env && env.SUPABASE_UPSTREAM) || DEFAULT_SUPABASE_UPSTREAM).replace(/\/+$/, '');
  const target = `${upstreamBase}${upstreamPath}${url.search}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  let upstream;
  try {
    upstream = await fetch(target, {
      method,
      headers,
      body,
      redirect: 'manual',
      signal: controller.signal,
    });
  } catch {
    return jsonResponse(502, {
      ok: false,
      error: 'upstream_unreachable',
      message: 'Прокси сайта не смог связаться с Supabase',
    });
  } finally {
    clearTimeout(timer);
  }

  const responseHeaders = new Headers();
  upstream.headers.forEach((value, name) => {
    if (SKIP_RESPONSE_HEADERS.has(name.toLowerCase())) return;
    responseHeaders.append(name, value);
  });
  responseHeaders.set('Access-Control-Allow-Origin', '*');
  responseHeaders.set('Access-Control-Expose-Headers', 'content-range, content-length, location, x-request-id');
  responseHeaders.set('Cache-Control', 'no-store');
  responseHeaders.set('X-Content-Type-Options', 'nosniff');

  return new Response(method === 'HEAD' ? null : upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (pathname === '/sb' || pathname === '/sb/' || pathname.startsWith('/sb/')) {
      return handleProxy(request, env, url);
    }

    if (HIDDEN_PATHS.has(pathname) || pathname.startsWith('/functions/')) {
      return notFoundText();
    }

    // Cloudflare Pages по умолчанию делает 308 с /driver-sim.html на /driver-sim.
    // Для PWA это ломает scope service worker и start_url, поэтому отдаём страницу
    // по исходному адресу /driver-sim.html, подменяя путь только для ASSETS.
    if (pathname === '/driver-sim.html') {
      const assetUrl = new URL(url);
      assetUrl.pathname = '/driver-sim';
      return env.ASSETS.fetch(new Request(assetUrl.toString(), request));
    }

    // Service worker должен обновляться сразу, а не жить 4 часа в кэше браузера.
    if (pathname === '/driver-sw.js') {
      const res = await env.ASSETS.fetch(request);
      const headers = new Headers(res.headers);
      headers.set('Cache-Control', 'no-cache');
      return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
    }

    // Вся остальная статика (index.html, assets/*, driver-sim.html, иконки) — из CDN Pages.
    return env.ASSETS.fetch(request);
  },
};
