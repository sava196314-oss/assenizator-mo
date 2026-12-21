<?php
/**
 * Same-origin прокси к Supabase.
 *
 * Зачем: на части мобильных операторов прямой доступ к *.supabase.co
 * блокируется или зависает. Сайт обращается к /sb/..., а этот скрипт
 * пересылает запрос в Supabase уже с сервера хостинга.
 *
 * Требования: PHP 7.4+ с расширением cURL и включённым mod_rewrite
 * (см. .htaccess рядом). Секреты здесь не хранятся: apikey/Authorization
 * приходят от клиента и передаются в Supabase как есть.
 */

declare(strict_types=1);

ini_set('display_errors', '0');
error_reporting(E_ALL);

const SUPABASE_UPSTREAM = 'https://lwueesfunjiswivlcwzq.supabase.co';
const MAX_BODY_BYTES = 2097152; // 2 MiB
const ALLOWED_PREFIXES = [
    '/rest/v1/',
    '/auth/v1/',
    '/functions/v1/',
    '/storage/v1/',
    '/realtime/v1/',
];

function respond(int $status, string $body = '', array $headers = []): void
{
    http_response_code($status);
    foreach ($headers as $header) {
        header($header, false);
    }
    if ($status !== 204 && $status !== 304) {
        header('Content-Length: ' . strlen($body));
    }
    echo $body;
    exit;
}

function json_error(int $status, string $code, string $message = ''): void
{
    respond(
        $status,
        json_encode(['ok' => false, 'error' => $code, 'message' => $message], JSON_UNESCAPED_UNICODE),
        ['Content-Type: application/json; charset=utf-8', 'Cache-Control: no-store']
    );
}

$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

if ($method === 'OPTIONS') {
    respond(204, '', [
        'Access-Control-Allow-Origin: *',
        'Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS',
        'Access-Control-Allow-Headers: authorization, apikey, content-type, prefer, accept, x-client-info, x-supabase-api-version',
        'Access-Control-Max-Age: 86400',
    ]);
}

$uriPath = (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/');
$scriptName = str_replace('\\', '/', (string) ($_SERVER['SCRIPT_NAME'] ?? '/sb/index.php'));
$scriptDir = rtrim(str_replace('\\', '/', dirname($scriptName)), '/');
$path = $uriPath;

if ($scriptDir !== '' && $scriptDir !== '/' && strpos($path, $scriptDir) === 0) {
    $path = substr($path, strlen($scriptDir));
}
$path = preg_replace('#^/index\.php#', '', $path) ?: '/';
if ($path === '') {
    $path = '/';
}

// Проверка доступности прокси из браузера: /sb/health
if ($path === '/health' || $path === '/health/') {
    respond(
        200,
        json_encode(['ok' => true, 'proxy' => 'supabase', 'time' => time()]),
        ['Content-Type: application/json; charset=utf-8', 'Cache-Control: no-store']
    );
}

$allowed = false;
foreach (ALLOWED_PREFIXES as $prefix) {
    if (strpos($path, $prefix) === 0) {
        $allowed = true;
        break;
    }
}
if (!$allowed) {
    json_error(404, 'not_found', 'Разрешены только пути Supabase API');
}

if (!in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'], true)) {
    json_error(405, 'method_not_allowed');
}

if (!function_exists('curl_init')) {
    json_error(500, 'curl_missing', 'На хостинге не включено расширение PHP cURL');
}

$body = (string) file_get_contents('php://input');
if (strlen($body) > MAX_BODY_BYTES) {
    json_error(413, 'payload_too_large');
}

$query = (string) ($_SERVER['QUERY_STRING'] ?? '');
$target = SUPABASE_UPSTREAM . $path . ($query !== '' ? '?' . $query : '');

$headers = [];
if (function_exists('getallheaders')) {
    $incoming = getallheaders();
    if (is_array($incoming)) {
        foreach ($incoming as $name => $value) {
            $headers[] = $name . ': ' . $value;
        }
    }
} else {
    foreach ($_SERVER as $key => $value) {
        if (strpos($key, 'HTTP_') === 0) {
            $name = str_replace('_', '-', substr($key, 5));
            $headers[] = $name . ': ' . $value;
        }
    }
    if (isset($_SERVER['CONTENT_TYPE'])) {
        $headers[] = 'Content-Type: ' . $_SERVER['CONTENT_TYPE'];
    }
}

$filtered = [];
$skip = [
    'host', 'connection', 'content-length', 'accept-encoding', 'origin',
    'referer', 'cookie', 'expect', 'transfer-encoding', 'upgrade',
];
foreach ($headers as $header) {
    $name = strtolower(trim(explode(':', $header, 2)[0]));
    if (in_array($name, $skip, true)) {
        continue;
    }
    $filtered[] = $header;
}
$filtered[] = 'Accept-Encoding: identity';
$filtered[] = 'Expect:';

$ch = curl_init($target);
if ($ch === false) {
    json_error(500, 'curl_init_failed');
}

$options = [
    CURLOPT_CUSTOMREQUEST => $method,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HEADER => true,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_CONNECTTIMEOUT => 10,
    CURLOPT_TIMEOUT => 35,
    CURLOPT_HTTPHEADER => $filtered,
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_SSL_VERIFYHOST => 2,
    CURLOPT_USERAGENT => 'Assenizator-Supabase-Proxy/1.0',
];
if ($method !== 'GET' && $method !== 'HEAD') {
    $options[CURLOPT_POSTFIELDS] = $body;
}
curl_setopt_array($ch, $options);

$raw = curl_exec($ch);
if ($raw === false) {
    $error = curl_error($ch);
    curl_close($ch);
    json_error(502, 'upstream_unreachable', $error);
}

$status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
$headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
curl_close($ch);

$rawHeaders = substr((string) $raw, 0, $headerSize);
$responseBody = substr((string) $raw, $headerSize);

// При 100 Continue upstream может прислать несколько блоков заголовков.
$blocks = preg_split("/\r\n\r\n/", trim($rawHeaders));
$lastBlock = is_array($blocks) && count($blocks) > 0 ? (string) end($blocks) : '';
$outHeaders = [];
$skipResponse = [
    'transfer-encoding', 'connection', 'content-length', 'content-encoding',
    'set-cookie', 'vary', 'access-control-allow-origin',
    'access-control-allow-headers', 'access-control-allow-methods',
    'access-control-expose-headers', 'access-control-max-age',
];
foreach (preg_split("/\r\n/", $lastBlock) ?: [] as $line) {
    if ($line === '' || stripos($line, 'HTTP/') === 0) {
        continue;
    }
    $parts = explode(':', $line, 2);
    if (count($parts) !== 2) {
        continue;
    }
    $name = trim($parts[0]);
    $value = trim($parts[1]);
    if ($name === '' || in_array(strtolower($name), $skipResponse, true)) {
        continue;
    }
    $outHeaders[] = $name . ': ' . $value;
}

$outHeaders[] = 'Access-Control-Allow-Origin: *';
$outHeaders[] = 'X-Content-Type-Options: nosniff';
$outHeaders[] = 'Cache-Control: no-store';

respond($status, (string) $responseBody, $outHeaders);
