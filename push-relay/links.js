import { statsStub } from './stats.js';

export const BUILTIN_DANGEROUS_HOSTS = [
  'snapshare.chat',
  'sahibndn.io',
  'e5.malaymoil.com',
  'malaymoil.com',
  'static.cdncounter.net',
  'cdncounter.net',
  'sqwas.shapelie.com',
  'shapelie.com',
  '62.72.21.10',
  '72.60.98.48',
];

const LIST_TTL_MS = 5 * 60 * 1000;
let cachedList = null;
let cachedAt = 0;

export function normalizeHost(value) {
  let host = String(value || '').trim().toLowerCase();
  host = host.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[\/?#].*$/, '').replace(/^.*@/, '').replace(/:\d+$/, '').replace(/\.+$/, '');
  if (host.startsWith('www.')) {
    host = host.slice(4);
  }
  if (!/^[a-z0-9.-]{1,253}$/.test(host) || !host.includes('.') || host.startsWith('.') || host.includes('..')) {
    return '';
  }
  return host;
}

export async function hostHash(host) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('ayugram-link|' + host));
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function storedHosts(env) {
  const stub = statsStub(env);
  if (!stub) {
    return [];
  }
  try {
    const response = await stub.fetch('https://stats.ayugram.invalid/linkblock');
    if (!response.ok) {
      return [];
    }
    const list = await response.json();
    return Array.isArray(list) ? list.map((item) => normalizeHost(item && item.host)).filter(Boolean) : [];
  } catch {
    return [];
  }
}

async function dangerousHashes(env) {
  const now = Date.now();
  if (cachedList && now - cachedAt < LIST_TTL_MS) {
    return cachedList;
  }
  const hosts = [...new Set([...BUILTIN_DANGEROUS_HOSTS, ...(await storedHosts(env))])];
  cachedList = await Promise.all(hosts.map(hostHash));
  cachedAt = now;
  return cachedList;
}

export function resetLinkCache() {
  cachedList = null;
  cachedAt = 0;
}

function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

export async function handleLinks(request, env, url) {
  if (request.method === 'GET' && url.pathname === '/links/check') {
    const prefixes = String(url.searchParams.get('p') || '').toLowerCase().split(',').filter((value) => /^[0-9a-f]{8}$/.test(value)).slice(0, 8);
    if (!prefixes.length) {
      return json(400, { error: 'bad request' });
    }
    const hashes = await dangerousHashes(env);
    return json(200, { hashes: hashes.filter((hash) => prefixes.some((prefix) => hash.startsWith(prefix))) });
  }
  if (request.method === 'GET' && url.pathname === '/links/ip') {
    const ip = request.headers.get('cf-connecting-ip') || '';
    const country = (request.cf && request.cf.country) || request.headers.get('cf-ipcountry') || '';
    return json(200, { ip, country: /^[A-Z]{2}$/.test(country) ? country : '' });
  }
  return json(404, { error: 'not found' });
}
