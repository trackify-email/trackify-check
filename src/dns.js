// DNS helpers: the system resolver first, DNS-over-HTTPS (Cloudflare) as a fallback
// for networks where UDP DNS is filtered. Every lookup resolves to [] on failure.
import { promises as dns } from 'node:dns';

const TIMEOUT = 6000;
const withTimeout = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), TIMEOUT))]);
const TYPES = { A: 1, CNAME: 5, MX: 15, TXT: 16 };

async function doh(name, type) {
  try {
    const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(TIMEOUT),
    });
    const j = await r.json();
    return (j.Answer || []).filter((a) => a.type === TYPES[type]).map((a) => {
      if (type === 'TXT') return a.data.replace(/^"|"$/g, '').replace(/"\s*"/g, '');
      if (type === 'MX') { const [prio, host] = a.data.split(/\s+/); return { priority: Number(prio), exchange: host.replace(/\.$/, '') }; }
      return a.data.replace(/\.$/, '');
    });
  } catch { return []; }
}

const NOT_FOUND = new Set(['ENOTFOUND', 'ENODATA', 'ENOTIMP', 'ESERVFAIL_NONE']);

async function lookup(name, type, { dohFallback = true } = {}) {
  try {
    if (type === 'TXT') return (await withTimeout(dns.resolveTxt(name))).map((parts) => parts.join(''));
    if (type === 'MX') return (await withTimeout(dns.resolveMx(name))).map((m) => ({ priority: m.priority, exchange: m.exchange.replace(/\.$/, '') }));
    if (type === 'CNAME') return await withTimeout(dns.resolveCname(name));
    return await withTimeout(dns.resolve4(name));
  } catch (e) {
    if (NOT_FOUND.has(e.code)) return [];
    return dohFallback ? doh(name, type) : [];
  }
}

export const txt = (name) => lookup(name, 'TXT');
export const mx = (name) => lookup(name, 'MX');
export const cname = (name) => lookup(name, 'CNAME');
export const a = (name) => lookup(name, 'A');
// Blocklists must be asked through the system resolver: several lists refuse
// public resolvers such as Cloudflare or Google, which would make the answer meaningless.
// Returns null when the list could not be asked (timeout, refused), so it is never reported as "clean".
export async function dnsbl(name) {
  try { return await withTimeout(dns.resolve4(name)); } catch (e) { return NOT_FOUND.has(e.code) ? [] : null; }
}

// false only when DNS says the domain does not exist at all (NXDOMAIN).
export async function exists(name) {
  try { await withTimeout(dns.resolveSoa(name)); return true; } catch (e) { return e.code !== 'ENOTFOUND'; }
}
