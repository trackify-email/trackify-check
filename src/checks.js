// Domain email checks: SPF, DKIM, DMARC, MX and DNS blocklists.
// Same rules as the free checkers on https://trackify.email/tools.
import * as dns from './dns.js';


export const SELECTORS = ['google', 'selector1', 'selector2', 'k1', 'k2', 'k3', 's1', 's2', 'default', 'dkim', 'mail',
  'hostingermail-a', 'hostingermail-b', 'hostingermail-c', 'zoho', 'zmail', 'mxvault', 'pm', 'smtp', 'mandrill', 'sendgrid',
  'em', 'mailjet', 'amazonses', 'fm1', 'fm2', 'protonmail', 'protonmail2', 'everlytickey1', 'mailo', '20230601', '20221208', '20210112', '20161025', 'mta', 'mx', 'key1', 'key2', 'sig1', 'scph0521', 'cm', 'krs', 'mailchimp', 'hs1', 'hs2', 'turbo-smtp', 'mailgun', 'smtpapi', 'resend', 'postmark'];

const IP_LISTS = [['Spamhaus ZEN', 'zen.spamhaus.org'], ['SpamCop', 'bl.spamcop.net'], ['Barracuda', 'b.barracudacentral.org'],
  ['PSBL', 'psbl.surriel.com'], ['UCEPROTECT L1', 'dnsbl-1.uceprotect.net'], ['Mailspike', 'bl.mailspike.net'],
  ['NiX Spam', 'ix.dnsbl.manitu.net'], ['DroneBL', 'dnsbl.dronebl.org'], ['0spam', 'bl.0spam.org']];
const DOMAIN_LISTS = [['Spamhaus DBL', 'dbl.spamhaus.org'], ['SURBL', 'multi.surbl.org'], ['URIBL', 'multi.uribl.com']];

export const cleanDomain = (s) => String(s || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^.*@/, '').replace(/[/:?#].*$/, '').replace(/\.$/, '');
export const isDomain = (d) => /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d);

export function analyzeSpf(records) {
  const spf = records.filter((r) => /^v=spf1\b/i.test(r));
  if (!spf.length) return { status: 'fail', title: 'No SPF record', fix: 'Publish one TXT record at the root of your domain, e.g. "v=spf1 include:_spf.google.com ~all". Generator: https://trackify.email/tools/spf-record-generator' };
  if (spf.length > 1) return { status: 'fail', title: `${spf.length} SPF records (only one is allowed)`, record: spf.join('\n'), fix: 'Merge them into a single v=spf1 record. Several records make SPF fail.' };
  const r = spf[0];
  const lookups = (r.match(/\b(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)/gi) || []).length;
  const notes = [];
  let status = 'pass';
  if (/\+all\b/i.test(r)) { status = 'fail'; notes.push('"+all" lets anyone send as your domain. Use ~all or -all.'); }
  else if (/\?all\b/i.test(r)) { status = 'warn'; notes.push('"?all" is neutral and gives no protection. Use ~all or -all.'); }
  else if (!/[~-]all\b/i.test(r) && !/redirect=/i.test(r)) { status = 'warn'; notes.push('No "all" mechanism at the end. Add ~all.'); }
  if (lookups > 10) { status = 'fail'; notes.push(`${lookups} DNS lookups: the limit is 10, so SPF will fail. Flatten or remove includes.`); }
  else if (lookups > 8) { if (status === 'pass') status = 'warn'; notes.push(`${lookups} of 10 DNS lookups used, close to the limit.`); }
  if (/\bptr\b/i.test(r)) notes.push('"ptr" is deprecated. Remove it.');
  return { status, title: status === 'pass' ? 'SPF record found and valid' : 'SPF needs attention', record: r, notes, lookups };
}

export function analyzeDmarc(records) {
  const d = records.filter((r) => /^v=DMARC1\b/i.test(r));
  if (!d.length) return { status: 'fail', title: 'No DMARC record', fix: 'Add a TXT record at _dmarc.yourdomain: "v=DMARC1; p=none; rua=mailto:dmarc@yourdomain". Generator: https://trackify.email/tools/dmarc-record-generator' };
  if (d.length > 1) return { status: 'fail', title: 'More than one DMARC record', record: d.join('\n'), fix: 'Keep exactly one record.' };
  const r = d[0];
  const tag = (k) => (r.match(new RegExp(`(?:^|;)\\s*${k}\\s*=\\s*([^;]+)`, 'i')) || [])[1]?.trim();
  const p = (tag('p') || '').toLowerCase();
  const notes = [];
  let status = 'pass';
  if (!['none', 'quarantine', 'reject'].includes(p)) { status = 'fail'; notes.push('Missing or invalid p= policy.'); }
  if (p === 'none') { status = 'warn'; notes.push('Policy is "none": monitoring only. Move to quarantine or reject once all your senders pass.'); }
  if (!tag('rua')) notes.push('No rua= address, so you get no aggregate reports. Free monitoring: https://trackify.email/tools/dmarc-report-analyzer');
  if (tag('pct') && tag('pct') !== '100') notes.push(`Policy applies to only ${tag('pct')}% of failing mail.`);
  return { status, title: p ? `DMARC policy: ${p}` : 'DMARC record found', record: r, notes };
}

const hasKey = (r) => /(^|;)\s*p=[A-Za-z0-9+/=]{20,}/.test(r.replace(/\s+/g, ''));
const revoked = (r) => /(^|;)\s*p=\s*(;|$)/.test(r);

async function checkDkim(domain, extra = []) {
  const sels = [...new Set([...extra.map((s) => s.trim().toLowerCase()), ...SELECTORS].filter(Boolean))];
  // A domain that answers every selector (wildcard) would otherwise "pass" on all of them.
  const probe = await dns.txt(`tc${Math.random().toString(36).slice(2, 10)}._domainkey.${domain}`);
  const wildcard = probe.find(hasKey);
  const rows = await Promise.all(sels.map(async (s) => ({ selector: s, records: await dns.txt(`${s}._domainkey.${domain}`) })));
  const found = rows.map((r) => ({ selector: r.selector, record: r.records.find(hasKey) }))
    .filter((r) => r.record && (r.record !== wildcard || extra.includes(r.selector)));
  if (found.length) {
    return { status: 'pass', title: `DKIM key found on ${found.length} selector${found.length > 1 ? 's' : ''}: ${found.map((f) => f.selector).join(', ')}`, selectors: found.map((f) => f.selector), record: `${found[0].selector}._domainkey.${domain}  ${found[0].record.slice(0, 60)}${found[0].record.length > 60 ? '…' : ''}` };
  }
  if (rows.some((r) => r.records.some(revoked)) || probe.some(revoked)) {
    return { status: 'warn', title: 'DKIM keys are revoked (empty p=)', notes: ['The keys on common selectors are empty (revoked). Either the domain does not send email, or its active key uses another selector: run again with --selector <name>.'] };
  }
  return { status: 'warn', title: 'No DKIM key on common selectors', fix: 'Turn on DKIM in your email provider and publish the record it gives you. Using a custom selector? Run again with --selector <name>.' };
}

async function checkMx(domain) {
  const recs = (await dns.mx(domain)).sort((x, y) => x.priority - y.priority);
  if (recs.length === 1 && !recs[0].exchange) return { status: 'warn', title: 'Null MX: this domain does not accept email', notes: ['The domain says it receives no email (RFC 7505). Replies and bounces to it will fail.'], hosts: [] };
  return recs.length
    ? { status: 'pass', title: `${recs.length} mail server${recs.length > 1 ? 's' : ''}`, record: recs.map((m) => `${m.priority} ${m.exchange}`).join('\n'), hosts: recs.map((m) => m.exchange) }
    : { status: 'warn', title: 'No MX record', notes: ['This domain cannot receive email, so replies and bounces will fail.'], hosts: [] };
}

// 127.255.255.x = the list refuses this resolver; 127.0.0.1 = query error; any other 127.x = listed.
const refused = (ans) => ans.some((x) => x.startsWith('127.255.255.') || x === '127.0.0.1');

export async function checkBlacklists(domain, mxHosts = []) {
  const ips = [...new Set([
    ...(await dns.a(domain)).slice(0, 2),
    ...(await Promise.all(mxHosts.slice(0, 2).map((h) => dns.a(h)))).flat().slice(0, 2),
  ])].filter((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
  const ask = async (name, list, zone, checked) => {
    const ans = await dns.dnsbl(name);
    const status = ans === null || refused(ans) ? 'unknown' : ans.some((x) => x.startsWith('127.')) ? 'listed' : 'clean';
    return { list, zone, checked, status };
  };
  const results = await Promise.all([
    ...ips.flatMap((ip) => IP_LISTS.map(([n, z]) => ask(`${ip.split('.').reverse().join('.')}.${z}`, n, z, ip))),
    ...DOMAIN_LISTS.map(([n, z]) => ask(`${domain}.${z}`, n, z, domain)),
  ]);
  const listed = results.filter((r) => r.status === 'listed');
  const checked = results.filter((r) => r.status !== 'unknown').length;
  return {
    status: listed.length ? 'fail' : checked ? 'pass' : 'warn',
    title: listed.length ? `Listed on ${listed.length} blocklist${listed.length > 1 ? 's' : ''}: ${[...new Set(listed.map((r) => r.list))].join(', ')}` : checked ? `Not listed (${checked} checks on ${ips.length} IP${ips.length === 1 ? '' : 's'} and the domain)` : 'Blocklists could not be checked from this network',
    notes: results.some((r) => r.status === 'unknown') ? [`${results.filter((r) => r.status === 'unknown').length} lists refused or timed out from this network (common with public DNS and cloud runners).`] : [],
    fix: listed.length ? 'Find the cause (compromised account, bad list, spam complaints), fix it, then request delisting on each list’s website. Details: https://trackify.email/tools/blacklist-checker' : undefined,
    ips, results,
  };
}

// Score: SPF, DKIM, DMARC and MX are worth 25 points each (warn = 12).
// Each blocklist listing removes 15 points.
export async function checkDomain(input, { selectors = [], blacklists = true } = {}) {
  const domain = cleanDomain(input);
  if (!isDomain(domain)) throw new Error(`"${input}" is not a valid domain. Example: trackify-check yourcompany.com`);
  if (!(await dns.exists(domain))) throw new Error(`${domain} does not exist in DNS. Check the spelling.`);
  const [spfTxt, dmarcTxt, dkim, mxRes] = await Promise.all([dns.txt(domain), dns.txt(`_dmarc.${domain}`), checkDkim(domain, selectors), checkMx(domain)]);
  const spf = analyzeSpf(spfTxt);
  const dmarc = analyzeDmarc(dmarcTxt);
  const bl = blacklists ? await checkBlacklists(domain, mxRes.hosts) : null;
  const auth = [spf, dkim, dmarc, mxRes].reduce((s, r) => s + (r.status === 'pass' ? 25 : r.status === 'warn' ? 12 : 0), 0);
  const listings = bl ? new Set(bl.results.filter((r) => r.status === 'listed').map((r) => `${r.list}:${r.checked}`)).size : 0;
  const score = Math.max(0, auth - listings * 15);
  return { domain, score, grade: score >= 85 ? 'good' : score >= 50 ? 'needs work' : 'poor', checks: { spf, dkim, dmarc, mx: mxRes, ...(bl ? { blacklists: bl } : {}) }, checked_at: new Date().toISOString() };
}
