// Bounce decoder and spam-word checker, using the open data in /data.
import { readFileSync } from 'node:fs';

const load = (f) => JSON.parse(readFileSync(new URL(`../data/${f}`, import.meta.url), 'utf8'));
const SMTP = load('smtp-errors.json');
const SPAM = load('spam-words.json');

// Find the most specific SMTP errors in a pasted bounce message.
export function explainBounce(text) {
  const t = String(text || '');
  const lower = t.toLowerCase();
  const scored = SMTP.errors.map((e) => {
    let score = 0;
    for (const m of e.match) { try { if (new RegExp(m, 'i').test(lower)) score += m.length > 10 ? 3 : 2; } catch { /* bad pattern */ } }
    if (e.enhanced && lower.includes(e.enhanced)) score += 2;
    if (new RegExp(`\\b${e.code}\\b`).test(t)) score += 1;
    const prov = e.provider.toLowerCase();
    if ((prov.includes('gmail') && /google|gmail/.test(lower)) || (prov.includes('outlook') && /outlook|hotmail|microsoft/.test(lower)) || (prov.includes('yahoo') && /yahoo|aol/.test(lower))) score += 2;
    return { e, score };
  }).filter((x) => x.score >= 3).sort((a, b) => b.score - a.score);
  const codes = [...new Set((t.match(/\b[245]\d\d[ -][245]\.\d{1,3}\.\d{1,3}\b/g) || []).map((c) => c.replace('-', ' ')))];
  return { codes, matches: scored.slice(0, 3).map(({ e }) => ({ ...e, type_info: SMTP.types[e.type] })) };
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Score the subject and body of an email for spam signals (100 = clean).
export function checkContent(subject = '', body = '') {
  const text = body.replace(/<style[\s\S]*?<\/style>/gi, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  const all = `${subject} ${text}`.toLowerCase();
  const hits = Object.entries(SPAM.categories).flatMap(([cat, list]) => list.filter((w) => new RegExp(`(^|[^a-z])${esc(w)}([^a-z]|$)`, 'i').test(all)).map((w) => ({ phrase: w, category: cat })));
  const issues = [];
  let score = 100;
  const pen = (n, m) => { score -= n; issues.push(m); };
  if (hits.length) pen(Math.min(35, hits.length * 5), `${hits.length} spam-trigger phrase${hits.length > 1 ? 's' : ''}.`);
  if (subject) {
    if (subject.length > 65) pen(5, 'Subject is longer than ~60 characters (cut on mobile).');
    if (/[A-Z]{4,}/.test(subject)) pen(10, 'WORDS IN CAPS in the subject.');
    if ((subject.match(/[!?]/g) || []).length > 1) pen(8, 'Several ! or ? in the subject.');
    if (/^(re|fwd?):/i.test(subject.trim())) pen(10, 'Fake "Re:/Fwd:" on a first email looks deceptive.');
    if ((subject.match(/[\u{1F300}-\u{1FAFF}]/gu) || []).length > 1) pen(4, 'Several emojis in the subject.');
  }
  const caps = (text.match(/\b[A-Z]{4,}\b/g) || []).length;
  if (caps > 3) pen(6, `${caps} words in ALL CAPS in the body.`);
  if ((text.match(/!/g) || []).length > 4) pen(5, 'Many exclamation marks.');
  const links = (body.match(/<a\b|https?:\/\//gi) || []).length;
  if (links > 4) pen(6, `${links} links: keep it to 1–3.`);
  if (new RegExp(SPAM.link_shorteners.map(esc).join('|'), 'i').test(body)) pen(12, 'Link shortener (bit.ly…), a strong spam signal.');
  const imgs = (body.match(/<img\b/gi) || []).length;
  const words = text.split(' ').filter(Boolean).length;
  if (imgs && words < 50) pen(10, 'Mostly images and little text.');
  if (words > 400) pen(4, 'Long email: shorter emails get more replies.');
  if (/<script|<form|<iframe/i.test(body)) pen(25, 'Scripts, forms or iframes get emails blocked.');
  return { score: Math.max(0, score), hits, issues, words, links };
}
