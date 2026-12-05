#!/usr/bin/env node
// trackify-check: email deliverability checks from your terminal.
// https://github.com/trackify-email/trackify-check · by https://trackify.email
import { readFileSync, appendFileSync } from 'node:fs';
import { checkDomain } from '../src/checks.js';
import { explainBounce, checkContent } from '../src/content.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const color = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const bold = c(1), dim = c(2), red = c(31), green = c(32), yellow = c(33), orange = c('38;5;208'), cyan = c(36);
const ICON = { pass: green('✔'), warn: yellow('▲'), fail: red('✖') };
const out = (s = '') => process.stdout.write(`${s}\n`);

const HELP = `
${bold('trackify-check')} ${dim(`v${VERSION}`)}: email deliverability checks from your terminal

${bold('Usage')}
  trackify-check <domain>                 SPF, DKIM, DMARC, MX and blocklists, with a score
  trackify-check explain "<bounce text>"  Decode an SMTP bounce / error message
  trackify-check spam --subject "…" "<body>"   Spam-trigger check for an email's copy

${bold('Options')}
  --selector <name>   Extra DKIM selector to try (repeatable)
  --no-blacklist      Skip DNS blocklist lookups
  --min-score <n>     Exit with code 1 if the score is below n (for CI)
  --json              Machine-readable output
  --file <path>       Read the bounce or email body from a file (or pipe it on stdin)
  -v, --version       Show the version
  -h, --help          Show this help

${bold('Examples')}
  npx trackify-check yourcompany.com
  npx trackify-check yourcompany.com --selector s2048 --min-score 85
  npx trackify-check explain "550 5.7.26 This mail has been blocked because the sender is unauthenticated"
  cat email.html | npx trackify-check spam --subject "Quick question about your onboarding"

Free web tools: ${cyan('https://trackify.email/tools')}
`;

function parse(argv) {
  const o = { _: [], selectors: [], blacklist: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') o.json = true;
    else if (a === '--no-blacklist') o.blacklist = false;
    else if (a === '--github') o.github = true;
    else if (a === '--selector') o.selectors.push(argv[++i] || '');
    else if (a === '--min-score') o.min = Number(argv[++i]);
    else if (a === '--subject') o.subject = argv[++i] || '';
    else if (a === '--file') o.file = argv[++i];
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else o._.push(a);
  }
  return o;
}

async function stdin() {
  if (process.stdin.isTTY) return '';
  let s = '';
  for await (const chunk of process.stdin) s += chunk;
  return s;
}
const input = async (o) => (o.file ? readFileSync(o.file, 'utf8') : o._.slice(1).join(' ') || await stdin());

const scoreColor = (s) => (s >= 85 ? green : s >= 50 ? yellow : red);
const indent = (s, n = 5) => s.split('\n').map((l) => ' '.repeat(n) + l).join('\n');

function printDomain(r) {
  out();
  out(`  ${bold(orange('trackify-check'))}  ${bold(r.domain)}`);
  out();
  const names = { spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC', mx: 'MX', blacklists: 'Blocklists' };
  for (const [k, v] of Object.entries(r.checks)) {
    out(`  ${ICON[v.status]} ${bold(names[k].padEnd(10))} ${v.title}`);
    if (v.record && k !== 'blacklists') out(indent(v.record.length > 200 ? `${v.record.slice(0, 200)}…` : v.record).split('\n').map(dim).join('\n'));
    for (const n of v.notes || []) out(`     ${yellow('•')} ${n}`);
    if (v.fix) out(`     ${cyan('→')} ${v.fix}`);
  }
  out();
  const bar = 30; const fill = Math.round((r.score / 100) * bar);
  out(`  Score  ${bold(scoreColor(r.score)(`${r.score}/100`))}  ${scoreColor(r.score)('█'.repeat(fill))}${dim('░'.repeat(bar - fill))}  ${dim(r.grade)}`);
  out();
  out(dim('  DNS is half the story. Test a real email for spam, free:'));
  out(`  ${cyan('https://trackify.email/tools/email-deliverability-test')}`);
  out();
}

function githubSummary(r, min) {
  const sum = process.env.GITHUB_STEP_SUMMARY; const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) appendFileSync(outFile, `score=${r.score}\ngrade=${r.grade}\n`);
  if (!sum) return;
  const em = { pass: '✅', warn: '⚠️', fail: '❌' };
  const rows = Object.entries(r.checks).map(([k, v]) => `| ${em[v.status]} | **${k.toUpperCase()}** | ${v.title.replace(/\|/g, '\\|')} |`).join('\n');
  appendFileSync(sum, `### 📬 Email deliverability: \`${r.domain}\` scored **${r.score}/100**${Number.isFinite(min) ? ` (minimum ${min})` : ''}\n\n| | Check | Result |\n|---|---|---|\n${rows}\n\n<sub>Checked with [trackify-check](https://github.com/trackify-email/trackify-check) · test a real email for spam at [trackify.email](https://trackify.email/tools/email-deliverability-test)</sub>\n`);
}

async function main() {
  const o = parse(process.argv.slice(2));
  if (o.version) return out(VERSION);
  if (o.help || !o._.length) { out(HELP); return; }
  const cmd = o._[0];

  if (cmd === 'explain') {
    const text = await input(o);
    if (!text.trim()) throw new Error('Paste the bounce text: trackify-check explain "550 5.1.1 …"');
    const r = explainBounce(text);
    if (o.json) return out(JSON.stringify(r, null, 2));
    out();
    if (!r.matches.length) {
      out(`  ${yellow('▲')} No known error matched${r.codes.length ? ` (found ${r.codes.join(', ')})` : ''}.`);
      out(`     Try the full decoder: ${cyan('https://trackify.email/tools/smtp-error-codes')}`);
    }
    for (const e of r.matches) {
      out(`  ${bold(orange(`${e.code} ${e.enhanced || ''}`.trim()))}  ${bold(e.title)}  ${dim(`(${e.provider})`)}`);
      out(`  ${e.type === 'hard' ? red(e.type_info.label) : yellow(e.type_info.label)}: ${e.type_info.advice}`);
      out(indent(e.meaning, 2));
      out(`  ${bold('Causes')}`); e.causes.forEach((x) => out(`   • ${x}`));
      out(`  ${bold('Fix')}`); e.fixes.forEach((x) => out(`   ${green('→')} ${x}`));
      out(`  ${dim(e.url)}`);
      out();
    }
    return;
  }

  if (cmd === 'spam') {
    const body = await input(o);
    if (!body.trim() && !o.subject) throw new Error('Give the email: trackify-check spam --subject "…" "body text" (or --file email.html)');
    const r = checkContent(o.subject || '', body);
    if (o.json) return out(JSON.stringify(r, null, 2));
    out();
    out(`  Content score  ${bold(scoreColor(r.score)(`${r.score}/100`))}  ${dim(`${r.words} words, ${r.links} links`)}`);
    for (const i of r.issues) out(`  ${yellow('▲')} ${i}`);
    if (r.hits.length) out(`  ${bold('Trigger phrases')}  ${r.hits.map((h) => `${yellow(h.phrase)} ${dim(h.category)}`).join(' · ')}`);
    if (!r.issues.length) out(`  ${green('✔')} No spam signals in the copy.`);
    out();
    out(dim('  Words are one signal. Send one real email to test, free:'));
    out(`  ${cyan('https://trackify.email/tools/email-deliverability-test')}`);
    out();
    if (Number.isFinite(o.min) && r.score < o.min) process.exitCode = 1;
    return;
  }

  const r = await checkDomain(cmd, { selectors: o.selectors, blacklists: o.blacklist });
  if (o.json) out(JSON.stringify(r, null, 2)); else printDomain(r);
  if (o.github) githubSummary(r, o.min);
  if (Number.isFinite(o.min) && r.score < o.min) {
    if (!o.json) out(red(`  Score ${r.score} is below the minimum of ${o.min}.\n`));
    process.exitCode = 1;
  }
}

main().catch((e) => { process.stderr.write(`${red('Error:')} ${e.message}\n`); process.exitCode = 2; });
