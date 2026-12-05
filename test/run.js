// Offline tests (no network): record parsing, bounce decoding and content scoring.
import assert from 'node:assert/strict';
import { analyzeSpf, analyzeDmarc } from '../src/checks.js';
import { explainBounce, checkContent } from '../src/content.js';

let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`✔ ${name}`); };

t('SPF: valid record passes', () => assert.equal(analyzeSpf(['v=spf1 include:_spf.google.com ~all']).status, 'pass'));
t('SPF: missing record fails', () => assert.equal(analyzeSpf(['google-site-verification=x']).status, 'fail'));
t('SPF: two records fail', () => assert.equal(analyzeSpf(['v=spf1 -all', 'v=spf1 ~all']).status, 'fail'));
t('SPF: +all fails', () => assert.equal(analyzeSpf(['v=spf1 +all']).status, 'fail'));
t('SPF: more than 10 lookups fails', () => assert.equal(analyzeSpf([`v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:s${i}.example.com`).join(' ')} ~all`]).status, 'fail'));
t('DMARC: p=reject passes', () => assert.equal(analyzeDmarc(['v=DMARC1; p=reject; rua=mailto:d@example.com']).status, 'pass'));
t('DMARC: p=none warns', () => assert.equal(analyzeDmarc(['v=DMARC1; p=none']).status, 'warn'));
t('DMARC: missing fails', () => assert.equal(analyzeDmarc([]).status, 'fail'));
t('Bounce: Gmail 5.7.26 decoded', () => assert.equal(explainBounce('550 5.7.26 This mail has been blocked because the sender is unauthenticated').matches[0].enhanced, '5.7.26'));
t('Bounce: user unknown decoded as hard', () => assert.equal(explainBounce('550 5.1.1 The email account that you tried to reach does not exist').matches[0].type, 'hard'));
t('Content: clean copy scores 100', () => assert.equal(checkContent('Quick question about onboarding', 'Hi Anna, do you have 10 minutes on Thursday?').score, 100));
t('Content: spammy copy scores low', () => assert.ok(checkContent('FREE!!! ACT NOW', 'Click here to earn extra cash https://bit.ly/x').score < 60));
console.log(`\n${n} tests passed`);
