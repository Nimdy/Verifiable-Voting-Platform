/**
 * Real Chromium journeys. VVP_ORIGIN defaults to the dev server on 127.0.0.1:5174.
 * Set it to the edge when the election services are the hardened containers.
 * The page encrypts with Rust/WASM. This does not claim software independence.
 * It is not part of the default npm test.
 */
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = fileURLToPath(new URL('../../..', import.meta.url));
const py = path.join(repo, 'verifier/.venv/bin/python');
const verifier = path.join(repo, 'verifier/vvp-verify-py/vvp_verify.py');
const chrome = process.env.VVP_CHROME ?? path.join(homedir(), '.cache/ms-playwright/chromium-1248/chrome-linux64/chrome');
const pwPath = process.env.VVP_PLAYWRIGHT ?? '/tmp/vvp-pw/node_modules/playwright-core/index.js';
const pw = (await import(pwPath)).default;
const origin = process.env.VVP_ORIGIN ?? 'http://127.0.0.1:5174';

const browser = await pw.chromium.launch({ executablePath: chrome, args: ['--no-sandbox'] });
const failures = [];

function fail(message) {
  failures.push(message);
  console.error(message);
}

async function open(viewport) {
  const page = await browser.newPage({ viewport });
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.setDefaultTimeout(90000);
  await page.goto(origin + '/', { waitUntil: 'networkidle' });
  return { page, errors };
}

async function createElection(page, { contest, candidates, trustees, threshold, method, hierarchical }) {
  await page.getByRole('button', { name: 'Elections', exact: true }).click();
  await page.getByLabel('Contest', { exact: true }).fill(contest);
  const box = page.getByRole('checkbox');
  if (hierarchical) {
    if (!(await box.isChecked())) await box.check();
  } else if (await box.isChecked()) {
    await box.uncheck();
  }
  if (!hierarchical) {
    await page.getByLabel('Candidates, comma-separated').fill(candidates);
    await page.getByLabel('Counting').selectOption(method);
  }
  await page.getByLabel('Trustees').fill(String(trustees));
  await page.getByLabel('Threshold').fill(String(threshold));
  await page.getByRole('button', { name: 'Create election' }).click();
  const info = page.locator('p.text-pass', { hasText: /Created [0-9a-f]{16}/ });
  await info.waitFor();
  const text = await info.innerText();
  const id = text.match(/Created ([0-9a-f]{16})/)?.[1];
  if (!id) throw new Error(`create did not return an id: ${text}`);
  return id;
}

async function advance(page, phase) {
  await page.getByRole('button', { name: 'Administration', exact: true }).click();
  const button = page.getByRole('button', { name: `Advance to ${phase}` });
  await button.click();
  const phaseText = page.getByText(`Phase ${phase}.`);
  const alert = page.getByRole('alert');
  await phaseText.or(alert).waitFor();
  if (await alert.isVisible()) throw new Error(`advance to ${phase}: ${await alert.innerText()}`);
}

async function enroll(page) {
  await advance(page, 'registration');
  const token = await issueAda(page);
  await claim(page, token);
  await advance(page, 'opening');
  await advance(page, 'casting');
}

async function issueAda(page) {
  await page.getByRole('button', { name: 'Administration', exact: true }).click();
  await page.getByLabel('Voter ids, one per line').fill('ada');
  await page.getByRole('button', { name: 'Issue pickup tokens' }).click();
  const row = page.locator('ul.font-mono li').filter({ hasText: /^ada\s+[0-9a-f]{32}$/ }).first();
  await row.waitFor();
  const token = (await row.innerText()).trim().split(/\s+/)[1];
  if (!/^[0-9a-f]{32}$/.test(token ?? '')) throw new Error(`pickup token was not shown: ${await row.innerText()}`);
  return token;
}

async function claim(page, token) {
  await page.getByRole('button', { name: 'Voting', exact: true }).click();
  await page.getByText('Rust/WASM vvp-ristretto-1 loaded').waitFor();
  await page.getByLabel('Voter id').fill('ada');
  await page.getByLabel('Pickup token').fill(token);
  await page.getByRole('button', { name: 'Create credential and claim' }).click();
  await page.getByText('Credential created in this browser').waitFor();
}

async function plurality(page, label) {
  const id = await createElection(page, {
    contest: `${label} chair`,
    candidates: 'Ada, Grace',
    trustees: 1,
    threshold: 1,
    method: 'plurality',
    hierarchical: false,
  });
  await enroll(page);
  await page.getByRole('button', { name: 'Voting', exact: true }).click();
  await page.getByText('Rust/WASM vvp-ristretto-1 loaded').waitFor();
  await page.getByRole('button', { name: 'Vote Ada' }).click();
  await page.getByText('Encrypted ballot accepted').waitFor();
  const accepted = await page.locator('p.text-pass').innerText();
  const hash = accepted.match(/Signed acceptance ([0-9a-f]{64})/)?.[1];
  if (!hash) throw new Error(`acceptance hash missing: ${accepted}`);
  if (accepted.toLowerCase().includes('choice 0') || accepted.includes(' voted for Ada')) {
    throw new Error('the acceptance note revealed the choice');
  }
  await page.getByRole('button', { name: 'Challenge a ballot for Ada' }).click();
  await page.getByText('That ballot id is now spoiled and cannot be cast.').waitFor();
  const challenge = await page.locator('p.text-pass').innerText();
  if (!challenge.includes('honest audit true') || !challenge.includes('lied claim false')) {
    throw new Error(`challenge result was unexpected: ${challenge}`);
  }
  await advance(page, 'closed');
  await page.getByRole('button', { name: 'Bulletin', exact: true }).click();
  await page.waitForFunction(() => {
    const input = document.querySelector('input.font-mono');
    return input instanceof HTMLInputElement && /^[0-9a-f]{64}$/.test(input.value);
  });
  await page.getByRole('button', { name: 'Check inclusion' }).click();
  await page.getByText('Included: true').waitFor();
  const inclusion = await page.locator('pre').innerText();
  if (!inclusion.includes('This browser hashed the returned payload and it matches the acceptance hash.')) {
    throw new Error(`inclusion did not hash the payload: ${inclusion}`);
  }
  await advance(page, 'tallying');
  await page.getByRole('button', { name: 'Trustees', exact: true }).click();
  await page.getByRole('button', { name: 'Run tally' }).click();
  await page.getByText('Tally 1, 0').waitFor();
  await page.getByRole('button', { name: 'Verification', exact: true }).click();
  await page.getByRole('button', { name: 'Verify published tally' }).click();
  await page.getByText('Pass —').first().waitFor();
  const transcript = await page.evaluate(async (electionId) => {
    const response = await fetch(`/api/elections/${electionId}/transcript?download=1`);
    if (!response.ok) throw new Error(`transcript ${response.status}`);
    return response.text();
  }, id);
  const path = `/tmp/vvp-browser-${id}.json`;
  writeFileSync(path, transcript);
  const verified = spawnSync(py, [verifier, path], { encoding: 'utf8' });
  if (verified.status !== 0) throw new Error(verified.stderr || verified.stdout || 'python verifier rejected the browser transcript');
  return id;
}

async function hierarchical(page) {
  const id = await createElection(page, {
    contest: 'Browser club',
    candidates: '',
    trustees: 1,
    threshold: 1,
    method: 'plurality',
    hierarchical: true,
  });
  await enroll(page);
  await page.getByRole('button', { name: 'Voting', exact: true }).click();
  await page.getByText('Rust/WASM vvp-ristretto-1 loaded').waitFor();
  await page.getByRole('button', { name: 'Vote Ada' }).click();
  await page.getByText('Chair: encrypted ballot accepted').waitFor();
  await page.getByRole('button', { name: 'Vote Save' }).click();
  await page.getByText('Budget: encrypted ballot accepted').waitFor();
  await advance(page, 'closed');
  await advance(page, 'tallying');
  await page.getByRole('button', { name: 'Trustees', exact: true }).click();
  await page.getByRole('button', { name: 'Run tally' }).click();
  await page.getByText('Chair 1, 0').waitFor();
  await page.getByText('Budget 0, 1').waitFor();
  return id;
}

async function ranked(page) {
  const id = await createElection(page, {
    contest: 'Browser ranking',
    candidates: 'Ada, Grace',
    trustees: 1,
    threshold: 1,
    method: 'borda',
    hierarchical: false,
  });
  await enroll(page);
  await page.getByRole('button', { name: 'Voting', exact: true }).click();
  await page.getByText('Rust/WASM vvp-ristretto-1 loaded').waitFor();
  await page.getByRole('button', { name: 'Challenge this ranking' }).click();
  await page.getByText('That ballot id is spoiled and cannot be cast.').waitFor();
  const challenge = await page.locator('p.text-pass').innerText();
  if (!challenge.includes('honest audit true') || !challenge.includes('shifted ranking false')) {
    throw new Error(`ranking challenge was unexpected: ${challenge}`);
  }
  await page.getByRole('button', { name: 'Submit ranking' }).click();
  const accepted = page.getByText('Encrypted ranking accepted');
  const alert = page.getByRole('alert');
  await accepted.or(alert).waitFor();
  if (await alert.isVisible() && !(await accepted.isVisible())) throw new Error(`ranking cast: ${await alert.innerText()}`);
  const note = await page.locator('p.text-pass').innerText();
  if (/\bAda\b/.test(note) || /\bGrace\b/.test(note)) throw new Error('the ranking note revealed a candidate');
  await advance(page, 'closed');
  await advance(page, 'tallying');
  await page.getByRole('button', { name: 'Trustees', exact: true }).click();
  await page.getByRole('button', { name: 'Run tally' }).click();
  await page.getByText('Tally 1, 0').waitFor();
  return id;
}

try {
  const desktop = await open({ width: 1280, height: 900 });
  await desktop.page.getByText('not software-independent').waitFor();
  const pluralityId = await plurality(desktop.page, 'Desktop');
  const clubId = await hierarchical(desktop.page);
  const rankedId = await ranked(desktop.page);
  if (desktop.errors.length) fail(`desktop page errors: ${desktop.errors.join(' | ')}`);
  console.log(`desktop plurality ${pluralityId}`);
  console.log(`desktop hierarchical ${clubId}`);
  console.log(`desktop ranked ${rankedId}`);
  await desktop.page.close();

  const mobile = await open({ width: 390, height: 844 });
  await mobile.page.getByRole('heading', { name: 'Elections' }).waitFor();
  const overflow = await mobile.page.locator('main').evaluate((node) => node.scrollWidth > node.clientWidth + 1);
  if (overflow) fail('mobile main content overflowed');
  const mobileId = await plurality(mobile.page, 'Mobile');
  if (mobile.errors.length) fail(`mobile page errors: ${mobile.errors.join(' | ')}`);
  console.log(`mobile plurality ${mobileId}`);
  await mobile.page.close();
} catch (err) {
  fail(err instanceof Error ? err.stack ?? err.message : String(err));
} finally {
  await browser.close();
}

if (failures.length) {
  console.error('browser journey failed');
  process.exit(1);
}
console.log('browser journey passed');
