#!/usr/bin/env node
'use strict';
/*
 * playwright_driver.js — the Track C e2e node bridge (the official Playwright
 * pin in tests/web/package.json; the axe-core pin is read from the same
 * manifest's node_modules).
 *
 * The Rust runner (directus-web-e2e) owns the schema, the expectations, the
 * a11y baseline policy, the divergence matrix, and the stack lifecycle. This
 * program translates ONE thing: the scenario step vocabulary into DOM
 * reality, and DOM reality into typed observations — for chromium + webkit,
 * sequentially, one browser process per battery.
 *
 * Commands:
 *   probe --out FILE          launch both engines; per-engine versions JSON
 *   run   INPUT.json --out OUT.json   execute the battery; RunOutput JSON
 *
 * Failure contract (never a fake pass):
 *   - no output file + nonzero exit = infrastructure failure (the runner
 *     surfaces it typed);
 *   - output file with fatal != null = a battery fatality AFTER some
 *     scenarios ran (the runner fails the run loudly, keeps the evidence);
 *   - everything else lands in per-step met/total + observations.
 *
 * a11y: the pinned axe-core bundle is injected per page; runs execute the
 * contract's tag set (input.a11y_tags); violations + per-tag rule coverage
 * are returned raw — the baseline threshold policy is the Rust gate's job.
 */

const fs = require('node:fs');
const path = require('node:path');

// The playwright launch preflight is a convenience check, not the run: our
// provisioning (tests/web/provision-webkit-libs.sh) may satisfy the real
// loader differently. Skipping the heuristic is honest — the launch itself
// is the evidence, and failures surface typed.
process.env.PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS = '1';

// Root-less hosts: the extra library dir recorded by the provisioning script
// (tests/web/.webkit-deps/ld-extra.txt) is applied to browser launches.
const HERE = __dirname;
const TOOLS_DIR = path.resolve(HERE, '..', '..');
const LD_EXTRA_FILE = path.join(TOOLS_DIR, '.webkit-deps', 'ld-extra.txt');

function launchEnv(browserKind) {
  const env = { ...process.env };
  if (fs.existsSync(LD_EXTRA_FILE)) {
    const extra = fs.readFileSync(LD_EXTRA_FILE, 'utf8').trim();
    if (extra && browserKind === 'webkit') {
      env.WEB_E2E_LD_EXTRA = extra;
    }
  }
  return env;
}

const { chromium, webkit } = require('playwright');
const AXE_PATH = require.resolve('axe-core/axe.min.js');

const BROWSERS = { chromium, webkit };

function writeOut(file, value) {
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
}

function fail(message, exit) {
  process.stderr.write(`web-e2e driver: ${message}\n`);
  process.exit(exit === undefined ? 3 : exit);
}

function parseArgs(argv) {
  const args = { command: null, input: null, out: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === 'probe') args.command = 'probe';
    else if (arg === 'run') args.command = 'run';
    else if (arg === '--out') args.out = argv[++i];
    else args.input = arg;
  }
  if (!args.command) throw new Error('no command (probe|run)');
  if (!args.out) throw new Error('--out FILE is required');
  return args;
}

// ─────────────────────────────────────────────────────────────────────────────
// probe — real launches: versions typed back, close everything.
// ─────────────────────────────────────────────────────────────────────────────

async function probe(outFile) {
  const playwrightVersion = require('playwright/package.json').version;
  const engines = [];
  for (const kind of ['chromium', 'webkit']) {
    const browserType = BROWSERS[kind];
    try {
      const browser = await browserType.launch({
        headless: true,
        env: launchEnv(kind),
        timeout: 60_000,
      });
      engines.push({ kind, version: browser.version(), reachable: true, error: null });
      await browser.close();
    } catch (error) {
      engines.push({
        kind,
        version: null,
        reachable: false,
        error: String(error && error.message ? error.message : error).slice(0, 4000),
      });
    }
  }
  // The typed payload IS the answer (a per-engine refusal is data); the
  // runner decides reachability from it. Exit 0 whenever the payload was
  // written; nonzero only if we could not write it (below).
  writeOut(outFile, { playwright_version: playwrightVersion, engines });
}

// ─────────────────────────────────────────────────────────────────────────────
// run — one browser process, scenarios sequentially, fresh context each.
// ─────────────────────────────────────────────────────────────────────────────

// (a11y snapshots accumulate per battery run — declared below)

function kindFor(action) {
  if (action.navigate) return 'navigate';
  if (action.fill) return 'fill';
  if (action.click) return 'click';
  if (action.submit) return 'submit';
  if (action.wait_visible || action['wait-visible']) return 'wait-visible';
  if (action.snapshot_a11y || action['snapshot-a11y']) return 'snapshot-a11y';
  return null;
}

function valueFor(action) {
  const kind = kindFor(action);
  switch (kind) {
    case 'navigate': return action.navigate;
    case 'fill': return action.fill;
    case 'click': return action.click;
    case 'submit': return action.submit;
    case 'wait-visible': return action.wait_visible || action['wait-visible'];
    case 'snapshot-a11y': return action.snapshot_a11y || action['snapshot-a11y'];
    default: return null;
  }
}

const norm = (sel) =>
  typeof sel === 'string'
    ? sel.startsWith('[data-testid=')
      ? sel
      : sel // targets are the contract's stable selectors (data-testid)
    : '[data-testid=' + sel + ']';

async function doNavigate(page, baseUrl, url, timeoutMs) {
  const target = new URL(url, baseUrl + '/').href;
  const response = await page.goto(target, { waitUntil: 'load', timeout: timeoutMs });
  const status = response ? response.status() : null;
  return `navigate ${url} → ${page.url()} (HTTP ${status})`;
}

async function doSnapshot(page, tags, axeMs) {
  await page.addScriptTag({ path: AXE_PATH, timeout: axeMs });
  // page.evaluate's function takes EXACTLY ONE argument — the tags and the
  // axe fallback source ride an object.
  const result = await page.evaluate(
    async ({ runTags, axeScript }) => {
      if (!window.axe) {
        const script = document.createElement('script');
        script.textContent = axeScript;
        document.documentElement.appendChild(script);
      }
      // axe-core's option shape is runOnly.values (the 'tags' key is ignored and the
      // validation error says exactly that — values non-empty).
      const r = await window.axe.run(document, {
        runOnly: { type: 'tag', values: runTags },
      });
      const slim = (list) =>
        list.map((violation) => ({
          rule: violation.id,
          tags: violation.tags,
          impact: violation.impact || '',
          help: violation.help || '',
          targets: violation.nodes
            .slice(0, 8)
            .map((node) => (node.target || []).map(String).join(' ')),
        }));
      const cov = {};
      for (const tag of runTags) cov[tag] = { passed: 0, violated: 0, incomplete: 0, inapplicable: 0 };
      const countTags = (rules, key) =>
        rules.forEach((rule) =>
          (rule.tags || []).forEach((tag) => {
            if (cov[tag]) cov[tag][key] += 1;
          }),
        );
      countTags(r.passes, 'passed');
      countTags(r.violations, 'violated');
      countTags(r.incomplete, 'incomplete');
      countTags(r.inapplicable, 'inapplicable');
      return { axeVersion: r.testEngine.version, findings: slim(r.violations), coverage: cov };
    },
    // Axe source is passed as a fallback string so the injection cannot race
    // cache/permission flakiness: read it here (module scope), not in-page.
    { runTags: tags, axeScript: AXE_CONTENT },
  );
  return result;
}

// The axe bundle content is read once (it is big; a page-injection fallback
// keeps the path honest without re-reading per snapshot).
const AXE_CONTENT = fs.readFileSync(AXE_PATH, 'utf8');

async function evaluateExpectation(page, expectation, timeouts) {
  if (expectation.element_visible || expectation['element-visible']) {
    const sel = norm((expectation.element_visible || expectation['element-visible']).target);
    const locator = page.locator(sel);
    await locator.first().waitFor({ state: 'visible', timeout: timeouts.action_ms });
    return { kind: 'element_visible', met: true, observation: `${sel} visible` };
  }
  if (expectation.route) {
    const expected = expectation.route.path;
    const actualPath = new URL(page.url()).pathname.replace(/\/+$/, '') || '/';
    const met = actualPath === expected.replace(/\/+$/, '') || actualPath === expected;
    return {
      kind: 'route',
      met,
      observation: `url=${page.url()} pathname=${actualPath} expected=${expected}`,
    };
  }
  if (expectation.error_envelope || expectation['error-envelope']) {
    const spec = expectation.error_envelope || expectation['error-envelope'];
    const info = await page.evaluate(() => {
      const entries = Array.from(
        document.querySelectorAll('[data-testid=error-envelope-entry]'),
      );
      return entries.map((entry) => {
        const message = entry.querySelector('[data-testid=error-envelope-message]');
        const extensions = Array.from(
          entry.querySelectorAll('[data-testid=error-envelope-extensions] dd'),
        ).map((dd) => (dd.textContent || '').trim());
        const probe = entry.closest('[data-testid=parity-probe]');
        const verdict = probe && probe.querySelector('[data-testid=parity-probe-verdict]');
        return {
          message: message ? (message.textContent || '').trim() : '',
          extensions,
          verdict: verdict ? (verdict.textContent || '').trim() : null,
        };
      });
    });
    const found = info.find((entry) => {
      const code = entry.extensions[entry.extensions.length - 1];
      return code === spec.code;
    });
    if (!found) {
      return {
        kind: 'error_envelope',
        met: false,
        observation: `no envelope entry renders code ${spec.code} last (entries: ${
          JSON.stringify(info).slice(0, 600) || 'none'
        })`,
      };
    }
    // Status parity rides the probe verdict row when the envelope lives in
    // one (the parity page computes status+code against the contract).
    let statusOk;
    if (found.verdict === null) {
      statusOk = null;
    } else {
      statusOk = found.verdict.includes('matches spec');
    }
    return {
      kind: 'error_envelope',
      met: statusOk !== false,
      observation: `envelope rendered: message="${found.message.slice(0, 160)}" code ${found.extensions
        .slice(-1)
        .join('')} last; verdict=${found.verdict === null ? 'absent (status not verifiable on this surface — noted)' : found.verdict}`,
    };
  }
  if (expectation.data_envelope || expectation['data-envelope']) {
    const sel = '[data-testid=data-envelope]';
    const locator = page.locator(sel);
    await locator.first().waitFor({ state: 'visible', timeout: timeouts.action_ms });
    return { kind: 'data_envelope', met: true, observation: `${sel} visible` };
  }
  if (expectation.text_visible || expectation['text-visible']) {
    const text = (expectation.text_visible || expectation['text-visible']).text;
    const met = await page.waitForFunction(
      (needle) => document.body && document.body.innerText.includes(needle),
      text,
      { timeout: timeouts.action_ms },
    ).then(() => true).catch(() => false);
    const snippet = await page
      .evaluate(() => (document.body ? document.body.innerText.slice(0, 400) : ''))
      .catch(() => '');
    return {
      kind: 'text_visible',
      met,
      observation: met
        ? `text visible verbatim: "${text}"`
        : `text NOT visible: "${text}" (page snippet: ${JSON.stringify(snippet)})`,
    };
  }
  if (expectation.a11y_clean || expectation['a11y-clean']) {
    // The baseline policy (Rust gate) fills this from the snapshot; the
    // driver only reports that the snapshot ran.
    return { kind: 'a11y_clean', met: null, observation: 'a11y snapshot captured (verdict = the gate\'s policy)' };
  }
  return { kind: 'unknown_expectation', met: false, observation: `unknown expectation shape: ${JSON.stringify(expectation).slice(0, 200)}` };
}

async function runScenario(page, scenario, input) {
  const steps = [];
  const stepMeta = [];
  let failed = false;
  let anyPendingUnmet = false;

  for (const step of scenario.steps) {
    const action = step.action;
    const kind = kindFor(action);
    const value = valueFor(action);
    const observations = [];
    let actionError = null;
    let a11ySnapshot = null;
    let met = 0;
    // The `a11y-clean` expectation is the Rust gate's verdict (baseline
    // policy) — it never counts here. The schema serializes the unit
    // variant as the bare string "a11y-clean".
    const isA11yClean = (expectation) =>
      typeof expectation === 'string'
        ? (expectation === 'a11y-clean' ||
          expectation === 'a11y_clean')
        : !!(expectation.a11y_clean || expectation['a11y-clean']);
    let total = step.expect.filter((expectation) => !isA11yClean(expectation)).length;

    try {
      switch (kind) {
        case 'navigate': {
          observations.push(await doNavigate(page, input.base_url, value.url, input.timeouts.navigation_ms));
          break;
        }
        case 'fill': {
          await page.fill(norm(value.target), String(value.value), { timeout: input.timeouts.action_ms });
          observations.push(`${value.target} filled with ${JSON.stringify(value.value)}`);
          break;
        }
        case 'click': {
          await page.click(norm(value.target), { timeout: input.timeouts.action_ms });
          observations.push(`${value.target} clicked`);
          break;
        }
        case 'submit': {
          const sel = norm(value.target);
          await locatorSubmit(page, sel, input.timeouts);
          observations.push(`${sel} submitted (native form submit) → ${page.url()}`);
          break;
        }
        case 'wait-visible': {
          const sel = norm(value.target);
          await page.locator(sel).first().waitFor({ state: 'visible', timeout: input.timeouts.action_ms });
          observations.push(`${sel} visible`);
          break;
        }
        case 'snapshot-a11y': {
          const snapshot = await doSnapshot(page, step.tags || input.a11y_tags, input.timeouts.axe_ms);
          const route = new URL(page.url()).pathname;
          a11ySnapshot = a11ySnapshots.length;
          a11ySnapshots.push({
            route,
            engine: ENGINE_LABEL,
            axe_version: snapshot.axeVersion,
            tags: step.tags || input.a11y_tags,
            findings: snapshot.findings.map((finding, index) => ({
              route,
              rule: finding.rule,
              tags: finding.tags,
              impact: finding.impact,
              help: finding.help,
              target_selector: finding.targets[0] || '(none)',
              engine: ENGINE_LABEL,
            })),
            coverage: snapshot.coverage,
          });
          observations.push(`route=${route} a11y snapshot: ${snapshot.findings.length} violation(s)`);
          break;
        }
        default:
          actionError = `unknown action shape: ${JSON.stringify(action).slice(0, 200)}`;
      }
    } catch (error) {
      actionError = String(error && error.message ? error.message.split('\n')[0] : error).slice(0, 500);
    }

    // Expectations (skip when the action itself failed). The `a11y-clean`
    // expectation is NOT owned by this driver — the Rust baseline-policy
    // gate decides it from the snapshot — so it neither counts toward the
    // total nor reports met/total here.
    if (!actionError) {
      for (const expectation of step.expect) {
        if (isA11yClean(expectation)) continue;
        const outcome = await evaluateExpectation(page, expectation, input.timeouts).catch(
          (error) => ({
            kind: 'evaluate_error',
            met: false,
            observation: String(error && error.message ? error.message.split('\n')[0] : error).slice(0, 300),
          }),
        );
        if (outcome.met) met += 1;
        observations.push(outcome.observation);
      }
    }

    const pending = step.pending || null;
    const isUnmet = actionError !== null || met < total;
    if (isUnmet) {
      if (pending) anyPendingUnmet = true;
      else failed = true;
    }
    steps.push({
      index: step.index,
      action_kind: kind,
      met,
      total,
      observations,
      action_error: actionError,
      a11y_snapshot: a11ySnapshot,
    });
    stepMeta.push({ pending, isUnmet });

    if (input.timeouts.settle_ms > 0) {
      await page.waitForTimeout(input.timeouts.settle_ms);
    }
  }

  const status = failed ? 'failed' : anyPendingUnmet ? 'pending_milestone' : 'passed';
  return { id: scenario.id, status, steps };
}

async function locatorSubmit(page, sel, timeouts) {
  // The step's target is the form ([data-testid=auth-form]): a NATIVE form
  // submit — the SSR page has no hydration layer, so the browser performs
  // the submission itself (GET to the URL with the named inputs).
  const form = page.locator(sel).first();
  await form.waitFor({ state: 'visible', timeout: timeouts.action_ms });
  await form.evaluate((element) => element.requestSubmit());
  // The submission navigates — wait for the load state to settle.
  await page.waitForLoadState('load', { timeout: timeouts.navigation_ms });
}

// ─────────────────────────────────────────────────────────────────────────────
// battery
// ─────────────────────────────────────────────────────────────────────────────

const a11ySnapshots = [];
let ENGINE_LABEL = '(engine unlaunched)';

async function runBattery(input, outFile) {
  const browserType = BROWSERS[input.browser];
  if (!browserType) fail(`unknown browser kind: ${input.browser}`);
  let browser;
  try {
    browser = await browserType.launch({
      headless: true,
      env: launchEnv(input.browser),
      timeout: 90_000,
    });
  } catch (error) {
    writeOut(outFile, {
      engine: {
        kind: input.browser,
        browser: '(failed to launch)',
        engine: '(failed to launch)',
        playwright_version: require('playwright/package.json').version,
      },
      scenarios: [],
      a11y_snapshots: [],
      fatal: `cannot launch ${input.browser}: ${String(error && error.message ? error.message : error)}`,
    });
    return;
  }

  try {
    ENGINE_LABEL = `${input.browser === 'chromium' ? 'Chromium' : 'WebKit'} ${browser.version()}`;
    const scenarios = [];
    for (const scenario of input.scenarios) {
      const context = await browser.newContext();
      const page = await context.newPage();
      try {
        scenarios.push(await runScenario(page, scenario, input));
      } finally {
        await context.close();
      }
    }
    writeOut(outFile, {
      engine: {
        kind: input.browser,
        browser: browser.version(),
        engine: ENGINE_LABEL,
        playwright_version: require('playwright/package.json').version,
      },
      scenarios,
      a11y_snapshots: a11ySnapshots,
      fatal: null,
    });
  } finally {
    await browser.close();
  }
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    fail(String(error.message || error), 3);
    return;
  }
  if (args.command === 'probe') {
    probe(args.out).catch((error) => fail(String(error), 3));
    return;
  }
  const input = JSON.parse(fs.readFileSync(args.input, 'utf8'));
  runBattery(input, args.out).catch((error) => {
    fail(String(error && error.stack ? error.stack : error), 3);
  });
}

main();
