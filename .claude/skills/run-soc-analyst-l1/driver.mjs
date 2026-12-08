#!/usr/bin/env node
// Drive the SOC agent end-to-end: launch `python3 soc.py` (dashboard + watcher
// + MCP) with mock LLM/SIEM, poke every surface, screenshot the UI, stop.
//
//   node .claude/skills/run-soc-analyst-l1/driver.mjs smoke        # full run, exits 0/1
//   node .claude/skills/run-soc-analyst-l1/driver.mjs up           # start + leave running
//   node .claude/skills/run-soc-analyst-l1/driver.mjs shot <view>  # screenshot a view of a running stack
//   node .claude/skills/run-soc-analyst-l1/driver.mjs mcp <tool> ['{"arg":1}']  # call one MCP tool
//   node .claude/skills/run-soc-analyst-l1/driver.mjs down         # stop what `up` started
//
// Run from the repo root. Env overrides: DASHBOARD_PORT (5101), SOC_MCP_PORT
// (8865), SHOTS (/tmp/soc-shots). Writes runtime state to the repo's data/
// (gitignored), exactly like a real run.
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync, unlinkSync, openSync } from 'node:fs';
import { createRequire } from 'node:module';

// ESM `import 'playwright'` ignores NODE_PATH (where the container's global
// Playwright lives); require() honours it.
const { chromium } = createRequire(import.meta.url)('playwright');

const DPORT = process.env.DASHBOARD_PORT || '5101';
const MPORT = process.env.SOC_MCP_PORT || '8865';
const SHOTS = process.env.SHOTS || '/tmp/soc-shots';
const DASH = `http://127.0.0.1:${DPORT}`;
const MCP = `http://127.0.0.1:${MPORT}`;
const PIDFILE = '/tmp/soc-driver.pid';
const LOG = '/tmp/soc-driver.log';
const WZ_TOKEN = 'driver-wazuh-token';
const VIEWS = ['dashboard', 'investigate', 'chat', 'engineer', 'rule-builder', 'dashboard-builder',
  'watchlist', 'approvals', 'watcher', 'audit', 'settings'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ok = (msg) => console.log(`  ok   ${msg}`);
let failures = 0;
const fail = (msg) => { failures++; console.log(`  FAIL ${msg}`); };
const check = (cond, msg) => (cond ? ok(msg) : fail(msg));

async function waitFor(url, secs = 40) {
  for (let i = 0; i < secs * 4; i++) {
    try { if ((await fetch(url)).ok) return true; } catch { /* not up yet */ }
    await sleep(250);
  }
  return false;
}

function start() {
  if (!existsSync('soc.py')) throw new Error('run from the repo root (soc.py not found)');
  const env = {
    ...process.env,
    LLM_PROVIDER: 'mock', SIEM_PROVIDER: 'mock', MOCK_MODE: 'true',
    DASHBOARD_PORT: DPORT, SOC_MCP_PORT: MPORT,
    DASHBOARD_HOST: '127.0.0.1', SOC_MCP_HOST: '127.0.0.1',
    WAZUH_INTEGRATION_TOKEN: WZ_TOKEN,
  };
  const fd = openSync(LOG, 'w');
  // detached => own process group, so `down` can signal the whole tree.
  const child = spawn('python3', ['soc.py'], { env, stdio: ['ignore', fd, fd], detached: true });
  child.unref();
  writeFileSync(PIDFILE, String(child.pid));
  return child.pid;
}

async function stop() {
  if (!existsSync(PIDFILE)) return console.log('nothing to stop (no pidfile)');
  const pid = Number(readFileSync(PIDFILE, 'utf8'));
  // SIGINT == Ctrl+C: soc.py's own handler stops dashboard, watcher and MCP.
  try { process.kill(pid, 'SIGINT'); } catch { /* already gone */ }
  for (let i = 0; i < 60; i++) {
    try { process.kill(pid, 0); } catch { break; }
    await sleep(250);
  }
  try { process.kill(-pid, 'SIGKILL'); } catch { /* clean exit */ }
  unlinkSync(PIDFILE);
  console.log(`stopped soc.py (pid ${pid}); log: ${LOG}`);
}

async function up() {
  if (await waitFor(`${DASH}/api/health`, 0.5)) throw new Error(`port ${DPORT} already serving - run "down" first`);
  const pid = start();
  const dash = await waitFor(`${DASH}/api/health`);
  const mcp = await waitFor(`${MCP}/healthz`);
  if (!dash || !mcp) {
    console.log(readFileSync(LOG, 'utf8'));
    throw new Error(`stack did not come up (dashboard=${dash} mcp=${mcp})`);
  }
  console.log(`soc.py up (pid ${pid})  dashboard ${DASH}  mcp ${MCP}/mcp  log ${LOG}`);
}

// --- MCP over streamable HTTP (JSON-RPC; replies may be SSE-framed) -------
let mcpSession = null;
let rpcId = 0;
async function rpc(method, params, notify = false) {
  const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  if (mcpSession) headers['mcp-session-id'] = mcpSession;
  const body = { jsonrpc: '2.0', method, ...(params ? { params } : {}), ...(notify ? {} : { id: ++rpcId }) };
  const res = await fetch(`${MCP}/mcp`, { method: 'POST', headers, body: JSON.stringify(body) });
  mcpSession = res.headers.get('mcp-session-id') || mcpSession;
  if (notify) return null;
  const text = await res.text();
  const json = res.headers.get('content-type')?.includes('event-stream')
    ? JSON.parse(text.split('\n').filter((l) => l.startsWith('data:')).pop().slice(5))
    : JSON.parse(text);
  if (json.error) throw new Error(`${method}: ${JSON.stringify(json.error)}`);
  return json.result;
}
async function mcpInit() {
  const init = await rpc('initialize', {
    protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'run-skill-driver', version: '1' },
  });
  await rpc('notifications/initialized', undefined, true);
  return init;
}
async function mcpCall(name, args = {}) {
  if (!mcpSession) await mcpInit();
  const r = await rpc('tools/call', { name, arguments: args });
  return r.content?.map((c) => c.text).join('\n') ?? JSON.stringify(r);
}

// --- Browser -------------------------------------------------------------
async function browser() {
  mkdirSync(SHOTS, { recursive: true });
  const b = await chromium.launch();
  const page = await (await b.newContext({ viewport: { width: 1440, height: 900 } })).newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  await page.goto(DASH);
  await page.waitForSelector('#nav button[data-view="dashboard"]');
  return { b, page, errors };
}
async function showView(page, view) {
  await page.click(`#nav button[data-view="${view}"]`);
  await page.waitForSelector(`#view-${view}`, { state: 'visible' }).catch(() => {});
  await page.waitForTimeout(600); // views fetch their data on show
}

async function smoke() {
  console.log('== launch');
  await up();

  console.log('== dashboard API');
  const health = await (await fetch(`${DASH}/api/health`)).json();
  check(health.status === 'ok' && health.llm_provider === 'mock' && health.siem_provider === 'mock',
    `/api/health ${JSON.stringify(health)}`);
  const provs = (await (await fetch(`${DASH}/api/providers`)).json()).providers;
  check(provs.some((p) => p.id === 'env-mock'), `/api/providers -> ${provs.map((p) => p.id).join(',')}`);
  let agent = {};
  for (let i = 0; i < 20 && !agent.running; i++) { agent = await (await fetch(`${DASH}/api/agent`)).json(); await sleep(500); }
  check(agent.running, `watcher running per /api/agent (status=${agent.status}, pid=${agent.pid})`);

  console.log('== Wazuh push endpoint');
  const wz = await fetch(`${DASH}/api/wazuh/alert`, {
    method: 'POST',
    headers: { authorization: `Bearer ${WZ_TOKEN}`, 'content-type': 'application/json' },
    body: JSON.stringify({ id: 'drv-1', timestamp: new Date().toISOString(), agent: { id: '001', name: 'web01' },
      rule: { id: '5710', level: 5, description: 'sshd: attempt to login using a non-existent user' },
      data: { srcip: '203.0.113.7', srcuser: 'admin' } }),
  });
  check(wz.status === 202, `POST /api/wazuh/alert with token -> ${wz.status}`);
  const wzBad = await fetch(`${DASH}/api/wazuh/alert`, { method: 'POST', body: '{"rule":{}}',
    headers: { authorization: 'Bearer wrong', 'content-type': 'application/json' } });
  check(wzBad.status === 401, `POST /api/wazuh/alert with wrong token -> ${wzBad.status}`);

  console.log('== MCP server');
  const init = await mcpInit();
  check(init.serverInfo?.name, `initialize -> ${init.serverInfo?.name} ${init.serverInfo?.version}`);
  const tools = (await rpc('tools/list', {})).tools.map((t) => t.name);
  check(tools.length > 0, `tools/list -> ${tools.length} tools: ${tools.slice(0, 6).join(', ')}...`);

  const st = await mcpCall('wazuh_connection_status');
  check(st.includes('manager_api'), 'tools/call wazuh_connection_status -> answered (ok:false without a Wazuh stack is expected)');

  console.log('== UI flow');
  const { b, page, errors } = await browser();
  await page.screenshot({ path: `${SHOTS}/01-dashboard.png`, fullPage: true });
  ok(`${SHOTS}/01-dashboard.png`);
  // Watchlist: create a lookup table, add an entry, verify through the API.
  const table = `drv_${Date.now()}`;
  await showView(page, 'watchlist');
  await page.fill('#lookup-name', table);
  await page.fill('#lookup-desc', 'run-skill driver');
  await page.click('button[onclick="createLookupTable()"]');
  await page.click(`button[onclick="showLookupEntries('${table}')"]`); // entry row is hidden until a table is open
  await page.fill('#lookup-key', '203.0.113.7');
  await page.fill('#lookup-value', 'known scanner');
  await page.click('button[onclick="upsertLookupEntry()"]');
  await page.waitForSelector('#lookup-list >> text=known scanner');
  const lt = await (await fetch(`${DASH}/api/lookup-tables/${table}`)).json();
  check(lt.table?.entries?.['203.0.113.7'] === 'known scanner', `Watchlist: table ${table} has the entry (API confirms)`);
  await page.screenshot({ path: `${SHOTS}/02-watchlist.png`, fullPage: true });
  ok(`${SHOTS}/02-watchlist.png`);
  await fetch(`${DASH}/api/lookup-tables/${table}`, { method: 'DELETE' });
  // Rule builder: mock LLM returns a scripted draft that passes static validation.
  await showView(page, 'rule-builder');
  await page.fill('#rb-intent', 'ssh failed login for a non-existent user');
  await page.click('button[onclick="generateRuleDraft()"]');
  const drafted = await page.waitForSelector('#rule-draft-status >> text=Static validation passed', { timeout: 30000 })
    .then(() => true, () => false);
  check(drafted && (await page.inputValue('#rb-xml')).includes('<rule id='), 'Rule builder: draft generated + static validation passed');
  await page.screenshot({ path: `${SHOTS}/03-rule-builder.png`, fullPage: true });
  ok(`${SHOTS}/03-rule-builder.png`);
  await showView(page, 'watcher');
  await page.screenshot({ path: `${SHOTS}/04-watcher.png`, fullPage: true });
  ok(`${SHOTS}/04-watcher.png`);
  // CDN assets (Chart.js, Google Fonts) are blocked by sandbox egress proxies - not an app bug.
  const real = errors.filter((e) => !/ERR_TUNNEL_CONNECTION_FAILED|ERR_NAME_NOT_RESOLVED|Chart is not defined/.test(e));
  check(real.length === 0, `browser console errors: ${real.length ? real.join(' | ') : 'none'}` +
    (errors.length > real.length ? ` (${errors.length - real.length} CDN/offline errors ignored)` : ''));
  await b.close();

  console.log('== stop');
  await stop();
  const stillUp = (await waitFor(`${DASH}/api/health`, 0.5)) || (await waitFor(`${MCP}/healthz`, 0.5));
  check(!stillUp, 'all ports released after Ctrl+C');

  console.log(failures ? `\nSMOKE FAILED (${failures})` : '\nSMOKE OK');
  process.exit(failures ? 1 : 0);
}

const [cmd = 'smoke', ...rest] = process.argv.slice(2);
try {
  if (cmd === 'smoke') await smoke();
  else if (cmd === 'up') await up();
  else if (cmd === 'down') await stop();
  else if (cmd === 'mcp') {
    if (!rest[0]) { await mcpInit(); console.log((await rpc('tools/list', {})).tools.map((t) => t.name).join('\n')); }
    else console.log(await mcpCall(rest[0], rest[1] ? JSON.parse(rest[1]) : {}));
  } else if (cmd === 'shot') {
    const views = rest.length ? rest : VIEWS;
    const { b, page, errors } = await browser();
    for (const v of views) {
      await showView(page, v);
      await page.screenshot({ path: `${SHOTS}/${v}.png`, fullPage: true });
      console.log(`${SHOTS}/${v}.png`);
    }
    if (errors.length) console.log(`console errors: ${errors.join(' | ')}`);
    await b.close();
  } else {
    console.log('usage: driver.mjs smoke|up|down|shot [view...]|mcp [tool] [json-args]');
    process.exit(2);
  }
} catch (e) {
  console.error(`driver error: ${e.message}`);
  if (cmd === 'smoke') await stop().catch(() => {});
  process.exit(1);
}
