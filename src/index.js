const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function parseDurationString(val) {
  if (!val) return null;
  const s = String(val).trim().toLowerCase();
  if (/^\d+(\.\d+)?$/.test(s)) return parseFloat(s);
  let total = 0;
  let matched = false;
  const re = /(\d+(?:\.\d+)?)(ms|s|m|h|d)/g;
  let m;
  while ((m = re.exec(s)) !== null) {
    matched = true;
    const n = parseFloat(m[1]);
    const unit = m[2];
    if (unit === 'ms') total += n / 1000;
    else if (unit === 's') total += n;
    else if (unit === 'm') total += n * 60;
    else if (unit === 'h') total += n * 3600;
    else if (unit === 'd') total += n * 86400;
  }
  return matched ? Number(total.toFixed(3)) : null;
}

function parseHeaderLines(raw) {
  const map = {};
  const lines = String(raw || '').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('HTTP/')) continue;
    const idx = trimmed.indexOf(':');
    if (idx === -1) continue;
    const key = trimmed.slice(0, idx).trim().toLowerCase();
    const val = trimmed.slice(idx + 1).trim();
    if (key) {
      map[key] = map[key] ? map[key] + ', ' + val : val;
    }
  }
  return map;
}

function parseIetfRateLimit(val) {
  const out = {};
  if (!val) return out;
  const parts = val.split(',');
  for (const p of parts) {
    const m = p.trim().match(/^([a-z0-9_-]+)\s*=\s*(\d+)/i);
    if (m) out[m[1].toLowerCase()] = parseInt(m[2], 10);
  }
  return out;
}

function parseIetfPolicy(val) {
  const out = {};
  if (!val) return out;
  const first = val.split(',')[0].trim();
  const quotaMatch = first.match(/^(\d+)/);
  if (quotaMatch) out.quota = parseInt(quotaMatch[1], 10);
  const winMatch = first.match(/;\s*w\s*=\s*(\d+)/i);
  if (winMatch) out.windowSeconds = parseInt(winMatch[1], 10);
  return out;
}

function interpretReset(rawVal, nowMs) {
  if (rawVal === undefined || rawVal === null || rawVal === '') return null;
  const s = String(rawVal).trim();
  if (/^\d+(\.\d+)?$/.test(s)) {
    const num = parseFloat(s);
    if (num > 1e12) {
      const delta = Math.max(0, (num - nowMs) / 1000);
      return { resetSeconds: Number(delta.toFixed(2)), resetAtIso: new Date(num).toISOString(), format: 'epoch-ms' };
    }
    if (num > 1e9) {
      const delta = Math.max(0, num - nowMs / 1000);
      return { resetSeconds: Number(delta.toFixed(2)), resetAtIso: new Date(num * 1000).toISOString(), format: 'epoch-s' };
    }
    return { resetSeconds: Number(num.toFixed(2)), resetAtIso: new Date(nowMs + num * 1000).toISOString(), format: 'delta-s' };
  }
  const dur = parseDurationString(s);
  if (dur !== null) {
    return { resetSeconds: dur, resetAtIso: new Date(nowMs + dur * 1000).toISOString(), format: 'duration' };
  }
  const parsedDate = Date.parse(s);
  if (!Number.isNaN(parsedDate)) {
    const delta = Math.max(0, (parsedDate - nowMs) / 1000);
    return { resetSeconds: Number(delta.toFixed(2)), resetAtIso: new Date(parsedDate).toISOString(), format: 'http-date' };
  }
  return null;
}

function computeSchedule({ strategy, attempts, baseMs, maxMs, retryAfterSec, nowMs }) {
  const count = Math.min(12, Math.max(1, parseInt(attempts, 10) || 5));
  const base = Math.min(60000, Math.max(50, parseInt(baseMs, 10) || 500));
  const cap = Math.min(600000, Math.max(base, parseInt(maxMs, 10) || 30000));
  const sched = [];
  let cumulative = 0;
  let prevDelay = base;

  for (let i = 1; i <= count; i++) {
    let delay;
    let note = '';
    if (i === 1 && retryAfterSec !== null && retryAfterSec > 0) {
      delay = Math.round(retryAfterSec * 1000);
      note = 'Honors Retry-After / reset hint';
    } else if (strategy === 'linear') {
      delay = Math.min(cap, base * i);
      note = 'Linear step';
    } else if (strategy === 'full-jitter') {
      const exp = Math.min(cap, base * Math.pow(2, i - 1));
      const factor = ((i * 37 + 19) % 100) / 100;
      delay = Math.max(50, Math.round(exp * (0.25 + 0.75 * factor)));
      note = 'Deterministic sample of [0, exp]';
    } else if (strategy === 'equal-jitter') {
      const exp = Math.min(cap, base * Math.pow(2, i - 1));
      const factor = ((i * 53 + 11) % 100) / 100;
      delay = Math.round(exp / 2 + (exp / 2) * factor);
      note = 'Half exp + jitter';
    } else if (strategy === 'decorrelated') {
      const factor = ((i * 41 + 23) % 100) / 100;
      delay = Math.min(cap, Math.round(base + (prevDelay * 3 - base) * factor));
      prevDelay = delay;
      note = 'Decorrelated jitter';
    } else {
      delay = Math.min(cap, base * Math.pow(2, i - 1));
      note = 'Pure exponential';
    }
    cumulative += delay;
    sched.push({
      attempt: i,
      delayMs: delay,
      cumulativeMs: cumulative,
      executeAtIso: new Date(nowMs + cumulative).toISOString(),
      note
    });
  }
  return sched;
}

function analyzeHeaders(payload) {
  const raw = String(payload.headers || '');
  const nowMs = payload.nowIso && !Number.isNaN(Date.parse(payload.nowIso)) ? Date.parse(payload.nowIso) : Date.now();
  const headers = parseHeaderLines(raw);
  const dialects = [];
  const warnings = [];

  let limit = null;
  let remaining = null;
  let windowSeconds = null;
  let resetInfo = null;
  let retryAfterSec = null;
  let retryAfterFormat = null;

  if (headers['ratelimit'] || headers['ratelimit-policy']) {
    dialects.push('IETF Structured RateLimit');
    const rl = parseIetfRateLimit(headers['ratelimit']);
    const pol = parseIetfPolicy(headers['ratelimit-policy']);
    if (rl.limit !== undefined) limit = rl.limit;
    else if (pol.quota !== undefined) limit = pol.quota;
    if (rl.remaining !== undefined) remaining = rl.remaining;
    if (pol.windowSeconds !== undefined) windowSeconds = pol.windowSeconds;
    if (rl.reset !== undefined) resetInfo = interpretReset(rl.reset, nowMs);
  }

  if (headers['x-ratelimit-limit'] || headers['x-ratelimit-remaining'] || headers['x-ratelimit-reset']) {
    dialects.push('Legacy X-RateLimit-*');
    const xl = headers['x-ratelimit-limit'] ? parseInt(headers['x-ratelimit-limit'], 10) : null;
    const xr = headers['x-ratelimit-remaining'] ? parseInt(headers['x-ratelimit-remaining'], 10) : null;
    if (limit !== null && xl !== null && limit !== xl) {
      warnings.push('Conflicting limit values between IETF RateLimit (' + limit + ') and X-RateLimit-Limit (' + xl + ').');
    }
    if (limit === null && xl !== null && !Number.isNaN(xl)) limit = xl;
    if (remaining === null && xr !== null && !Number.isNaN(xr)) remaining = xr;
    if (!resetInfo && headers['x-ratelimit-reset']) {
      resetInfo = interpretReset(headers['x-ratelimit-reset'], nowMs);
    }
  }

  if (headers['x-ratelimit-limit-requests'] || headers['x-ratelimit-remaining-requests'] || headers['x-ratelimit-reset-requests']) {
    dialects.push('OpenAI / LLM Gateway');
    if (limit === null && headers['x-ratelimit-limit-requests']) limit = parseInt(headers['x-ratelimit-limit-requests'], 10);
    if (remaining === null && headers['x-ratelimit-remaining-requests']) remaining = parseInt(headers['x-ratelimit-remaining-requests'], 10);
    if (!resetInfo && headers['x-ratelimit-reset-requests']) resetInfo = interpretReset(headers['x-ratelimit-reset-requests'], nowMs);
  }

  if (headers['retry-after']) {
    dialects.push('RFC 9110 Retry-After');
    const ra = interpretReset(headers['retry-after'], nowMs);
    if (ra) {
      retryAfterSec = ra.resetSeconds;
      retryAfterFormat = ra.format;
    } else {
      warnings.push('Could not parse Retry-After value: ' + headers['retry-after']);
    }
  }

  if (dialects.length === 0) {
    warnings.push('No recognized rate-limit or Retry-After headers found.');
  }
  if (remaining === 0 && retryAfterSec === null && !resetInfo) {
    warnings.push('Quota exhausted (remaining=0) with no Retry-After or reset hint.');
  }
  if (remaining === 0 && retryAfterSec === null) {
    warnings.push('Consider emitting Retry-After on HTTP 429 responses for RFC 9110 compliance.');
  }
  if (resetInfo && resetInfo.resetSeconds === 0 && resetInfo.format.startsWith('epoch')) {
    warnings.push('Reset timestamp is in the past relative to reference clock.');
  }
  if (limit !== null && remaining !== null && remaining > limit) {
    warnings.push('Remaining quota (' + remaining + ') exceeds declared limit (' + limit + ').');
  }

  const quotaPctUsed = limit && remaining !== null ? Number((((limit - remaining) / limit) * 100).toFixed(1)) : null;
  const effectiveHint = retryAfterSec !== null ? retryAfterSec : (resetInfo ? resetInfo.resetSeconds : null);

  const schedule = computeSchedule({
    strategy: payload.strategy || 'equal-jitter',
    attempts: payload.attempts || 5,
    baseMs: payload.baseMs || 500,
    maxMs: payload.maxMs || 30000,
    retryAfterSec: effectiveHint,
    nowMs
  });

  const normalizedHeaders = [];
  if (limit !== null || remaining !== null || resetInfo) {
    const parts = [];
    if (limit !== null) parts.push('limit=' + limit);
    if (remaining !== null) parts.push('remaining=' + remaining);
    if (resetInfo) parts.push('reset=' + Math.ceil(resetInfo.resetSeconds));
    normalizedHeaders.push('RateLimit: ' + parts.join(', '));
  }
  if (limit !== null) {
    normalizedHeaders.push('RateLimit-Policy: ' + limit + ';w=' + (windowSeconds || 60));
  }
  if (effectiveHint !== null && (remaining === 0 || retryAfterSec !== null)) {
    normalizedHeaders.push('Retry-After: ' + Math.ceil(effectiveHint));
  }

  return {
    ok: true,
    referenceNowIso: new Date(nowMs).toISOString(),
    headerCount: Object.keys(headers).length,
    dialects,
    parsed: {
      limit,
      remaining,
      quotaPctUsed,
      windowSeconds,
      resetSeconds: resetInfo ? resetInfo.resetSeconds : null,
      resetFormat: resetInfo ? resetInfo.format : null,
      resetAtIso: resetInfo ? resetInfo.resetAtIso : null,
      retryAfterSeconds: retryAfterSec,
      retryAfterFormat
    },
    warnings,
    normalizedHeaders,
    schedule
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RateLimit Lens — HTTP Rate-Limit &amp; Backoff Inspector</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #121931;
    --panel-2: #182240;
    --text: #e8eefc;
    --muted: #9aa8cc;
    --border: #263358;
    --accent: #5eead4;
    --accent-2: #60a5fa;
    --warn: #fbbf24;
    --danger: #f87171;
    --ok: #34d399;
  }
  @media (prefers-color-scheme: light) {
    :root:not([data-theme="dark"]) {
      --bg: #f4f7fb;
      --panel: #ffffff;
      --panel-2: #eef2f9;
      --text: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --accent: #0f766e;
      --accent-2: #2563eb;
      --warn: #b45309;
      --danger: #dc2626;
      --ok: #059669;
    }
  }
  :root[data-theme="light"] {
    --bg: #f4f7fb;
    --panel: #ffffff;
    --panel-2: #eef2f9;
    --text: #0f172a;
    --muted: #475569;
    --border: #cbd5e1;
    --accent: #0f766e;
    --accent-2: #2563eb;
    --warn: #b45309;
    --danger: #dc2626;
    --ok: #059669;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 18px 14px 40px; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
  .brand h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; }
  .brand p { margin: 2px 0 0; color: var(--muted); font-size: 0.9rem; }
  .btn { appearance: none; border: 1px solid var(--border); background: var(--panel-2); color: var(--text); padding: 8px 12px; border-radius: 8px; font-size: 0.85rem; font-weight: 600; cursor: pointer; }
  .btn:hover { border-color: var(--accent-2); }
  .btn.primary { background: var(--accent-2); border-color: var(--accent-2); color: #ffffff; }
  .grid { display: grid; grid-template-columns: 1fr; gap: 16px; }
  @media (min-width: 820px) { .grid { grid-template-columns: 1.05fr 1fr; } }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; min-width: 0; }
  .card h2 { margin: 0 0 10px; font-size: 1rem; }
  .presets { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .chip { border: 1px solid var(--border); background: var(--panel-2); color: var(--text); padding: 5px 9px; border-radius: 999px; font-size: 0.78rem; cursor: pointer; }
  .chip:hover { border-color: var(--accent); }
  textarea, select, input { width: 100%; max-width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }
  textarea { min-height: 140px; resize: vertical; }
  .controls { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin: 12px 0; }
  label { display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; }
  .kpis { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-bottom: 12px; }
  @media (min-width: 520px) { .kpis { grid-template-columns: repeat(4, minmax(0, 1fr)); } }
  .kpi { background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 10px; min-width: 0; }
  .kpi .k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .v { font-size: 1.05rem; font-weight: 700; margin-top: 2px; word-break: break-word; }
  .badges { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .badge { font-size: 0.75rem; padding: 3px 8px; border-radius: 999px; background: var(--panel-2); border: 1px solid var(--border); color: var(--accent); }
  .warn-list { margin: 8px 0 12px; padding-left: 18px; color: var(--warn); font-size: 0.85rem; }
  .ok-msg { color: var(--ok); font-size: 0.85rem; margin: 8px 0 12px; }
  pre { margin: 8px 0 0; padding: 10px; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; overflow-x: auto; font-size: 0.8rem; }
  .table-wrap { width: 100%; overflow-x: auto; margin-top: 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th { color: var(--muted); font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>RateLimit Lens</h1>
      <p>Inspect IETF, legacy X-RateLimit-*, OpenAI &amp; Retry-After headers + simulate backoff</p>
    </div>
    <button class="btn" id="themeBtn" type="button">Toggle Theme</button>
  </header>

  <div class="grid">
    <section class="card">
      <h2>1. Paste HTTP Response Headers</h2>
      <div class="presets">
        <button class="chip" type="button" data-preset="ietf">IETF Structured</button>
        <button class="chip" type="button" data-preset="github">GitHub Epoch</button>
        <button class="chip" type="button" data-preset="openai">OpenAI Gateway</button>
        <button class="chip" type="button" data-preset="retry429">429 Retry-After</button>
      </div>
      <textarea id="headersInput" spellcheck="false" aria-label="HTTP response headers">HTTP/2 429
RateLimit: limit=100, remaining=0, reset=24
RateLimit-Policy: 100;w=60
Retry-After: 24</textarea>

      <div class="controls">
        <div>
          <label for="strategy">Backoff Strategy</label>
          <select id="strategy">
            <option value="equal-jitter" selected>Equal Jitter</option>
            <option value="full-jitter">Full Jitter</option>
            <option value="decorrelated">Decorrelated Jitter</option>
            <option value="exponential">Pure Exponential</option>
            <option value="linear">Linear</option>
          </select>
        </div>
        <div>
          <label for="attempts">Retry Attempts</label>
          <input id="attempts" type="number" min="1" max="12" value="5">
        </div>
        <div>
          <label for="baseMs">Base Delay (ms)</label>
          <input id="baseMs" type="number" min="50" max="60000" value="500">
        </div>
        <div>
          <label for="maxMs">Max Cap (ms)</label>
          <input id="maxMs" type="number" min="100" max="600000" value="30000">
        </div>
      </div>
      <button class="btn primary" id="analyzeBtn" type="button">Inspect &amp; Simulate</button>
    </section>

    <section class="card">
      <h2>2. Protocol Analysis</h2>
      <div class="badges" id="dialects"></div>
      <div class="kpis">
        <div class="kpi"><div class="k">Limit</div><div class="v" id="kLimit">—</div></div>
        <div class="kpi"><div class="k">Remaining</div><div class="v" id="kRem">—</div></div>
        <div class="kpi"><div class="k">Reset / Retry</div><div class="v" id="kReset">—</div></div>
        <div class="kpi"><div class="k">Used</div><div class="v" id="kUsed">—</div></div>
      </div>
      <div id="lintBox"></div>
      <h2>Normalized IETF Headers</h2>
      <pre id="normOut">Run inspection to generate canonical headers.</pre>
    </section>
  </div>

  <section class="card" style="margin-top:16px;">
    <h2>3. Computed Retry Schedule</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Attempt</th><th>Delay</th><th>Cumulative</th><th>Execute At (UTC)</th><th>Notes</th></tr>
        </thead>
        <tbody id="schedBody"></tbody>
      </table>
    </div>
  </section>
</div>
<script>
const PRESETS = {
  ietf: 'HTTP/2 429\nRateLimit: limit=100, remaining=0, reset=24\nRateLimit-Policy: 100;w=60\nRetry-After: 24',
  github: 'HTTP/2 200\nX-RateLimit-Limit: 5000\nX-RateLimit-Remaining: 412\nX-RateLimit-Reset: ' + (Math.floor(Date.now() / 1000) + 185),
  openai: 'HTTP/2 429\nx-ratelimit-limit-requests: 60\nx-ratelimit-remaining-requests: 0\nx-ratelimit-reset-requests: 1m15s',
  retry429: 'HTTP/1.1 429 Too Many Requests\nRetry-After: ' + new Date(Date.now() + 45000).toUTCString()
};

document.getElementById('themeBtn').addEventListener('click', () => {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light';
});

for (const btn of document.querySelectorAll('[data-preset]')) {
  btn.addEventListener('click', () => {
    document.getElementById('headersInput').value = PRESETS[btn.dataset.preset];
    runAnalyze();
  });
}

document.getElementById('analyzeBtn').addEventListener('click', runAnalyze);

async function runAnalyze() {
  const body = {
    headers: document.getElementById('headersInput').value,
    strategy: document.getElementById('strategy').value,
    attempts: Number(document.getElementById('attempts').value),
    baseMs: Number(document.getElementById('baseMs').value),
    maxMs: Number(document.getElementById('maxMs').value)
  };
  const res = await fetch('/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const data = await res.json();
  render(data);
}

function render(d) {
  const dialectsEl = document.getElementById('dialects');
  dialectsEl.innerHTML = '';
  (d.dialects || []).forEach((name) => {
    const span = document.createElement('span');
    span.className = 'badge';
    span.textContent = name;
    dialectsEl.appendChild(span);
  });

  const p = d.parsed || {};
  document.getElementById('kLimit').textContent = p.limit !== null && p.limit !== undefined ? String(p.limit) : '—';
  document.getElementById('kRem').textContent = p.remaining !== null && p.remaining !== undefined ? String(p.remaining) : '—';
  const waitSec = p.retryAfterSeconds !== null && p.retryAfterSeconds !== undefined ? p.retryAfterSeconds : p.resetSeconds;
  document.getElementById('kReset').textContent = waitSec !== null && waitSec !== undefined ? waitSec + 's' : '—';
  document.getElementById('kUsed').textContent = p.quotaPctUsed !== null && p.quotaPctUsed !== undefined ? p.quotaPctUsed + '%' : '—';

  const lintBox = document.getElementById('lintBox');
  lintBox.innerHTML = '';
  if (d.warnings && d.warnings.length > 0) {
    const ul = document.createElement('ul');
    ul.className = 'warn-list';
    d.warnings.forEach((w) => {
      const li = document.createElement('li');
      li.textContent = w;
      ul.appendChild(li);
    });
    lintBox.appendChild(ul);
  } else {
    const div = document.createElement('div');
    div.className = 'ok-msg';
    div.textContent = 'No protocol warnings detected.';
    lintBox.appendChild(div);
  }

  document.getElementById('normOut').textContent = (d.normalizedHeaders && d.normalizedHeaders.length)
    ? d.normalizedHeaders.join('\n')
    : 'No rate-limit headers available to normalize.';

  const tbody = document.getElementById('schedBody');
  tbody.innerHTML = '';
  (d.schedule || []).forEach((row) => {
    const tr = document.createElement('tr');
    const cells = [
      '#' + row.attempt,
      (row.delayMs / 1000).toFixed(2) + 's',
      (row.cumulativeMs / 1000).toFixed(2) + 's',
      row.executeAtIso.replace('T', ' ').slice(0, 19) + 'Z',
      row.note
    ];
    cells.forEach((txt) => {
      const td = document.createElement('td');
      td.textContent = txt;
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
}

runAnalyze();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'POST' && url.pathname === '/api/analyze') {
      try {
        const body = await request.json();
        return jsonResponse(analyzeHeaders(body || {}));
      } catch (err) {
        return jsonResponse({ ok: false, error: 'Invalid JSON payload' }, 400);
      }
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'public, max-age=60',
          ...SECURITY_HEADERS
        }
      });
    }

    return jsonResponse({ ok: false, error: 'Not Found' }, 404);
  }
};