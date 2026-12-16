import './style.css';
import data from './data.json';

const [BASE, HYB] = data.groups;
const NAME = { [BASE]: 'X25519 (classical)', [HYB]: 'X25519MLKEM768 (hybrid)' };
const COLOR = { [BASE]: 'var(--base)', [HYB]: 'var(--hyb)' };
const METRIC_LABEL = { connection: 'TCP + TLS establishment', handshake: 'Client TLS handshake' };
const SVGNS = 'http://www.w3.org/2000/svg';
const $ = (s) => document.querySelector(s);
const MINUS = '−';
const num = (v, d = 3) => (v < 0 ? MINUS : '') + Math.abs(v).toFixed(d);
const signed = (v, d = 3) => (v < 0 ? MINUS : '+') + Math.abs(v).toFixed(d);
const ms = (v) => `${v.toFixed(3)} ms`;

const state = { metric: 'connection', view: 'hist' };
const dist = (m) => data.dist[`${m}_ms`];

function svg(tag, attrs = {}, parent) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}
function html(tag, attrs = {}, text) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text != null) e.textContent = text;
  return e;
}
const niceStep = (span, n) => {
  const raw = span / n, p = 10 ** Math.floor(Math.log10(raw)), f = raw / p;
  return (f < 1.5 ? 1 : f < 3.5 ? 2 : f < 7.5 ? 5 : 10) * p;
};
function ticks(lo, hi, n) {
  const step = niceStep(hi - lo, n), out = [];
  for (let v = Math.ceil(lo / step) * step; v <= hi + 1e-9; v += step) out.push(+v.toFixed(10));
  return { out, step };
}
const decimals = (step) => Math.max(0, -Math.floor(Math.log10(step)));

/* ---------- Sidebar facts ---------- */
const startedDay = data.started_at_utc.slice(0, 10);
const facts = [
  ['Baseline', 'X25519'], ['Hybrid', 'X25519MLKEM768'],
  ['Server auth', 'ECDSA P-256 (classical)'], ['Library', data.openssl.replace(/ \d+ \w+ \d{4}$/, '')],
  ['CPU', data.environment.cpu_model.replace(' Eight-Core Processor', '')],
  ['Sample', `${(data.config.samples * data.config.runs).toLocaleString('en-US')} handshakes per group`],
  ['Date', startedDay],
];
for (const [k, v] of facts) {
  const li = html('li'); li.append(html('b', {}, k), v); $('#facts').append(li);
}

/* ---------- KPIs ---------- */
const eff = (m, s) => data.effects.find((e) => e.metric === m && e.scale === s);
const medians = (m) => ({ b: dist(m).groups[BASE].p50, h: dist(m).groups[HYB].p50 });
{
  const cm = medians('connection'), abs = eff('connection_p50', 'ms'), rel = eff('connection_p50', '%'), tps = eff('tps', '%');
  $('#kpi-lead').textContent =
    `In ${data.hybrid_slower_rounds} of ${data.rounds.length} paired rounds the hybrid group had the higher median TCP + TLS latency. ` +
    `Intervals below are 95% order-statistic intervals over ${abs.units} two-round blocks.`;
  const kp = (v, l, s) => {
    const d = html('div', { class: 'kpi' });
    const vv = html('div', { class: 'v' }); vv.innerHTML = v;
    d.append(vv, html('div', { class: 'l' }, l), html('div', { class: 's' }, s)); $('#kpi-grid').append(d);
  };
  kp(`${cm.b.toFixed(2)} <small>to</small> ${cm.h.toFixed(2)} <small>ms</small>`, 'Median TCP + TLS', 'baseline to hybrid, pooled');
  kp(`${signed(abs.estimate)} <small>ms</small>`, 'Absolute overhead', `95% CI [${num(abs.lo)}, ${num(abs.hi)}]`);
  kp(`${signed(rel.estimate, 1)}<small>%</small>`, 'Relative overhead', `95% CI [${num(rel.lo, 1)}, ${num(rel.hi, 1)}]`);
  kp(`${signed(tps.estimate, 1)}<small>%</small>`, 'Sequential throughput', `95% CI [${num(tps.lo, 1)}, ${num(tps.hi, 1)}]`);
}

/* ---------- Tables ---------- */
const EFFECT_NAME = { connection_p50: 'TCP + TLS p50', handshake_p50: 'Client TLS p50', tps: 'Sequential throughput' };
function renderEffects() {
  const t = $('#effects-table'); t.replaceChildren();
  const head = html('tr'); ['Metric', 'Scale', 'Estimate', '95% interval', 'Blocks'].forEach((h) => head.append(html('th', {}, h)));
  const th = html('thead'); th.append(head); t.append(th);
  const body = html('tbody');
  for (const e of data.effects) {
    const d = e.scale === '%' ? 1 : e.metric === 'tps' ? 1 : 3;
    const tr = html('tr');
    [EFFECT_NAME[e.metric], e.scale, signed(e.estimate, d), `[${num(e.lo, d)}, ${num(e.hi, d)}]`, e.units].forEach((c) => tr.append(html('td', {}, String(c))));
    body.append(tr);
  }
  t.append(body);
}
function renderRounds() {
  const t = $('#rounds-table'); t.replaceChildren();
  const head = html('tr');
  ['Round', 'Block', 'First', 'TCP+TLS p50 base', 'hybrid', 'TLS p50 base', 'hybrid', 'Handshakes/s base', 'hybrid']
    .forEach((h) => head.append(html('th', {}, h)));
  const th = html('thead'); th.append(head); t.append(th);
  const body = html('tbody');
  for (const r of data.rounds) {
    const tr = html('tr');
    [r.run, r.block, r.first === BASE ? 'baseline' : 'hybrid', r.connection[0].toFixed(3), r.connection[1].toFixed(3),
      r.handshake[0].toFixed(3), r.handshake[1].toFixed(3), r.tps[0].toFixed(0), r.tps[1].toFixed(0)]
      .forEach((c) => tr.append(html('td', {}, String(c))));
    body.append(tr);
  }
  t.append(body);
}
function renderQuant() {
  const t = $('#quant-table'); t.replaceChildren();
  const head = html('tr'); ['Group', 'p50', 'p95', 'p99', 'Max', 'N'].forEach((h) => head.append(html('th', {}, h)));
  const th = html('thead'); th.append(head); t.append(th);
  const body = html('tbody');
  for (const g of data.groups) {
    const s = dist(state.metric).groups[g], tr = html('tr');
    [NAME[g], ms(s.p50), ms(s.p95), ms(s.p99), ms(s.max), s.n.toLocaleString('en-US')].forEach((c) => tr.append(html('td', {}, c)));
    body.append(tr);
  }
  t.append(body);
}

/* ---------- Shared chart scaffolding ---------- */
function frame(host, { left = 52, right = 12, top = 14, bottom = 38 } = {}) {
  host.replaceChildren();
  const W = Math.max(300, host.clientWidth), H = W < 520 ? 250 : 320;
  const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img' }, host);
  const tip = html('div', { class: 'tip' }); host.append(tip);
  return { W, H, root, tip, L: left, R: W - right, T: top, B: H - bottom };
}
function showTip(host, tip, px, py, inner) {
  tip.innerHTML = inner;
  const hw = host.clientWidth, tw = tip.offsetWidth;
  tip.style.left = `${Math.min(Math.max(4, px + 14), hw - tw - 4)}px`;
  tip.style.top = `${Math.max(0, py - 10)}px`;
  tip.style.opacity = 1;
}

/* ---------- Distribution chart ---------- */
function renderDist() {
  const host = $('#dist-plot'), m = state.metric, d = dist(m);
  const f = frame(host);
  const { root, tip, L, R, T, B } = f;
  const x = (v) => L + ((v - d.lo) / (d.hi - d.lo)) * (R - L);
  const xt = ticks(d.lo, d.hi, f.W < 520 ? 4 : 7), xd = decimals(xt.step);
  const sum = data.groups.map((g) => `${NAME[g]} median ${ms(d.groups[g].p50)}`).join('; ');
  root.setAttribute('aria-label', `${state.view === 'hist' ? 'Histogram' : 'Empirical cumulative distribution'} of ${METRIC_LABEL[m]} latency. ${sum}.`);

  let y, yTicks, yFmt;
  if (state.view === 'hist') {
    const maxC = Math.max(...data.groups.flatMap((g) => d.groups[g].counts));
    const yt = ticks(0, maxC * 1.05, 4);
    y = (v) => B - (v / (maxC * 1.05)) * (B - T); yTicks = yt.out; yFmt = (v) => v.toLocaleString('en-US');
  } else {
    y = (v) => B - v * (B - T); yTicks = [0, .25, .5, .75, 1]; yFmt = (v) => `${Math.round(v * 100)}%`;
  }
  for (const v of yTicks) {
    svg('line', { x1: L, x2: R, y1: y(v), y2: y(v), class: 'grid' }, root);
    svg('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }, root).textContent = yFmt(v);
  }
  for (const v of xt.out) {
    svg('text', { x: x(v), y: B + 16, 'text-anchor': 'middle' }, root).textContent = v.toFixed(xd);
  }
  svg('line', { x1: L, x2: R, y1: B, y2: B, class: 'axis' }, root);
  svg('text', { x: (L + R) / 2, y: f.H - 4, 'text-anchor': 'middle' }, root).textContent = `${METRIC_LABEL[m]} latency (ms)`;

  const bw = (R - L) / d.bins;
  if (state.view === 'hist') {
    for (const g of data.groups) {
      d.groups[g].counts.forEach((c, i) => {
        if (!c) return;
        svg('rect', { x: L + i * bw, y: y(c), width: Math.max(0.5, bw - 0.6), height: B - y(c), fill: COLOR[g], 'fill-opacity': 0.55 }, root);
      });
    }
  } else {
    for (const g of data.groups) {
      const q = d.groups[g].quantiles; let path = '';
      q.forEach((v, i) => { if (v > d.hi) return; path += `${path ? 'L' : 'M'}${x(Math.max(v, d.lo)).toFixed(1)},${y(i / 1000).toFixed(1)}`; });
      svg('path', { d: path, fill: 'none', stroke: COLOR[g], 'stroke-width': 2 }, root);
      svg('line', { x1: x(d.groups[g].p50), x2: x(d.groups[g].p50), y1: y(0.5), y2: B, stroke: COLOR[g], 'stroke-dasharray': '3 3', 'stroke-opacity': .6 }, root);
    }
  }
  const guide = svg('line', { y1: T, y2: B, stroke: 'rgba(255,255,255,.35)', visibility: 'hidden' }, root);
  const hit = svg('rect', { x: L, y: T, width: R - L, height: B - T, fill: 'transparent' }, root);
  const cdf = (g, v) => { const q = d.groups[g].quantiles; let lo = 0, hi = q.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (q[mid] <= v) lo = mid + 1; else hi = mid; } return (lo - 1) / 1000; };
  const move = (ev) => {
    const r = root.getBoundingClientRect(), px = ev.clientX - r.left, v = d.lo + ((px - L) / (R - L)) * (d.hi - d.lo);
    if (v < d.lo || v > d.hi) return;
    guide.setAttribute('x1', px); guide.setAttribute('x2', px); guide.setAttribute('visibility', 'visible');
    let body;
    if (state.view === 'hist') {
      const i = Math.min(d.bins - 1, Math.floor(((v - d.lo) / (d.hi - d.lo)) * d.bins)), w = (d.hi - d.lo) / d.bins;
      body = `<b>${(d.lo + i * w).toFixed(3)} to ${(d.lo + (i + 1) * w).toFixed(3)} ms</b>` +
        data.groups.map((g) => `<br><span class="${g === BASE ? 'b' : 'h'}">${g === BASE ? 'baseline' : 'hybrid'}</span> ${d.groups[g].counts[i].toLocaleString('en-US')}`).join('');
    } else {
      body = `<b>${v.toFixed(3)} ms</b>` +
        data.groups.map((g) => `<br><span class="${g === BASE ? 'b' : 'h'}">${g === BASE ? 'baseline' : 'hybrid'}</span> ${(Math.max(0, cdf(g, v)) * 100).toFixed(1)}% done`).join('');
    }
    showTip(host, tip, px, ev.clientY - host.getBoundingClientRect().top, body);
  };
  hit.addEventListener('pointermove', move);
  hit.addEventListener('pointerleave', () => { tip.style.opacity = 0; guide.setAttribute('visibility', 'hidden'); });
  const beyond = d.groups[BASE].over + d.groups[HYB].over;
  $('#dist-note').textContent = `The x axis ends at the pooled 99.5th percentile, so ${beyond} of ${(d.groups[BASE].n + d.groups[HYB].n).toLocaleString('en-US')} samples lie beyond it. The table covers all samples.`;
}

/* ---------- Paired rounds chart ---------- */
function renderRounds2() {
  const host = $('#round-plot'), key = state.metric, rounds = data.rounds;
  const f = frame(host, { top: 26 }); const { root, tip, L, R, T, B } = f;
  const all = rounds.flatMap((r) => r[key]); const lo = Math.min(...all), hi = Math.max(...all), pad = (hi - lo) * 0.12;
  const yl = Math.max(0, lo - pad), yh = hi + pad;
  const y = (v) => B - ((v - yl) / (yh - yl)) * (B - T);
  const step = (R - L) / rounds.length, x = (i) => L + step * (i + 0.5);
  root.setAttribute('aria-label', `Median ${METRIC_LABEL[key]} latency in each of ${rounds.length} paired rounds, baseline against hybrid. The hybrid median is higher in every round.`);
  rounds.forEach((r, i) => { if (r.block % 2) svg('rect', { x: L + step * i, y: T, width: step, height: B - T, fill: 'rgba(255,255,255,.03)' }, root); });
  const yt = ticks(yl, yh, 5), yd = decimals(yt.step);
  for (const v of yt.out) {
    svg('line', { x1: L, x2: R, y1: y(v), y2: y(v), class: 'grid' }, root);
    svg('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }, root).textContent = v.toFixed(yd);
  }
  svg('line', { x1: L, x2: R, y1: B, y2: B, class: 'axis' }, root);
  const every = f.W < 520 ? 4 : 2;
  rounds.forEach((r, i) => {
    if (r.run % every === 0) svg('text', { x: x(i), y: B + 16, 'text-anchor': 'middle' }, root).textContent = r.run;
    svg('text', { x: x(i), y: T - 8, 'text-anchor': 'middle', style: 'font-size:10px' }, root).textContent = r.first === BASE ? 'B' : 'H';
    svg('line', { x1: x(i), x2: x(i), y1: y(r[key][0]), y2: y(r[key][1]), stroke: 'rgba(255,255,255,.3)', 'stroke-width': 1.5 }, root);
    svg('circle', { cx: x(i), cy: y(r[key][0]), r: 4, fill: COLOR[BASE] }, root);
    svg('circle', { cx: x(i), cy: y(r[key][1]), r: 4, fill: COLOR[HYB] }, root);
  });
  svg('text', { x: (L + R) / 2, y: f.H - 4, 'text-anchor': 'middle' }, root).textContent = 'Round (B or H: group measured first)';
  svg('text', { x: 4, y: T - 8 }, root).textContent = 'p50 ms';
  const hit = svg('rect', { x: L, y: T, width: R - L, height: B - T, fill: 'transparent' }, root);
  hit.addEventListener('pointermove', (ev) => {
    const rr = root.getBoundingClientRect(), px = ev.clientX - rr.left, i = Math.min(rounds.length - 1, Math.max(0, Math.floor((px - L) / step))), r = rounds[i];
    showTip(host, tip, x(i), ev.clientY - host.getBoundingClientRect().top,
      `<b>Round ${r.run}</b> (block ${r.block}, ${r.first === BASE ? 'baseline' : 'hybrid'} first)` +
      `<br><span class="b">baseline</span> ${ms(r[key][0])}<br><span class="h">hybrid</span> ${ms(r[key][1])}` +
      `<br>difference ${signed(r[key][1] - r[key][0])} ms`);
  });
  hit.addEventListener('pointerleave', () => { tip.style.opacity = 0; });
}

/* ---------- Wiring ---------- */
$('#legend').append(...data.groups.map((g) => { const s = html('span'); const i = html('i'); i.style.background = COLOR[g]; s.append(i, NAME[g]); return s; }));
function renderAll() { renderQuant(); renderDist(); renderRounds2(); }
$('#metric').addEventListener('change', (e) => { state.metric = e.target.value; renderAll(); });
document.querySelectorAll('.seg button').forEach((b) => b.addEventListener('click', () => {
  state.view = b.dataset.view;
  document.querySelectorAll('.seg button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  renderDist();
}));
renderEffects(); renderRounds(); renderAll();
let raf = 0, lastW = 0;
new ResizeObserver(() => {
  const w = $('#dist-plot').clientWidth; if (w === lastW) return; lastW = w;
  cancelAnimationFrame(raf); raf = requestAnimationFrame(() => { renderDist(); renderRounds2(); });
}).observe($('#dist-plot'));
