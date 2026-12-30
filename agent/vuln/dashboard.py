"""零依赖单页数据看板：把评测结果渲染成自包含 HTML（内嵌 JSON + 原生 SVG）。"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from agent.vuln.models import VulnEvalResult
from agent.vuln.reporter import build_summary


def write_dashboard(
    output_dir: Path,
    results: list[VulnEvalResult],
    model_name: str,
    use_mock: bool,
    dashboard_stem: str = "dashboard",
) -> Path:
    """生成自包含 HTML 看板，所有数据内嵌，可直接双击打开。"""
    output_dir.mkdir(parents=True, exist_ok=True)
    dashboard_path = output_dir / f"{dashboard_stem}.html"
    summary = build_summary(results)

    samples = []
    for result in results:
        samples.append(
            {
                "id": result.sample_id,
                "title": result.title,
                "cwe": result.cwe,
                "severity": result.severity,
                "rootCause": result.root_cause,
                "isFalsePositive": result.is_false_positive,
                "passAt1": 100 if result.pass_at_1 else 0,
                "passAtK": 100 if result.pass_within_k else 0,
                "attempts": result.attempts_used,
                "maxRetries": result.max_retries,
                "finalStage": result.final_stage.value,
                "business": _tri_state(result.business_test_passed),
                "poc": _tri_state(result.poc_test_passed),
                "rescan": _tri_state(result.rescan_cleared),
                "destructive": result.destructive_patch,
                "adoption": result.adoption,
                "diffLines": result.diff_lines,
                "durationMs": result.total_duration_ms,
                "reviewRounds": result.review_rounds,
                "reviewVerified": result.review_verified_count,
                "reviewAdvisory": result.review_advisory_count,
                "reviewRejected": result.review_rejected_count,
                "needsHuman": result.needs_human,
            }
        )

    payload = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "model": "mock-llm" if use_mock else model_name,
        "summary": summary,
        "samples": samples,
    }
    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    html = TEMPLATE.replace("__DATA__", data_json)
    dashboard_path.write_text(html, encoding="utf-8")
    return dashboard_path


def _tri_state(value: bool | None) -> str:
    if value is None:
        return "n/a"
    return "pass" if value else "fail"


TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnerability Repair Agent — Evaluation Dashboard</title>
<style>
  :root {
    color-scheme: light;
    --page: #f9f9f9;
    --surface: #ffffff;
    --ink: #191919;
    --ink-2: #666666;
    --grid: #e7e7e7;
    --axis: #c2c2c2;
    --border: rgba(11,11,11,0.10);
    --series-pass1: #84b9f3;
    --series-passk: #1b64be;
    --series-bar: #257de0;
    --good: #0aac23;
    --warning: #fbb315;
    --critical: #dc3c3d;
    --good-text: #006c10;
  }
  @media (prefers-color-scheme: dark) {
    :root:where(:not([data-theme="light"])) {
      color-scheme: dark;
      --page: #0b0b0b;
      --surface: #191919;
      --ink: #efefef;
      --ink-2: #9c9c9c;
      --grid: #303030;
      --axis: #474747;
      --border: rgba(255,255,255,0.10);
      --series-pass1: #6aabf1;
      --series-passk: #338ced;
      --series-bar: #338ced;
      --good-text: #53c556;
    }
  }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --page: #0b0b0b;
    --surface: #191919;
    --ink: #efefef;
    --ink-2: #9c9c9c;
    --grid: #303030;
    --axis: #474747;
    --border: rgba(255,255,255,0.10);
    --series-pass1: #6aabf1;
    --series-passk: #338ced;
    --series-bar: #338ced;
    --good-text: #53c556;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--page);
    color: var(--ink);
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }
  .shell { max-width: 1120px; margin: 0 auto; padding: 40px 28px 64px; }
  header { display: flex; align-items: flex-start; justify-content: space-between; gap: 24px; margin-bottom: 28px; }
  .eyebrow { margin: 0 0 6px; color: var(--ink-2); font-size: 12px; letter-spacing: .12em; text-transform: uppercase; }
  h1 { margin: 0; font-size: 30px; font-weight: 650; letter-spacing: -.02em; }
  .subtitle { margin: 8px 0 0; color: var(--ink-2); }
  .theme-toggle {
    border: 1px solid var(--border); background: var(--surface); color: var(--ink);
    border-radius: 999px; padding: 8px 14px; font: inherit; cursor: pointer;
  }
  .hero-card, .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
  }
  .hero-card { padding: 28px 32px; margin-bottom: 16px; }
  .stat-label { margin: 0; color: var(--ink-2); font-size: 13px; }
  .hero-value { margin: 4px 0 2px; font-size: 64px; line-height: 1.05; font-weight: 650; letter-spacing: -.03em; }
  .hero-value span { font-size: 32px; color: var(--ink-2); margin-left: 4px; }
  .hero-note { margin: 4px 0 0; color: var(--ink-2); }
  .kpi-row { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
  .stat-tile { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px 18px; }
  .stat-tile .value { margin-top: 6px; font-size: 28px; font-weight: 620; letter-spacing: -.02em; }
  .stat-tile .hint { margin-top: 2px; color: var(--ink-2); font-size: 12px; }
  .grid-2 { display: grid; grid-template-columns: 1.15fr .85fr; gap: 16px; margin-bottom: 16px; }
  .card { padding: 22px 24px 18px; }
  .card h2 { margin: 0; font-size: 16px; font-weight: 620; }
  .card .desc { margin: 4px 0 12px; color: var(--ink-2); font-size: 12.5px; }
  .legend { display: flex; gap: 18px; align-items: center; margin: 2px 0 6px; color: var(--ink-2); font-size: 12px; }
  .legend .key { display: inline-flex; align-items: center; gap: 7px; }
  .legend .stroke { width: 18px; height: 3px; border-radius: 2px; display: inline-block; }
  .chart-wrap { position: relative; }
  svg { display: block; width: 100%; height: auto; overflow: visible; }
  .tooltip {
    position: fixed; pointer-events: none; z-index: 20; min-width: 180px;
    background: var(--surface); color: var(--ink); border: 1px solid var(--border);
    border-radius: 10px; padding: 10px 12px; box-shadow: 0 6px 24px rgba(0,0,0,.14);
    font-size: 12px; opacity: 0; transform: translate(-50%, -110%); transition: opacity .08s;
  }
  .tooltip .tt-title { font-weight: 620; margin-bottom: 3px; }
  .tooltip .tt-row { display: flex; justify-content: space-between; gap: 16px; color: var(--ink-2); }
  .tooltip .tt-row strong { color: var(--ink); font-variant-numeric: tabular-nums; }
  .table-card { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 22px 24px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th { text-align: left; color: var(--ink-2); font-weight: 520; padding: 8px 8px 8px 0; border-bottom: 1px solid var(--grid); white-space: nowrap; }
  td { padding: 10px 8px 10px 0; border-bottom: 1px solid var(--grid); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  .num { font-variant-numeric: tabular-nums; white-space: nowrap; }
  .badge { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
  .badge .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  .badge.pass .dot { background: var(--good); }
  .badge.fail .dot { background: var(--critical); }
  .badge.na { color: var(--ink-2); }
  .badge.na .dot { background: var(--axis); }
  .muted { color: var(--ink-2); }
  footer { margin-top: 18px; color: var(--ink-2); font-size: 12px; }
  @media (max-width: 920px) {
    .kpi-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .grid-2 { grid-template-columns: 1fr; }
  }
  @media (max-width: 600px) {
    .shell { padding: 24px 16px 48px; }
    .hero-value { font-size: 52px; }
    .kpi-row { grid-template-columns: 1fr 1fr; }
    .table-card { overflow-x: auto; }
  }
</style>
</head>
<body>
<div class="shell">
  <header>
    <div>
      <p class="eyebrow">Security Engineering · Evaluation</p>
      <h1>Vulnerability Repair Agent</h1>
      <p class="subtitle" id="subtitle"></p>
    </div>
    <button class="theme-toggle" id="themeToggle" type="button">切换明暗</button>
  </header>

  <section class="hero-card">
    <p class="stat-label">Repair Pass@K · 正样本</p>
    <p class="hero-value" id="heroValue"></p>
    <p class="hero-note" id="heroNote"></p>
  </section>

  <section class="kpi-row" id="kpiRow"></section>

  <section class="grid-2">
    <article class="card">
      <h2>Pass@1 → Pass@K：闭环修复增益</h2>
      <p class="desc">每个正样本从“一次通过”到“多轮闭环最终通过”的变化；两点重合表示一次即通过。</p>
      <div class="legend">
        <span class="key"><span class="stroke" style="background: var(--series-pass1)"></span>Pass@1</span>
        <span class="key"><span class="stroke" style="background: var(--series-passk)"></span>Pass@K（闭环）</span>
      </div>
      <div class="chart-wrap"><svg id="dumbbell" viewBox="0 0 760 320" role="img" aria-label="Pass@1 到 Pass@K 的每样本变化"></svg></div>
    </article>

    <article class="card">
      <h2>修复补丁改动行数</h2>
      <p class="desc">通过全部门禁的补丁改动量，越少越易人工审阅与采纳。</p>
      <div class="chart-wrap"><svg id="diffBars" viewBox="0 0 560 320" role="img" aria-label="各样本修复补丁改动行数"></svg></div>
    </article>
  </section>

  <section class="table-card">
    <h2 style="margin:0 0 4px;font-size:16px;">样本明细</h2>
    <p class="desc" style="margin:0 0 10px;color:var(--ink-2);font-size:12.5px;">完整评测记录（可直接作为无障碍表格视图）。</p>
    <table>
      <thead>
        <tr>
          <th>样本</th><th>CWE</th><th>等级</th><th>类型</th><th>Pass@1</th><th>Pass@K</th><th>轮次</th><th>最终阶段</th><th>业务回归</th><th>PoC</th><th>复扫</th><th>审查</th><th>采纳</th>
        </tr>
      </thead>
      <tbody id="tableBody"></tbody>
    </table>
  </section>

  <footer id="footer"></footer>
</div>
<div class="tooltip" id="tooltip" role="status" aria-live="polite"></div>
<script>
const DATA = __DATA__;
const fmtPct = (v) => `${v}%`;
const svgNS = 'http://www.w3.org/2000/svg';

function el(name, attrs = {}) {
  const node = document.createElementNS(svgNS, name);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

function renderHeader() {
  const s = DATA.summary;
  document.getElementById('subtitle').textContent =
    `OWASP Top 10 Java 修复闭环 · ${DATA.model} · ${s.total_samples} 个样本（${s.positive_samples} 个漏洞 + ${s.negative_samples} 个误报）`;
  document.getElementById('heroValue').innerHTML = `${s.repair_pass_within_k_rate_pct}<span>%</span>`;
  document.getElementById('heroNote').textContent =
    `${s.repair_pass_within_k_count}/${s.positive_samples} 个漏洞样本通过编译、业务回归、SAST 复扫与 PoC 四重门禁`;
  const reviewNote = s.review_rounds_total
    ? ` · 多 Agent 审查 ${s.review_rounds_total} 轮（verified ${s.review_verified_count} / advisory ${s.review_advisory_count} / rejected ${s.review_rejected_count}）`
    : '';
  document.getElementById('footer').textContent =
    `Generated at ${DATA.generatedAt} · Repair Pass@1 ${s.repair_pass_at_1_rate_pct}% · 误报识别 ${s.false_positive_identification_rate_pct}% · 破坏性修复率 ${s.destructive_fix_rate_pct}% · 采纳率 ${s.adoption_rate_pct}%${reviewNote}`;
}

function renderKpis() {
  const s = DATA.summary;
  const items = [
    ['Pass@1', fmtPct(s.repair_pass_at_1_rate_pct), `${s.repair_pass_at_1_count}/${s.positive_samples} 一次通过`],
    ['误报识别率', fmtPct(s.false_positive_identification_rate_pct), `${s.false_positive_identification_count}/${s.negative_samples} 负样本未误改`],
    ['破坏性修复率', fmtPct(s.destructive_fix_rate_pct), '业务回归失败的样本占比'],
    ['复扫消警率', fmtPct(s.rescan_clear_rate_pct), `${s.rescan_cleared_count}/${s.positive_samples} 目标规则清零`],
    ['采纳率', fmtPct(s.adoption_rate_pct), `${s.adoption_count}/${s.total_samples} 通过全部门禁`],
  ];
  const row = document.getElementById('kpiRow');
  for (const [label, value, hint] of items) {
    const tile = document.createElement('div');
    tile.className = 'stat-tile';
    const l = document.createElement('p'); l.className = 'stat-label'; l.textContent = label;
    const v = document.createElement('p'); v.className = 'value'; v.textContent = value;
    const h = document.createElement('p'); h.className = 'hint'; h.textContent = hint;
    tile.append(l, v, h); row.appendChild(tile);
  }
}

function showTooltip(evt, title, rows) {
  const tip = document.getElementById('tooltip');
  tip.textContent = '';
  const titleEl = document.createElement('div'); titleEl.className = 'tt-title'; titleEl.textContent = title; tip.appendChild(titleEl);
  for (const [label, value] of rows) {
    const row = document.createElement('div'); row.className = 'tt-row';
    const l = document.createElement('span'); l.textContent = label;
    const v = document.createElement('strong'); v.textContent = value;
    row.append(l, v); tip.appendChild(row);
  }
  tip.style.left = evt.clientX + 'px';
  tip.style.top = evt.clientY + 'px';
  tip.style.opacity = '1';
}
function hideTooltip() { document.getElementById('tooltip').style.opacity = '0'; }

function renderDumbbell() {
  const svg = document.getElementById('dumbbell');
  const positives = DATA.samples.filter(s => !s.isFalsePositive);
  const width = 760, left = 150, right = 64, top = 26, bottom = 42;
  const rowH = Math.max(24, Math.min(40, 280 / Math.max(positives.length, 1)));
  const height = top + bottom + rowH * positives.length;
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  const plotW = width - left - right, plotH = height - top - bottom;
  const x = v => left + (v / 100) * plotW;

  [0, 25, 50, 75, 100].forEach(v => {
    svg.appendChild(el('line', { x1: x(v), x2: x(v), y1: top, y2: top + plotH, stroke: 'var(--grid)', 'stroke-width': 1 }));
    const tick = el('text', { x: x(v), y: height - 16, 'text-anchor': 'middle', fill: 'var(--ink-2)', 'font-size': 11 });
    tick.textContent = `${v}%`; svg.appendChild(tick);
  });

  positives.forEach((sample, i) => {
    const cy = top + rowH * i + rowH / 2;
    const name = el('text', { x: left - 16, y: cy + 4, 'text-anchor': 'end', fill: 'var(--ink)', 'font-size': 12.5 });
    name.textContent = `${sample.id} · ${sample.cwe}`; svg.appendChild(name);

    if (sample.passAt1 !== sample.passAtK) {
      svg.appendChild(el('line', { x1: x(sample.passAt1), x2: x(sample.passAtK), y1: cy, y2: cy, stroke: 'var(--axis)', 'stroke-width': 2, 'stroke-linecap': 'round' }));
    }
    const p1 = el('circle', { cx: x(sample.passAt1), cy, r: 5.5, fill: 'var(--series-pass1)', stroke: 'var(--surface)', 'stroke-width': 2 });
    const pk = el('circle', { cx: x(sample.passAtK), cy, r: 5.5, fill: 'var(--series-passk)', stroke: 'var(--surface)', 'stroke-width': 2 });
    svg.append(p1, pk);

    if (sample.passAt1 === sample.passAtK) {
      const label = el('text', { x: x(sample.passAtK) + 12, y: cy + 4, fill: 'var(--ink)', 'font-size': 12, 'font-weight': 600 });
      label.textContent = `${fmtPct(sample.passAtK)}`; svg.appendChild(label);
    } else {
      const l1 = el('text', { x: x(sample.passAt1) - 12, y: cy + 4, 'text-anchor': 'end', fill: 'var(--ink-2)', 'font-size': 12 });
      l1.textContent = fmtPct(sample.passAt1); svg.appendChild(l1);
      const l2 = el('text', { x: x(sample.passAtK) + 12, y: cy + 4, fill: 'var(--ink)', 'font-size': 12, 'font-weight': 600 });
      l2.textContent = fmtPct(sample.passAtK); svg.appendChild(l2);
    }

    const hit = el('rect', { x: left, y: cy - rowH / 2, width: plotW, height: rowH, fill: 'transparent', tabindex: 0, role: 'button', 'aria-label': `${sample.id} Pass@1 ${sample.passAt1}%, Pass@K ${sample.passAtK}%` });
    const show = (evt) => showTooltip(evt, `${sample.id} · ${sample.title}`, [
      ['Pass@1', fmtPct(sample.passAt1)], ['Pass@K', fmtPct(sample.passAtK)], ['尝试轮次', `${sample.attempts}/${sample.maxRetries}`]
    ]);
    hit.addEventListener('pointermove', show);
    hit.addEventListener('pointerleave', hideTooltip);
    hit.addEventListener('focus', (evt) => { const r = hit.getBoundingClientRect(); show({ clientX: r.left + r.width / 2, clientY: r.top + 12 }); });
    hit.addEventListener('blur', hideTooltip);
    svg.appendChild(hit);
  });
}

function renderDiffBars() {
  const svg = document.getElementById('diffBars');
  const positives = DATA.samples.filter(s => !s.isFalsePositive);
  const width = 560, left = 150, right = 54, top = 26, bottom = 42;
  const rowH = Math.max(24, Math.min(40, 280 / Math.max(positives.length, 1)));
  const height = top + bottom + rowH * positives.length;
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  const plotW = width - left - right, plotH = height - top - bottom;
  const maxVal = Math.max(10, ...positives.map(s => s.diffLines));
  const x = v => left + (v / maxVal) * plotW;
  const barH = 18;

  svg.appendChild(el('line', { x1: left, x2: left, y1: top, y2: top + plotH, stroke: 'var(--axis)', 'stroke-width': 1 }));
  [0, Math.ceil(maxVal / 2), maxVal].forEach(v => {
    const tick = el('text', { x: x(v), y: height - 16, 'text-anchor': 'middle', fill: 'var(--ink-2)', 'font-size': 11 });
    tick.textContent = v; svg.appendChild(tick);
  });

  positives.forEach((sample, i) => {
    const cy = top + rowH * i + rowH / 2;
    const name = el('text', { x: left - 16, y: cy + 4, 'text-anchor': 'end', fill: 'var(--ink)', 'font-size': 12.5 });
    name.textContent = sample.id; svg.appendChild(name);
    const barW = Math.max(2, x(sample.diffLines) - left);
    const bar = el('rect', { x: left, y: cy - barH / 2, width: barW, height: barH, rx: 4, fill: 'var(--series-bar)' });
    svg.appendChild(bar);
    const val = el('text', { x: left + barW + 10, y: cy + 4, fill: 'var(--ink)', 'font-size': 12, 'font-weight': 600 });
    val.textContent = `${sample.diffLines} 行`; svg.appendChild(val);
    const hit = el('rect', { x: left, y: cy - rowH / 2, width: plotW, height: rowH, fill: 'transparent', tabindex: 0, role: 'button', 'aria-label': `${sample.id} 补丁 ${sample.diffLines} 行` });
    hit.addEventListener('pointermove', (evt) => showTooltip(evt, sample.id, [['补丁改动', `${sample.diffLines} 行`], ['尝试轮次', `${sample.attempts}/${sample.maxRetries}`], ['最终阶段', sample.finalStage]]));
    hit.addEventListener('pointerleave', hideTooltip);
    hit.addEventListener('focus', () => { const r = hit.getBoundingClientRect(); showTooltip({ clientX: r.left + r.width / 2, clientY: r.top + 12 }, sample.id, [['补丁改动', `${sample.diffLines} 行`]]); });
    hit.addEventListener('blur', hideTooltip);
    svg.appendChild(hit);
  });
}

function badge(value, passText = '通过', failText = '失败') {
  const span = document.createElement('span');
  if (value === 'n/a') { span.className = 'badge na'; span.innerHTML = '<span class="dot"></span>N/A'; return span; }
  span.className = `badge ${value}`;
  const dot = document.createElement('span'); dot.className = 'dot';
  const text = document.createElement('span'); text.textContent = value === 'pass' ? passText : failText;
  span.append(dot, text); return span;
}

function stageLabel(stage) {
  const labels = {
    passed: '通过',
    no_action_needed: '误报·无需修改',
    false_positive_check: '误报判别失败',
    patch_guard: '补丁护栏拦截',
    compile: '编译失败',
    business_regression: '业务回归失败',
    rescan: '复扫未清零',
    poc_verification: 'PoC 未通过',
    review_verification: '审查复核未通过/需人工',
    llm_error: '模型调用异常'
  };
  return labels[stage] || stage;
}

function renderTable() {
  const body = document.getElementById('tableBody');
  for (const s of DATA.samples) {
    const tr = document.createElement('tr');
    const cells = [
      `${s.id}`, s.cwe, s.severity, s.isFalsePositive ? '误报负样本' : '真漏洞',
      s.isFalsePositive ? 'N/A' : fmtPct(s.passAt1),
      s.isFalsePositive ? 'N/A' : fmtPct(s.passAtK),
      `${s.attempts}/${s.maxRetries}`, stageLabel(s.finalStage)
    ];
    cells.forEach((text, idx) => {
      const td = document.createElement('td');
      if (idx >= 4 && idx <= 6) td.className = 'num';
      td.textContent = text; tr.appendChild(td);
    });
    for (const value of [s.business, s.poc, s.rescan]) {
      const td = document.createElement('td'); td.appendChild(badge(value, value === 'pass' ? '通过' : '失败')); tr.appendChild(td);
    }
    const reviewTd = document.createElement('td');
    if (s.reviewRounds > 0) {
      reviewTd.className = 'num';
      reviewTd.textContent = `${s.reviewRounds}轮 · 核实${s.reviewVerified}`;
      if (s.needsHuman) reviewTd.textContent += ' · 需人工';
    } else {
      reviewTd.className = 'muted';
      reviewTd.textContent = '—';
    }
    tr.appendChild(reviewTd);
    const adoptTd = document.createElement('td'); adoptTd.appendChild(badge(s.adoption ? 'pass' : 'fail', '采纳', '未采纳')); tr.appendChild(adoptTd);
    body.appendChild(tr);
  }
}

function initTheme() {
  const btn = document.getElementById('themeToggle');
  btn.addEventListener('click', () => {
    const root = document.documentElement;
    const current = root.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    root.dataset.theme = current === 'dark' ? 'light' : 'dark';
  });
}

renderHeader(); renderKpis(); renderDumbbell(); renderDiffBars(); renderTable(); initTheme();
</script>
</body>
</html>
"""
