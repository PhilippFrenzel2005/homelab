"""Minimalist, scalable live SOC widgets embedded inside NocoBase.

Served same-origin on `https://ncb.frenzel.lol/soc-widgets/*` via Caddy -> portal_api.py.
Designed with clean obsidian minimalism, auto-fit responsive grids, and zero clutter.
"""

from __future__ import annotations

_SHARED_CSS = r"""
:root {
  --bg: #0b0e14;
  --surface: #111622;
  --surface-2: #151c2c;
  --border: rgba(148, 163, 184, 0.13);
  --border-hi: rgba(56, 189, 248, 0.42);
  --text: #e2e8f0;
  --muted: #64748b;
  --sub: #94a3b8;
  --cyan: #22d3ee;
  --blue: #38bdf8;
  --violet: #a78bfa;
  --emerald: #34d399;
  --amber: #fbbf24;
  --rose: #fb7185;
  --font: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  --mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
::-webkit-scrollbar { width: 5px; height: 5px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.24); border-radius: 99px; }
html, body {
  background: var(--bg);
  color: var(--text);
  font-family: var(--font);
  font-size: 12.5px;
  line-height: 1.4;
  overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--sub); text-decoration: none; transition: color 0.15s; }
a:hover { color: var(--blue); }
.wrap { padding: 10px 12px 12px; display: flex; flex-direction: column; gap: 10px; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
}
.hdr {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}
.title {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--sub);
  display: flex;
  align-items: center;
  gap: 7px;
}
.row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; flex-shrink: 0; }
.dot.green { background: var(--emerald); }
.dot.cyan { background: var(--cyan); }
.dot.violet { background: var(--violet); }
.dot.amber { background: var(--amber); }
.dot.rose { background: var(--rose); }
.pulse { animation: p 2s ease-in-out infinite; }
@keyframes p { 0%,100% { opacity: 1; } 50% { opacity: 0.35; } }
.flow { stroke-dasharray: 5 6; animation: fm 1.4s linear infinite; }
.flow.fast { animation-duration: 0.55s; }
@keyframes fm { to { stroke-dashoffset: -22; } }

.pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: rgba(15, 23, 42, 0.7);
  color: var(--text);
  font-family: var(--mono);
  white-space: nowrap;
}
.pill.green { border-color: rgba(52,211,153,0.35); color: #6ee7b7; background: rgba(16,185,129,0.1); }
.pill.cyan { border-color: rgba(34,211,238,0.35); color: #67e8f9; background: rgba(6,182,212,0.1); }
.pill.violet { border-color: rgba(167,139,250,0.4); color: #c4b5fd; background: rgba(139,92,246,0.12); }
.pill.amber { border-color: rgba(251,191,36,0.4); color: #fde68a; background: rgba(245,158,11,0.12); }
.pill.rose { border-color: rgba(251,113,133,0.45); color: #fda4af; background: rgba(244,63,94,0.13); }

.btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  transition: border-color 0.15s, background 0.15s;
  font-family: var(--font);
  white-space: nowrap;
}
.btn:hover:not(:disabled) { border-color: var(--border-hi); background: rgba(30, 58, 138, 0.32); color: #fff; }
.btn:disabled { opacity: 0.45; cursor: wait; }
.btn.primary { border-color: rgba(56,189,248,0.45); background: rgba(14,165,233,0.16); color: #e0f2fe; }
.btn.emerald { border-color: rgba(52,211,153,0.4); background: rgba(16,185,129,0.13); color: #a7f3d0; }
.btn.danger { border-color: rgba(251,113,133,0.4); background: rgba(244,63,94,0.13); color: #fecdd3; }
.btn.xs { padding: 2px 7px; font-size: 11px; }
select.sel, input.inp {
  background: #090d16;
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 4px 9px;
  font-size: 11.5px;
  font-family: var(--mono);
  outline: none;
}
input.inp:focus, select.sel:focus { border-color: var(--border-hi); }

.kpis {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
  gap: 8px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.kpi.warn { border-color: rgba(251, 113, 133, 0.55); }
.kpi-k { font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); display: flex; justify-content: space-between; align-items: center; }
.kpi-v { font-size: 19px; font-weight: 800; font-family: var(--mono); color: #f8fafc; line-height: 1.2; }
.bar-t { height: 4px; background: rgba(148,163,184,0.12); border-radius: 99px; overflow: hidden; margin-top: 3px; }
.bar-f { height: 100%; border-radius: 99px; }

.toast {
  position: fixed; right: 12px; bottom: 12px; z-index: 999; max-width: 420px;
  background: rgba(11, 15, 25, 0.96); border: 1px solid var(--border-hi);
  border-radius: 8px; padding: 8px 12px; font-size: 11.5px; color: var(--text);
  display: none; box-shadow: 0 8px 24px rgba(0,0,0,0.5);
}
.toast.show { display: block; }
.toast.err { border-color: rgba(251,113,133,0.65); color: #fecdd3; }
"""


def render_pipeline_widget_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SOC Pipeline</title>
<style>
{_SHARED_CSS}
.pipe-wrap {{ overflow-x: auto; }}
svg.pipe {{ width: 100%; min-width: 780px; height: auto; display: block; }}
.node {{ cursor: pointer; }}
.node:hover rect.box {{ stroke-opacity: 0.95; }}
.foot {{
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  flex-wrap: wrap; padding-top: 8px; margin-top: 6px; border-top: 1px solid var(--border);
}}
</style>
</head>
<body>
<div class="wrap">
  <div class="kpis">
    <div class="kpi"><div class="kpi-k"><span>Cases</span><span class="dot cyan"></span></div><div class="kpi-v" id="v-cases">—</div></div>
    <div class="kpi" id="k-app"><div class="kpi-k"><span>T2 Approvals</span><span class="dot green" id="d-app"></span></div><div class="kpi-v" id="v-app">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>Alerts</span><span class="dot rose"></span></div><div class="kpi-v" id="v-alerts">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>n8n</span><span class="dot green pulse"></span></div><div class="kpi-v" id="v-n8n">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>GRR Fleet</span><span class="dot green"></span></div><div class="kpi-v" id="v-grr">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>Range</span><span class="dot green" id="d-rng"></span></div><div class="kpi-v" id="v-rng" style="font-size:14px;padding-top:3px;">—</div></div>
  </div>

  <div class="card">
    <div class="hdr">
      <div class="title"><span class="dot cyan pulse"></span>SOC Pipeline</div>
      <div class="row">
        <span class="pill violet">deepseek-v4.1-flash</span>
        <span class="pill cyan">/soc/mcp</span>
        <span class="pill green" id="sync-ts">LIVE</span>
      </div>
    </div>

    <div class="pipe-wrap">
      <svg class="pipe" viewBox="0 0 1100 116" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <filter id="g" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="2.5" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
        </defs>
        <path id="c1" d="M 196 56 L 234 56" stroke="#22d3ee" stroke-width="2" class="flow"/>
        <path id="c2" d="M 412 56 L 450 56" stroke="#a78bfa" stroke-width="2" class="flow"/>
        <path id="c3" d="M 650 56 L 688 56" stroke="#fbbf24" stroke-width="2" class="flow"/>
        <path id="c4" d="M 866 56 L 904 56" stroke="#34d399" stroke-width="2" class="flow"/>

        <circle r="3.2" fill="#22d3ee" filter="url(#g)"><animateMotion dur="1.5s" repeatCount="indefinite"><mpath href="#c1"/></animateMotion></circle>
        <circle r="3.2" fill="#a78bfa" filter="url(#g)"><animateMotion dur="1.4s" repeatCount="indefinite" begin="0.25s"><mpath href="#c2"/></animateMotion></circle>
        <circle r="3.2" fill="#fbbf24" filter="url(#g)"><animateMotion dur="1.5s" repeatCount="indefinite" begin="0.5s"><mpath href="#c3"/></animateMotion></circle>
        <circle r="3.2" fill="#34d399" filter="url(#g)"><animateMotion dur="1.5s" repeatCount="indefinite" begin="0.75s"><mpath href="#c4"/></animateMotion></circle>

        <g class="node" onclick="window.open('https://elastic.frenzel.lol/app/security/alerts','_blank')">
          <rect class="box" x="12" y="16" width="184" height="80" rx="9" fill="#131a29" stroke="#22d3ee" stroke-opacity="0.4"/>
          <text x="26" y="37" fill="#67e8f9" font-size="10" font-weight="700">1 · SENSORS</text>
          <text x="26" y="59" fill="#f8fafc" font-size="13" font-weight="700">Elastic · EDR · IDS</text>
          <text id="p1" x="26" y="80" fill="#94a3b8" font-size="10.5" font-family="JetBrains Mono, monospace">—</text>
        </g>

        <g class="node" onclick="window.open('https://n8n.frenzel.lol/','_blank')">
          <rect class="box" x="234" y="16" width="178" height="80" rx="9" fill="#131a29" stroke="#38bdf8" stroke-opacity="0.4"/>
          <text x="248" y="37" fill="#7dd3fc" font-size="10" font-weight="700">2 · INTAKE</text>
          <text x="248" y="59" fill="#f8fafc" font-size="13" font-weight="700">n8n Correlate</text>
          <text id="p2" x="248" y="80" fill="#94a3b8" font-size="10.5" font-family="JetBrains Mono, monospace">—</text>
        </g>

        <g class="node" onclick="window.open('https://n8n.frenzel.lol/','_blank')">
          <rect class="box" x="450" y="12" width="200" height="88" rx="10" fill="#17162e" stroke="#a78bfa" stroke-opacity="0.65" stroke-width="1.4"/>
          <text x="464" y="34" fill="#c4b5fd" font-size="10" font-weight="700">3 · T1 AI AGENT</text>
          <text x="464" y="56" fill="#ffffff" font-size="13" font-weight="800">DeepSeek V4.1 Flash</text>
          <text id="p3" x="464" y="79" fill="#c4b5fd" font-size="10.5" font-family="JetBrains Mono, monospace">Elastic · EDR · CTI · Web</text>
        </g>

        <g class="node">
          <rect id="p4-box" class="box" x="688" y="16" width="178" height="80" rx="9" fill="#191824" stroke="#fbbf24" stroke-opacity="0.45"/>
          <text x="702" y="37" fill="#fde68a" font-size="10" font-weight="700">4 · POLICY GATE</text>
          <text x="702" y="59" fill="#f8fafc" font-size="13" font-weight="700">T2 Approval</text>
          <text id="p4" x="702" y="80" fill="#6ee7b7" font-size="10.5" font-family="JetBrains Mono, monospace">0 pending</text>
        </g>

        <g class="node" onclick="window.open('https://grr.frenzel.lol/','_blank')">
          <rect class="box" x="904" y="16" width="184" height="80" rx="9" fill="#111e24" stroke="#34d399" stroke-opacity="0.45"/>
          <text x="918" y="37" fill="#6ee7b7" font-size="10" font-weight="700">5 · RESPONSE</text>
          <text x="918" y="59" fill="#f8fafc" font-size="13" font-weight="700">Sentinel · GRR</text>
          <text id="p5" x="918" y="80" fill="#94a3b8" font-size="10.5" font-family="JetBrains Mono, monospace">—</text>
        </g>
      </svg>
    </div>

    <div class="foot">
      <div class="row">
        <select class="sel" id="sim-scen">
          <option value="kerberoast">Kerberoasting (win-dc01)</option>
          <option value="lsass_c2">LSASS + C2 (win-ws01)</option>
          <option value="ssh_brute">SSH + Sudo (lin-srv01)</option>
        </select>
        <button class="btn primary" id="b-sim" onclick="runSim()">Simulate T1</button>
        <button class="btn emerald" onclick="runAct('/soc-portal-api/actions/yara-hunt',{{}},this,'YARA hunt started')">YARA Hunt</button>
        <button class="btn" onclick="runAct('/soc-portal-api/actions/purple-run',{{campaign_id:'quick_smoke'}},this,'PurpleForge started')">Purple Smoke</button>
      </div>
      <div class="row" style="font-size:11px;gap:10px;">
        <a href="https://lab.frenzel.lol/" target="_blank">HomeLab</a>
        <a href="https://soc.frenzel.lol/" target="_blank">SOC</a>
        <a href="https://grr.frenzel.lol/" target="_blank">GRR</a>
        <a href="https://elastic.frenzel.lol/app/security/alerts" target="_blank">Elastic</a>
        <a href="https://n8n.frenzel.lol/" target="_blank">n8n</a>
        <a href="https://cti.frenzel.lol/" target="_blank">OpenCTI</a>
      </div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function toast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 4500);
}}
async function runAct(url, body, btn, ok) {{
  btn.disabled = true;
  try {{
    const r = await fetch(url, {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify(body) }});
    const d = await r.json();
    if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP '+r.status));
    toast(ok); setTimeout(() => load(true), 1000);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ btn.disabled = false; }}
}}
async function runSim() {{
  const b = $('b-sim'); b.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/simulate-t1-alert', {{
      method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{ scenario: $('sim-scen').value }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || ('HTTP '+r.status));
    toast(`Case ${{d.case_key}} queued for T1 AI triage`);
    load(true);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ b.disabled = false; }}
}}
async function load(force=false) {{
  try {{
    const d = await (await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''))).json();
    const c = d.cases || {{}}, a = d.alerts || {{}}, n = d.n8n || {{}}, g = d.grr || {{}}, p = d.pending_approvals || [];
    $('v-cases').textContent = `${{c.open ?? 0}} / ${{c.total ?? 0}}`;
    $('v-app').textContent = String(p.length);
    $('k-app').classList.toggle('warn', p.length > 0);
    $('d-app').className = p.length > 0 ? 'dot rose pulse' : 'dot green';
    $('v-alerts').textContent = String(a.total ?? 0);
    $('v-n8n').textContent = `${{n.active_count ?? 0}}/${{n.total_count ?? 7}}`;
    $('v-grr').textContent = `${{g.online ?? 0}}/${{g.total ?? 4}}`;
    const rm = String(d.range_mode || 'nat').toUpperCase();
    $('v-rng').textContent = rm === 'AIRGAP' ? 'AIRGAP' : 'NAT';
    $('v-rng').style.color = rm === 'AIRGAP' ? '#fda4af' : '#6ee7b7';
    $('d-rng').className = rm === 'AIRGAP' ? 'dot rose pulse' : 'dot green';

    document.querySelectorAll('.flow').forEach(el => el.classList.toggle('fast', (n.running_count || 0) > 0));
    $('p1').textContent = `${{a.total ?? 0}} alerts · ${{d.yara_rules || 5088}} YARA`;
    $('p2').textContent = `${{n.active_count ?? 0}}/${{n.total_count ?? 7}} active · ${{c.total ?? 0}} cases`;
    $('p3').textContent = (n.running_count || 0) > 0 ? `Running (${{n.running_count}})` : `${{c.triaged ?? 0}} triaged · ${{c.escalated ?? 0}} escalated`;
    $('p4').textContent = p.length ? `${{p.length}} pending` : '0 pending';
    $('p4').setAttribute('fill', p.length ? '#fda4af' : '#6ee7b7');
    $('p4-box').setAttribute('stroke', p.length ? '#fb7185' : '#fbbf24');
    $('p5').textContent = `${{g.online ?? 0}}/${{g.total ?? 4}} GRR · ${{d.response_actions_total ?? 0}} runs`;
    $('sync-ts').textContent = new Date().toLocaleTimeString([], {{hour:'2-digit',minute:'2-digit',second:'2-digit'}});
  }} catch (_) {{}}
}}
load();
setInterval(() => load(false), 5000);
</script>
</body>
</html>
"""


def render_radar_widget_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Threat Radar</title>
<style>
{_SHARED_CSS}
.hosts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; }}
.host {{
  background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px;
  padding: 9px 10px; display: flex; flex-direction: column; gap: 7px;
}}
.host-h {{ display: flex; align-items: center; justify-content: space-between; gap: 6px; }}
.host-n {{ font-family: var(--mono); font-weight: 700; font-size: 13px; color: #f8fafc; }}
.host-m {{ font-family: var(--mono); font-size: 10.5px; color: var(--muted); }}
.split {{ display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(0, 1fr); gap: 10px; }}
@media (max-width: 960px) {{ .split {{ grid-template-columns: 1fr; }} }}
.mitre {{
  display: grid; grid-template-columns: repeat(auto-fill, minmax(118px, 1fr));
  gap: 6px; max-height: 310px; overflow-y: auto; padding-right: 3px;
}}
.tac {{ background: #0d121d; border: 1px solid var(--border); border-radius: 7px; padding: 6px; display: flex; flex-direction: column; gap: 4px; }}
.tac-t {{ font-size: 9.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--blue); padding-bottom: 3px; border-bottom: 1px solid var(--border); }}
.tech {{
  padding: 3px 5px; border-radius: 4px; border: 1px solid var(--border);
  background: rgba(30,41,59,0.35); color: #cbd5e1; cursor: pointer;
}}
.tech.v {{ background: rgba(16,185,129,0.15); border-color: rgba(52,211,153,0.4); color: #a7f3d0; }}
.tech.c {{ background: rgba(6,182,212,0.13); border-color: rgba(34,211,238,0.35); color: #a5f3fc; }}
.tech.a {{ background: rgba(244,63,94,0.2); border-color: rgba(251,113,133,0.65); color: #fecdd3; }}
.tid {{ font-family: var(--mono); font-size: 10px; font-weight: 700; display: block; }}
.tnm {{ font-size: 9.5px; opacity: 0.8; display: block; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
.stream {{
  background: #080b12; border: 1px solid var(--border); border-radius: 7px;
  padding: 6px 8px; max-height: 310px; overflow-y: auto;
  font-family: var(--mono); font-size: 11px; display: flex; flex-direction: column; gap: 5px;
}}
.srow {{
  padding: 5px 7px; border-radius: 5px; background: rgba(17,24,39,0.7);
  border-left: 2px solid var(--emerald); display: flex; flex-direction: column; gap: 2px;
}}
.srow.running {{ border-left-color: var(--cyan); }}
.srow.error {{ border-left-color: var(--rose); }}
.bars-3 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; }}
.bl {{ display: flex; flex-direction: column; gap: 6px; }}
.bi-h {{ display: flex; justify-content: space-between; font-size: 11px; color: #cbd5e1; gap: 8px; }}
.bi-h span:first-child {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.bi-h span:last-child {{ font-family: var(--mono); color: var(--blue); font-weight: 700; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="hdr">
      <div class="title"><span class="dot green pulse"></span>Endpoints</div>
      <div class="row">
        <span class="pill cyan" id="r-mode">—</span>
        <button class="btn xs" onclick="load(true)">Refresh</button>
      </div>
    </div>
    <div class="hosts" id="hosts"></div>
  </div>

  <div class="split">
    <div class="card">
      <div class="hdr">
        <div class="title"><span class="dot violet"></span>MITRE ATT&amp;CK</div>
        <div class="row">
          <span class="pill green" id="mv">0</span>
          <span class="pill cyan" id="mc">0</span>
          <span class="pill rose" id="ma">0</span>
        </div>
      </div>
      <div class="mitre" id="mitre"></div>
    </div>

    <div class="card">
      <div class="hdr">
        <div class="title"><span class="dot cyan pulse"></span>SOAR Runs</div>
        <a class="pill" href="https://n8n.frenzel.lol/home/executions" target="_blank">n8n ↗</a>
      </div>
      <div class="stream" id="runs"></div>
    </div>
  </div>

  <div class="bars-3">
    <div class="card"><div class="hdr"><div class="title">Severity</div></div><div class="bl" id="b-sev"></div></div>
    <div class="card"><div class="hdr"><div class="title">Sources</div></div><div class="bl" id="b-src"></div></div>
    <div class="card"><div class="hdr"><div class="title">Top Rules</div></div><div class="bl" id="b-rules"></div></div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function toast(m, err=false) {{
  const t = $('toast'); t.innerHTML = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 5000);
}}
async function grr(cid, host, flow, btn) {{
  if (!cid) {{ toast(`No GRR ID for ${{host}}`, true); return; }}
  btn.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/grr-triage', {{
      method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{ client_id: cid, flow_name: flow }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || ('HTTP '+r.status));
    toast(`${{flow}} on <b>${{host}}</b> — <a href="${{d.ui_url}}" target="_blank">${{d.flow_id}} ↗</a>`);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ btn.disabled = false; }}
}}
function bars(id, items, fallback) {{
  const mx = Math.max(1, ...items.map(i => i.v));
  $(id).innerHTML = items.map(i => `
    <div>
      <div class="bi-h"><span title="${{i.k}}">${{i.k}}</span><span>${{i.v}}</span></div>
      <div class="bar-t"><div class="bar-f" style="width:${{(i.v/mx*100).toFixed(1)}}%;background:${{i.c||fallback}}"></div></div>
    </div>`).join('') || '<span style="color:#64748b">—</span>';
}}
async function load(force=false) {{
  try {{
    const d = await (await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''))).json();
    const rm = String(d.range_mode || 'nat').toUpperCase();
    $('r-mode').textContent = rm;
    $('r-mode').className = 'pill ' + (rm === 'AIRGAP' ? 'rose' : 'green');

    $('hosts').innerHTML = (d.endpoints || []).map(ep => {{
      const on = ep.grr && ep.grr.online;
      const cid = (ep.grr && ep.grr.client_id) || '';
      return `
        <div class="host">
          <div class="host-h">
            <span class="host-n">${{ep.name}}</span>
            <span class="pill ${{on ? 'green' : 'amber'}}"><span class="dot ${{on ? 'green' : 'amber'}}"></span>${{on ? 'GRR' : 'OFF'}}</span>
          </div>
          <div class="host-m">${{ep.ip || ''}} · ${{cid || 'unregistered'}}</div>
          <div class="row">
            <button class="btn xs primary" onclick="grr('${{cid}}','${{ep.name}}','ListProcesses',this)">Proc</button>
            <button class="btn xs" onclick="grr('${{cid}}','${{ep.name}}','Netstat',this)">Netstat</button>
            <a class="btn xs" href="${{(ep.grr && ep.grr.ui_url) || 'https://grr.frenzel.lol/'}}" target="_blank">GRR ↗</a>
            <a class="btn xs" href="${{ep.guac_url || 'https://range.frenzel.lol/'}}" target="_blank">${{ep.protocol || 'Shell'}} ↗</a>
          </div>
        </div>`;
    }}).join('');

    const act = new Set((d.active_mitre_techniques || []).map(s => String(s).toUpperCase()));
    const tacs = ((d.mitre && d.mitre.tactics) || []).filter(t => (t.techniques || []).length > 0);
    let vc = 0, cc = 0, ac = 0;
    $('mitre').innerHTML = tacs.map(t => `<div class="tac"><div class="tac-t">${{t.tactic}}</div>` +
      t.techniques.map(x => {{
        const id = String(x.id || '').toUpperCase();
        const vs = String(x.validation_status || '').toLowerCase();
        let cl = '';
        if (act.has(id) || act.has(id.split('.')[0])) {{ cl = 'a'; ac++; }}
        else if (vs === 'verified' || vs === 'detected') {{ cl = 'v'; vc++; }}
        else if ((x.rules_count || 0) > 0) {{ cl = 'c'; cc++; }}
        return `<div class="tech ${{cl}}" title="${{id}} ${{x.name||''}}" onclick="window.open('https://elastic.frenzel.lol/app/security/alerts','_blank')"><span class="tid">${{id}}</span><span class="tnm">${{x.name||''}}</span></div>`;
      }}).join('') + '</div>').join('');
    $('mv').textContent = `Verified ${{vc}}`; $('mc').textContent = `Covered ${{cc}}`; $('ma').textContent = `Hits ${{ac}}`;

    $('runs').innerHTML = (d.recent_runs || []).slice(0, 12).map(r => {{
      const st = String(r.status || 'success').toLowerCase();
      return `<div class="srow ${{st}}">
        <div class="host-h">
          <span style="color:#e2e8f0;font-weight:700;">${{String(r.workflow_name||'').replace(/^\d+\s*-\s*/,'')}}</span>
          <span class="row">${{r.duration_ms ? `<span style="color:#64748b">${{r.duration_ms}}ms</span>` : ''}}${{r.n8n_url ? `<a href="${{r.n8n_url}}" target="_blank">↗</a>` : ''}}</span>
        </div>
        <div style="color:#94a3b8;font-size:10.5px;">${{(r.summary||'').slice(0,110)}}</div>
      </div>`;
    }}).join('');

    const sv = (d.alerts && d.alerts.by_severity) || {{}};
    bars('b-sev', [
      {{ k: 'Critical', v: sv.critical || 0, c: '#fb7185' }},
      {{ k: 'High', v: sv.high || 0, c: '#fb923c' }},
      {{ k: 'Medium', v: sv.medium || 0, c: '#fbbf24' }},
      {{ k: 'Low / Info', v: (sv.low || 0) + (sv.informational || 0), c: '#38bdf8' }},
    ], '#38bdf8');
    const sc = (d.alerts && d.alerts.by_source) || {{}};
    bars('b-src', Object.entries(sc).sort((a,b)=>b[1]-a[1]).map(([k,v]) => ({{ k, v }})), '#22d3ee');
    bars('b-rules', ((d.alerts && d.alerts.top_rules) || []).slice(0, 5).map(([k,v]) => ({{ k, v }})), '#a78bfa');
  }} catch (_) {{}}
}}
load();
setInterval(() => load(false), 7000);
</script>
</body>
</html>
"""


def render_cases_widget_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Cases</title>
<style>
{_SHARED_CSS}
.funnel {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(115px, 1fr));
  gap: 8px;
}}
.stage {{
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 10px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}}
.stage-k {{ font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--sub); }}
.stage-v {{ font-family: var(--mono); font-size: 18px; font-weight: 800; color: #f8fafc; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="hdr">
      <div class="row">
        <span class="title"><span class="dot cyan pulse"></span>Case Flow</span>
        <span class="pill violet" id="c-conf">AI Conf —%</span>
        <span class="pill rose" id="c-esc">0 Escalated</span>
      </div>
      <div class="row">
        <select class="sel" id="scen">
          <option value="lsass_c2">LSASS + C2 (win-ws01)</option>
          <option value="kerberoast">Kerberoasting (win-dc01)</option>
          <option value="ssh_brute">SSH + Sudo (lin-srv01)</option>
        </select>
        <button class="btn primary xs" id="b-sim" onclick="sim()">Simulate</button>
        <button class="btn xs" onclick="load(true)">Refresh</button>
      </div>
    </div>
    <div class="funnel">
      <div class="stage" style="border-left:2px solid #38bdf8;"><span class="stage-k">New</span><span class="stage-v" id="s-new">0</span></div>
      <div class="stage" style="border-left:2px solid #fbbf24;"><span class="stage-k">Triage</span><span class="stage-v" id="s-tri">0</span></div>
      <div class="stage" style="border-left:2px solid #fb923c;"><span class="stage-k">Investigating</span><span class="stage-v" id="s-inv">0</span></div>
      <div class="stage" style="border-left:2px solid #fb7185;"><span class="stage-k">Containment</span><span class="stage-v" id="s-con">0</span></div>
      <div class="stage" style="border-left:2px solid #34d399;"><span class="stage-k">Closed</span><span class="stage-v" id="s-cls">0</span></div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function toast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 4500);
}}
async function sim() {{
  const b = $('b-sim'); b.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/simulate-t1-alert', {{
      method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{ scenario: $('scen').value }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || 'Failed');
    toast(`Opened ${{d.case_key}} — T1 AI triaging`);
    setTimeout(() => load(true), 1000);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ b.disabled = false; }}
}}
async function load(force=false) {{
  try {{
    const d = await (await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''))).json();
    const c = d.cases || {{}}, st = c.by_status || {{}};
    $('s-new').textContent = st.new || 0;
    $('s-tri').textContent = st.triage || 0;
    $('s-inv').textContent = st.investigating || 0;
    $('s-con').textContent = st.containment || 0;
    $('s-cls').textContent = st.closed || 0;
    $('c-conf').textContent = `AI Conf ${{c.avg_confidence || 0}}%`;
    $('c-esc').textContent = `${{c.escalated || 0}} Escalated`;
  }} catch (_) {{}}
}}
load();
setInterval(() => load(false), 6000);
</script>
</body>
</html>
"""


def render_alerts_widget_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Alert Queue</title>
<style>
{_SHARED_CSS}
.split {{ display: grid; grid-template-columns: minmax(220px, 0.75fr) minmax(0, 1.6fr); gap: 10px; }}
@media (max-width: 860px) {{ .split {{ grid-template-columns: 1fr; }} }}
.list {{ display: flex; flex-direction: column; gap: 5px; max-height: 205px; overflow-y: auto; }}
.sig {{
  display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
  padding: 6px 9px; border-radius: 7px; background: var(--surface-2);
  border: 1px solid var(--border); border-left: 2px solid var(--blue);
}}
.sig.critical {{ border-left-color: var(--rose); }}
.sig.high {{ border-left-color: #fb923c; }}
.sig-t {{ font-size: 12px; font-weight: 600; color: #f1f5f9; }}
.sig-m {{ font-family: var(--mono); font-size: 10.5px; color: var(--muted); }}
.bl {{ display: flex; flex-direction: column; gap: 6px; }}
.bi-h {{ display: flex; justify-content: space-between; font-size: 11px; color: #cbd5e1; }}
.bi-h span:last-child {{ font-family: var(--mono); color: var(--blue); font-weight: 700; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="kpis">
    <div class="kpi"><div class="kpi-k"><span>Critical</span><span class="dot rose"></span></div><div class="kpi-v" id="a-c" style="color:#fda4af;">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>High</span><span class="dot amber"></span></div><div class="kpi-v" id="a-h" style="color:#fdba74;">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>Medium</span><span class="dot amber"></span></div><div class="kpi-v" id="a-m">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>Low</span><span class="dot cyan"></span></div><div class="kpi-v" id="a-l">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>Active</span><span class="dot cyan pulse"></span></div><div class="kpi-v" id="a-o" style="color:#67e8f9;">—</div></div>
  </div>

  <div class="split">
    <div class="card">
      <div class="hdr"><div class="title">Hosts</div></div>
      <div class="bl" id="a-hosts"></div>
    </div>
    <div class="card">
      <div class="hdr">
        <div class="title"><span class="dot rose pulse"></span>Open Signals</div>
        <div class="row">
          <a class="btn xs" href="https://elastic.frenzel.lol/app/security/alerts" target="_blank">Kibana ↗</a>
          <button class="btn xs" onclick="load(true)">Refresh</button>
        </div>
      </div>
      <div class="list" id="a-feed"></div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function toast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 4500);
}}
async function act(payload, btn, ok) {{
  btn.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/adaptive-proxy', {{
      method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify(payload),
    }});
    const d = await r.json();
    if (!r.ok || d.ok === false) throw new Error(d.error || 'Failed');
    toast(ok); setTimeout(() => load(true), 900);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ btn.disabled = false; }}
}}
async function load(force=false) {{
  try {{
    const d = await (await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''))).json();
    const a = d.alerts || {{}}, s = a.by_severity || {{}};
    $('a-c').textContent = s.critical || 0;
    $('a-h').textContent = s.high || 0;
    $('a-m').textContent = s.medium || 0;
    $('a-l').textContent = (s.low || 0) + (s.informational || 0);
    $('a-o').textContent = a.open || 0;

    const hs = (a.by_host || []).slice(0, 5), mx = Math.max(1, ...hs.map(x => x[1]));
    $('a-hosts').innerHTML = hs.map(([h, n]) => `
      <div>
        <div class="bi-h"><span>${{h}}</span><span>${{n}}</span></div>
        <div class="bar-t"><div class="bar-f" style="width:${{(n/mx*100).toFixed(1)}}%;background:#38bdf8"></div></div>
      </div>`).join('') || '<span style="color:#64748b">—</span>';

    $('a-feed').innerHTML = (a.recent_high || []).slice(0, 8).map(x => `
      <div class="sig ${{x.severity}}">
        <div style="min-width:180px;flex:1;">
          <div class="sig-t">${{x.rule_name}}</div>
          <div class="sig-m">${{x.host_name}} · ${{x.source}} · #${{x.id}}</div>
        </div>
        <div class="row">
          <button class="btn xs" onclick='act({{action_type:"elastic_ack",alert_id:${{x.id}},alert_uuid:${{JSON.stringify(x.alert_uuid||"")}},host_name:${{JSON.stringify(x.host_name||"")}}}},this,"Acked #${{x.id}}")'>Ack</button>
          <button class="btn xs danger" onclick='act({{action_type:"elastic_close",alert_id:${{x.id}},alert_uuid:${{JSON.stringify(x.alert_uuid||"")}},host_name:${{JSON.stringify(x.host_name||"")}}}},this,"Closed #${{x.id}}")'>Close</button>
          <button class="btn xs primary" onclick='act({{action_type:"grr_processes",alert_id:${{x.id}},host_name:${{JSON.stringify(x.host_name||"")}}}},this,"GRR Proc started")'>GRR</button>
          <a class="btn xs" href="${{x.kibana_url || 'https://elastic.frenzel.lol/app/security/alerts'}}" target="_blank">↗</a>
        </div>
      </div>`).join('') || '<span style="color:#34d399">No open signals</span>';
  }} catch (_) {{}}
}}
load();
setInterval(() => load(false), 7000);
</script>
</body>
</html>
"""


def render_iocs_widget_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>IOCs</title>
<style>
{_SHARED_CSS}
.out {{ margin-top: 8px; display: none; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 8px; }}
.out.show {{ display: grid; }}
.box {{
  background: #090d16; border: 1px solid var(--border); border-radius: 7px;
  padding: 8px 9px; font-size: 11px; max-height: 115px; overflow-y: auto;
}}
.box h4 {{ font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--blue); margin-bottom: 4px; }}
.chip {{
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 8px; border-radius: 6px; background: var(--surface-2);
  border: 1px solid var(--border); font-family: var(--mono); font-size: 11px;
  color: #cbd5e1; cursor: pointer;
}}
.chip:hover {{ border-color: var(--border-hi); color: #fff; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="kpis">
    <div class="kpi"><div class="kpi-k"><span>Observables</span><span class="dot cyan"></span></div><div class="kpi-v" id="i-t">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>Malicious</span><span class="dot rose"></span></div><div class="kpi-v" id="i-m" style="color:#fda4af;">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>Suspicious</span><span class="dot amber"></span></div><div class="kpi-v" id="i-s" style="color:#fde68a;">—</div></div>
    <div class="kpi"><div class="kpi-k"><span>YARA Rules</span><span class="dot green"></span></div><div class="kpi-v" id="i-y" style="color:#6ee7b7;">—</div></div>
  </div>

  <div class="card">
    <div class="hdr">
      <div class="title"><span class="dot violet"></span>Threat Intel Lookup</div>
      <a class="btn xs" href="https://cti.frenzel.lol/" target="_blank">OpenCTI ↗</a>
    </div>
    <div class="row">
      <input class="inp" id="q" style="flex:1;min-width:220px;" placeholder="IP, hash, domain, CVE, or MITRE ID…" onkeydown="if(event.key==='Enter') lookup()" />
      <button class="btn primary" id="b-go" onclick="lookup()">Enrich</button>
    </div>
    <div class="out" id="out"></div>
    <div class="row" id="chips" style="margin-top:8px;"></div>
  </div>
</div>
<script>
const $ = (id) => document.getElementById(id);
function pick(v) {{ $('q').value = v; lookup(); }}
async function lookup() {{
  const q = ($('q').value || '').trim(); if (!q) return;
  const b = $('b-go'); b.disabled = true;
  const out = $('out'); out.className = 'out show';
  out.innerHTML = '<div class="box" style="grid-column:1/-1;color:#7dd3fc;">Querying OpenCTI · ThreatFox · NVD · Web…</div>';
  try {{
    const d = await (await fetch('/soc-portal-api/actions/ioc-lookup', {{
      method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{ query: q }}),
    }})).json();
    const o = d.opencti || {{}}, tf = d.threatfox || {{}}, n = d.nvd || {{}}, w = d.web || {{}};
    const oh = (o.observables||[]).length + (o.indicators||[]).length + (o.attack_patterns||[]).length;
    out.innerHTML = `
      <div class="box"><h4>OpenCTI (${{oh}})</h4><div>${{oh ? [...(o.observables||[]).map(x=>x.observable_value),...(o.indicators||[]).map(x=>x.name),...(o.attack_patterns||[]).map(x=>x.id+' '+x.name)].join('<br/>') : 'No local match'}}</div></div>
      <div class="box"><h4>ThreatFox</h4><div>${{(tf.hits||[]).length ? tf.hits.map(h=>h.malware_printable||h.malware).join('<br/>') : (tf.status || '—')}}</div></div>
      <div class="box"><h4>NVD</h4><div>${{n.description ? `<b>${{n.id}}</b> ${{n.description}}` : '—'}}</div></div>
      <div class="box"><h4>Web</h4><div>${{w.abstract || '—'}}</div></div>`;
  }} catch (e) {{ out.innerHTML = `<div class="box" style="color:#fda4af;">${{e.message}}</div>`; }}
  finally {{ b.disabled = false; }}
}}
async function load() {{
  try {{
    const d = await (await fetch('/soc-portal-api/soc-workbench/live')).json();
    const o = d.observables || {{}}, v = o.by_verdict || {{}};
    $('i-t').textContent = o.total || 0;
    $('i-m').textContent = v.malicious || 0;
    $('i-s').textContent = v.suspicious || 0;
    $('i-y').textContent = (d.yara_rules || 5088).toLocaleString();
    $('chips').innerHTML = (o.recent || []).slice(0, 8).map(x => {{
      const dc = x.verdict === 'malicious' ? 'rose' : (x.verdict === 'suspicious' ? 'amber' : 'cyan');
      return `<span class="chip" onclick='pick(${{JSON.stringify(x.value||"")}})'><span class="dot ${{dc}}"></span>${{x.value}}</span>`;
    }}).join('');
  }} catch (_) {{}}
}}
load();
setInterval(load, 10000);
</script>
</body>
</html>
"""


def render_playbooks_widget_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Playbooks</title>
<style>
{_SHARED_CSS}
.pbs {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(215px, 1fr)); gap: 8px; }}
.pb {{
  background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px;
  padding: 9px 10px; display: flex; flex-direction: column; justify-content: space-between; gap: 8px;
}}
.pb.ai {{ border-color: rgba(167,139,250,0.45); }}
.pb-t {{ font-size: 12px; font-weight: 700; color: #f8fafc; }}
.pb-m {{ font-family: var(--mono); font-size: 10.5px; color: var(--muted); display: flex; justify-content: space-between; }}
.kout {{
  margin-top: 8px; background: #080b12; border: 1px solid var(--border); border-radius: 7px;
  padding: 7px 9px; max-height: 155px; overflow-y: auto; font-family: var(--mono); font-size: 11px;
  display: none;
}}
.kout.show {{ display: block; }}
.hl {{ padding: 3px 0; border-bottom: 1px solid rgba(148,163,184,0.08); color: #cbd5e1; }}
.hl:last-child {{ border-bottom: none; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="hdr">
      <div class="row">
        <span class="title"><span class="dot green pulse"></span>Playbooks</span>
        <span class="pill green" id="p-sum">—</span>
      </div>
      <div class="row">
        <a class="btn xs" href="https://n8n.frenzel.lol/" target="_blank">n8n ↗</a>
        <button class="btn xs" onclick="load(true)">Refresh</button>
      </div>
    </div>
    <div class="pbs" id="pbs"></div>
  </div>

  <div class="card">
    <div class="hdr">
      <div class="title"><span class="dot cyan"></span>KQL Hunt</div>
      <span class="pill cyan" id="km">Ready</span>
    </div>
    <div class="row">
      <input class="inp" id="kq" style="flex:1;min-width:220px;color:#67e8f9;" value="host.name:win-dc01" onkeydown="if(event.key==='Enter') runKql()" />
      <select class="sel" id="ktf">
        <option value="now-1h">1h</option>
        <option value="now-24h" selected>24h</option>
        <option value="now-7d">7d</option>
      </select>
      <button class="btn primary" id="kb" onclick="runKql()">Run</button>
      <button class="btn xs" onclick="setQ('event.module:endpoint')">EDR</button>
      <button class="btn xs" onclick="setQ('event.dataset:suricata.eve')">Suricata</button>
      <button class="btn xs" onclick="setQ('event.dataset:soc.yara_hunt')">YARA</button>
    </div>
    <div class="kout" id="kout"></div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function toast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 4500);
}}
const ACT = {{ '01': ['sim','Simulate'], '02': ['yara','Run Hunt'], '03': ['kql','Run KQL'], '06': ['purple','Purple'], '07': ['sim','Test AI'] }};
async function fire(kind, btn) {{
  btn.disabled = true;
  try {{
    if (kind === 'sim') {{
      const d = await (await fetch('/soc-portal-api/actions/simulate-t1-alert', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{scenario:'kerberoast'}}) }})).json();
      if (!d.ok) throw new Error(d.error || 'Failed');
      toast(`Triggered ${{d.case_key}}`);
    }} else if (kind === 'yara') {{
      await fetch('/soc-portal-api/actions/yara-hunt', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body: '{{}}' }});
      toast('YARA hunt started');
    }} else if (kind === 'purple') {{
      await fetch('/soc-portal-api/actions/purple-run', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{campaign_id:'quick_smoke'}}) }});
      toast('PurpleForge started');
    }} else if (kind === 'kql') {{ runKql(); }}
    setTimeout(() => load(true), 1000);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ btn.disabled = false; }}
}}
function setQ(q) {{ $('kq').value = q; runKql(); }}
async function runKql() {{
  const b = $('kb'); b.disabled = true;
  const out = $('kout'); out.className = 'kout show';
  out.innerHTML = '<div style="color:#7dd3fc;">Running…</div>';
  try {{
    const d = await (await fetch('/soc-portal-api/actions/drilldown-run', {{
      method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{ query: $('kq').value, timeframe: $('ktf').value, size: 10 }}),
    }})).json();
    $('km').textContent = `${{d.total ?? 0}} hits · ${{d.duration_ms ?? 0}}ms`;
    out.innerHTML = (d.hits || []).map(h => `<div class="hl"><span style="color:#67e8f9">${{(h.timestamp||'').replace('T',' ').slice(0,19)}}</span> <b>${{h.host||'—'}}</b> <span style="color:#a78bfa">${{h.dataset||''}}</span> ${{(h.message||'').slice(0,130)}}</div>`).join('') || '0 hits';
  }} catch (e) {{ out.innerHTML = `<div style="color:#fda4af">${{e.message}}</div>`; }}
  finally {{ b.disabled = false; }}
}}
async function load(force=false) {{
  try {{
    const d = await (await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''))).json();
    const n = d.n8n || {{}}, st = n.run_stats || {{}};
    $('p-sum').textContent = `${{n.active_count||0}}/${{n.total_count||7}} active · ${{n.total_runs||0}} runs`;
    $('pbs').innerHTML = (n.workflows || []).map(w => {{
      const code = String(w.name || '').split(' ')[0];
      const s = st[code] || {{ count: 0, avg_ms: 0 }};
      const a = ACT[code];
      return `<div class="pb ${{code === '07' ? 'ai' : ''}}">
        <div>
          <div class="pb-m"><span>WF-${{code}}</span><span class="dot ${{w.active ? 'green' : 'amber'}}"></span></div>
          <div class="pb-t" style="margin-top:4px;">${{String(w.name||'').replace(/^\d+\s*-\s*/,'').replace(/ -> NocoBase/g,'').replace(/ \(MCP:.*\)/g,'')}}</div>
        </div>
        <div>
          <div class="pb-m" style="margin-bottom:6px;"><span>${{s.count}} runs</span><span>${{s.avg_ms}}ms</span></div>
          <div class="row">
            ${{a ? `<button class="btn xs primary" onclick="fire('${{a[0]}}',this)">${{a[1]}}</button>` : ''}}
            <a class="btn xs" href="https://n8n.frenzel.lol/workflow/${{w.id}}" target="_blank">n8n ↗</a>
          </div>
        </div>
      </div>`;
    }}).join('');
  }} catch (_) {{}}
}}
load();
setInterval(() => load(false), 8000);
</script>
</body>
</html>
"""


def render_ops_desk_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Tier-1 | Tier-2 Live Ops Desk</title>
<style>
{_SHARED_CSS}
html, body {{ height: 100%; }}
.desk-wrap {{
  padding: 10px 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-height: 100vh;
}}
.topbar {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 7px 12px;
}}
.cols {{
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 12px;
  align-items: start;
}}
@media (max-width: 980px) {{ .cols {{ grid-template-columns: 1fr; }} }}
.lane {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-height: 700px;
}}
.lane.t1 {{ border-top: 2px solid var(--violet); }}
.lane.t2 {{ border-top: 2px solid var(--emerald); }}
.lane-hdr {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}}
.lane-name {{
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: #f8fafc;
  display: flex;
  align-items: center;
  gap: 8px;
}}
.sec-lbl {{
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--muted);
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 2px;
}}
.stack {{ display: flex; flex-direction: column; gap: 6px; }}

/* Working Now live pulse card */
.work-card {{
  background: rgba(6, 182, 212, 0.09);
  border: 1px solid rgba(34, 211, 238, 0.48);
  border-radius: 8px;
  padding: 9px 11px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}}
.spin {{
  width: 11px; height: 11px; border-radius: 50%;
  border: 2px solid rgba(34,211,238,0.25); border-top-color: var(--cyan);
  animation: sp 0.8s linear infinite; flex-shrink: 0;
}}
@keyframes sp {{ to {{ transform: rotate(360deg); }} }}

/* Pending approval callout */
.app-card {{
  background: rgba(244, 63, 94, 0.08);
  border: 1px solid rgba(251, 113, 133, 0.55);
  border-radius: 8px;
  padding: 9px 11px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}}

/* Minimalist expandable item card */
.item {{
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-left: 2.5px solid var(--border);
  border-radius: 8px;
  transition: border-color 0.15s;
}}
.item:hover {{ border-color: rgba(148,163,184,0.28); }}
.item.tp {{ border-left-color: var(--rose); }}
.item.ni {{ border-left-color: var(--amber); }}
.item.ben {{ border-left-color: var(--emerald); }}
.item.act-running {{ border-left-color: var(--cyan); background: rgba(6,182,212,0.06); }}
.item.act-completed {{ border-left-color: var(--emerald); }}
.item.act-failed {{ border-left-color: var(--rose); }}

.item-head {{
  padding: 8px 10px;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 4px;
}}
.item-top {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}}
.item-key {{
  font-family: var(--mono);
  font-size: 11.5px;
  font-weight: 700;
  color: #f8fafc;
}}
.item-host {{
  font-family: var(--mono);
  font-size: 11px;
  color: var(--blue);
}}
.item-sum {{
  font-size: 11.5px;
  color: #cbd5e1;
  line-height: 1.4;
}}
.item-actions {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  flex-wrap: wrap;
  padding: 0 10px 8px;
}}
.item-body {{
  display: none;
  padding: 9px 10px 10px;
  border-top: 1px solid var(--border);
  background: #0c101a;
  border-radius: 0 0 8px 8px;
  flex-direction: column;
  gap: 8px;
}}
.item.open .item-body {{ display: flex; }}
.md-box {{
  font-size: 11.5px;
  color: #cbd5e1;
  white-space: pre-wrap;
  line-height: 1.5;
  max-height: 240px;
  overflow-y: auto;
  font-family: var(--font);
}}
.empty {{
  font-size: 11.5px;
  color: var(--muted);
  padding: 10px 4px;
}}
</style>
</head>
<body>
<div class="desk-wrap">
  <!-- Slim Top Telemetry & Simulator Bar -->
  <div class="topbar">
    <div class="row">
      <span class="pill violet" id="st-t1w">T1 Working: 0</span>
      <span class="pill green" id="st-t1c">T1 Closed: 0</span>
      <span class="pill rose" id="st-t2p">T2 Pending: 0</span>
      <span class="pill amber" id="st-t2a">Approvals: 0</span>
      <span class="pill cyan" id="st-grr">GRR —</span>
      <span class="pill green" id="st-rng">NAT</span>
    </div>
    <div class="row">
      <select class="sel" id="sim-scen">
        <option value="lsass_c2">Sim: LSASS + C2 (win-ws01)</option>
        <option value="kerberoast">Sim: Kerberoast (win-dc01)</option>
        <option value="ssh_brute">Sim: SSH + Sudo (lin-srv01)</option>
        <option value="benign_noise">Sim: [BENIGN] Noise (win-dc01)</option>
      </select>
      <button class="btn primary" id="b-sim" onclick="runSim()">Simulate</button>
      <button class="btn xs" onclick="load(true)">Refresh</button>
      <span style="color:var(--border);">|</span>
      <a href="https://grr.frenzel.lol/" target="_blank">GRR</a>
      <a href="https://elastic.frenzel.lol/app/security/alerts" target="_blank">Elastic</a>
      <a href="https://n8n.frenzel.lol/" target="_blank">n8n</a>
      <a href="https://cti.frenzel.lol/" target="_blank">OpenCTI</a>
    </div>
  </div>

  <!-- 2-Column Live Tier-1 | Tier-2 Operations Desk -->
  <div class="cols">
    <!-- LEFT: TIER-1 AUTONOMOUS AI ANALYST -->
    <div class="lane t1">
      <div class="lane-hdr">
        <div class="lane-name"><span class="dot violet pulse" id="t1-dot"></span>Tier-1 · AI Analyst</div>
        <div class="row">
          <span class="pill violet">deepseek-v4.1-flash</span>
          <span class="pill" id="t1-state">Idle</span>
        </div>
      </div>

      <!-- Working Now -->
      <div id="t1-working-wrap" style="display:none;">
        <div class="sec-lbl"><span>Working Now</span><span class="pill cyan" id="t1-w-cnt">0</span></div>
        <div class="stack" id="t1-working" style="margin-top:5px;"></div>
      </div>

      <!-- Needs Review (ambiguous) -->
      <div id="t1-review-wrap" style="display:none;">
        <div class="sec-lbl"><span>Needs Review</span><span class="pill amber" id="t1-r-cnt">0</span></div>
        <div class="stack" id="t1-review" style="margin-top:5px;"></div>
      </div>

      <!-- Completed T1 Decisions -->
      <div>
        <div class="sec-lbl"><span>What T1 Did</span><span id="t1-d-cnt" style="font-family:var(--mono);">0</span></div>
        <div class="stack" id="t1-done" style="margin-top:6px;">
          <div class="empty">Waiting for alerts…</div>
        </div>
      </div>
    </div>

    <!-- RIGHT: TIER-2 ESCALATIONS, APPROVALS & RESPONSE -->
    <div class="lane t2">
      <div class="lane-hdr">
        <div class="lane-name"><span class="dot green" id="t2-dot"></span>Tier-2 · Escalations &amp; Response</div>
        <div class="row">
          <span class="pill green" id="t2-app-pill">0 approvals</span>
          <span class="pill" id="t2-sync">LIVE</span>
        </div>
      </div>

      <!-- Pending Approvals (only expands when > 0) -->
      <div id="t2-app-wrap" style="display:none;">
        <div class="sec-lbl"><span style="color:#fda4af;">Pending Approval</span></div>
        <div class="stack" id="t2-approvals" style="margin-top:5px;"></div>
      </div>

      <!-- T2 Pending Escalated Cases -->
      <div>
        <div class="sec-lbl"><span>Pending Cases</span><span id="t2-p-cnt" style="font-family:var(--mono);">0</span></div>
        <div class="stack" id="t2-pending" style="margin-top:6px;">
          <div class="empty">No escalations pending.</div>
        </div>
      </div>

      <!-- T2 Doing / Done -->
      <div style="margin-top:4px;">
        <div class="sec-lbl"><span>Doing &amp; Done</span><span id="t2-act-cnt" style="font-family:var(--mono);">0</span></div>
        <div class="stack" id="t2-activity" style="margin-top:6px;">
          <div class="empty">No Tier-2 actions executed yet.</div>
        </div>
      </div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
const expanded = new Set();
let tt = null;

function esc(s) {{
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}
function toast(m, err=false) {{
  const t = $('toast'); t.innerHTML = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 5000);
}}
function toggle(uid) {{
  if (expanded.has(uid)) expanded.delete(uid); else expanded.add(uid);
  const el = document.getElementById('card-' + uid);
  if (el) el.classList.toggle('open', expanded.has(uid));
}}
function fmtDur(ms) {{
  if (!ms) return '';
  return ms >= 1000 ? `${{(ms / 1000).toFixed(1)}}s` : `${{ms}}ms`;
}}
function fmtAgo(iso) {{
  if (!iso) return '';
  const s = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${{s}}s ago`;
  if (s < 3600) return `${{Math.floor(s/60)}}m ago`;
  return `${{Math.floor(s/3600)}}h ago`;
}}

async function act(payload, btn, okMsg) {{
  if (btn) btn.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/adaptive-proxy', {{
      method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify(payload),
    }});
    const d = await r.json();
    if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP ' + r.status));
    toast(okMsg || d.message || 'Done');
    setTimeout(() => load(true), 700);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ if (btn) btn.disabled = false; }}
}}

async function runSim() {{
  const b = $('b-sim'); b.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/simulate-t1-alert', {{
      method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{ scenario: $('sim-scen').value }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || 'Failed');
    toast(`Queued <b>${{esc(d.case_key)}}</b> — watch T1 Working Now`);
    load(true);
  }} catch (e) {{ toast(e.message, true); }}
  finally {{ b.disabled = false; }}
}}

function renderT1Card(c, prefix) {{
  const uid = prefix + '-' + c.id;
  const isOpen = expanded.has(uid);
  const v = c.ai_verdict || 'pending';
  const cls = v === 'true_positive' ? 'tp' : (v === 'needs_investigation' ? 'ni' : 'ben');
  const vPill = v === 'true_positive' ? 'rose' : (v === 'needs_investigation' ? 'amber' : 'green');
  const vLbl = v === 'true_positive' ? 'TRUE POS' : (v === 'needs_investigation' ? 'REVIEW' : (v === 'false_positive' ? 'FALSE POS' : 'BENIGN'));
  const outcome = c.escalated ? `<span class="pill rose">→ T2</span>` : (c.status === 'closed' ? `<span class="pill green">Auto-Closed</span>` : `<span class="pill amber">T1 Queue</span>`);
  const tools = (c.tools_used && c.tools_used.length) ? c.tools_used : ['Elastic', 'Defend EDR', 'OpenCTI', 'Web'];
  const dur = fmtDur(c.duration_ms);
  const ago = fmtAgo(c.ai_last_triaged_at);
  return `
    <div class="item ${{cls}} ${{isOpen ? 'open' : ''}}" id="card-${{uid}}">
      <div class="item-head" onclick="toggle('${{uid}}')">
        <div class="item-top">
          <div class="row">
            <span class="pill ${{vPill}}">${{vLbl}} ${{c.ai_confidence}}%</span>
            <span class="item-key">${{esc(c.case_key)}}</span>
            <span class="item-host">${{esc(c.host_name)}}</span>
            ${{c.alert_count > 1 ? `<span class="pill">${{c.alert_count}}x</span>` : ''}}
            ${{outcome}}
          </div>
          <span style="font-family:var(--mono);font-size:10.5px;color:var(--muted);">${{dur ? dur + ' · ' : ''}}${{ago}}</span>
        </div>
        <div class="item-sum">${{esc(c.t1_summary || c.title)}}</div>
      </div>
      <div class="item-actions">
        <div class="row">
          ${{!c.escalated ? `<button class="btn xs primary" onclick='act({{action_type:"escalate_to_t2",case_id:${{c.id}},reason:"Promoted from T1 to T2 by analyst"}},this,"Escalated ${{esc(c.case_key)}} → Tier-2")'>→ Escalate T2</button>` : ''}}
          <button class="btn xs" onclick='act({{action_type:"ai_triage",case_id:${{c.id}},host_name:${{JSON.stringify(c.host_name)}}}},this,"Re-running T1 triage on ${{esc(c.case_key)}}")'>Re-Triage</button>
          ${{c.status !== 'closed' ? `<button class="btn xs" onclick='act({{action_type:"elastic_close",case_id:${{c.id}},host_name:${{JSON.stringify(c.host_name)}}}},this,"Closed ${{esc(c.case_key)}}")'>Close</button>` : ''}}
        </div>
        <span style="font-size:10.5px;color:var(--muted);cursor:pointer;" onclick="toggle('${{uid}}')">${{isOpen ? 'Hide ▲' : 'Evidence ▼'}}</span>
      </div>
      <div class="item-body">
        <div class="row">
          ${{tools.map(t => `<span class="pill cyan">✓ ${{esc(t.replace(/_query|_lookup/g,''))}}</span>`).join('')}}
          ${{c.mitre_techniques ? `<span class="pill violet">${{esc(c.mitre_techniques)}}</span>` : ''}}
          ${{c.kibana_url ? `<a class="btn xs" href="${{esc(c.kibana_url)}}" target="_blank">Kibana ↗</a>` : ''}}
          ${{c.n8n_url ? `<a class="btn xs" href="${{esc(c.n8n_url)}}" target="_blank">n8n ↗</a>` : ''}}
        </div>
        <div class="md-box">${{esc(c.ai_triage_notes || 'No detailed notes recorded.')}}</div>
        ${{c.remediation ? `<div class="md-box" style="border-top:1px solid var(--border);padding-top:6px;color:#a7f3d0;">${{esc(c.remediation)}}</div>` : ''}}
      </div>
    </div>`;
}}

function renderT2Case(c) {{
  const uid = 't2-' + c.id;
  const isOpen = expanded.has(uid);
  const pCls = c.priority === 'critical' ? 'rose' : (c.priority === 'high' ? 'amber' : 'cyan');
  const grrUrl = c.grr_client_id ? `https://grr.frenzel.lol/v2/clients/${{c.grr_client_id}}` : 'https://grr.frenzel.lol/';
  return `
    <div class="item tp ${{isOpen ? 'open' : ''}}" id="card-${{uid}}">
      <div class="item-head" onclick="toggle('${{uid}}')">
        <div class="item-top">
          <div class="row">
            <span class="pill ${{pCls}}">${{esc(c.priority.toUpperCase())}}</span>
            <span class="item-key">${{esc(c.case_key)}}</span>
            <span class="item-host">${{esc(c.host_name)}}</span>
            <span class="pill">${{c.alert_count}} alert${{c.alert_count===1?'':'s'}}</span>
          </div>
          <span style="font-family:var(--mono);font-size:10.5px;color:var(--muted);">${{fmtAgo(c.ai_last_triaged_at)}}</span>
        </div>
        <div class="item-sum">${{esc(c.t1_summary || c.title)}}</div>
      </div>
      <div class="item-actions">
        <div class="row">
          <button class="btn xs primary" onclick='act({{action_type:"grr_processes",case_id:${{c.id}},host_name:${{JSON.stringify(c.host_name)}},grr_client_id:${{JSON.stringify(c.grr_client_id)}}}},this,"GRR ListProcesses launched on ${{esc(c.host_name)}}")'>GRR Proc</button>
          <button class="btn xs" onclick='act({{action_type:"grr_netstat",case_id:${{c.id}},host_name:${{JSON.stringify(c.host_name)}},grr_client_id:${{JSON.stringify(c.grr_client_id)}}}},this,"GRR Netstat launched on ${{esc(c.host_name)}}")'>Netstat</button>
          <button class="btn xs" onclick='act({{action_type:"opencti_enrich",case_id:${{c.id}},host_name:${{JSON.stringify(c.host_name)}}}},this,"OpenCTI enriched ${{esc(c.case_key)}}")'>OpenCTI</button>
          <button class="btn xs danger" onclick='act({{action_type:"request_range_airgap",case_id:${{c.id}},host_name:${{JSON.stringify(c.host_name)}},reason:"Analyst requested containment for ${{esc(c.case_key)}}"}},this,"Queued Tier-2 Airgap approval")'>Airgap</button>
          <button class="btn xs emerald" onclick='act({{action_type:"elastic_close",case_id:${{c.id}},host_name:${{JSON.stringify(c.host_name)}}}},this,"Closed ${{esc(c.case_key)}} & synced Kibana")'>Close</button>
        </div>
        <span style="font-size:10.5px;color:var(--muted);cursor:pointer;" onclick="toggle('${{uid}}')">${{isOpen ? 'Hide ▲' : 'Details ▼'}}</span>
      </div>
      <div class="item-body">
        <div class="row">
          ${{c.grr_client_id ? `<span class="pill green">${{esc(c.grr_client_id)}}</span>` : ''}}
          ${{c.mitre_techniques ? `<span class="pill violet">${{esc(c.mitre_techniques)}}</span>` : ''}}
          <a class="btn xs" href="${{esc(grrUrl)}}" target="_blank">GRR ↗</a>
          ${{c.kibana_url ? `<a class="btn xs" href="${{esc(c.kibana_url)}}" target="_blank">Kibana ↗</a>` : ''}}
        </div>
        <div class="md-box">${{esc(c.ai_triage_notes || c.title)}}</div>
        ${{c.remediation ? `<div class="md-box" style="border-top:1px solid var(--border);padding-top:6px;color:#a7f3d0;">${{esc(c.remediation)}}</div>` : ''}}
      </div>
    </div>`;
}}

function renderData(d) {{
  const s = d.stats || {{}};
  $('st-t1w').textContent = `T1 Working: ${{s.t1_working || 0}}`;
  $('st-t1w').className = 'pill ' + ((s.t1_working || 0) > 0 ? 'cyan' : 'violet');
  $('st-t1c').textContent = `T1 Auto-Closed: ${{s.t1_auto_closed || 0}}`;
  $('st-t2p').textContent = `T2 Pending: ${{s.t2_pending || 0}}`;
  $('st-t2p').className = 'pill ' + ((s.t2_pending || 0) > 0 ? 'rose' : 'green');
  $('st-t2a').textContent = `Approvals: ${{s.t2_approvals || 0}}`;
  $('st-t2a').className = 'pill ' + ((s.t2_approvals || 0) > 0 ? 'rose' : 'green');
  $('st-grr').textContent = `GRR ${{s.grr_online || 0}}/${{s.grr_total || 4}}`;
  const rm = String(s.range_mode || 'nat').toUpperCase();
  $('st-rng').textContent = rm;
  $('st-rng').className = 'pill ' + (rm === 'AIRGAP' ? 'rose' : 'green');

  // T1 Working Now
  const w = d.t1_working || [];
  $('t1-working-wrap').style.display = w.length ? 'block' : 'none';
  $('t1-w-cnt').textContent = String(w.length);
  $('t1-state').textContent = w.length ? `Working (${{w.length}})` : 'Idle';
  $('t1-state').className = 'pill ' + (w.length ? 'cyan' : '');
  $('t1-working').innerHTML = w.map(x => `
    <div class="work-card">
      <div class="row" style="min-width:0;flex:1;">
        <span class="spin"></span>
        <div style="min-width:0;">
          <div><span class="item-key">${{esc(x.case_key)}}</span> <span class="item-host">${{esc(x.host_name)}}</span></div>
          <div style="font-size:11px;color:#94a3b8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:360px;">${{esc(x.title)}}</div>
        </div>
      </div>
      <div class="row">
        <span class="pill cyan">${{x.elapsed_sec || 0}}s</span>
        ${{x.n8n_url ? `<a class="btn xs" href="${{esc(x.n8n_url)}}" target="_blank">n8n ↗</a>` : ''}}
      </div>
    </div>`).join('');

  // T1 Needs Review
  const rev = d.t1_review || [];
  $('t1-review-wrap').style.display = rev.length ? 'block' : 'none';
  $('t1-r-cnt').textContent = String(rev.length);
  $('t1-review').innerHTML = rev.map(c => renderT1Card(c, 'rev')).join('');

  // T1 Completed
  const done = d.t1_done || [];
  $('t1-d-cnt').textContent = String(done.length);
  $('t1-done').innerHTML = done.length ? done.map(c => renderT1Card(c, 'done')).join('') : '<div class="empty">No triaged cases yet.</div>';

  // T2 Approvals
  const apps = d.t2_approvals || [];
  $('t2-app-wrap').style.display = apps.length ? 'block' : 'none';
  $('t2-app-pill').textContent = `${{apps.length}} approval${{apps.length === 1 ? '' : 's'}}`;
  $('t2-app-pill').className = 'pill ' + (apps.length ? 'rose' : 'green');
  $('t2-dot').className = apps.length || (s.t2_pending || 0) > 0 ? 'dot rose pulse' : 'dot green';
  $('t2-approvals').innerHTML = apps.map(a => `
    <div class="app-card">
      <div class="item-top">
        <div class="row">
          <span class="pill rose">${{esc(a.action_type)}}</span>
          ${{a.case_key ? `<span class="item-key">${{esc(a.case_key)}}</span>` : ''}}
          <span class="item-host">${{esc(a.target_host)}}</span>
        </div>
        <span style="font-size:10.5px;color:var(--muted);">${{esc(a.requested_by)}}</span>
      </div>
      <div class="item-sum">${{esc(a.result_summary)}}</div>
      <div class="row">
        <button class="btn xs danger" onclick='if(confirm("Approve and execute ${{esc(a.action_type)}} now?")) act({{action_type:"approve_response_action",action_id:${{a.id}}}},this,"Approved & executed ${{esc(a.action_type)}}")'>Approve &amp; Execute</button>
        <button class="btn xs" onclick='act({{action_type:"reject_response_action",action_id:${{a.id}}}},this,"Rejected #${{a.id}}")'>Reject</button>
      </div>
    </div>`).join('');

  // T2 Pending Escalated Cases
  const t2c = d.t2_pending_cases || [];
  $('t2-p-cnt').textContent = String(t2c.length);
  $('t2-pending').innerHTML = t2c.length ? t2c.map(renderT2Case).join('') : '<div class="empty">Queue clear — no confirmed true positives waiting for Tier-2.</div>';

  // T2 Activity (Doing / Done)
  const acts = d.t2_activity || [];
  $('t2-act-cnt').textContent = String(acts.length);
  $('t2-activity').innerHTML = acts.length ? acts.map(a => {{
    const sp = a.status === 'running' ? 'cyan' : (a.status === 'completed' ? 'green' : (a.status === 'failed' ? 'rose' : ''));
    return `
      <div class="item act-${{esc(a.status)}}">
        <div class="item-head" style="cursor:default;">
          <div class="item-top">
            <div class="row">
              <span class="pill ${{sp}}">${{esc(a.status.toUpperCase())}}</span>
              <span class="item-key">${{esc(a.action_type)}}</span>
              ${{a.case_key ? `<span class="pill">${{esc(a.case_key)}}</span>` : ''}}
              <span class="item-host">${{esc(a.target_host)}}</span>
            </div>
            <div class="row">
              ${{a.grr_flow_url ? `<a class="btn xs" href="${{esc(a.grr_flow_url)}}" target="_blank">GRR Flow ↗</a>` : ''}}
              <span style="font-family:var(--mono);font-size:10.5px;color:var(--muted);">${{fmtAgo(a.executed_at)}}</span>
            </div>
          </div>
          <div class="item-sum" style="color:var(--sub);">${{esc(a.result_summary)}}</div>
        </div>
      </div>`;
  }}).join('') : '<div class="empty">No Tier-2 actions executed yet.</div>';

  $('t2-sync').textContent = new Date().toLocaleTimeString([], {{hour:'2-digit',minute:'2-digit',second:'2-digit'}});
}}

async function load(force=false) {{
  try {{
    const r = await fetch('/soc-portal-api/soc-workbench/ops-desk' + (force ? '?force=1' : ''));
    if (r.ok) renderData(await r.json());
  }} catch (_) {{}}
}}
load();
setInterval(() => load(false), 3000);
</script>
</body>
</html>
"""
