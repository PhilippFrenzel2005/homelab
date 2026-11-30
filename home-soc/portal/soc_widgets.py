"""Interactive, live-animated SOC Workbench widgets embedded inside NocoBase.

Served same-origin on `https://ncb.frenzel.lol/soc-widgets/*` via Caddy -> portal_api.py
so there are zero CORS/X-Frame-Options issues and Authelia SSO headers pass seamlessly.
"""

from __future__ import annotations

_SHARED_CSS = r"""
:root {
  --bg: #0c0f16;
  --card: #121723;
  --card-2: #161d2d;
  --border: rgba(148, 163, 184, 0.16);
  --border-hi: rgba(56, 189, 248, 0.42);
  --text: #e2e8f0;
  --muted: #94a3b8;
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
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: rgba(15, 23, 42, 0.5); border-radius: 99px; }
::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.28); border-radius: 99px; }
::-webkit-scrollbar-thumb:hover { background: rgba(56, 189, 248, 0.55); }
html, body {
  background: var(--bg);
  color: var(--text);
  font-family: var(--font);
  font-size: 13px;
  line-height: 1.45;
  overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--blue); text-decoration: none; }
a:hover { color: #7dd3fc; text-decoration: underline; }
.wrap { padding: 12px 14px 16px; display: flex; flex-direction: column; gap: 12px; }
.panel {
  background: linear-gradient(180deg, rgba(22, 29, 45, 0.92) 0%, rgba(15, 20, 32, 0.96) 100%);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 12px 14px;
  position: relative;
  overflow: hidden;
}
.panel::before {
  content: "";
  position: absolute;
  inset: 0 0 auto 0;
  height: 1px;
  background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.45), rgba(167, 139, 250, 0.45), transparent);
  pointer-events: none;
}
.panel-hdr {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
  flex-wrap: wrap;
}
.panel-title {
  font-size: 13px;
  font-weight: 700;
  letter-spacing: 0.03em;
  text-transform: uppercase;
  color: #f1f5f9;
  display: flex;
  align-items: center;
  gap: 8px;
}
.dot {
  width: 8px; height: 8px; border-radius: 50%;
  display: inline-block; flex-shrink: 0;
}
.dot.green { background: var(--emerald); box-shadow: 0 0 8px var(--emerald); }
.dot.cyan { background: var(--cyan); box-shadow: 0 0 8px var(--cyan); }
.dot.violet { background: var(--violet); box-shadow: 0 0 8px var(--violet); }
.dot.amber { background: var(--amber); box-shadow: 0 0 8px var(--amber); }
.dot.rose { background: var(--rose); box-shadow: 0 0 10px var(--rose); }
.pulse { animation: pulseGlow 1.8s ease-in-out infinite; }
@keyframes pulseGlow {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.45; transform: scale(1.25); }
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: rgba(15, 23, 42, 0.75);
  color: var(--text);
  font-family: var(--mono);
  white-space: nowrap;
}
.badge.green { border-color: rgba(52, 211, 153, 0.4); color: #6ee7b7; background: rgba(16, 185, 129, 0.12); }
.badge.cyan { border-color: rgba(34, 211, 238, 0.4); color: #67e8f9; background: rgba(6, 182, 212, 0.12); }
.badge.violet { border-color: rgba(167, 139, 250, 0.45); color: #c4b5fd; background: rgba(139, 92, 246, 0.14); }
.badge.amber { border-color: rgba(251, 191, 36, 0.45); color: #fde68a; background: rgba(245, 158, 11, 0.14); }
.badge.rose { border-color: rgba(251, 113, 133, 0.5); color: #fda4af; background: rgba(244, 63, 94, 0.16); }

.btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 11px;
  border-radius: 7px;
  border: 1px solid rgba(148, 163, 184, 0.24);
  background: rgba(30, 41, 59, 0.85);
  color: #f1f5f9;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.15s ease;
  font-family: var(--font);
  white-space: nowrap;
}
.btn:hover:not(:disabled) {
  border-color: rgba(56, 189, 248, 0.65);
  background: rgba(30, 58, 138, 0.42);
  transform: translateY(-1px);
}
.btn:disabled { opacity: 0.5; cursor: wait; }
.btn.primary {
  background: linear-gradient(135deg, rgba(14, 165, 233, 0.35), rgba(139, 92, 246, 0.35));
  border-color: rgba(56, 189, 248, 0.55);
  color: #e0f2fe;
}
.btn.primary:hover:not(:disabled) {
  background: linear-gradient(135deg, rgba(14, 165, 233, 0.52), rgba(139, 92, 246, 0.52));
}
.btn.emerald {
  background: rgba(16, 185, 129, 0.16);
  border-color: rgba(52, 211, 153, 0.45);
  color: #a7f3d0;
}
.btn.danger {
  background: rgba(244, 63, 94, 0.16);
  border-color: rgba(251, 113, 133, 0.45);
  color: #fecdd3;
}
.btn.sm { padding: 3px 8px; font-size: 11px; border-radius: 6px; }
select.sel {
  background: #0f172a;
  color: #e2e8f0;
  border: 1px solid rgba(148, 163, 184, 0.28);
  border-radius: 7px;
  padding: 5px 9px;
  font-size: 12px;
  font-family: var(--font);
  outline: none;
}
.toast {
  position: fixed;
  right: 14px;
  bottom: 14px;
  z-index: 999;
  max-width: 440px;
  background: rgba(15, 23, 42, 0.96);
  border: 1px solid rgba(56, 189, 248, 0.55);
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.55);
  border-radius: 10px;
  padding: 10px 14px;
  font-size: 12px;
  color: #e2e8f0;
  display: none;
}
.toast.show { display: block; animation: fadeIn 0.18s ease; }
.toast.err { border-color: rgba(251, 113, 133, 0.7); color: #fecdd3; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
"""


def render_pipeline_widget_html() -> str:
    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Homelab SOC Pipeline Deck</title>
<style>
{_SHARED_CSS}
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(6, minmax(130px, 1fr));
  gap: 10px;
}}
@media (max-width: 980px) {{ .kpi-grid {{ grid-template-columns: repeat(3, 1fr); }} }}
@media (max-width: 600px) {{ .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
.kpi {{
  background: linear-gradient(160deg, rgba(22, 30, 48, 0.92), rgba(13, 18, 30, 0.96));
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  transition: border-color 0.2s ease, transform 0.15s ease;
}}
.kpi:hover {{ border-color: var(--border-hi); transform: translateY(-1px); }}
.kpi.alert-glow {{
  border-color: rgba(251, 191, 36, 0.65);
  box-shadow: 0 0 18px rgba(245, 158, 11, 0.18);
}}
.kpi-label {{
  font-size: 10.5px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--muted);
  display: flex;
  align-items: center;
  justify-content: space-between;
}}
.kpi-val {{
  font-size: 22px;
  font-weight: 800;
  font-family: var(--mono);
  letter-spacing: -0.02em;
  color: #f8fafc;
  line-height: 1.15;
}}
.kpi-sub {{
  font-size: 11px;
  color: var(--muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}}
.pipe-svg-wrap {{
  width: 100%;
  overflow-x: auto;
  padding: 4px 0 2px;
}}
svg.pipe-svg {{
  width: 100%;
  min-width: 920px;
  height: auto;
  display: block;
}}
.flow-dash {{
  stroke-dasharray: 7 7;
  animation: dashMove 1.4s linear infinite;
}}
.flow-dash.fast {{
  animation-duration: 0.55s;
}}
@keyframes dashMove {{
  to {{ stroke-dashoffset: -28; }}
}}
.node-group {{ cursor: pointer; transition: filter 0.18s ease; }}
.node-group:hover {{ filter: brightness(1.16); }}
.cmd-bar {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding-top: 10px;
  border-top: 1px solid rgba(148, 163, 184, 0.12);
}}
.cmd-group {{
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}}
.wf-strip {{
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 8px;
}}
.wf-pill {{
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  padding: 3px 9px;
  border-radius: 6px;
  background: rgba(15, 23, 42, 0.8);
  border: 1px solid rgba(148, 163, 184, 0.16);
  color: #cbd5e1;
  font-family: var(--mono);
}}
.wf-pill:hover {{ border-color: rgba(56, 189, 248, 0.5); text-decoration: none; color: #f8fafc; }}
.sev-bar {{
  display: flex;
  height: 4px;
  border-radius: 99px;
  overflow: hidden;
  background: rgba(148, 163, 184, 0.14);
  margin-top: 3px;
}}
.sev-seg {{ height: 100%; }}
</style>
</head>
<body>
<div class="wrap">
  <!-- Executive KPI Strip -->
  <div class="kpi-grid">
    <div class="kpi" id="kpi-cases">
      <div class="kpi-label"><span>Active Cases</span><span class="dot cyan"></span></div>
      <div class="kpi-val" id="v-cases">—</div>
      <div class="kpi-sub" id="s-cases">Loading cases…</div>
    </div>
    <div class="kpi" id="kpi-approvals">
      <div class="kpi-label"><span>Tier-2 Approvals</span><span class="dot amber" id="d-approvals"></span></div>
      <div class="kpi-val" id="v-approvals">—</div>
      <div class="kpi-sub" id="s-approvals">Human-in-the-loop gate</div>
    </div>
    <div class="kpi">
      <div class="kpi-label"><span>Ingested Alerts</span><span class="dot rose"></span></div>
      <div class="kpi-val" id="v-alerts">—</div>
      <div class="sev-bar" id="sev-bar"></div>
      <div class="kpi-sub" id="s-alerts">Elastic · EDR · YARA · Suricata</div>
    </div>
    <div class="kpi">
      <div class="kpi-label"><span>SOAR Pipelines</span><span class="dot green pulse" id="d-n8n"></span></div>
      <div class="kpi-val" id="v-n8n">—</div>
      <div class="kpi-sub" id="s-n8n">n8n workflows active</div>
    </div>
    <div class="kpi">
      <div class="kpi-label"><span>GRR DFIR Fleet</span><span class="dot green"></span></div>
      <div class="kpi-val" id="v-grr">—</div>
      <div class="kpi-sub" id="s-grr">Fleetspeak range endpoints</div>
    </div>
    <div class="kpi" id="kpi-range">
      <div class="kpi-label"><span>Range Firewall</span><span class="dot green" id="d-range"></span></div>
      <div class="kpi-val" id="v-range" style="font-size:16px;padding-top:4px;">—</div>
      <div class="kpi-sub" id="s-range">br-soc-range (eclipse)</div>
    </div>
  </div>

  <!-- Live Animated SOAR & AI Pipeline Visualizer -->
  <div class="panel">
    <div class="panel-hdr">
      <div class="panel-title">
        <span class="dot cyan pulse" id="pipe-live-dot"></span>
        Live Autonomous SOC Pipeline — Telemetry → AI Triage → Adaptive Response
      </div>
      <div class="cmd-group">
        <span class="badge violet" id="badge-model">deepseek/deepseek-v4.1-flash</span>
        <span class="badge cyan" id="badge-mcp">/soc/mcp · 12 tools</span>
        <span class="badge green" id="badge-sync">LIVE · 5s</span>
      </div>
    </div>

    <div class="pipe-svg-wrap">
      <svg class="pipe-svg" viewBox="0 0 1160 228" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <linearGradient id="gCyan" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#06b6d4"/>
            <stop offset="100%" stop-color="#38bdf8"/>
          </linearGradient>
          <linearGradient id="gViolet" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#38bdf8"/>
            <stop offset="100%" stop-color="#a78bfa"/>
          </linearGradient>
          <linearGradient id="gAmber" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#a78bfa"/>
            <stop offset="100%" stop-color="#fbbf24"/>
          </linearGradient>
          <linearGradient id="gEmerald" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#fbbf24"/>
            <stop offset="100%" stop-color="#34d399"/>
          </linearGradient>
          <filter id="glow" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3.5" result="blur"/>
            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
        </defs>

        <!-- Background subtle grid dots -->
        <rect x="0" y="0" width="1160" height="228" rx="10" fill="rgba(9,13,22,0.55)" stroke="rgba(148,163,184,0.08)"/>

        <!-- Animated Connectors -->
        <path id="p12" d="M 206 96 C 232 96, 232 96, 256 96" fill="none" stroke="url(#gCyan)" stroke-width="2.5" class="flow-dash" opacity="0.85"/>
        <path id="p23" d="M 432 96 C 458 96, 458 96, 482 96" fill="none" stroke="url(#gViolet)" stroke-width="2.5" class="flow-dash" opacity="0.9"/>
        <path id="p34" d="M 688 96 C 714 96, 714 96, 738 96" fill="none" stroke="url(#gAmber)" stroke-width="2.5" class="flow-dash" opacity="0.9"/>
        <path id="p45" d="M 914 96 C 940 96, 940 96, 964 96" fill="none" stroke="url(#gEmerald)" stroke-width="2.5" class="flow-dash" opacity="0.9"/>

        <!-- Feedback Loop (PurpleForge / Elastic Sync) -->
        <path id="pLoop" d="M 1054 166 C 1054 206, 112 206, 112 166" fill="none" stroke="rgba(56,189,248,0.28)" stroke-width="1.6" stroke-dasharray="5 6" class="flow-dash"/>
        <text x="583" y="214" text-anchor="middle" fill="#64748b" font-size="10.5" font-family="JetBrains Mono, monospace">
          CLOSED-LOOP VERIFICATION · KIBANA SIGNAL SYNC · PURPLEFORGE BAS · AUDIT LOG (soc_automation_runs)
        </text>

        <!-- Moving Glowing Data Packets -->
        <circle r="4" fill="#22d3ee" filter="url(#glow)">
          <animateMotion dur="1.7s" repeatCount="indefinite"><mpath href="#p12"/></animateMotion>
        </circle>
        <circle r="4" fill="#a78bfa" filter="url(#glow)">
          <animateMotion dur="1.5s" repeatCount="indefinite" begin="0.3s"><mpath href="#p23"/></animateMotion>
        </circle>
        <circle r="4.5" fill="#fbbf24" filter="url(#glow)">
          <animateMotion dur="1.6s" repeatCount="indefinite" begin="0.6s"><mpath href="#p34"/></animateMotion>
        </circle>
        <circle r="4" fill="#34d399" filter="url(#glow)">
          <animateMotion dur="1.7s" repeatCount="indefinite" begin="0.9s"><mpath href="#p45"/></animateMotion>
        </circle>
        <circle r="3" fill="#38bdf8" opacity="0.75">
          <animateMotion dur="7s" repeatCount="indefinite"><mpath href="#pLoop"/></animateMotion>
        </circle>

        <!-- NODE 1: Telemetry & Sensors -->
        <g class="node-group" onclick="window.open('https://elastic.frenzel.lol/app/security/alerts','_blank')">
          <rect x="16" y="24" width="190" height="142" rx="11" fill="#131b2c" stroke="rgba(34,211,238,0.48)" stroke-width="1.4"/>
          <rect x="16" y="24" width="190" height="28" rx="11" fill="rgba(34,211,238,0.12)"/>
          <circle cx="31" cy="38" r="4" fill="#22d3ee"/>
          <text x="42" y="42" fill="#67e8f9" font-size="11" font-weight="700">1 · TELEMETRY</text>
          <text x="28" y="72" fill="#f8fafc" font-size="13" font-weight="700">Elastic + EDR + IDS</text>
          <text x="28" y="90" fill="#94a3b8" font-size="10.5">• Elastic Security 8.17</text>
          <text x="28" y="106" fill="#94a3b8" font-size="10.5">• Elastic Defend EDR</text>
          <text x="28" y="122" fill="#94a3b8" font-size="10.5">• Suricata + YARA (5,088)</text>
          <rect x="28" y="136" width="166" height="20" rx="5" fill="rgba(6,182,212,0.14)" stroke="rgba(34,211,238,0.3)"/>
          <text id="n1-stat" x="111" y="150" text-anchor="middle" fill="#67e8f9" font-size="10.5" font-family="JetBrains Mono, monospace">Loading…</text>
        </g>

        <!-- NODE 2: n8n Correlated Intake -->
        <g class="node-group" onclick="window.open('https://n8n.frenzel.lol/','_blank')">
          <rect x="256" y="24" width="176" height="142" rx="11" fill="#131b2c" stroke="rgba(56,189,248,0.48)" stroke-width="1.4"/>
          <rect x="256" y="24" width="176" height="28" rx="11" fill="rgba(56,189,248,0.12)"/>
          <circle cx="271" cy="38" r="4" fill="#38bdf8"/>
          <text x="282" y="42" fill="#7dd3fc" font-size="11" font-weight="700">2 · n8n INTAKE</text>
          <text x="268" y="72" fill="#f8fafc" font-size="13" font-weight="700">Correlate &amp; Dedup</text>
          <text x="268" y="90" fill="#94a3b8" font-size="10.5">• Group host::rule_family</text>
          <text x="268" y="106" fill="#94a3b8" font-size="10.5">• Auto-resolve GRR ID</text>
          <text x="268" y="122" fill="#94a3b8" font-size="10.5">• Upsert IOC observables</text>
          <rect x="268" y="136" width="152" height="20" rx="5" fill="rgba(56,189,248,0.14)" stroke="rgba(56,189,248,0.3)"/>
          <text id="n2-stat" x="344" y="150" text-anchor="middle" fill="#7dd3fc" font-size="10.5" font-family="JetBrains Mono, monospace">7/7 workflows</text>
        </g>

        <!-- NODE 3: Tier-1 Escalating AI Agent (Featured Neural Node) -->
        <g class="node-group" id="node-t1" onclick="window.open('https://n8n.frenzel.lol/','_blank')">
          <rect x="482" y="18" width="206" height="154" rx="12" fill="#171631" stroke="rgba(167,139,250,0.72)" stroke-width="1.8" filter="url(#glow)"/>
          <rect x="482" y="18" width="206" height="30" rx="12" fill="rgba(139,92,246,0.2)"/>
          <circle id="n3-dot" cx="497" cy="33" r="4.5" fill="#a78bfa"/>
          <text x="509" y="37" fill="#ddd6fe" font-size="11" font-weight="700">3 · TIER-1 AI AGENT</text>
          <text x="494" y="66" fill="#ffffff" font-size="13.5" font-weight="800">DeepSeek V4.1 Flash</text>
          <text x="494" y="83" fill="#c4b5fd" font-size="10.5">Autonomous Triage &amp; Escalation</text>
          <!-- 4 Live Tool Chips -->
          <rect x="494" y="93" width="88" height="18" rx="4" fill="rgba(34,211,238,0.14)" stroke="rgba(34,211,238,0.35)"/>
          <text x="538" y="105" text-anchor="middle" fill="#67e8f9" font-size="9.5" font-family="JetBrains Mono, monospace">Elastic Logs</text>
          <rect x="588" y="93" width="88" height="18" rx="4" fill="rgba(52,211,153,0.14)" stroke="rgba(52,211,153,0.35)"/>
          <text x="632" y="105" text-anchor="middle" fill="#6ee7b7" font-size="9.5" font-family="JetBrains Mono, monospace">Defend EDR</text>
          <rect x="494" y="115" width="88" height="18" rx="4" fill="rgba(251,191,36,0.14)" stroke="rgba(251,191,36,0.35)"/>
          <text x="538" y="127" text-anchor="middle" fill="#fde68a" font-size="9.5" font-family="JetBrains Mono, monospace">OpenCTI GQL</text>
          <rect x="588" y="115" width="88" height="18" rx="4" fill="rgba(167,139,250,0.18)" stroke="rgba(167,139,250,0.45)"/>
          <text x="632" y="127" text-anchor="middle" fill="#ddd6fe" font-size="9.5" font-family="JetBrains Mono, monospace">Web ThreatIntel</text>
          <rect x="494" y="141" width="182" height="21" rx="5" fill="rgba(139,92,246,0.22)" stroke="rgba(167,139,250,0.45)"/>
          <text id="n3-stat" x="585" y="155" text-anchor="middle" fill="#ede9fe" font-size="10.5" font-family="JetBrains Mono, monospace">Auto-Triage Ready</text>
        </g>

        <!-- NODE 4: Policy & Human-in-the-Loop Gate -->
        <g class="node-group" id="node-gate">
          <rect id="n4-rect" x="738" y="24" width="176" height="142" rx="11" fill="#1b1a24" stroke="rgba(251,191,36,0.52)" stroke-width="1.4"/>
          <rect x="738" y="24" width="176" height="28" rx="11" fill="rgba(245,158,11,0.14)"/>
          <circle id="n4-dot" cx="753" cy="38" r="4" fill="#fbbf24"/>
          <text x="764" y="42" fill="#fde68a" font-size="11" font-weight="700">4 · POLICY GATE</text>
          <text x="750" y="72" fill="#f8fafc" font-size="13" font-weight="700">Tier-1 vs Tier-2</text>
          <text x="750" y="90" fill="#94a3b8" font-size="10.5">• T1: Read-only DFIR auto</text>
          <text x="750" y="106" fill="#94a3b8" font-size="10.5">• T2: Airgap requires click</text>
          <text x="750" y="122" fill="#94a3b8" font-size="10.5">• Full NocoBase audit log</text>
          <rect x="750" y="136" width="152" height="20" rx="5" fill="rgba(245,158,11,0.14)" stroke="rgba(251,191,36,0.38)"/>
          <text id="n4-stat" x="826" y="150" text-anchor="middle" fill="#fde68a" font-size="10.5" font-family="JetBrains Mono, monospace">0 pending</text>
        </g>

        <!-- NODE 5: Sentinel T2 + Adaptive Response -->
        <g class="node-group" onclick="window.open('https://grr.frenzel.lol/','_blank')">
          <rect x="964" y="24" width="180" height="142" rx="11" fill="#122126" stroke="rgba(52,211,153,0.52)" stroke-width="1.4"/>
          <rect x="964" y="24" width="180" height="28" rx="11" fill="rgba(16,185,129,0.14)"/>
          <circle cx="979" cy="38" r="4" fill="#34d399"/>
          <text x="990" y="42" fill="#6ee7b7" font-size="11" font-weight="700">5 · T2 RESPONSE</text>
          <text x="976" y="72" fill="#f8fafc" font-size="13" font-weight="700">Sentinel + GRR</text>
          <text x="976" y="90" fill="#94a3b8" font-size="10.5">• Sentinel AI (/soc/mcp)</text>
          <text x="976" y="106" fill="#94a3b8" font-size="10.5">• GRR Fleetspeak DFIR</text>
          <text x="976" y="122" fill="#94a3b8" font-size="10.5">• Cyber Range Isolation</text>
          <rect x="976" y="136" width="156" height="20" rx="5" fill="rgba(16,185,129,0.15)" stroke="rgba(52,211,153,0.38)"/>
          <text id="n5-stat" x="1054" y="150" text-anchor="middle" fill="#6ee7b7" font-size="10.5" font-family="JetBrains Mono, monospace">4/4 GRR online</text>
        </g>
      </svg>
    </div>

    <!-- Live Workflow Status Pills -->
    <div class="wf-strip" id="wf-strip"></div>

    <!-- Interactive Command Bar -->
    <div class="cmd-bar">
      <div class="cmd-group">
        <select class="sel" id="sim-scenario" aria-label="Simulation scenario">
          <option value="kerberoast">Sim: Kerberoasting (win-dc01)</option>
          <option value="lsass_c2">Sim: LSASS Dump + C2 (win-ws01)</option>
          <option value="ssh_brute">Sim: SSH Brute + Sudo (lin-srv01)</option>
        </select>
        <button class="btn primary" id="btn-sim" onclick="runSimAlert()">⚡ Test Live T1 Pipeline</button>
        <button class="btn emerald" id="btn-yara" onclick="runAction('/soc-portal-api/actions/yara-hunt', {{}}, this, 'YARA & IOC Hunt started (5,088 rules)')">🧬 Run YARA Hunt</button>
        <button class="btn" id="btn-purple" onclick="runAction('/soc-portal-api/actions/purple-run', {{campaign_id:'quick_smoke'}}, this, 'PurpleForge BAS smoke launched')">🟣 PurpleForge Smoke</button>
        <button class="btn sm" onclick="loadData(true)">Refresh</button>
      </div>
      <div class="cmd-group" style="font-size:11.5px;">
        <a href="https://lab.frenzel.lol/" target="_blank">HomeLab</a> ·
        <a href="https://soc.frenzel.lol/" target="_blank">SOC Topology</a> ·
        <a href="https://grr.frenzel.lol/" target="_blank">GRR DFIR</a> ·
        <a href="https://elastic.frenzel.lol/app/security/alerts" target="_blank">Elastic</a> ·
        <a href="https://n8n.frenzel.lol/" target="_blank">n8n SOAR</a> ·
        <a href="https://cti.frenzel.lol/" target="_blank">OpenCTI</a>
      </div>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const $ = (id) => document.getElementById(id);
let toastTimer = null;
function showToast(msg, isErr = false) {{
  const t = $('toast');
  t.textContent = msg;
  t.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 5200);
}}

async function runAction(url, body, btn, okMsg) {{
  if (btn) btn.disabled = true;
  try {{
    const r = await fetch(url, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(body || {{}}),
    }});
    const d = await r.json();
    if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP ' + r.status));
    showToast(okMsg || d.message || 'Action triggered cleanly');
    setTimeout(() => loadData(true), 1200);
  }} catch (e) {{
    showToast('Error: ' + e.message, true);
  }} finally {{
    if (btn) btn.disabled = false;
  }}
}}

async function runSimAlert() {{
  const btn = $('btn-sim');
  const scenario = $('sim-scenario').value;
  btn.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/simulate-t1-alert', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ scenario }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || ('HTTP ' + r.status));
    showToast(`Injected ${{scenario}} -> Case ${{d.case_key || '#' + d.case_id}}! T1 DeepSeek V4.1 Flash Agent is triaging live — click Refresh on the Case table below in ~25s.`);
    loadData(true);
  }} catch (e) {{
    showToast('Simulation failed: ' + e.message, true);
  }} finally {{
    btn.disabled = false;
  }}
}}

function renderData(d) {{
  const cases = d.cases || {{}};
  const alerts = d.alerts || {{}};
  const n8n = d.n8n || {{}};
  const grr = d.grr || {{}};
  const pend = d.pending_approvals || [];

  $('v-cases').textContent = `${{cases.open ?? 0}} / ${{cases.total ?? 0}}`;
  $('s-cases').textContent = `${{cases.escalated ?? 0}} escalated (T1 → T2)`;

  $('v-approvals').textContent = String(pend.length);
  const kpiApp = $('kpi-approvals');
  if (pend.length > 0) {{
    kpiApp.classList.add('alert-glow');
    $('d-approvals').className = 'dot rose pulse';
    $('s-approvals').textContent = `${{pend.length}} awaiting analyst click!`;
    $('n4-rect').setAttribute('stroke', 'rgba(251,113,133,0.85)');
    $('n4-dot').setAttribute('fill', '#fb7185');
    $('n4-stat').textContent = `${{pend.length}} PENDING APPROVAL`;
    $('n4-stat').setAttribute('fill', '#fda4af');
  }} else {{
    kpiApp.classList.remove('alert-glow');
    $('d-approvals').className = 'dot green';
    $('s-approvals').textContent = 'Gate clear · 0 pending';
    $('n4-rect').setAttribute('stroke', 'rgba(251,191,36,0.45)');
    $('n4-dot').setAttribute('fill', '#34d399');
    $('n4-stat').textContent = '0 pending · Gate clear';
    $('n4-stat').setAttribute('fill', '#6ee7b7');
  }}

  $('v-alerts').textContent = String(alerts.total ?? 0);
  const sev = alerts.by_severity || {{}};
  const totSev = Math.max(1, (sev.critical||0)+(sev.high||0)+(sev.medium||0)+(sev.low||0)+(sev.informational||0));
  const segs = [
    ['#fb7185', sev.critical || 0],
    ['#fb923c', sev.high || 0],
    ['#fbbf24', sev.medium || 0],
    ['#38bdf8', sev.low || 0],
    ['#64748b', sev.informational || 0],
  ];
  $('sev-bar').innerHTML = segs.map(([c, n]) => n ? `<div class="sev-seg" style="width:${{(n/totSev*100).toFixed(1)}}%;background:${{c}}"></div>` : '').join('');
  $('s-alerts').textContent = `${{sev.critical||0}} crit · ${{sev.high||0}} high · ${{alerts.open||0}} open`;

  const actWf = n8n.active_count ?? 0;
  const totWf = n8n.total_count ?? 7;
  const running = n8n.running_count ?? 0;
  $('v-n8n').textContent = `${{actWf}}/${{totWf}}`;
  $('s-n8n').textContent = running > 0 ? `${{running}} executing right now!` : `${{n8n.total_runs ?? 0}} total runs logged`;
  document.querySelectorAll('.flow-dash').forEach(el => el.classList.toggle('fast', running > 0));
  $('n3-stat').textContent = running > 0 ? `⚡ TRIAGING LIVE (${{running}} active)` : `${{cases.triaged ?? 0}} triaged · Ready`;

  $('v-grr').textContent = `${{grr.online ?? 0}}/${{grr.total ?? 4}}`;
  $('s-grr').textContent = (grr.hosts || []).slice(0, 4).join(', ') || 'Cyber Range hosts';

  const rmode = String(d.range_mode || 'nat').toUpperCase();
  $('v-range').textContent = rmode === 'AIRGAP' ? '🛡 AIRGAP' : '🌐 FILTERED NAT';
  $('v-range').style.color = rmode === 'AIRGAP' ? '#fda4af' : '#6ee7b7';
  $('d-range').className = rmode === 'AIRGAP' ? 'dot rose pulse' : 'dot green';

  $('n1-stat').textContent = `${{alerts.total ?? 0}} alerts · ${{d.yara_rules || 5088}} YARA`;
  $('n2-stat').textContent = `${{actWf}}/${{totWf}} active · ${{cases.total ?? 0}} cases`;
  $('n5-stat').textContent = `${{grr.online ?? 0}}/${{grr.total ?? 4}} GRR · ${{d.response_actions_total ?? 0}} actions`;

  const wfs = n8n.workflows || [];
  $('wf-strip').innerHTML = wfs.map(w => {{
    const shortName = String(w.name || '').replace(/ -> NocoBase/g, '').replace(/ \(MCP:.*\)/g, '');
    const cls = w.active ? 'green' : 'amber';
    return `<a class="wf-pill" href="https://n8n.frenzel.lol/workflow/${{w.id}}" target="_blank"><span class="dot ${{cls}}"></span>${{shortName}}</a>`;
  }}).join('');
  $('badge-sync').textContent = `LIVE · ${{new Date().toLocaleTimeString([], {{hour:'2-digit',minute:'2-digit',second:'2-digit'}})}}`;
}}

async function loadData(force = false) {{
  try {{
    const r = await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''));
    if (!r.ok) throw new Error('HTTP ' + r.status);
    renderData(await r.json());
  }} catch (e) {{
    $('badge-sync').textContent = 'SYNC RETRY…';
  }}
}}
loadData();
setInterval(() => loadData(false), 5000);
</script>
</body>
</html>
"""


def render_radar_widget_html() -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Homelab SOC Threat Radar</title>
<style>
{_SHARED_CSS}
.host-grid {{
  display: grid;
  grid-template-columns: repeat(4, minmax(210px, 1fr));
  gap: 10px;
}}
@media (max-width: 1020px) {{ .host-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
@media (max-width: 580px) {{ .host-grid {{ grid-template-columns: 1fr; }} }}
.host-card {{
  background: linear-gradient(160deg, rgba(20, 28, 44, 0.94), rgba(11, 16, 28, 0.98));
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 11px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}}
.host-card:hover {{ border-color: rgba(56, 189, 248, 0.45); }}
.host-top {{ display: flex; align-items: center; justify-content: space-between; gap: 6px; }}
.host-name {{ font-size: 14px; font-weight: 800; font-family: var(--mono); color: #f8fafc; }}
.host-meta {{ font-size: 11px; color: var(--muted); }}
.host-btns {{ display: flex; flex-wrap: wrap; gap: 5px; margin-top: 2px; }}

.split-2 {{
  display: grid;
  grid-template-columns: 1.45fr 1fr;
  gap: 12px;
}}
@media (max-width: 1040px) {{ .split-2 {{ grid-template-columns: 1fr; }} }}

.mitre-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(122px, 1fr));
  gap: 7px;
  max-height: 360px;
  overflow-y: auto;
  padding-right: 4px;
}}
.tactic-col {{
  background: rgba(10, 15, 25, 0.72);
  border: 1px solid rgba(148, 163, 184, 0.12);
  border-radius: 8px;
  padding: 7px;
  display: flex;
  flex-direction: column;
  gap: 5px;
}}
.tactic-hdr {{
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: #7dd3fc;
  border-bottom: 1px solid rgba(148, 163, 184, 0.14);
  padding-bottom: 4px;
}}
.tech-cell {{
  font-size: 10.5px;
  padding: 4px 6px;
  border-radius: 5px;
  border: 1px solid rgba(148, 163, 184, 0.14);
  background: rgba(30, 41, 59, 0.45);
  color: #cbd5e1;
  cursor: pointer;
  transition: transform 0.12s ease, border-color 0.12s ease;
}}
.tech-cell:hover {{ transform: translateY(-1px); border-color: rgba(56, 189, 248, 0.7); }}
.tech-cell.verified {{
  background: rgba(16, 185, 129, 0.18);
  border-color: rgba(52, 211, 153, 0.5);
  color: #a7f3d0;
}}
.tech-cell.covered {{
  background: rgba(6, 182, 212, 0.16);
  border-color: rgba(34, 211, 238, 0.45);
  color: #a5f3fc;
}}
.tech-cell.active-hit {{
  background: rgba(244, 63, 94, 0.24);
  border-color: rgba(251, 113, 133, 0.75);
  color: #fecdd3;
  box-shadow: 0 0 10px rgba(244, 63, 94, 0.28);
}}
.tech-id {{ font-family: var(--mono); font-weight: 700; font-size: 10px; display: block; }}
.tech-name {{ font-size: 10px; opacity: 0.88; display: block; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}

.term {{
  background: #080b12;
  border: 1px solid rgba(148, 163, 184, 0.14);
  border-radius: 8px;
  padding: 8px 10px;
  max-height: 360px;
  overflow-y: auto;
  font-family: var(--mono);
  font-size: 11px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}}
.run-row {{
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 6px 8px;
  border-radius: 6px;
  background: rgba(17, 24, 39, 0.75);
  border-left: 3px solid #38bdf8;
}}
.run-row.success {{ border-left-color: #34d399; }}
.run-row.running {{ border-left-color: #22d3ee; background: rgba(6, 182, 212, 0.1); }}
.run-row.error {{ border-left-color: #fb7185; background: rgba(244, 63, 94, 0.1); }}
.run-top {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
.run-wf {{ font-weight: 700; color: #e2e8f0; }}
.run-sum {{ color: #94a3b8; font-size: 10.5px; word-break: break-word; }}

.charts-3 {{
  display: grid;
  grid-template-columns: 1fr 1fr 1.3fr;
  gap: 12px;
}}
@media (max-width: 980px) {{ .charts-3 {{ grid-template-columns: 1fr; }} }}
.bar-list {{ display: flex; flex-direction: column; gap: 7px; }}
.bar-item {{ display: flex; flex-direction: column; gap: 3px; }}
.bar-lbl {{ display: flex; justify-content: space-between; font-size: 11px; color: #cbd5e1; gap: 8px; }}
.bar-lbl span:first-child {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.bar-lbl span:last-child {{ font-family: var(--mono); color: #7dd3fc; font-weight: 700; }}
.bar-track {{ height: 7px; background: rgba(148, 163, 184, 0.12); border-radius: 99px; overflow: hidden; }}
.bar-fill {{ height: 100%; border-radius: 99px; transition: width 0.4s ease; }}
.donut-wrap {{ display: flex; align-items: center; gap: 16px; }}
.legend {{ display: flex; flex-direction: column; gap: 5px; font-size: 11.5px; }}
.leg-row {{ display: flex; align-items: center; gap: 7px; }}
.leg-sw {{ width: 9px; height: 9px; border-radius: 3px; flex-shrink: 0; }}
</style>
</head>
<body>
<div class="wrap">
  <!-- 1. Cyber Range Live Endpoint DFIR Deck -->
  <div class="panel">
    <div class="panel-hdr">
      <div class="panel-title">
        <span class="dot green pulse"></span>
        Cyber Range Endpoints — Live GRR Fleetspeak &amp; Elastic Defend DFIR Deck
      </div>
      <div class="cmd-group">
        <span class="badge cyan" id="r-range-badge">br-soc-range</span>
        <button class="btn sm" onclick="loadRadar(true)">Refresh Radar</button>
      </div>
    </div>
    <div class="host-grid" id="host-grid">
      <div style="color:#94a3b8">Loading live Cyber Range endpoints…</div>
    </div>
  </div>

  <!-- 2. MITRE ATT&CK Heatmap + Live SOAR Activity Stream -->
  <div class="split-2">
    <div class="panel">
      <div class="panel-hdr">
        <div class="panel-title">
          <span class="dot violet"></span>
          MITRE ATT&amp;CK Kill-Chain Coverage &amp; Live Detections
        </div>
        <div class="cmd-group">
          <span class="badge green" id="m-verified">Verified</span>
          <span class="badge cyan" id="m-covered">Covered</span>
          <span class="badge rose" id="m-active">Active Hit</span>
        </div>
      </div>
      <div class="mitre-grid" id="mitre-grid">
        <div style="color:#94a3b8">Loading MITRE ATT&amp;CK matrix…</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-hdr">
        <div class="panel-title">
          <span class="dot cyan pulse"></span>
          Live SOAR &amp; AI Triage Execution Stream
        </div>
        <a class="badge cyan" href="https://n8n.frenzel.lol/home/executions" target="_blank">Open n8n Logs ↗</a>
      </div>
      <div class="term" id="run-stream">
        <div style="color:#94a3b8">Streaming recent n8n runs…</div>
      </div>
    </div>
  </div>

  <!-- 3. Native SVG Telemetry Analytics -->
  <div class="charts-3">
    <div class="panel">
      <div class="panel-hdr"><div class="panel-title"><span class="dot rose"></span>Alerts by Severity</div></div>
      <div class="donut-wrap" id="chart-sev"></div>
    </div>
    <div class="panel">
      <div class="panel-hdr"><div class="panel-title"><span class="dot cyan"></span>Detection Sources</div></div>
      <div class="bar-list" id="chart-src"></div>
    </div>
    <div class="panel">
      <div class="panel-hdr"><div class="panel-title"><span class="dot amber"></span>Top Rules &amp; Targeted Hosts</div></div>
      <div class="bar-list" id="chart-rules"></div>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const $ = (id) => document.getElementById(id);
let toastTimer = null;
function showToast(msg, isErr = false) {{
  const t = $('toast');
  t.innerHTML = msg;
  t.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 6000);
}}

async function triggerGrr(clientId, hostName, flowName, btn) {{
  if (!clientId) {{ showToast(`No GRR client_id for ${{hostName}}`, true); return; }}
  btn.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/grr-triage', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ client_id: clientId, flow_name: flowName }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || ('HTTP ' + r.status));
    showToast(`Started GRR <b>${{flowName}}</b> on <b>${{hostName}}</b> (flow <code>${{d.flow_id}}</code>) — <a href="${{d.ui_url}}" target="_blank">Inspect in GRR ↗</a>`);
  }} catch (e) {{
    showToast('GRR Error: ' + e.message, true);
  }} finally {{
    btn.disabled = false;
  }}
}}

function renderHosts(endpoints) {{
  if (!endpoints || !endpoints.length) {{
    $('host-grid').innerHTML = '<div style="color:#94a3b8">No Cyber Range endpoints reported.</div>';
    return;
  }}
  $('host-grid').innerHTML = endpoints.map(ep => {{
    const grrOnline = ep.grr && ep.grr.online;
    const fleetOnline = ep.fleet && ep.fleet.status === 'online';
    const cid = (ep.grr && ep.grr.client_id) || '';
    const grrUrl = (ep.grr && ep.grr.ui_url) || 'https://grr.frenzel.lol/';
    const guacUrl = ep.guac_url || 'https://range.frenzel.lol/';
    return `
      <div class="host-card">
        <div class="host-top">
          <div class="host-name">${{ep.name}}</div>
          <span class="badge ${{grrOnline ? 'green' : 'amber'}}"><span class="dot ${{grrOnline ? 'green' : 'amber'}}"></span>GRR ${{grrOnline ? 'ONLINE' : 'OFFLINE'}}</span>
        </div>
        <div class="host-meta">${{ep.ip || ''}} · ${{ep.role || ep.os || ''}}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <span class="badge ${{fleetOnline ? 'cyan' : 'amber'}}">Fleet: ${{(ep.fleet && ep.fleet.status) || 'unknown'}}</span>
          <span class="badge">${{cid || 'no-grr-id'}}</span>
        </div>
        <div class="host-btns">
          <button class="btn sm primary" onclick="triggerGrr('${{cid}}','${{ep.name}}','ListProcesses',this)">Processes</button>
          <button class="btn sm" onclick="triggerGrr('${{cid}}','${{ep.name}}','Netstat',this)">Netstat</button>
          <button class="btn sm" onclick="triggerGrr('${{cid}}','${{ep.name}}','Interrogate',this)">Interrogate</button>
          <a class="btn sm" href="${{grrUrl}}" target="_blank">GRR ↗</a>
          <a class="btn sm" href="${{guacUrl}}" target="_blank">${{ep.protocol || 'Console'}} ↗</a>
        </div>
      </div>`;
  }}).join('');
}}

function renderMitre(mitre, activeTechs) {{
  const activeSet = new Set((activeTechs || []).map(s => String(s).toUpperCase().trim()));
  const tactics = ((mitre && Array.isArray(mitre.tactics)) ? mitre.tactics : []).filter(tac => (tac.techniques || []).length > 0);
  if (!tactics.length) {{
    $('mitre-grid').innerHTML = '<div style="color:#94a3b8">No MITRE matrix data available.</div>';
    return;
  }}
  let vCount = 0, cCount = 0, aCount = 0;
  $('mitre-grid').innerHTML = tactics.map(tac => {{
    const techs = tac.techniques || [];
    const cells = techs.map(t => {{
      const tid = String(t.id || '').toUpperCase();
      const isActive = activeSet.has(tid) || activeSet.has(tid.split('.')[0]);
      const vs = String(t.validation_status || t.status || '').toLowerCase();
      const isVerified = Boolean(t.verified || vs === 'verified' || vs === 'detected');
      const isCovered = Boolean(t.covered || (t.rules_count || 0) > 0 || vs === 'covered');
      let cls = '';
      if (isActive) {{ cls = 'active-hit'; aCount++; }}
      else if (isVerified) {{ cls = 'verified'; vCount++; }}
      else if (isCovered) {{ cls = 'covered'; cCount++; }}
      const title = `${{tid}} ${{t.name || ''}} (rules=${{t.rules_count || 0}}, verified=${{isVerified}})`;
      const kibana = `https://elastic.frenzel.lol/app/security/alerts`;
      return `<div class="tech-cell ${{cls}}" title="${{title}}" onclick="window.open('${{kibana}}','_blank')"><span class="tech-id">${{tid}}</span><span class="tech-name">${{t.name || ''}}</span></div>`;
    }}).join('');
    return `<div class="tactic-col"><div class="tactic-hdr">${{tac.name || tac.tactic}}</div>${{cells}}</div>`;
  }}).join('');
  $('m-verified').textContent = `Verified: ${{vCount}}`;
  $('m-covered').textContent = `Covered: ${{cCount}}`;
  $('m-active').textContent = `Active Hits: ${{aCount}}`;
}}

function renderRuns(runs) {{
  if (!runs || !runs.length) {{
    $('run-stream').innerHTML = '<div style="color:#94a3b8">No recent automation runs yet.</div>';
    return;
  }}
  $('run-stream').innerHTML = runs.map(r => {{
    const st = String(r.status || 'success').toLowerCase();
    const badgeCls = st === 'error' ? 'rose' : (st === 'running' ? 'cyan' : 'green');
    const dur = r.duration_ms ? `${{r.duration_ms}}ms` : '';
    const link = r.n8n_url ? `<a href="${{r.n8n_url}}" target="_blank">log ↗</a>` : '';
    return `
      <div class="run-row ${{st}}">
        <div class="run-top">
          <span class="run-wf">${{r.workflow_name || 'SOAR Run'}}</span>
          <span style="display:flex;align-items:center;gap:6px;">
            <span class="badge ${{badgeCls}}">${{st.toUpperCase()}} ${{dur}}</span>
            ${{link}}
          </span>
        </div>
        <div class="run-sum">${{r.summary || ''}}</div>
      </div>`;
  }}).join('');
}}

function renderDonut(elId, items) {{
  const total = items.reduce((a, b) => a + b.value, 0) || 1;
  const r = 44, c = 2 * Math.PI * r;
  let offset = 0;
  const circles = items.filter(i => i.value > 0).map(i => {{
    const len = (i.value / total) * c;
    const svg = `<circle cx="56" cy="56" r="${{r}}" fill="none" stroke="${{i.color}}" stroke-width="14" stroke-dasharray="${{len.toFixed(2)}} ${{(c - len).toFixed(2)}}" stroke-dashoffset="${{(-offset).toFixed(2)}}" transform="rotate(-90 56 56)"/>`;
    offset += len;
    return svg;
  }}).join('');
  const legend = items.map(i => `<div class="leg-row"><span class="leg-sw" style="background:${{i.color}}"></span><span style="color:#cbd5e1;min-width:74px;">${{i.label}}</span><span style="font-family:var(--mono);color:#f8fafc;font-weight:700;">${{i.value}}</span></div>`).join('');
  $(elId).innerHTML = `
    <svg width="112" height="112" viewBox="0 0 112 112" style="flex-shrink:0;">
      <circle cx="56" cy="56" r="${{r}}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="14"/>
      ${{circles}}
      <text x="56" y="54" text-anchor="middle" fill="#f8fafc" font-size="16" font-weight="800" font-family="JetBrains Mono, monospace">${{items.reduce((a,b)=>a+b.value,0)}}</text>
      <text x="56" y="68" text-anchor="middle" fill="#94a3b8" font-size="9">ALERTS</text>
    </svg>
    <div class="legend">${{legend}}</div>`;
}}

function renderBars(elId, rows, color) {{
  const max = Math.max(1, ...rows.map(r => r.value));
  $(elId).innerHTML = rows.length ? rows.map(r => `
    <div class="bar-item">
      <div class="bar-lbl"><span title="${{r.label}}">${{r.label}}</span><span>${{r.value}}</span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${{(r.value/max*100).toFixed(1)}}%;background:${{r.color || color}}"></div></div>
    </div>`).join('') : '<div style="color:#94a3b8">No telemetry yet.</div>';
}}

async function loadRadar(force = false) {{
  try {{
    const r = await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''));
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const d = await r.json();
    const rmode = String(d.range_mode || 'nat').toUpperCase();
    $('r-range-badge').textContent = `br-soc-range · ${{rmode}}`;
    $('r-range-badge').className = 'badge ' + (rmode === 'AIRGAP' ? 'rose' : 'green');
    renderHosts(d.endpoints || []);
    renderMitre(d.mitre || {{}}, d.active_mitre_techniques || []);
    renderRuns(d.recent_runs || []);

    const sev = (d.alerts && d.alerts.by_severity) || {{}};
    renderDonut('chart-sev', [
      {{ label: 'Critical', value: sev.critical || 0, color: '#fb7185' }},
      {{ label: 'High', value: sev.high || 0, color: '#fb923c' }},
      {{ label: 'Medium', value: sev.medium || 0, color: '#fbbf24' }},
      {{ label: 'Low', value: sev.low || 0, color: '#38bdf8' }},
      {{ label: 'Info', value: sev.informational || 0, color: '#64748b' }},
    ]);

    const src = (d.alerts && d.alerts.by_source) || {{}};
    const srcColors = {{ elastic_security: '#38bdf8', elastic_defend: '#34d399', yara_hunt: '#a78bfa', suricata_ids: '#fbbf24' }};
    const srcRows = Object.entries(src).sort((a,b) => b[1]-a[1]).map(([k,v]) => ({{ label: k, value: v, color: srcColors[k] || '#22d3ee' }}));
    renderBars('chart-src', srcRows, '#22d3ee');

    const topRules = ((d.alerts && d.alerts.top_rules) || []).slice(0, 6).map(([k,v]) => ({{ label: k, value: v }}));
    renderBars('chart-rules', topRules, 'linear-gradient(90deg, #38bdf8, #a78bfa)');
  }} catch (e) {{
    showToast('Radar sync error: ' + e.message, true);
  }}
}}
loadRadar();
setInterval(() => loadRadar(false), 7000);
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
<title>Homelab SOC Case Lifecycle</title>
<style>
{_SHARED_CSS}
.top-row {{
  display: grid;
  grid-template-columns: 1.85fr 1fr;
  gap: 12px;
}}
@media (max-width: 980px) {{ .top-row {{ grid-template-columns: 1fr; }} }}
.flow-dash {{ stroke-dasharray: 6 6; animation: dashMove 1.4s linear infinite; }}
@keyframes dashMove {{ to {{ stroke-dashoffset: -24; }} }}
.verdict-grid {{
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 8px;
}}
.v-card {{
  background: rgba(11, 16, 28, 0.85);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}}
.v-lbl {{ font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
.v-num {{ font-size: 19px; font-weight: 800; font-family: var(--mono); color: #f8fafc; }}
.bar-row {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-top: 8px; padding-top: 8px; border-top: 1px solid rgba(148,163,184,0.12); }}
</style>
</head>
<body>
<div class="wrap">
  <div class="top-row">
    <!-- Animated Case Lifecycle Funnel -->
    <div class="panel">
      <div class="panel-hdr">
        <div class="panel-title"><span class="dot cyan pulse"></span>Live Case Lifecycle Pipeline — Drag Cards on Kanban Below to Advance</div>
        <span class="badge violet" id="c-sync">LIVE · 5s</span>
      </div>
      <div style="overflow-x:auto;">
        <svg viewBox="0 0 760 116" style="width:100%;min-width:600px;height:auto;display:block;">
          <defs>
            <filter id="cglow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="2.8" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
            </filter>
          </defs>
          <path id="cf1" d="M 134 54 L 166 54" stroke="#38bdf8" stroke-width="2.2" class="flow-dash"/>
          <path id="cf2" d="M 284 54 L 316 54" stroke="#fbbf24" stroke-width="2.2" class="flow-dash"/>
          <path id="cf3" d="M 434 54 L 466 54" stroke="#fb923c" stroke-width="2.2" class="flow-dash"/>
          <path id="cf4" d="M 584 54 L 616 54" stroke="#34d399" stroke-width="2.2" class="flow-dash"/>
          <circle r="3.5" fill="#38bdf8" filter="url(#cglow)"><animateMotion dur="1.3s" repeatCount="indefinite"><mpath href="#cf1"/></animateMotion></circle>
          <circle r="3.5" fill="#fbbf24" filter="url(#cglow)"><animateMotion dur="1.3s" repeatCount="indefinite" begin="0.25s"><mpath href="#cf2"/></animateMotion></circle>
          <circle r="3.5" fill="#fb923c" filter="url(#cglow)"><animateMotion dur="1.3s" repeatCount="indefinite" begin="0.5s"><mpath href="#cf3"/></animateMotion></circle>
          <circle r="3.5" fill="#34d399" filter="url(#cglow)"><animateMotion dur="1.3s" repeatCount="indefinite" begin="0.75s"><mpath href="#cf4"/></animateMotion></circle>

          <g>
            <rect x="14" y="14" width="120" height="82" rx="10" fill="#131c30" stroke="rgba(56,189,248,0.55)" stroke-width="1.4"/>
            <text x="74" y="34" text-anchor="middle" fill="#7dd3fc" font-size="10.5" font-weight="700">1 · NEW</text>
            <text id="st-new" x="74" y="66" text-anchor="middle" fill="#f8fafc" font-size="26" font-weight="800" font-family="JetBrains Mono, monospace">0</text>
            <text x="74" y="84" text-anchor="middle" fill="#64748b" font-size="9.5">Correlated Intake</text>
          </g>
          <g>
            <rect x="166" y="14" width="118" height="82" rx="10" fill="#1c1a24" stroke="rgba(251,191,36,0.55)" stroke-width="1.4"/>
            <text x="225" y="34" text-anchor="middle" fill="#fde68a" font-size="10.5" font-weight="700">2 · TRIAGE</text>
            <text id="st-triage" x="225" y="66" text-anchor="middle" fill="#f8fafc" font-size="26" font-weight="800" font-family="JetBrains Mono, monospace">0</text>
            <text x="225" y="84" text-anchor="middle" fill="#64748b" font-size="9.5">T1 AI Analyzed</text>
          </g>
          <g>
            <rect x="316" y="14" width="118" height="82" rx="10" fill="#211824" stroke="rgba(251,146,60,0.6)" stroke-width="1.5"/>
            <text x="375" y="34" text-anchor="middle" fill="#fdba74" font-size="10.5" font-weight="700">3 · INVESTIGATING</text>
            <text id="st-investigating" x="375" y="66" text-anchor="middle" fill="#f8fafc" font-size="26" font-weight="800" font-family="JetBrains Mono, monospace">0</text>
            <text x="375" y="84" text-anchor="middle" fill="#64748b" font-size="9.5">Escalated to T2</text>
          </g>
          <g>
            <rect x="466" y="14" width="118" height="82" rx="10" fill="#241522" stroke="rgba(251,113,133,0.6)" stroke-width="1.5"/>
            <text x="525" y="34" text-anchor="middle" fill="#fda4af" font-size="10.5" font-weight="700">4 · CONTAINMENT</text>
            <text id="st-containment" x="525" y="66" text-anchor="middle" fill="#f8fafc" font-size="26" font-weight="800" font-family="JetBrains Mono, monospace">0</text>
            <text x="525" y="84" text-anchor="middle" fill="#64748b" font-size="9.5">Approved Airgap</text>
          </g>
          <g>
            <rect x="616" y="14" width="128" height="82" rx="10" fill="#122124" stroke="rgba(52,211,153,0.55)" stroke-width="1.4"/>
            <text x="680" y="34" text-anchor="middle" fill="#6ee7b7" font-size="10.5" font-weight="700">5 · CLOSED</text>
            <text id="st-closed" x="680" y="66" text-anchor="middle" fill="#f8fafc" font-size="26" font-weight="800" font-family="JetBrains Mono, monospace">0</text>
            <text x="680" y="84" text-anchor="middle" fill="#64748b" font-size="9.5">Synced to Kibana</text>
          </g>
        </svg>
      </div>
      <div class="bar-row">
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          <select class="sel" id="c-sim-scen">
            <option value="lsass_c2">Simulate: Critical LSASS + C2 (win-ws01)</option>
            <option value="kerberoast">Simulate: Kerberoasting (win-dc01)</option>
            <option value="ssh_brute">Simulate: SSH Brute + Sudo (lin-srv01)</option>
          </select>
          <button class="btn primary sm" id="c-sim-btn" onclick="simCase()">⚡ Spawn &amp; Auto-Triage Case</button>
          <button class="btn sm" onclick="loadCases(true)">Refresh</button>
        </div>
        <div style="font-size:11px;color:#94a3b8;">Click any Kanban card below to open the 5-tab Investigation &amp; Adaptive Response Drawer</div>
      </div>
    </div>

    <!-- AI Triage Verdict Breakdown -->
    <div class="panel">
      <div class="panel-hdr">
        <div class="panel-title"><span class="dot violet"></span>T1 AI Triage Telemetry</div>
        <span class="badge cyan" id="c-conf">Avg Conf: —%</span>
      </div>
      <div class="verdict-grid">
        <div class="v-card"><div class="v-lbl">Escalated (T1 → T2)</div><div class="v-num" id="v-esc" style="color:#fda4af;">0</div></div>
        <div class="v-card"><div class="v-lbl">True Positive</div><div class="v-num" id="v-tp" style="color:#fb7185;">0</div></div>
        <div class="v-card"><div class="v-lbl">Needs Investigation</div><div class="v-num" id="v-ni" style="color:#fbbf24;">0</div></div>
        <div class="v-card"><div class="v-lbl">Benign / False Pos</div><div class="v-num" id="v-ben" style="color:#34d399;">0</div></div>
      </div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function showToast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 5000);
}}
async function simCase() {{
  const b = $('c-sim-btn'); b.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/simulate-t1-alert', {{
      method: 'POST', headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify({{ scenario: $('c-sim-scen').value }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || ('HTTP '+r.status));
    showToast(`Case ${{d.case_key || '#'+d.case_id}} opened! T1 DeepSeek V4.1 Flash is triaging now — click Refresh on the Kanban below.`);
    setTimeout(() => loadCases(true), 1200);
  }} catch (e) {{ showToast('Failed: '+e.message, true); }}
  finally {{ b.disabled = false; }}
}}
async function loadCases(force=false) {{
  try {{
    const r = await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''));
    const d = await r.json();
    const c = d.cases || {{}};
    const st = c.by_status || {{}};
    const vd = c.by_verdict || {{}};
    $('st-new').textContent = st.new || 0;
    $('st-triage').textContent = st.triage || 0;
    $('st-investigating').textContent = st.investigating || 0;
    $('st-containment').textContent = st.containment || 0;
    $('st-closed').textContent = st.closed || 0;
    $('v-esc').textContent = c.escalated || 0;
    $('v-tp').textContent = vd.true_positive || 0;
    $('v-ni').textContent = vd.needs_investigation || 0;
    $('v-ben').textContent = (vd.benign_test || 0) + (vd.false_positive || 0);
    $('c-conf').textContent = `Avg Conf: ${{c.avg_confidence || 0}}%`;
    $('c-sync').textContent = `LIVE · ${{new Date().toLocaleTimeString([], {{hour:'2-digit',minute:'2-digit',second:'2-digit'}})}}`;
  }} catch (_) {{}}
}}
loadCases();
setInterval(() => loadCases(false), 6000);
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
<title>Homelab SOC Alert Triage Deck</title>
<style>
{_SHARED_CSS}
.sev-strip {{
  display: grid;
  grid-template-columns: repeat(5, minmax(120px, 1fr));
  gap: 10px;
}}
@media (max-width: 820px) {{ .sev-strip {{ grid-template-columns: repeat(2, 1fr); }} }}
.skpi {{
  background: linear-gradient(160deg, rgba(21,29,46,0.94), rgba(12,17,29,0.97));
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 9px 12px;
}}
.skpi .lbl {{ font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); display:flex; justify-content:space-between; }}
.skpi .num {{ font-size: 22px; font-weight: 800; font-family: var(--mono); margin-top: 2px; }}
.flow-dash {{ stroke-dasharray: 6 6; animation: dashMove 1.4s linear infinite; }}
@keyframes dashMove {{ to {{ stroke-dashoffset: -24; }} }}
.split {{
  display: grid;
  grid-template-columns: 1fr 1.65fr;
  gap: 12px;
}}
@media (max-width: 960px) {{ .split {{ grid-template-columns: 1fr; }} }}
.bar-list {{ display:flex; flex-direction:column; gap:7px; }}
.bar-lbl {{ display:flex; justify-content:space-between; font-size:11px; color:#cbd5e1; }}
.bar-lbl span:last-child {{ font-family:var(--mono); color:#7dd3fc; font-weight:700; }}
.bar-track {{ height:6px; background:rgba(148,163,184,0.12); border-radius:99px; overflow:hidden; margin-top:2px; }}
.bar-fill {{ height:100%; border-radius:99px; }}
.sig-list {{ display:flex; flex-direction:column; gap:6px; max-height: 235px; overflow-y:auto; padding-right:4px; }}
.sig-row {{
  display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;
  padding: 7px 10px; border-radius: 8px;
  background: rgba(10, 15, 26, 0.85);
  border: 1px solid rgba(148,163,184,0.14);
  border-left: 3px solid #38bdf8;
}}
.sig-row.critical {{ border-left-color: #fb7185; }}
.sig-row.high {{ border-left-color: #fb923c; }}
.sig-row.medium {{ border-left-color: #fbbf24; }}
.sig-main {{ min-width: 220px; flex: 1; }}
.sig-title {{ font-size: 12px; font-weight: 700; color: #f1f5f9; }}
.sig-sub {{ font-size: 10.5px; color: #94a3b8; font-family: var(--mono); margin-top: 2px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="sev-strip">
    <div class="skpi" style="border-color:rgba(251,113,133,0.45);"><div class="lbl"><span>Critical</span><span class="dot rose"></span></div><div class="num" id="a-crit" style="color:#fda4af;">—</div></div>
    <div class="skpi" style="border-color:rgba(251,146,60,0.42);"><div class="lbl"><span>High</span><span class="dot amber"></span></div><div class="num" id="a-high" style="color:#fdba74;">—</div></div>
    <div class="skpi"><div class="lbl"><span>Medium</span><span class="dot amber"></span></div><div class="num" id="a-med" style="color:#fde68a;">—</div></div>
    <div class="skpi"><div class="lbl"><span>Low / Info</span><span class="dot cyan"></span></div><div class="num" id="a-low" style="color:#7dd3fc;">—</div></div>
    <div class="skpi" style="border-color:rgba(56,189,248,0.45);"><div class="lbl"><span>Open / Escalated</span><span class="dot cyan pulse"></span></div><div class="num" id="a-open" style="color:#67e8f9;">—</div></div>
  </div>

  <!-- Animated Signal Deduplication Pipeline -->
  <div class="panel">
    <div class="panel-hdr">
      <div class="panel-title"><span class="dot rose pulse"></span>Live Alert Signal Pipeline — Ingestion → Deduplication → Auto-Escalation</div>
      <div style="display:flex;gap:8px;align-items:center;">
        <a class="btn sm" href="https://elastic.frenzel.lol/app/security/alerts" target="_blank">Kibana Alerts ↗</a>
        <button class="btn sm" onclick="loadAlerts(true)">Refresh</button>
      </div>
    </div>
    <div style="overflow-x:auto;">
      <svg viewBox="0 0 1120 96" style="width:100%;min-width:860px;height:auto;display:block;">
        <path id="ap1" d="M 244 48 L 304 48" stroke="#22d3ee" stroke-width="2.2" class="flow-dash"/>
        <path id="ap2" d="M 544 48 L 604 48" stroke="#a78bfa" stroke-width="2.2" class="flow-dash"/>
        <path id="ap3" d="M 844 36 L 904 28" stroke="#fb7185" stroke-width="2.2" class="flow-dash"/>
        <path id="ap4" d="M 844 60 L 904 68" stroke="#38bdf8" stroke-width="1.8" class="flow-dash"/>
        <circle r="3.5" fill="#22d3ee"><animateMotion dur="1.4s" repeatCount="indefinite"><mpath href="#ap1"/></animateMotion></circle>
        <circle r="3.5" fill="#a78bfa"><animateMotion dur="1.4s" repeatCount="indefinite" begin="0.3s"><mpath href="#ap2"/></animateMotion></circle>
        <circle r="3.5" fill="#fb7185"><animateMotion dur="1.3s" repeatCount="indefinite" begin="0.6s"><mpath href="#ap3"/></animateMotion></circle>
        <circle r="3" fill="#38bdf8"><animateMotion dur="1.8s" repeatCount="indefinite" begin="0.8s"><mpath href="#ap4"/></animateMotion></circle>

        <rect x="10" y="14" width="234" height="68" rx="10" fill="#131c2e" stroke="rgba(34,211,238,0.48)"/>
        <text x="24" y="37" fill="#67e8f9" font-size="11" font-weight="700">MULTI-SENSOR INGESTION</text>
        <text id="ap-src" x="24" y="57" fill="#cbd5e1" font-size="11" font-family="JetBrains Mono, monospace">Elastic · EDR · YARA · Suricata</text>
        <text id="ap-tot" x="24" y="72" fill="#94a3b8" font-size="10">Loading…</text>

        <rect x="304" y="14" width="240" height="68" rx="10" fill="#161a30" stroke="rgba(167,139,250,0.52)"/>
        <text x="318" y="37" fill="#c4b5fd" font-size="11" font-weight="700">CORRELATION ENGINE (n8n 01)</text>
        <text x="318" y="57" fill="#cbd5e1" font-size="11" font-family="JetBrains Mono, monospace">dedup_key = host::rule_family</text>
        <text x="318" y="72" fill="#94a3b8" font-size="10">Eliminates duplicate 1:1 alert storms</text>

        <rect x="604" y="14" width="240" height="68" rx="10" fill="#1b1929" stroke="rgba(251,191,36,0.5)"/>
        <text x="618" y="37" fill="#fde68a" font-size="11" font-weight="700">SEVERITY &amp; GRR ENRICHMENT</text>
        <text x="618" y="57" fill="#cbd5e1" font-size="11" font-family="JetBrains Mono, monospace">Auto-resolve GRR client_id</text>
        <text x="618" y="72" fill="#94a3b8" font-size="10">Builds Elastic &amp; GRR deep pivots</text>

        <rect x="904" y="8" width="206" height="36" rx="8" fill="rgba(244,63,94,0.16)" stroke="rgba(251,113,133,0.6)"/>
        <text x="916" y="30" fill="#fecdd3" font-size="11" font-weight="700">High/Crit → Case + T1 AI</text>
        <rect x="904" y="52" width="206" height="36" rx="8" fill="rgba(56,189,248,0.12)" stroke="rgba(56,189,248,0.45)"/>
        <text x="916" y="74" fill="#bae6fd" font-size="11" font-weight="700">Med/Low → Alert Queue</text>
      </svg>
    </div>
  </div>

  <div class="split">
    <div class="panel">
      <div class="panel-hdr"><div class="panel-title"><span class="dot cyan"></span>Top Targeted Hosts &amp; Sources</div></div>
      <div class="bar-list" id="a-hosts"></div>
    </div>
    <div class="panel">
      <div class="panel-hdr">
        <div class="panel-title"><span class="dot amber pulse"></span>Live Open Signals — 1-Click Triage &amp; Kibana Sync</div>
        <span class="badge cyan" id="a-feed-cnt">0 shown</span>
      </div>
      <div class="sig-list" id="a-feed">
        <div style="color:#94a3b8">Loading active signals…</div>
      </div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function showToast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 5000);
}}
async function alertAct(payload, btn, okMsg) {{
  btn.disabled = true;
  try {{
    const r = await fetch('/soc-portal-api/actions/adaptive-proxy', {{
      method: 'POST', headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify(payload),
    }});
    const d = await r.json();
    if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP '+r.status));
    showToast(okMsg || d.message || 'Done');
    setTimeout(() => loadAlerts(true), 1000);
  }} catch (e) {{ showToast('Error: '+e.message, true); }}
  finally {{ btn.disabled = false; }}
}}
async function loadAlerts(force=false) {{
  try {{
    const r = await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''));
    const d = await r.json();
    const a = d.alerts || {{}};
    const sev = a.by_severity || {{}};
    $('a-crit').textContent = sev.critical || 0;
    $('a-high').textContent = sev.high || 0;
    $('a-med').textContent = sev.medium || 0;
    $('a-low').textContent = (sev.low || 0) + (sev.informational || 0);
    $('a-open').textContent = a.open || 0;
    $('ap-tot').textContent = `${{a.total || 0}} total signals · ${{a.open || 0}} active`;

    const hosts = (a.by_host || []).slice(0, 6);
    const hMax = Math.max(1, ...hosts.map(x => x[1]));
    $('a-hosts').innerHTML = hosts.length ? hosts.map(([h, n]) => `
      <div>
        <div class="bar-lbl"><span>${{h}}</span><span>${{n}}</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${{(n/hMax*100).toFixed(1)}}%;background:linear-gradient(90deg,#22d3ee,#a78bfa)"></div></div>
      </div>`).join('') : '<div style="color:#94a3b8">No host stats yet.</div>';

    const feed = a.recent_high || [];
    $('a-feed-cnt').textContent = `${{feed.length}} active`;
    $('a-feed').innerHTML = feed.length ? feed.map(sig => {{
      const s = sig.severity || 'medium';
      const badgeCls = s === 'critical' ? 'rose' : (s === 'high' ? 'amber' : 'cyan');
      const kurl = sig.kibana_url || 'https://elastic.frenzel.lol/app/security/alerts';
      return `
        <div class="sig-row ${{s}}">
          <div class="sig-main">
            <div class="sig-title"><span class="badge ${{badgeCls}}" style="margin-right:6px;">${{s.toUpperCase()}}</span>${{sig.rule_name}}</div>
            <div class="sig-sub">host=${{sig.host_name}} · src=${{sig.source}} · status=${{sig.status}} · id=#${{sig.id}}</div>
          </div>
          <div style="display:flex;gap:5px;flex-wrap:wrap;">
            <button class="btn sm" onclick='alertAct({{action_type:"elastic_ack",alert_id:${{sig.id}},alert_uuid:${{JSON.stringify(sig.alert_uuid||"")}},host_name:${{JSON.stringify(sig.host_name||"")}}}},this,"Acknowledged alert #${{sig.id}} in NocoBase & Kibana")'>Ack</button>
            <button class="btn sm danger" onclick='alertAct({{action_type:"elastic_close",alert_id:${{sig.id}},alert_uuid:${{JSON.stringify(sig.alert_uuid||"")}},host_name:${{JSON.stringify(sig.host_name||"")}}}},this,"Closed alert #${{sig.id}} in NocoBase & Kibana")'>Close</button>
            <button class="btn sm primary" onclick='alertAct({{action_type:"grr_processes",alert_id:${{sig.id}},host_name:${{JSON.stringify(sig.host_name||"")}}}},this,"Started GRR ListProcesses on ${{sig.host_name}}")'>GRR Proc</button>
            <a class="btn sm" href="${{kurl}}" target="_blank">Kibana ↗</a>
          </div>
        </div>`;
    }}).join('') : '<div style="color:#34d399;padding:8px;">All clear — zero open high-priority signals in queue.</div>';
  }} catch (_) {{}}
}}
loadAlerts();
setInterval(() => loadAlerts(false), 7000);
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
<title>Homelab SOC IOC & Threat Intel Hub</title>
<style>
{_SHARED_CSS}
.kpi-4 {{ display:grid; grid-template-columns: repeat(4, minmax(140px,1fr)); gap:10px; }}
@media (max-width:780px) {{ .kpi-4 {{ grid-template-columns: repeat(2,1fr); }} }}
.ikpi {{
  background: linear-gradient(160deg, rgba(21,29,46,0.94), rgba(12,17,29,0.97));
  border: 1px solid var(--border); border-radius: 10px; padding: 9px 12px;
}}
.ikpi .lbl {{ font-size:10.5px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); display:flex; justify-content:space-between; }}
.ikpi .num {{ font-size:22px; font-weight:800; font-family:var(--mono); margin-top:2px; }}
.search-bar {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; }}
.search-inp {{
  flex: 1; min-width: 240px;
  background: #090e19; color: #f8fafc;
  border: 1px solid rgba(56,189,248,0.38); border-radius: 8px;
  padding: 8px 12px; font-size: 13px; font-family: var(--mono); outline: none;
}}
.search-inp:focus {{ border-color: #22d3ee; box-shadow: 0 0 12px rgba(34,211,238,0.2); }}
.lookup-out {{
  margin-top: 10px;
  display: none;
  grid-template-columns: repeat(4, minmax(180px, 1fr));
  gap: 8px;
}}
.lookup-out.show {{ display: grid; }}
@media (max-width:960px) {{ .lookup-out.show {{ grid-template-columns: repeat(2, 1fr); }} }}
.src-box {{
  background: rgba(8, 12, 22, 0.9);
  border: 1px solid rgba(148,163,184,0.18);
  border-radius: 8px; padding: 9px 10px;
  font-size: 11px; max-height: 155px; overflow-y: auto;
}}
.src-box h4 {{ font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.05em; color: #7dd3fc; margin-bottom: 5px; }}
.flow-dash {{ stroke-dasharray: 6 6; animation: dashMove 1.4s linear infinite; }}
@keyframes dashMove {{ to {{ stroke-dashoffset: -24; }} }}
.ioc-strip {{ display:flex; gap:7px; flex-wrap:wrap; margin-top: 8px; }}
.ioc-chip {{
  display:inline-flex; align-items:center; gap:6px;
  padding: 4px 9px; border-radius: 7px;
  background: rgba(15,23,42,0.85); border: 1px solid rgba(148,163,184,0.2);
  font-family: var(--mono); font-size: 11px; color: #e2e8f0; cursor: pointer;
}}
.ioc-chip:hover {{ border-color: #22d3ee; color: #ffffff; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="kpi-4">
    <div class="ikpi"><div class="lbl"><span>Total Observables</span><span class="dot cyan"></span></div><div class="num" id="i-tot">—</div></div>
    <div class="ikpi" style="border-color:rgba(251,113,133,0.45);"><div class="lbl"><span>Malicious</span><span class="dot rose"></span></div><div class="num" id="i-mal" style="color:#fda4af;">—</div></div>
    <div class="ikpi" style="border-color:rgba(251,191,36,0.45);"><div class="lbl"><span>Suspicious</span><span class="dot amber"></span></div><div class="num" id="i-sus" style="color:#fde68a;">—</div></div>
    <div class="ikpi" style="border-color:rgba(52,211,153,0.4);"><div class="lbl"><span>YARA + CTI Feeds</span><span class="dot green pulse"></span></div><div class="num" id="i-yara" style="color:#6ee7b7;">5,088</div></div>
  </div>

  <!-- Live Interactive IOC / CVE Threat-Intel Enrichment Engine -->
  <div class="panel">
    <div class="panel-hdr">
      <div class="panel-title"><span class="dot violet pulse"></span>Live Multi-Source Threat-Intel Lookup — OpenCTI + ThreatFox + NVD CVE + Web</div>
      <div style="display:flex;gap:8px;align-items:center;">
        <a class="btn sm" href="https://cti.frenzel.lol/" target="_blank">OpenCTI Console ↗</a>
        <button class="btn sm" onclick="loadIocs(true)">Refresh</button>
      </div>
    </div>

    <div class="search-bar">
      <input class="search-inp" id="ioc-q" placeholder="Enter IP, SHA256 hash, domain, CVE-2024-3094, or MITRE ID (e.g. T1558.003)…" onkeydown="if(event.key==='Enter') runLookup()" />
      <button class="btn primary" id="ioc-btn" onclick="runLookup()">🔍 Enrich Live</button>
      <button class="btn sm" onclick="quickLookup('CVE-2024-3094')">CVE-2024-3094</button>
      <button class="btn sm" onclick="quickLookup('185.220.101.1')">185.220.101.1</button>
      <button class="btn sm" onclick="quickLookup('T1558.003')">T1558.003</button>
    </div>

    <div class="lookup-out" id="lookup-out"></div>

    <div style="margin-top:10px;">
      <div style="font-size:10.5px;text-transform:uppercase;letter-spacing:0.05em;color:#94a3b8;">Recent Tracked Observables (click to enrich live):</div>
      <div class="ioc-strip" id="ioc-strip"></div>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function showToast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 5000);
}}
function quickLookup(val) {{ $('ioc-q').value = val; runLookup(); }}
async function runLookup() {{
  const q = ($('ioc-q').value || '').trim();
  if (!q) return;
  const btn = $('ioc-btn'); btn.disabled = true;
  const out = $('lookup-out');
  out.className = 'lookup-out show';
  out.innerHTML = '<div class="src-box" style="grid-column:1/-1;color:#7dd3fc;">Querying OpenCTI GraphQL, ThreatFox, NVD CVE &amp; Web Intel in parallel…</div>';
  try {{
    const r = await fetch('/soc-portal-api/actions/ioc-lookup', {{
      method: 'POST', headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify({{ query: q }}),
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) throw new Error(d.error || ('HTTP '+r.status));
    const octi = d.opencti || {{}};
    const octiHits = (octi.observables||[]).length + (octi.indicators||[]).length + (octi.attack_patterns||[]).length;
    const octiBody = octi.error ? `Error: ${{octi.error}}` : (octiHits ? [
      ...(octi.observables||[]).map(x => `• [OBS] ${{x.observable_value}} (score=${{x.x_opencti_score||0}})`),
      ...(octi.indicators||[]).map(x => `• [IND] ${{x.name}} (score=${{x.x_opencti_score||0}})`),
      ...(octi.attack_patterns||[]).map(x => `• [${{x.id||'MITRE'}}] ${{x.name}}`),
    ].join('<br/>') : 'No local OpenCTI hits for this indicator.');

    const tf = d.threatfox || {{}};
    const tfBody = tf.skipped ? 'Applies to IP / domain / hash.' : (tf.hits && tf.hits.length
      ? tf.hits.map(h => `• <b>${{h.malware_printable||h.malware}}</b> (${{h.threat_type}}, conf=${{h.confidence_level}}%)`).join('<br/>')
      : `Status: ${{tf.status || tf.note || 'no_result'}}`);

    const nvd = d.nvd || {{}};
    const nvdBody = nvd.skipped ? 'Include CVE-YYYY-NNNN to query NVD.' : (nvd.description
      ? `<b>${{nvd.id}}</b> (${{(nvd.published||'').slice(0,10)}})<br/>${{nvd.description}}`
      : (nvd.note || 'CVE not found in NVD.'));

    const web = d.web || {{}};
    const webBody = web.abstract ? `<b>${{web.heading || q}}</b><br/>${{web.abstract}}` : (web.note || 'No instant web abstract; pivot to Elastic or OpenCTI.');

    out.innerHTML = `
      <div class="src-box"><h4>OpenCTI GraphQL (${{octiHits}})</h4><div>${{octiBody}}</div></div>
      <div class="src-box"><h4>ThreatFox C2 Intel</h4><div>${{tfBody}}</div></div>
      <div class="src-box"><h4>NVD CVE Database</h4><div>${{nvdBody}}</div></div>
      <div class="src-box"><h4>Internet Research</h4><div>${{webBody}}</div></div>`;
  }} catch (e) {{
    out.innerHTML = `<div class="src-box" style="grid-column:1/-1;color:#fda4af;">Lookup failed: ${{e.message}}</div>`;
  }} finally {{ btn.disabled = false; }}
}}
async function loadIocs(force=false) {{
  try {{
    const r = await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''));
    const d = await r.json();
    const obs = d.observables || {{}};
    const bv = obs.by_verdict || {{}};
    $('i-tot').textContent = obs.total || 0;
    $('i-mal').textContent = bv.malicious || 0;
    $('i-sus').textContent = bv.suspicious || 0;
    $('i-yara').textContent = (d.yara_rules || 5088).toLocaleString();
    const rec = obs.recent || [];
    $('ioc-strip').innerHTML = rec.length ? rec.map(o => {{
      const dc = o.verdict === 'malicious' ? 'rose' : (o.verdict === 'suspicious' ? 'amber' : 'cyan');
      return `<span class="ioc-chip" onclick='quickLookup(${{JSON.stringify(o.value||"")}})'><span class="dot ${{dc}}"></span>${{o.ioc_type}}: ${{o.value}}</span>`;
    }}).join('') : '<span style="color:#94a3b8;font-size:11px;">No observables extracted yet.</span>';
  }} catch (_) {{}}
}}
loadIocs();
setInterval(() => loadIocs(false), 10000);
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
<title>Homelab SOC Playbooks & Automation Deck</title>
<style>
{_SHARED_CSS}
.pb-grid {{
  display: grid;
  grid-template-columns: repeat(4, minmax(220px, 1fr));
  gap: 10px;
}}
@media (max-width: 1060px) {{ .pb-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
@media (max-width: 600px) {{ .pb-grid {{ grid-template-columns: 1fr; }} }}
.pb-card {{
  background: linear-gradient(160deg, rgba(20,28,45,0.95), rgba(11,16,28,0.98));
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 11px 12px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 8px;
  transition: border-color 0.18s ease, transform 0.14s ease;
}}
.pb-card:hover {{ border-color: rgba(56,189,248,0.5); transform: translateY(-1px); }}
.pb-card.featured {{
  border-color: rgba(167,139,250,0.55);
  background: linear-gradient(160deg, rgba(29,24,56,0.95), rgba(14,17,32,0.98));
}}
.pb-top {{ display:flex; align-items:center; justify-content:space-between; gap:6px; }}
.pb-code {{ font-family:var(--mono); font-size:11px; font-weight:800; color:#7dd3fc; }}
.pb-title {{ font-size:12.5px; font-weight:700; color:#f8fafc; line-height:1.3; }}
.pb-desc {{ font-size:11px; color:#94a3b8; line-height:1.35; }}
.pb-meta {{ display:flex; gap:6px; flex-wrap:wrap; font-family:var(--mono); font-size:10.5px; color:#cbd5e1; }}
.pb-foot {{ display:flex; gap:6px; flex-wrap:wrap; padding-top:4px; border-top:1px solid rgba(148,163,184,0.12); }}

.kql-bar {{ display:flex; gap:8px; flex-wrap:wrap; align-items:center; }}
.kql-inp {{
  flex:1; min-width:260px;
  background:#080c15; color:#67e8f9;
  border:1px solid rgba(34,211,238,0.38); border-radius:8px;
  padding:7px 11px; font-family:var(--mono); font-size:12px; outline:none;
}}
.kql-presets {{ display:flex; gap:6px; flex-wrap:wrap; margin-top:7px; }}
.kql-out {{
  margin-top:9px;
  background:#070a12; border:1px solid rgba(148,163,184,0.16);
  border-radius:8px; padding:8px 10px;
  max-height:190px; overflow-y:auto;
  font-family:var(--mono); font-size:11px;
  display:none;
}}
.kql-out.show {{ display:block; }}
.hit-line {{ padding:4px 0; border-bottom:1px solid rgba(148,163,184,0.09); color:#cbd5e1; }}
.hit-line:last-child {{ border-bottom:none; }}
</style>
</head>
<body>
<div class="wrap">
  <!-- 1. All 7 Live SOAR & AI Playbook Cards -->
  <div class="panel">
    <div class="panel-hdr">
      <div class="panel-title"><span class="dot green pulse"></span>Active n8n SOAR &amp; AI Playbook Fleet — 1-Click Triggers &amp; Live Telemetry</div>
      <div style="display:flex;gap:8px;align-items:center;">
        <span class="badge green" id="p-runs">Loading runs…</span>
        <a class="btn sm" href="https://n8n.frenzel.lol/" target="_blank">Open n8n Studio ↗</a>
        <button class="btn sm" onclick="loadPlaybooks(true)">Refresh</button>
      </div>
    </div>
    <div class="pb-grid" id="pb-grid">
      <div style="color:#94a3b8">Loading active n8n playbooks…</div>
    </div>
  </div>

  <!-- 2. Built-in Live Elastic KQL Drilldown Runner (n8n 03) -->
  <div class="panel">
    <div class="panel-hdr">
      <div class="panel-title"><span class="dot cyan"></span>Live Elasticsearch KQL Hunt Runner (via n8n 03 · Logs to NocoBase)</div>
      <span class="badge cyan" id="kql-meta">Ready</span>
    </div>
    <div class="kql-bar">
      <input class="kql-inp" id="kql-q" value='host.name:win-dc01' onkeydown="if(event.key==='Enter') runKql()" />
      <select class="sel" id="kql-tf">
        <option value="now-1h">Last 1h</option>
        <option value="now-24h" selected>Last 24h</option>
        <option value="now-7d">Last 7d</option>
      </select>
      <button class="btn primary" id="kql-btn" onclick="runKql()">▶ Run Live ES Query</button>
    </div>
    <div class="kql-presets">
      <button class="btn sm" onclick="setKql('host.name:win-dc01')">win-dc01</button>
      <button class="btn sm" onclick="setKql('event.module:endpoint')">Elastic Defend EDR</button>
      <button class="btn sm" onclick="setKql('event.dataset:suricata.eve')">Suricata IDS</button>
      <button class="btn sm" onclick="setKql('event.dataset:soc.yara_hunt')">YARA Hunts</button>
      <button class="btn sm" onclick="setKql('message:*Failed password* OR message:*sudo*')">Linux SSH/Sudo</button>
    </div>
    <div class="kql-out" id="kql-out"></div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
let tt = null;
function showToast(m, err=false) {{
  const t = $('toast'); t.textContent = m; t.className = 'toast show' + (err ? ' err' : '');
  clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), 5000);
}}
const WF_META = {{
  '01': {{ desc: 'Correlates Elastic/EDR/Suricata alerts by host::rule, resolves GRR ID & triggers T1 AI.', hook: '/soc-elastic-alert', action: 'sim' }},
  '02': {{ desc: 'Sweeps 5,088 YARA-Forge rules + Feodo C2 & OpenPhish across all 4 SOC hosts.', hook: '/soc-yara-hunt', action: 'yara' }},
  '03': {{ desc: 'Executes live Elasticsearch logs-* KQL hunts and logs summaries to NocoBase.', hook: '/soc-drilldown', action: 'kql' }},
  '04': {{ desc: 'Syncs analyst alert acknowledgements & closures back to Kibana Detection Engine.', hook: '/soc-elastic-ack', action: null }},
  '05': {{ desc: 'Interactive n8n AI Chat Agent wired to DeepSeek V4.1 Flash + DiodeMCP + NocoBase MCP.', hook: 'Chat Trigger', action: null }},
  '06': {{ desc: 'Routes all 1-click NocoBase buttons (GRR, OpenCTI, Kibana, approval-gated Airgap).', hook: '/soc-adaptive-response', action: 'purple' }},
  '07': {{ desc: 'Autonomous Tier-1 AI Agent (DeepSeek V4.1 Flash) with Elastic, EDR, OpenCTI & Web tools.', hook: '/soc-ai-triage', action: 'sim', featured: true }},
}};

async function triggerBtn(kind, btn) {{
  btn.disabled = true;
  try {{
    if (kind === 'sim') {{
      const r = await fetch('/soc-portal-api/actions/simulate-t1-alert', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{scenario:'kerberoast'}}) }});
      const d = await r.json();
      if (!r.ok || !d.ok) throw new Error(d.error || 'Failed');
      showToast(`Triggered 01 -> 07 pipeline (Case ${{d.case_key}})!`);
    }} else if (kind === 'yara') {{
      const r = await fetch('/soc-portal-api/actions/yara-hunt', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body: '{{}}' }});
      const d = await r.json();
      if (!r.ok || !d.ok) throw new Error(d.error || 'Failed');
      showToast('Triggered Daily YARA & IOC Hunt (5,088 rules)!');
    }} else if (kind === 'purple') {{
      const r = await fetch('/soc-portal-api/actions/purple-run', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{campaign_id:'quick_smoke'}}) }});
      const d = await r.json();
      if (!r.ok || !d.ok) throw new Error(d.error || 'Failed');
      showToast('Launched PurpleForge quick_smoke verification!');
    }} else if (kind === 'kql') {{
      $('kql-q').focus();
      runKql();
    }}
    setTimeout(() => loadPlaybooks(true), 1200);
  }} catch (e) {{ showToast('Error: '+e.message, true); }}
  finally {{ btn.disabled = false; }}
}}

function setKql(q) {{ $('kql-q').value = q; runKql(); }}
async function runKql() {{
  const q = ($('kql-q').value || '*').trim();
  const tf = $('kql-tf').value;
  const btn = $('kql-btn'); btn.disabled = true;
  const out = $('kql-out'); out.className = 'kql-out show';
  out.innerHTML = '<div style="color:#7dd3fc;">Querying Elasticsearch logs-* via n8n 03…</div>';
  try {{
    const r = await fetch('/soc-portal-api/actions/drilldown-run', {{
      method:'POST', headers:{{'Content-Type':'application/json'}},
      body: JSON.stringify({{ query: q, timeframe: tf, size: 12 }}),
    }});
    const d = await r.json();
    if (!r.ok || d.ok === false) throw new Error(d.error || ('HTTP '+r.status));
    $('kql-meta').textContent = `${{d.total ?? 0}} hits · ${{d.duration_ms ?? 0}}ms`;
    const hits = d.hits || [];
    out.innerHTML = hits.length ? hits.map(h => `
      <div class="hit-line">
        <span style="color:#67e8f9;">${{(h.timestamp||'').replace('T',' ').slice(0,19)}}</span>
        <span class="badge" style="margin:0 5px;">${{h.host || '—'}}</span>
        <span style="color:#a78bfa;">${{h.dataset || h.index || ''}}</span>
        <span style="color:#cbd5e1;margin-left:6px;">${{(h.message||'').slice(0,160)}}</span>
      </div>`).join('') : '<div style="color:#94a3b8;">0 hits in selected timeframe.</div>';
  }} catch (e) {{
    out.innerHTML = `<div style="color:#fda4af;">Query failed: ${{e.message}}</div>`;
  }} finally {{ btn.disabled = false; }}
}}

async function loadPlaybooks(force=false) {{
  try {{
    const r = await fetch('/soc-portal-api/soc-workbench/live' + (force ? '?force=1' : ''));
    const d = await r.json();
    const n8n = d.n8n || {{}};
    const rbs = n8n.run_by_status || {{}};
    $('p-runs').textContent = `${{n8n.active_count||0}}/${{n8n.total_count||7}} Active · ${{n8n.total_runs||0}} Runs (${{rbs.success||0}} ok / ${{rbs.error||0}} err)`;
    const stats = n8n.run_stats || {{}};
    const wfs = n8n.workflows || [];
    $('pb-grid').innerHTML = wfs.map(w => {{
      const code = String(w.name || '').split(' ')[0];
      const meta = WF_META[code] || {{ desc: 'Automated Homelab SOC workflow', hook: 'webhook', action: null }};
      const st = stats[code] || {{ count: 0, success: 0, error: 0, avg_ms: 0 }};
      const actBtn = meta.action === 'sim'
        ? `<button class="btn sm primary" onclick="triggerBtn('sim',this)">⚡ Run Demo</button>`
        : meta.action === 'yara'
        ? `<button class="btn sm emerald" onclick="triggerBtn('yara',this)">🧬 Run Hunt</button>`
        : meta.action === 'purple'
        ? `<button class="btn sm primary" onclick="triggerBtn('purple',this)">🟣 Purple Smoke</button>`
        : meta.action === 'kql'
        ? `<button class="btn sm primary" onclick="triggerBtn('kql',this)">▶ Run KQL</button>`
        : '';
      return `
        <div class="pb-card ${{meta.featured ? 'featured' : ''}}">
          <div>
            <div class="pb-top">
              <span class="pb-code">WF-${{code}} · ${{meta.hook}}</span>
              <span class="badge ${{w.active ? 'green' : 'amber'}}"><span class="dot ${{w.active ? 'green' : 'amber'}}"></span>${{w.active ? 'ACTIVE' : 'PAUSED'}}</span>
            </div>
            <div class="pb-title" style="margin-top:5px;">${{String(w.name||'').replace(/^\\d+\\s*-\\s*/,'')}}</div>
            <div class="pb-desc" style="margin-top:4px;">${{meta.desc}}</div>
          </div>
          <div>
            <div class="pb-meta" style="margin-bottom:7px;">
              <span>Runs: <b>${{st.count}}</b></span>
              <span>Avg: <b>${{st.avg_ms}}ms</b></span>
              ${{st.error ? `<span style="color:#fda4af;">Err: ${{st.error}}</span>` : `<span style="color:#6ee7b7;">100% healthy</span>`}}
            </div>
            <div class="pb-foot">
              ${{actBtn}}
              <a class="btn sm" href="https://n8n.frenzel.lol/workflow/${{w.id}}" target="_blank">Edit in n8n ↗</a>
            </div>
          </div>
        </div>`;
    }}).join('');
  }} catch (_) {{}}
}}
loadPlaybooks();
setInterval(() => loadPlaybooks(false), 8000);
</script>
</body>
</html>
"""
