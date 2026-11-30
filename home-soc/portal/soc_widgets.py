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
