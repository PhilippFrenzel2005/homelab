/* Live telemetry, 0-Click Authelia SSO catalog, and DFIR/BAS actions for soc.frenzel.lol */
(function (global) {
  'use strict';

  const APPS = [
    { id: 'elastic', name: 'Elastic Security', short: 'Elastic SIEM', url: 'https://elastic.frenzel.lol/app/security', domain: 'elastic.frenzel.lol', group: 'Detection & SIEM', tag: 'SIEM / XDR', desc: 'ECS alerts, KQL/EQL detection rules, MITRE timelines, Fleet & Defend EDR.', auth: '0-Click Authelia', metric: (s) => s.elastic?.ok ? `${fmt(s.elastic.alerts_count)} alerts · ${s.elastic.rules_count} rules` : 'offline' },
    { id: 'nocobase', name: 'NocoBase Workbench', short: 'NocoBase', url: 'https://ncb.frenzel.lol/sso', domain: 'ncb.frenzel.lol', group: 'Detection & SIEM', tag: 'Case Mgmt', desc: 'SOC cases, Elastic alerts, observables, drilldown searches & AI employees.', auth: '0-Click Authelia', metric: (s) => s.nocobase?.ok ? `${fmt(s.nocobase.cases_count)} cases · ${fmt(s.nocobase.runs_count)} runs` : 'offline' },
    { id: 'n8n', name: 'n8n SOAR Engine', short: 'n8n SOAR', url: 'https://n8n.frenzel.lol/', domain: 'n8n.frenzel.lol', group: 'Detection & SIEM', tag: 'SOAR / MCP', desc: 'Automated alert intake, YARA/IOC hunts, Elastic pivots & MCP AI agents.', auth: '0-Click Authelia', metric: (s) => s.n8n?.ok ? `${s.n8n.active_workflows}/${s.n8n.total_workflows} active` : 'offline' },
    { id: 'detector_bus', name: 'OCSF Detector Bus', short: 'Detector Bus', url: 'https://detector.frenzel.lol/healthz', domain: 'detector.frenzel.lol', group: 'Detection & SIEM', tag: 'Neural Bus', desc: '4-lane provenance window assembler & streaming verdict API for Jev models.', auth: 'JSON API', metric: (s) => s.detector_bus?.ok ? `${fmt(s.detector_bus.recent_verdicts)} verdicts` : 'offline' },

    { id: 'arkime', name: 'Arkime Full PCAP', short: 'Arkime PCAP', url: 'https://pcap.frenzel.lol/', domain: 'pcap.frenzel.lol', group: 'Visibility & Intel', tag: 'Full PCAP', desc: 'Continuous br-soc-range packet capture, SPI session search & PCAP export.', auth: '0-Click Header', metric: (s) => s.arkime?.ok ? 'capturing PCAP' : 'offline' },
    { id: 'opencti', name: 'OpenCTI Platform', short: 'OpenCTI', url: 'https://cti.frenzel.lol/', domain: 'cti.frenzel.lol', group: 'Visibility & Intel', tag: 'STIX 2.1 CTI', desc: 'Threat intelligence knowledge graph, IOC feeds, malware & ATT&CK mapping.', auth: '0-Click Authelia', metric: (s) => s.opencti?.ok ? 'online' : 'offline' },
    { id: 'grr', name: 'GRR Rapid Response', short: 'GRR DFIR', url: 'https://velo.frenzel.lol/', domain: 'velo.frenzel.lol', group: 'DFIR & Malware', tag: 'Live DFIR', desc: 'Fleetspeak live forensics, process/netstat inspection & fleet artifact hunts.', auth: '0-Click Authelia', metric: (s) => s.grr?.ok ? `${fmt(s.grr.clients_count ?? 0)} clients` : 'offline' },
    { id: 'cape', name: 'CAPEv2 Sandbox', short: 'CAPEv2', url: 'https://cape.frenzel.lol/', domain: 'cape.frenzel.lol', group: 'DFIR & Malware', tag: 'Malware Lab', desc: 'KVM automated malware detonation, payload unpacking & YARA reports on win-ws01.', auth: '0-Click Authelia', metric: (s) => s.cape?.ok ? 'KVM ready' : 'offline' },

    { id: 'bloodhound', name: 'BloodHound CE', short: 'BloodHound', url: 'https://bh.frenzel.lol/', domain: 'bh.frenzel.lol', group: 'Red & Purple Team', tag: 'AD Graph', desc: 'Active Directory & AD CS attack-path graph pre-loaded with corp.soc.lab.', auth: '0-Click Authelia', metric: (s) => s.bloodhound?.ok ? 'corp.soc.lab' : 'offline' },
    { id: 'caldera', name: 'MITRE Caldera', short: 'Caldera C2', url: 'https://caldera.frenzel.lol/', domain: 'caldera.frenzel.lol', group: 'Red & Purple Team', tag: 'Adversary Sim', desc: 'Automated ATT&CK adversary emulation & Sandcat C2 operations in the range.', auth: '0-Click Authelia', metric: (s) => s.caldera?.ok ? 'online' : 'offline' },
    { id: 'vectr', name: 'VECTR Purple-Team', short: 'VECTR', url: 'https://vectr.frenzel.lol/', domain: 'vectr.frenzel.lol', group: 'Red & Purple Team', tag: 'Purple Track', desc: 'Red/Blue exercise campaign tracker, ATT&CK heatmaps & detection gaps.', auth: '0-Click Authelia', metric: (s) => s.vectr?.ok ? 'online' : 'offline' },
    { id: 'guacamole', name: 'Guacamole Range', short: 'Guacamole', url: 'https://range.frenzel.lol/guacamole/', domain: 'range.frenzel.lol', group: 'Red & Purple Team', tag: 'HTML5 RDP/SSH', desc: 'Zero-client browser RDP & SSH gateway into all 4 isolated Cyber Range VMs.', auth: '0-Click Authelia', metric: (s, r) => s.guacamole?.ok ? `${r?.running ?? 0}/${r?.total ?? 4} VMs` : 'offline' },

    { id: 'colab_train', name: 'Colab AI Studio', short: 'Colab Train', url: 'https://train.frenzel.lol/', domain: 'train.frenzel.lol', group: 'Platform & Dev', tag: 'AI Training', desc: 'Visual GUI & ctrain CLI for Colab GPU/TPU training, LoRA presets, notebooks & Drive sync.', auth: '0-Click Authelia', metric: (s) => s.colab_train?.ok ? 'online' : 'offline' },
    { id: 'beszel', name: 'Beszel Telemetry', short: 'Beszel', url: 'https://beszel.frenzel.lol/', domain: 'beszel.frenzel.lol', group: 'Platform & Dev', tag: 'Host Metrics', desc: 'Real-time CPU, RAM, disk, network & container telemetry across all 3 servers.', auth: '0-Click OIDC', metric: (s) => s.beszel?.ok ? 'online' : 'offline' },
    { id: 'code', name: 'Code Server IDE', short: 'VS Code', url: 'https://code.frenzel.lol/', domain: 'code.frenzel.lol', group: 'Platform & Dev', tag: 'Web IDE', desc: 'VS Code workspace on daybreak for Sigma rules, rangectl & Python automation.', auth: '0-Click Authelia', metric: (s) => s.code?.ok ? 'online' : 'offline' },
    { id: 'chat', name: 'Nocturne Chat', short: 'Nocturne AI', url: 'https://chat.frenzel.lol/', domain: 'chat.frenzel.lol', group: 'Platform & Dev', tag: 'AI Chat', desc: 'Self-hosted AI assistant workspace on daybreak behind Authelia SSO.', auth: '0-Click Authelia', metric: (s) => s.chat?.ok ? 'online' : 'offline' },
    { id: 'authelia', name: 'Authelia SSO', short: 'Authelia', url: 'https://auth.frenzel.lol/', domain: 'auth.frenzel.lol', group: 'Platform & Dev', tag: 'Identity', desc: 'Single passkey/TOTP gate for every *.frenzel.lol console — zero extra passwords.', auth: 'user: philipp', metric: () => 'active', alwaysOk: true },
  ];

  function fmt(n) {
    return typeof n === 'number' && !Number.isNaN(n) ? n.toLocaleString() : '—';
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
  }

  function relTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return esc(iso);
    const sec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }

  function appOnline(app, services) {
    if (app.alwaysOk) return true;
    if (app.id === 'grr') return !!(services.grr?.ok);
    return !!(services[app.id]?.ok);
  }

  async function fetchAll(force = false) {
    const qs = force ? '?force=1' : '';
    const [stResp, opsResp] = await Promise.all([
      fetch('/api/status' + qs, { cache: 'no-store' }),
      fetch('/api/ops' + qs, { cache: 'no-store' }),
    ]);
    const status = stResp.ok ? await stResp.json() : null;
    const ops = opsResp.ok ? await opsResp.json() : null;
    return { status, ops };
  }

  async function postAction(path, payload) {
    const resp = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok && !!data.ok, status: resp.status, data };
  }

  async function fetchGrrFlow(clientId, flowId, count = 50) {
    const url = `/api/grr/flow-results?client_id=${encodeURIComponent(clientId)}&flow_id=${encodeURIComponent(flowId)}&count=${count}`;
    const resp = await fetch(url, { cache: 'no-store' });
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok && !!data.ok, data };
  }

  global.SocCore = {
    APPS,
    fmt,
    esc,
    relTime,
    appOnline,
    fetchAll,
    postAction,
    fetchGrrFlow,
  };
})(window);
