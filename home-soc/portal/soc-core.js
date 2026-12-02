/* Live telemetry catalog and API helpers for Home SOC & HomeLab */
(function (global) {
  'use strict';

  const GRR_URL = 'https://grr.frenzel.lol/';

  const APPS = [
    // Investigate & Respond
    {
      id: 'keep',
      section: 'soc',
      name: 'Keep',
      short: 'Keep',
      url: 'https://keep.frenzel.lol/alerts/feed',
      domain: 'keep.frenzel.lol',
      group: 'Investigate & Respond',
      desc: 'Alert triage & n8n responses',
      metric: (s) => s.keep?.ok
        ? `${fmt(s.keep.firing_count ?? 0)} firing · ${fmt(s.keep.total_count ?? 0)} total`
        : 'offline',
    },
    {
      id: 'elastic',
      section: 'soc',
      name: 'Elastic SIEM',
      short: 'Elastic SIEM',
      url: 'https://elastic.frenzel.lol/app/security',
      domain: 'elastic.frenzel.lol',
      group: 'Investigate & Respond',
      desc: 'Alerts, KQL & Fleet',
      metric: (s) => s.elastic?.ok
        ? `${plural(s.elastic.alerts_count ?? 0, 'alert')} · ${plural(s.elastic.rules_count ?? 0, 'rule')}`
        : 'offline',
    },
    {
      id: 'n8n',
      section: 'soc',
      name: 'n8n SOAR',
      short: 'n8n SOAR',
      url: 'https://n8n.frenzel.lol/',
      domain: 'n8n.frenzel.lol',
      group: 'Investigate & Respond',
      desc: 'Playbooks & AI triage',
      metric: (s) => s.n8n?.ok
        ? `${s.n8n.active_workflows}/${s.n8n.total_workflows} ${s.n8n.total_workflows === 1 ? 'workflow' : 'workflows'}`
        : 'offline',
    },
    {
      id: 'grr',
      section: 'soc',
      name: 'GRR DFIR',
      short: 'GRR DFIR',
      url: GRR_URL,
      domain: 'grr.frenzel.lol',
      group: 'Investigate & Respond',
      desc: 'Live endpoint forensics',
      metric: (s) => s.grr?.ok
        ? `${fmt(s.grr.online_count ?? s.grr.clients_count ?? 0)}/${fmt(s.grr.clients_count ?? 0)} online`
        : 'offline',
    },

    // Visibility & Malware
    {
      id: 'arkime',
      section: 'soc',
      name: 'Arkime PCAP',
      short: 'Arkime PCAP',
      url: 'https://pcap.frenzel.lol/',
      domain: 'pcap.frenzel.lol',
      group: 'Visibility & Malware',
      desc: 'Full packet capture',
      metric: (s) => {
        if (s.arkime?.ok) return 'capturing';
        if (s.arkime?.viewer_ok && !s.arkime?.capture_ok) return 'CAPTURE DOWN';
        return 'offline';
      },
    },
    {
      id: 'opencti',
      section: 'soc',
      name: 'OpenCTI',
      short: 'OpenCTI',
      url: 'https://cti.frenzel.lol/',
      domain: 'cti.frenzel.lol',
      group: 'Visibility & Malware',
      desc: 'Threat intelligence',
      metric: (s) => (s.opencti?.ok ? 'online' : 'offline'),
    },
    {
      id: 'cape',
      section: 'soc',
      name: 'CAPEv2',
      short: 'CAPEv2',
      url: 'https://cape.frenzel.lol/',
      domain: 'cape.frenzel.lol',
      group: 'Visibility & Malware',
      desc: 'Malware sandbox',
      metric: (s) => (s.cape?.ok ? 'online' : 'offline'),
    },

    // Red & Purple Team
    {
      id: 'guacamole',
      section: 'soc',
      name: 'Guacamole',
      short: 'Guacamole',
      url: 'https://range.frenzel.lol/guacamole/',
      domain: 'range.frenzel.lol',
      group: 'Red & Purple Team',
      desc: 'Browser RDP & SSH',
      metric: (s, r) => (s.guacamole?.ok
        ? `${r?.running ?? 0}/${r?.total ?? 4} ${(r?.total ?? 4) === 1 ? 'VM' : 'VMs'}`
        : 'offline'),
    },
    {
      id: 'bloodhound',
      section: 'soc',
      name: 'BloodHound',
      short: 'BloodHound',
      url: 'https://bh.frenzel.lol/',
      domain: 'bh.frenzel.lol',
      group: 'Red & Purple Team',
      desc: 'AD attack paths',
      metric: (s) => (s.bloodhound?.ok ? 'corp.soc.lab' : 'offline'),
    },
    {
      id: 'caldera',
      section: 'soc',
      name: 'Caldera',
      short: 'Caldera',
      url: 'https://caldera.frenzel.lol/',
      domain: 'caldera.frenzel.lol',
      group: 'Red & Purple Team',
      desc: 'Adversary emulation',
      metric: (s) => (s.caldera?.ok ? 'online' : 'offline'),
    },
    {
      id: 'vectr',
      section: 'soc',
      name: 'VECTR',
      short: 'VECTR',
      url: 'https://vectr.frenzel.lol/',
      domain: 'vectr.frenzel.lol',
      group: 'Red & Purple Team',
      desc: 'Exercise tracking',
      metric: (s) => (s.vectr?.ok ? 'online' : 'offline'),
    },

    // HomeLab — AI & Infrastructure
    {
      id: 'colab_train',
      section: 'train',
      name: 'Colab Train',
      short: 'Colab Train',
      url: 'https://train.frenzel.lol/',
      domain: 'train.frenzel.lol',
      group: 'Workspaces',
      desc: 'GPU training & model hosting',
      metric: (s) => {
        const c = s.colab_train;
        if (!c?.ok) return 'offline';
        if (c.active_jobs > 0) return `${c.active_jobs} active${c.active_hardware?.length ? ' · ' + c.active_hardware.join(', ') : ''}`;
        if (c.queued_jobs > 0) return `${c.queued_jobs} queued`;
        return 'online';
      },
    },
    {
      id: 'chat',
      section: 'chat',
      name: 'Nocturne Chat',
      short: 'Nocturne Chat',
      url: 'https://chat.frenzel.lol/',
      domain: 'chat.frenzel.lol',
      group: 'Misc',
      desc: 'Self-hosted AI assistant',
      metric: (s) => (s.chat?.ok ? 'online' : 'offline'),
    },
    {
      id: 'beszel',
      section: 'misc',
      name: 'Beszel',
      short: 'Beszel',
      url: 'https://beszel.frenzel.lol/',
      domain: 'beszel.frenzel.lol',
      group: 'Misc',
      desc: 'Host & container metrics',
      metric: (s) => (s.beszel?.ok ? 'online' : 'offline'),
    },
    {
      id: 'code',
      section: 'misc',
      name: 'Code Server',
      short: 'Code Server',
      url: 'https://code.frenzel.lol/',
      domain: 'code.frenzel.lol',
      group: 'Misc',
      desc: 'Browser VS Code workspace',
      metric: (s) => (s.code?.ok ? 'online' : 'offline'),
    },
    {
      id: 'authelia',
      section: 'misc',
      name: 'Authelia',
      short: 'Authelia',
      url: 'https://auth.frenzel.lol/',
      domain: 'auth.frenzel.lol',
      group: 'Misc',
      desc: 'Single sign-on & passkeys',
      metric: () => 'active',
      alwaysOk: true,
    },
  ];

  const SOC_APPS = APPS.filter((a) => a.section === 'soc');
  const MISC_APPS = APPS.filter((a) => a.section === 'misc');

  function fmt(n) {
    return typeof n === 'number' && !Number.isNaN(n) ? n.toLocaleString() : '—';
  }

  function plural(n, singular, pluralWord) {
    return `${fmt(n)} ${n === 1 ? singular : (pluralWord || singular + 's')}`;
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
    return !!(services && services[app.id]?.ok);
  }

  function appState(app, services) {
    if (app.alwaysOk) return 'ok';
    const svc = services && services[app.id];
    if (!svc) return 'pending';
    if (svc.ok) return 'ok';
    if (app.id === 'arkime' && svc.viewer_ok && !svc.capture_ok) return 'warn';
    return 'err';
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

  global.SocCore = {
    GRR_URL,
    APPS,
    SOC_APPS,
    MISC_APPS,
    fmt,
    plural,
    esc,
    relTime,
    appOnline,
    appState,
    fetchAll,
    postAction,
  };
})(window);
