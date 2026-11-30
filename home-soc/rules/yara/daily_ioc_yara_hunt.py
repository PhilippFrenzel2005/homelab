"""Automated Daily YARA & Threat-Intel IOC Threat Hunt for Homelab SOC.

Runs daily at 03:00 (soc-daily-yara-hunt.timer) and on-demand:
1. Refreshes YARA-Forge Core (5,000+ curated community/Elastic rules) + custom homelab_soc.yar.
2. Compiles precompiled .yarc bundles and syncs them to eclipse, lin-srv01, purple-01, and 20 TiB Drive.
3. Scans key filesystem paths across daybreak, eclipse, lin-srv01, and purple-01 with YARA.
4. Fetches live Abuse.ch Feodo C2 IPs & URLhaus domains and sweeps the last 24h of Elasticsearch `logs-*`.
5. Indexes ECS hits/summaries into Elasticsearch `logs-soc.yara_hunt-default`, archives JSON reports
   to `/srv/gdrive/homelab-soc/hunt-reports/`, and POSTs results to Tracecat SOAR.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ENV_PATH = Path("/srv/soc/.env")
YARA_ROOT = Path("/srv/soc/yara")
YARA_FORGE_ZIP = YARA_ROOT / "yara-forge-core.zip"
YARA_FORGE_YAR = YARA_ROOT / "yara-forge/packages/core/yara-rules-core.yar"
CUSTOM_YAR = YARA_ROOT / "custom/homelab_soc.yar"
COMPILED_DIR = YARA_ROOT / "compiled"
GDRIVE_HUNT_DIR = Path("/srv/gdrive/hunt-reports")
GDRIVE_YARA_DIR = Path("/srv/gdrive/yara-rules")

YARA_FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
FEODO_IP_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
URLHAUS_RECENT_URL = "https://openphish.com/feed.txt"
ES_URL = "http://192.168.178.130:9200"

SCAN_TARGETS: list[dict[str, Any]] = [
    {"host": "daybreak", "mode": "local", "paths": ["/tmp", "/var/tmp", "/dev/shm"]},
    {"host": "eclipse", "mode": "ssh_eclipse", "paths": ["/tmp", "/var/tmp", "/dev/shm"]},
    {
        "host": "lin-srv01",
        "mode": "ssh_range",
        "ip": "10.66.66.12",
        "paths": ["/tmp", "/var/tmp", "/dev/shm", "/opt", "/home", "/etc/cron.d"],
    },
    {
        "host": "purple-01",
        "mode": "ssh_range",
        "ip": "10.66.66.50",
        "paths": ["/tmp", "/var/tmp", "/dev/shm", "/opt", "/home"],
    },
]


def _load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if ENV_PATH.exists():
        for raw in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def _refresh_yara_rules() -> dict[str, Any]:
    COMPILED_DIR.mkdir(parents=True, exist_ok=True)
    (YARA_ROOT / "yara-forge").mkdir(parents=True, exist_ok=True)
    (YARA_ROOT / "custom").mkdir(parents=True, exist_ok=True)

    # Refresh YARA-Forge Core if missing or older than 24h
    need_dl = (not YARA_FORGE_YAR.exists()) or ((time.time() - YARA_FORGE_YAR.stat().st_mtime) > 86400)
    if need_dl:
        try:
            urllib.request.urlretrieve(YARA_FORGE_URL, YARA_FORGE_ZIP)
            subprocess.run(
                ["unzip", "-qo", str(YARA_FORGE_ZIP), "-d", str(YARA_ROOT / "yara-forge")],
                check=True,
                timeout=60,
            )
        except (urllib.error.URLError, subprocess.SubprocessError, OSError) as exc:
            sys.stderr.write(f"[yara-hunt] Warning: YARA-Forge refresh skipped ({exc})\n")

    compiled: list[Path] = []
    rule_count = 0

    for src, dst in [
        (YARA_FORGE_YAR, COMPILED_DIR / "yara-forge-core.yarc"),
        (CUSTOM_YAR, COMPILED_DIR / "homelab_soc.yarc"),
    ]:
        if src.exists():
            rule_count += sum(1 for ln in src.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.startswith("rule "))
            subprocess.run(["yarac", "-w", str(src), str(dst)], check=True, timeout=120)
            compiled.append(dst)

    # Mirror compiled rules to 20 TiB Google Drive if mounted
    try:
        if os.path.ismount("/srv/gdrive") and GDRIVE_YARA_DIR.parent.exists():
            GDRIVE_YARA_DIR.mkdir(parents=True, exist_ok=True)
            for f in compiled:
                subprocess.run(["cp", "-f", str(f), str(GDRIVE_YARA_DIR / f.name)], check=False, timeout=30)
    except (subprocess.SubprocessError, OSError) as exc:
        sys.stderr.write(f"[yara-hunt] Drive rule mirror skipped: {exc}\n")

    return {"compiled_files": [str(p) for p in compiled], "rule_count": rule_count}


def _sync_rules_to_targets(compiled_files: list[str]) -> None:
    if not compiled_files:
        return
    # Sync to eclipse /var/lib/soc-yara (outside /tmp so it is never self-scanned!)
    subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "root@192.168.178.130", "mkdir -p /var/lib/soc-yara"],
        check=True,
        timeout=15,
    )
    subprocess.run(
        ["scp", "-q", "-o", "BatchMode=yes", *compiled_files, "root@192.168.178.130:/var/lib/soc-yara/"],
        check=True,
        timeout=45,
    )
    # Sync from eclipse to range Linux VMs into /var/tmp/.soc-yara-rules -> use /usr/local/share/soc-yara (outside /tmp & /opt!)
    for vm_ip in ("10.66.66.12", "10.66.66.50"):
        sync_cmd = (
            f"ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 socadmin@{vm_ip} "
            "\"echo 'SocRangeLab!2026' | sudo -S mkdir -p /usr/local/share/soc-yara && "
            "echo 'SocRangeLab!2026' | sudo -S chown socadmin:socadmin /usr/local/share/soc-yara\" && "
            f"scp -q -o StrictHostKeyChecking=no /var/lib/soc-yara/*.yarc socadmin@{vm_ip}:/usr/local/share/soc-yara/"
        )
        subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "root@192.168.178.130", sync_cmd],
            check=False,
            timeout=45,
        )


YARA_EXCLUDED_SUBSTRINGS: tuple[str, ...] = (
    "/soc-yara",
    "/srv/soc/yara",
    "/tmp/pytest-of-",
)

YARA_HOST_EXCLUDED_PREFIXES: dict[str, tuple[str, ...]] = {
    "purple-01": (
        "/opt/atomic-red-team/",
        "/opt/purple-lab/reports/",
    ),
}


def _is_excluded_yara_path(host: str, file_path: str) -> bool:
    """Exclude SOC-owned rule caches, ephemeral pytest fixtures, and purple-01 lab corpora."""
    if any(token in file_path for token in YARA_EXCLUDED_SUBSTRINGS):
        return True
    prefixes = YARA_HOST_EXCLUDED_PREFIXES.get(host, ())
    return any(file_path.startswith(prefix) for prefix in prefixes)


def _run_yara_on_target(target: dict[str, Any], yarc_names: list[str]) -> list[dict[str, Any]]:
    host = target["host"]
    mode = target["mode"]
    paths = target["paths"]
    hits: list[dict[str, Any]] = []

    if mode == "local":
        rule_dir = str(COMPILED_DIR)
    elif mode == "ssh_eclipse":
        rule_dir = "/var/lib/soc-yara"
    else:
        rule_dir = "/usr/local/share/soc-yara"

    for yarc in yarc_names:
        yarc_path = f"{rule_dir}/{yarc}"
        quoted_paths = " ".join(shlex.quote(p) for p in paths)
        scan_sh = (
            f"for p in {quoted_paths}; do "
            f"[ -e \"$p\" ] && yara -C -r -f -p 4 -a 30 {shlex.quote(yarc_path)} \"$p\" 2>/dev/null || true; "
            "done"
        )
        try:
            if mode == "local":
                proc = subprocess.run(["bash", "-c", scan_sh], capture_output=True, text=True, timeout=120, check=False)
            elif mode == "ssh_eclipse":
                proc = subprocess.run(
                    ["ssh", "-o", "BatchMode=yes", "root@192.168.178.130", scan_sh],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
            else:
                vm_ip = target["ip"]
                remote = f"ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 socadmin@{vm_ip} {shlex.quote(scan_sh)}"
                proc = subprocess.run(
                    ["ssh", "-o", "BatchMode=yes", "root@192.168.178.130", remote],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
        except (subprocess.SubprocessError, OSError):
            continue

        for ln in proc.stdout.splitlines():
            parts = ln.strip().split(" ", 1)
            if len(parts) != 2:
                continue
            rule_name, file_path = parts[0].strip(), parts[1].strip()
            # Skip SOC-owned rules, pytest fixture dirs, and known purple-01 red-team documentation
            if _is_excluded_yara_path(host, file_path):
                continue
            sha256 = ""
            if mode == "local" and Path(file_path).is_file():
                try:
                    sha256 = hashlib.sha256(Path(file_path).read_bytes()).hexdigest()
                except OSError:
                    sha256 = ""
            hits.append(
                {
                    "kind": "yara",
                    "host": host,
                    "rule": rule_name,
                    "ruleset": yarc,
                    "file_path": file_path,
                    "sha256": sha256,
                }
            )
    return hits


def _fetch_threat_intel_iocs() -> tuple[list[str], list[str]]:
    ips: list[str] = []
    domains: list[str] = []
    try:
        with urllib.request.urlopen(FEODO_IP_URL, timeout=15) as resp:
            for raw in resp.read().decode("utf-8", errors="ignore").splitlines():
                ln = raw.strip()
                if ln and not ln.startswith("#"):
                    ips.append(ln)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.stderr.write(f"[yara-hunt] Feodo feed error: {exc}\n")

    try:
        with urllib.request.urlopen(URLHAUS_RECENT_URL, timeout=15) as resp:
            seen_d: set[str] = set()
            for raw in resp.read().decode("utf-8", errors="ignore").splitlines():
                ln = raw.strip()
                if not ln or ln.startswith("#"):
                    continue
                host = urllib.parse.urlparse(ln).hostname
                if host and host not in seen_d and not host.replace(".", "").isdigit():
                    seen_d.add(host)
                    domains.append(host)
                if len(domains) >= 500:
                    break
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.stderr.write(f"[yara-hunt] URLhaus feed error: {exc}\n")
    return ips[:1000], domains[:500]


def _sweep_elasticsearch_iocs(api_key: str, bad_ips: list[str], bad_domains: list[str]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if not api_key:
        return hits

    if bad_ips:
        query = {
            "size": 25,
            "query": {
                "bool": {
                    "filter": [{"range": {"@timestamp": {"gte": "now-24h"}}}],
                    "should": [
                        {"terms": {"source.ip": bad_ips}},
                        {"terms": {"destination.ip": bad_ips}},
                    ],
                    "minimum_should_match": 1,
                }
            },
        }
        req = urllib.request.Request(
            f"{ES_URL}/logs-*/_search",
            data=json.dumps(query).encode("utf-8"),
            headers={"Authorization": f"ApiKey {api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for h in data.get("hits", {}).get("hits", []):
                    src = h.get("_source") or {}
                    hits.append(
                        {
                            "kind": "ioc_ip",
                            "feed": "abuse.ch-feodo",
                            "host": (src.get("host") or {}).get("name", "unknown"),
                            "source_ip": (src.get("source") or {}).get("ip", ""),
                            "destination_ip": (src.get("destination") or {}).get("ip", ""),
                            "message": str(src.get("message") or "")[:300],
                            "timestamp": src.get("@timestamp", ""),
                        }
                    )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            sys.stderr.write(f"[yara-hunt] ES IP sweep error: {exc}\n")

    if bad_domains:
        query_dom = {
            "size": 25,
            "query": {
                "bool": {
                    "filter": [{"range": {"@timestamp": {"gte": "now-24h"}}}],
                    "should": [{"terms": {"dns.question.name": bad_domains}}],
                    "minimum_should_match": 1,
                }
            },
        }
        req = urllib.request.Request(
            f"{ES_URL}/logs-*/_search",
            data=json.dumps(query_dom).encode("utf-8"),
            headers={"Authorization": f"ApiKey {api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for h in data.get("hits", {}).get("hits", []):
                    src = h.get("_source") or {}
                    hits.append(
                        {
                            "kind": "ioc_domain",
                            "feed": "abuse.ch-urlhaus",
                            "host": (src.get("host") or {}).get("name", "unknown"),
                            "domain": (src.get("dns") or {}).get("question", {}).get("name", ""),
                            "timestamp": src.get("@timestamp", ""),
                        }
                    )
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            sys.stderr.write(f"[yara-hunt] ES domain sweep error: {exc}\n")
    return hits


def _index_es_doc(api_key: str, doc: dict[str, Any]) -> None:
    if not api_key:
        return
    req = urllib.request.Request(
        f"{ES_URL}/logs-soc.yara_hunt-default/_doc",
        data=json.dumps(doc).encode("utf-8"),
        headers={"Authorization": f"ApiKey {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            return
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.stderr.write(f"[yara-hunt] ES index error: {exc}\n")


def _post_soar(webhook_url: str, payload: dict[str, Any]) -> int:
    if not webhook_url:
        return 0
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "soc-daily-yara-hunt/2.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.stderr.write(f"[yara-hunt] SOAR webhook error: {exc}\n")
        return 0


def _sync_iocs_to_nocobase(
    ncb_key: str,
    bad_ips: list[str],
    bad_domains: list[str],
    yara_hits: list[dict[str, Any]],
    ioc_hits: list[dict[str, Any]],
    ts: str,
) -> int:
    if not ncb_key:
        return 0
    headers = {
        "Authorization": f"Bearer {ncb_key}",
        "Content-Type": "application/json",
        "X-Role": "root",
    }
    existing: set[tuple[str, str]] = set()
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:13000/api/soc_observables:list?pageSize=500&fields[]=ioc_type&fields[]=value",
            headers=headers,
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            for row in json.loads(resp.read().decode("utf-8")).get("data", []):
                existing.add((str(row.get("ioc_type") or ""), str(row.get("value") or "")))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return 0

    def _kibana_pivot(kql: str) -> str:
        return (
            "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-7d,to:now))"
            f"&_a=(query:(language:kuery,query:'{urllib.parse.quote(kql, safe='')}'))"
        )

    to_create: list[dict[str, Any]] = []
    for h in yara_hits:
        val = str(h.get("sha256") or h.get("file_path") or "")
        itype = "sha256" if h.get("sha256") else "file_path"
        if val and (itype, val) not in existing:
            existing.add((itype, val))
            kql = f'file.hash.sha256 : "{val}"' if itype == "sha256" else f'file.path : "{val}"'
            to_create.append(
                {
                    "ioc_type": itype,
                    "value": val,
                    "category": "alert_hit",
                    "verdict": "malicious",
                    "source_feed": "yara_hunt",
                    "host_name": str(h.get("host") or ""),
                    "enrichment_summary": f"YARA hit: {h.get('rule')} ({h.get('ruleset')}) at {h.get('file_path')}",
                    "kibana_drilldown_url": _kibana_pivot(kql),
                    "first_seen": ts,
                    "last_seen": ts,
                }
            )
    for h in ioc_hits:
        val = str(h.get("destination_ip") or h.get("source_ip") or h.get("domain") or "")
        itype = "domain" if h.get("kind") == "ioc_domain" else "ip"
        if val and (itype, val) not in existing:
            existing.add((itype, val))
            kql = f'dns.question.name : "{val}"' if itype == "domain" else f'source.ip : "{val}" or destination.ip : "{val}"'
            to_create.append(
                {
                    "ioc_type": itype,
                    "value": val,
                    "category": "alert_hit",
                    "verdict": "malicious",
                    "source_feed": str(h.get("feed") or "threat_intel"),
                    "host_name": str(h.get("host") or ""),
                    "enrichment_summary": f"Matched live threat-intel feed ({h.get('feed')}) in Elastic logs",
                    "kibana_drilldown_url": _kibana_pivot(kql),
                    "first_seen": ts,
                    "last_seen": ts,
                }
            )
    for ip in bad_ips[:100]:
        if ("ip", ip) not in existing:
            existing.add(("ip", ip))
            to_create.append(
                {
                    "ioc_type": "ip",
                    "value": ip,
                    "category": "intel_feed",
                    "verdict": "malicious",
                    "source_feed": "abuse.ch-feodo",
                    "host_name": "",
                    "enrichment_summary": "Active Feodo Tracker botnet C2 IP swept daily against Elastic logs-*",
                    "kibana_drilldown_url": _kibana_pivot(f'source.ip : "{ip}" or destination.ip : "{ip}"'),
                    "first_seen": ts,
                    "last_seen": ts,
                }
            )
    for dom in bad_domains[:100]:
        if ("domain", dom) not in existing:
            existing.add(("domain", dom))
            to_create.append(
                {
                    "ioc_type": "domain",
                    "value": dom,
                    "category": "intel_feed",
                    "verdict": "malicious",
                    "source_feed": "openphish",
                    "host_name": "",
                    "enrichment_summary": "Active OpenPhish malicious domain swept daily against Elastic DNS logs",
                    "kibana_drilldown_url": _kibana_pivot(f'dns.question.name : "{dom}"'),
                    "first_seen": ts,
                    "last_seen": ts,
                }
            )

    created = 0
    for item in to_create:
        req = urllib.request.Request(
            "http://127.0.0.1:13000/api/soc_observables:create",
            data=json.dumps(item).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8):
                created += 1
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return created


def main() -> int:
    started = datetime.now(UTC)
    env = _load_env()
    api_key = env.get("ELASTIC_API_KEY", "")
    ncb_key = env.get("NOCOBASE_API_KEY", "")
    hunt_webhook = env.get("N8N_HUNT_WEBHOOK_URL") or env.get("TRACECAT_HUNT_WEBHOOK_URL", "")

    rule_meta = _refresh_yara_rules()
    compiled_files = rule_meta["compiled_files"]
    yarc_names = [Path(p).name for p in compiled_files]
    _sync_rules_to_targets(compiled_files)

    yara_hits: list[dict[str, Any]] = []
    for target in SCAN_TARGETS:
        yara_hits.extend(_run_yara_on_target(target, yarc_names))

    bad_ips, bad_domains = _fetch_threat_intel_iocs()
    ioc_hits = _sweep_elasticsearch_iocs(api_key, bad_ips, bad_domains)
    all_hits = yara_hits + ioc_hits
    ts = datetime.now(UTC).isoformat()

    # Index each individual hit as an ECS alert in logs-soc.yara_hunt-default
    for hit in all_hits:
        doc = {
            "@timestamp": ts,
            "ecs": {"version": "8.11.0"},
            "event": {
                "module": "soc_hunt",
                "dataset": "soc.yara_hunt",
                "kind": "alert",
                "category": ["malware", "intrusion_detection"],
                "action": hit["kind"],
            },
            "host": {"name": hit.get("host", "unknown")},
            "rule": {"name": hit.get("rule") or hit.get("feed") or "IOC Match"},
            "file": {"path": hit.get("file_path", ""), "hash": {"sha256": hit.get("sha256", "")}},
            "message": json.dumps(hit),
        }
        _index_es_doc(api_key, doc)

    # Index summary telemetry event
    report = {
        "timestamp": ts,
        "duration_sec": round((datetime.now(UTC) - started).total_seconds(), 2),
        "yara_rules_loaded": rule_meta["rule_count"],
        "yara_bundles": yarc_names,
        "hosts_scanned": [t["host"] for t in SCAN_TARGETS],
        "ioc_feeds": {"feodo_c2_ips": len(bad_ips), "urlhaus_domains": len(bad_domains)},
        "hits_count": len(all_hits),
        "yara_hits": yara_hits,
        "ioc_hits": ioc_hits,
    }
    _index_es_doc(
        api_key,
        {
            "@timestamp": ts,
            "ecs": {"version": "8.11.0"},
            "event": {
                "module": "soc_hunt",
                "dataset": "soc.yara_hunt",
                "kind": "event",
                "category": ["host"],
                "action": "daily_hunt_summary",
            },
            "host": {"name": "daybreak"},
            "message": f"Daily YARA & IOC Hunt completed: {len(all_hits)} hits across {len(SCAN_TARGETS)} hosts ({rule_meta['rule_count']} YARA rules, {len(bad_ips)} Feodo IPs, {len(bad_domains)} URLhaus domains).",
            "soc_hunt": report,
        },
    )

    # Archive report to 20 TiB Google Drive
    try:
        if os.path.ismount("/srv/gdrive") and GDRIVE_HUNT_DIR.parent.exists():
            GDRIVE_HUNT_DIR.mkdir(parents=True, exist_ok=True)
            rep_file = GDRIVE_HUNT_DIR / f"hunt-{started.strftime('%Y-%m-%d_%H%M%SZ')}.json"
            rep_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"[yara-hunt] Drive report write error: {exc}\n")

    # Build Tracecat SOAR payload
    if all_hits:
        lines = [
            f"**Automated Daily YARA & IOC Hunt** found **{len(all_hits)} hit(s)** across `{', '.join(report['hosts_scanned'])}`.",
            f"- **YARA Rules Evaluated:** `{rule_meta['rule_count']}` ({', '.join(yarc_names)})",
            f"- **Threat Intel Feeds:** `{len(bad_ips)}` Feodo C2 IPs, `{len(bad_domains)}` URLhaus domains",
            "- **Investigate in Elastic Security:** https://elastic.frenzel.lol/app/security/alerts",
            "\n### Findings",
        ]
        for h in all_hits[:20]:
            if h["kind"] == "yara":
                lines.append(f"- **[YARA]** `{h['rule']}` on `{h['host']}` → `{h['file_path']}` (ruleset: `{h['ruleset']}`)")
            else:
                lines.append(f"- **[IOC:{h.get('feed')}]** on `{h['host']}` → `{h.get('destination_ip') or h.get('domain')}`")
        summary = f"[YARA/IOC Hunt] {len(all_hits)} hit(s) detected ({all_hits[0].get('rule') or all_hits[0].get('feed')} on {all_hits[0].get('host')})"
        severity = "critical" if any("Reverse_Shell" in str(h.get("rule")) or h["kind"] != "yara" for h in all_hits) else "high"
    else:
        lines = ["Daily YARA & IOC Hunt completed cleanly with 0 hits."]
        summary = "Daily YARA & IOC Hunt: Clean (0 hits)"
        severity = "informational"

    iocs_synced = _sync_iocs_to_nocobase(ncb_key, bad_ips, bad_domains, yara_hits, ioc_hits, ts)

    soar_status = _post_soar(
        hunt_webhook,
        {
            **report,
            "summary": summary[:240],
            "description": "\n".join(lines),
            "severity": severity,
            "priority": severity if severity in ("low", "medium", "high", "critical") else "low",
        },
    )
    print(json.dumps({"hits_count": len(all_hits), "yara_rules": rule_meta["rule_count"], "feodo_ips": len(bad_ips), "urlhaus_domains": len(bad_domains), "ncb_iocs_synced": iocs_synced, "n8n_http": soar_status}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
