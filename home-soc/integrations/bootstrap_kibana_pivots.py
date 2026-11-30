"""Idempotent bootstrap for 4 purpose-built Kibana 8.17 Lens + Structured-Table SOC Pivot Dashboards.

Creates dashboards in Kibana (`http://127.0.0.1:5601`) over `logs-*` data view:
- `soc-pivot-process-exfil`  : Process Execution & Credential Exfil Investigation
- `soc-pivot-yara-malware`   : YARA Malware, File Integrity & IOC Hunt
- `soc-pivot-ad-identity`    : AD Identity, Kerberos & PowerShell Investigation
- `soc-pivot-suricata-network`: Suricata IDS & Cyber Range Network Flows
"""

from __future__ import annotations

import base64
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ENV_PATH = Path("/srv/soc/.env")
KIBANA_URL = "http://127.0.0.1:5601"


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


def _lens_timeline_panel(
    panel_id: str,
    layer_id: str,
    title: str,
    breakdown_field: str,
    breakdown_label: str,
    kql_filter: str,
    *,
    x: int = 0,
    y: int = 0,
    w: int = 30,
    h: int = 14,
) -> tuple[dict[str, Any], dict[str, str]]:
    col_ts = f"{panel_id}-ts"
    col_split = f"{panel_id}-split"
    col_cnt = f"{panel_id}-cnt"
    ref_name = f"indexpattern-datasource-layer-{layer_id}"

    panel = {
        "panelIndex": panel_id,
        "type": "lens",
        "title": title,
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
        "embeddableConfig": {
            "enhancements": {},
            "hidePanelTitles": False,
            "attributes": {
                "title": title,
                "description": "",
                "type": "lens",
                "visualizationType": "lnsXY",
                "references": [{"id": "logs-*", "name": ref_name, "type": "index-pattern"}],
                "state": {
                    "adHocDataViews": {},
                    "filters": [],
                    "query": {"language": "kuery", "query": kql_filter},
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columnOrder": [col_ts, col_split, col_cnt],
                                    "columns": {
                                        col_ts: {
                                            "dataType": "date",
                                            "isBucketed": True,
                                            "label": "@timestamp",
                                            "operationType": "date_histogram",
                                            "params": {"interval": "auto"},
                                            "scale": "interval",
                                            "sourceField": "@timestamp",
                                        },
                                        col_split: {
                                            "customLabel": True,
                                            "dataType": "string",
                                            "isBucketed": True,
                                            "label": breakdown_label,
                                            "operationType": "terms",
                                            "params": {
                                                "size": 6,
                                                "orderBy": {"type": "column", "columnId": col_cnt},
                                                "orderDirection": "desc",
                                                "otherBucket": True,
                                                "missingBucket": False,
                                            },
                                            "scale": "ordinal",
                                            "sourceField": breakdown_field,
                                        },
                                        col_cnt: {
                                            "customLabel": True,
                                            "dataType": "number",
                                            "isBucketed": False,
                                            "label": "Events",
                                            "operationType": "count",
                                            "params": {"emptyAsNull": True},
                                            "scale": "ratio",
                                            "sourceField": "___records___",
                                        },
                                    },
                                    "incompleteColumns": {},
                                    "sampling": 1,
                                }
                            }
                        }
                    },
                    "visualization": {
                        "axisTitlesVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
                        "curveType": "LINEAR",
                        "gridlinesVisibilitySettings": {"x": False, "yLeft": False, "yRight": True},
                        "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": -90},
                        "legend": {
                            "isVisible": True,
                            "legendSize": "auto",
                            "maxLines": 1,
                            "position": "right",
                            "shouldTruncate": True,
                            "showSingleSeries": True,
                        },
                        "preferredSeriesType": "bar_stacked",
                        "showCurrentTimeMarker": False,
                        "tickLabelsVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
                        "valueLabels": "hide",
                        "valuesInLegend": False,
                        "yLeftExtent": {"enforce": True, "mode": "full"},
                        "yLeftScale": "linear",
                        "yRightScale": "linear",
                        "yTitle": "",
                        "layers": [
                            {
                                "layerId": layer_id,
                                "accessors": [col_cnt],
                                "isHistogram": True,
                                "palette": {"name": "default", "type": "palette"},
                                "seriesType": "bar_stacked",
                                "simpleView": False,
                                "xAccessor": col_ts,
                                "xScaleType": "time",
                                "splitAccessor": col_split,
                                "layerType": "data",
                                "yConfig": [{"axisMode": "left", "forAccessor": col_cnt}],
                            }
                        ],
                    },
                },
            },
        },
    }
    dash_ref = {"id": "logs-*", "name": f"{panel_id}:{ref_name}", "type": "index-pattern"}
    return panel, dash_ref


def _lens_top_table_panel(
    panel_id: str,
    layer_id: str,
    title: str,
    field: str,
    field_label: str,
    kql_filter: str,
    *,
    x: int = 30,
    y: int = 0,
    w: int = 18,
    h: int = 14,
) -> tuple[dict[str, Any], dict[str, str]]:
    col_key = f"{panel_id}-key"
    col_cnt = f"{panel_id}-cnt"
    ref_name = f"indexpattern-datasource-layer-{layer_id}"

    panel = {
        "panelIndex": panel_id,
        "type": "lens",
        "title": title,
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
        "embeddableConfig": {
            "enhancements": {},
            "hidePanelTitles": False,
            "attributes": {
                "title": title,
                "description": "",
                "type": "lens",
                "visualizationType": "lnsDatatable",
                "references": [{"id": "logs-*", "name": ref_name, "type": "index-pattern"}],
                "state": {
                    "adHocDataViews": {},
                    "filters": [],
                    "query": {"language": "kuery", "query": kql_filter},
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columnOrder": [col_key, col_cnt],
                                    "columns": {
                                        col_key: {
                                            "customLabel": True,
                                            "dataType": "string",
                                            "isBucketed": True,
                                            "label": field_label,
                                            "operationType": "terms",
                                            "params": {
                                                "size": 15,
                                                "orderBy": {"type": "column", "columnId": col_cnt},
                                                "orderDirection": "desc",
                                                "otherBucket": False,
                                                "missingBucket": False,
                                            },
                                            "scale": "ordinal",
                                            "sourceField": field,
                                        },
                                        col_cnt: {
                                            "customLabel": True,
                                            "dataType": "number",
                                            "isBucketed": False,
                                            "label": "Hits",
                                            "operationType": "count",
                                            "params": {"emptyAsNull": True},
                                            "scale": "ratio",
                                            "sourceField": "___records___",
                                        },
                                    },
                                    "incompleteColumns": {},
                                    "sampling": 1,
                                }
                            }
                        }
                    },
                    "visualization": {
                        "columns": [{"columnId": col_key}, {"columnId": col_cnt}],
                        "layerId": layer_id,
                        "layerType": "data",
                        "rowHeight": "single",
                    },
                },
            },
        },
    }
    dash_ref = {"id": "logs-*", "name": f"{panel_id}:{ref_name}", "type": "index-pattern"}
    return panel, dash_ref


def _search_table_panel(
    panel_id: str,
    title: str,
    columns: list[str],
    kql_filter: str,
    *,
    x: int = 0,
    y: int = 14,
    w: int = 48,
    h: int = 24,
) -> tuple[dict[str, Any], dict[str, str]]:
    search_source = {
        "filter": [],
        "highlight": {
            "fields": {"*": {}},
            "fragment_size": 2147483647,
            "post_tags": ["@/kibana-highlighted-field@"],
            "pre_tags": ["@kibana-highlighted-field@"],
            "require_field_match": False,
        },
        "highlightAll": True,
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
        "query": {"language": "kuery", "query": kql_filter},
    }
    panel = {
        "panelIndex": panel_id,
        "type": "search",
        "title": title,
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
        "embeddableConfig": {
            "enhancements": {},
            "hidePanelTitles": False,
            "columns": columns,
            "sort": ["@timestamp", "desc"],
            "attributes": {
                "columns": columns,
                "sort": [["@timestamp", "desc"]],
                "references": [
                    {
                        "id": "logs-*",
                        "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern",
                    }
                ],
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source)},
            },
        },
    }
    dash_ref = {
        "id": "logs-*",
        "name": f"{panel_id}:kibanaSavedObjectMeta.searchSourceJSON.index",
        "type": "index-pattern",
    }
    return panel, dash_ref


def _build_dashboard_specs() -> list[tuple[str, dict[str, Any]]]:
    specs: list[tuple[str, dict[str, Any]]] = []

    def add_dash(
        dash_id: str,
        title: str,
        description: str,
        kql_filter: str,
        timeline_field: str,
        timeline_label: str,
        top_field: str,
        top_label: str,
        table_title: str,
        columns: list[str],
    ) -> None:
        p1, r1 = _lens_timeline_panel(
            f"{dash_id}-p1", f"{dash_id}-l1", f"{title} — Event Timeline", timeline_field, timeline_label, kql_filter
        )
        p2, r2 = _lens_top_table_panel(
            f"{dash_id}-p2", f"{dash_id}-l2", f"Top {top_label}", top_field, top_label, kql_filter
        )
        p3, r3 = _search_table_panel(f"{dash_id}-p3", table_title, columns, kql_filter)

        body = {
            "attributes": {
                "title": title,
                "description": description,
                "version": 1,
                "panelsJSON": json.dumps([p1, p2, p3]),
                "optionsJSON": json.dumps(
                    {"useMargins": True, "syncColors": True, "syncCursor": True, "syncTooltips": False, "hidePanelTitles": False}
                ),
                "timeRestore": False,
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps({"query": {"language": "kuery", "query": ""}, "filter": []})
                },
            },
            "references": [r1, r2, r3],
        }
        specs.append((dash_id, body))

    add_dash(
        "soc-pivot-process-exfil",
        "[SOC Pivot] Process Execution & Exfiltration",
        "Visual process execution timeline, top processes, and command-line table for EDR & credential exfil investigations.",
        'event.dataset : ("endpoint.events.process" or "system.syslog" or "windows.sysmon_operational" or "windows.powershell_operational")',
        "process.name",
        "Process",
        "process.command_line",
        "Command Lines",
        "Process Executions & Command Lines",
        ["host.name", "user.name", "process.parent.name", "process.name", "process.command_line", "message"],
    )

    add_dash(
        "soc-pivot-yara-malware",
        "[SOC Pivot] YARA Malware & File Integrity Hunt",
        "YARA-Forge & Threat-Intel IOC hits correlated with endpoint file modifications and process activity.",
        'event.dataset : ("soc.yara_hunt" or "endpoint.events.file" or "endpoint.events.process")',
        "event.dataset",
        "Dataset",
        "file.path",
        "File Paths",
        "YARA Hunt Hits & Endpoint File Activity",
        ["host.name", "event.dataset", "rule.name", "file.path", "process.name", "process.command_line", "message"],
    )

    add_dash(
        "soc-pivot-ad-identity",
        "[SOC Pivot] AD Identity, Kerberos & PowerShell",
        "Windows Security (4769 Kerberos, 4662 DCSync, 4624/4625 Logons) and PowerShell Operational activity.",
        'event.dataset : ("system.security" or "windows.powershell_operational" or "windows.powershell" or "system.system")',
        "event.code",
        "Event ID",
        "user.name",
        "Accounts",
        "Windows Security & PowerShell Events",
        ["host.name", "event.dataset", "event.code", "event.action", "user.name", "source.ip", "message"],
    )

    add_dash(
        "soc-pivot-suricata-network",
        "[SOC Pivot] Suricata IDS & Network Flows",
        "Suricata IDS alerts, DNS/HTTP metadata, and endpoint network connections across the Cyber Range.",
        'event.dataset : ("suricata.eve" or "endpoint.events.network")',
        "event.action",
        "Protocol / Action",
        "destination.ip",
        "Destination IPs",
        "Suricata IDS Alerts & Network Flows",
        ["host.name", "event.action", "source.ip", "source.port", "destination.ip", "destination.port", "rule.name", "message"],
    )

    return specs


def main() -> int:
    env = _load_env()
    pw = env.get("ELASTIC_PASSWORD", "")
    if not pw:
        sys.stderr.write("[kibana-pivots] Missing ELASTIC_PASSWORD in /srv/soc/.env\n")
        return 1

    auth = base64.b64encode(f"elastic:{pw}".encode()).decode("ascii")
    headers = {
        "Authorization": f"Basic {auth}",
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
    }

    for dash_id, body in _build_dashboard_specs():
        url = f"{KIBANA_URL}/api/saved_objects/dashboard/{dash_id}?overwrite=true"
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                print(f"[kibana-pivots] Upserted dashboard {data.get('id')} -> {data.get('attributes', {}).get('title')}")
        except urllib.error.HTTPError as exc:
            err = exc.read().decode("utf-8", errors="replace")
            sys.stderr.write(f"[kibana-pivots] Failed {dash_id}: HTTP {exc.code} {err[:400]}\n")
            return 1

    print("[kibana-pivots] All 4 visual SOC pivot dashboards deployed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
