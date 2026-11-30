"""Live Detection-as-Code deployer: Elastic Security EQL rules (Kibana API)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx


class DacDeployError(RuntimeError):
    """Raised when EQL validation or Kibana upsert fails."""


def _env_required(name: str, default: str | None = None) -> str:
    val = os.environ.get(name, default)
    if not val:
        raise DacDeployError(f"Missing required environment variable: {name}")
    return val


def validate_eql_against_elasticsearch(
    *,
    build_dir: Path,
    es_url: str,
    es_user: str,
    es_password: str,
    client: httpx.Client | None = None,
) -> list[dict[str, Any]]:
    """Pre-flight validate every compiled EQL rule query against Elasticsearch `/_eql/search`."""
    manifest = json.loads((build_dir / "manifest.json").read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    own_client = client is None
    http = client or httpx.Client(auth=(es_user, es_password), timeout=20.0, verify=False)
    try:
        for entry in manifest["rules"]:
            eql_payload = json.loads((build_dir / entry["eql_file"]).read_text(encoding="utf-8"))
            query = eql_payload["query"]
            resp = http.post(
                f"{es_url.rstrip('/')}/logs-*/_eql/search",
                params={"ignore_unavailable": "true", "allow_no_indices": "true"},
                json={"query": query, "size": 0},
            )
            if resp.status_code >= 400:
                err_text = resp.text
                if (
                    resp.status_code == 400
                    and "verification_exception" in err_text
                    and "Unknown column" in err_text
                    and "parsing_exception" not in err_text
                ):
                    results.append({"rule_id": entry["kibana_rule_id"], "status": "syntax_valid_awaiting_mapping"})
                    continue
                raise DacDeployError(
                    f"Elasticsearch EQL validation failed for {entry['kibana_rule_id']}: "
                    f"HTTP {resp.status_code} {err_text[:400]}"
                )
            results.append({"rule_id": entry["kibana_rule_id"], "status": "valid"})
    finally:
        if own_client:
            http.close()
    return results


def deploy_eql_rules_to_kibana(
    *,
    build_dir: Path,
    kibana_url: str,
    es_user: str,
    es_password: str,
    prune: bool = False,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Idempotently create or update all compiled Sigma EQL rules in Kibana Detection Engine."""
    manifest = json.loads((build_dir / "manifest.json").read_text(encoding="utf-8"))
    desired_rule_ids: set[str] = set()
    deployed: list[dict[str, Any]] = []
    pruned: list[str] = []

    headers = {"kbn-xsrf": "true", "Content-Type": "application/json"}
    own_client = client is None
    http = client or httpx.Client(auth=(es_user, es_password), headers=headers, timeout=30.0, verify=False)
    base = kibana_url.rstrip("/")

    try:
        for entry in manifest["rules"]:
            payload = json.loads((build_dir / entry["eql_file"]).read_text(encoding="utf-8"))
            rule_id = payload["rule_id"]
            desired_rule_ids.add(rule_id)

            existing = http.get(f"{base}/api/detection_engine/rules", params={"rule_id": rule_id})
            if existing.status_code == 200:
                resp = http.put(f"{base}/api/detection_engine/rules", json=payload)
                action = "updated"
            elif existing.status_code == 404:
                resp = http.post(f"{base}/api/detection_engine/rules", json=payload)
                action = "created"
            else:
                raise DacDeployError(
                    f"Kibana lookup failed for {rule_id}: HTTP {existing.status_code} {existing.text[:300]}"
                )

            if resp.status_code >= 400:
                raise DacDeployError(
                    f"Kibana {action} failed for {rule_id}: HTTP {resp.status_code} {resp.text[:500]}"
                )

            body = resp.json()
            deployed.append(
                {
                    "rule_id": rule_id,
                    "id": body.get("id", ""),
                    "name": payload["name"],
                    "action": action,
                    "enabled": body.get("enabled", True),
                    "type": body.get("type", "eql"),
                }
            )

        if prune:
            find_resp = http.get(
                f"{base}/api/detection_engine/rules/_find",
                params={"per_page": 200, "filter": 'alert.attributes.tags:"Sigma" AND alert.attributes.tags:"SOC-DaC"'},
            )
            if find_resp.status_code == 200:
                for rule in find_resp.json().get("data", []):
                    rid = rule.get("rule_id", "")
                    if rid.startswith("sigma-") and rid not in desired_rule_ids:
                        del_resp = http.delete(f"{base}/api/detection_engine/rules", params={"rule_id": rid})
                        if del_resp.status_code < 400:
                            pruned.append(rid)
    finally:
        if own_client:
            http.close()

    return {"deployed": deployed, "pruned": pruned}


def render_deploy_summary_markdown(report: dict[str, Any], *, kibana_public_url: str) -> str:
    lines = [
        "## Homelab SOC Detection-as-Code Deployment Report",
        "",
    ]
    kibana_info = report.get("kibana", {})
    if kibana_info:
        lines.append("### Elastic Security EQL Rules (Kibana)")
        lines.append("| Rule Name | Action | Status | Kibana Link |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for r in kibana_info.get("deployed", []):
            url = f"{kibana_public_url.rstrip('/')}/app/security/rules/id/{r['id']}" if r.get("id") else kibana_public_url
            lines.append(f"| {r['name']} | `{r['action']}` | enabled=`{r['enabled']}` | [Open Rule]({url}) |")
        if kibana_info.get("pruned"):
            lines.append(f"\nPruned stale Sigma rules: `{', '.join(kibana_info['pruned'])}`")
        lines.append("")

    return "\n".join(lines) + "\n"


def deploy_dac_bundle(
    *,
    build_dir: Path,
    prune: bool = False,
    skip_es_validate: bool = False,
    skip_kibana: bool = False,
    summary_file: Path | None = None,
) -> dict[str, Any]:
    report: dict[str, Any] = {}

    if not skip_es_validate or not skip_kibana:
        es_user = os.environ.get("ELASTIC_USER", "elastic")
        es_password = _env_required("ELASTIC_PASSWORD")
        es_url = os.environ.get("ELASTIC_URL", "http://192.168.178.130:9200")
        kibana_url = os.environ.get("KIBANA_URL", "http://127.0.0.1:5601")

        if not skip_es_validate:
            report["es_validation"] = validate_eql_against_elasticsearch(
                build_dir=build_dir, es_url=es_url, es_user=es_user, es_password=es_password
            )
        if not skip_kibana:
            report["kibana"] = deploy_eql_rules_to_kibana(
                build_dir=build_dir,
                kibana_url=kibana_url,
                es_user=es_user,
                es_password=es_password,
                prune=prune,
            )

    if summary_file is not None:
        summary_file.parent.mkdir(parents=True, exist_ok=True)
        md = render_deploy_summary_markdown(
            report,
            kibana_public_url=os.environ.get("KIBANA_PUBLIC_URL", "https://elastic.frenzel.lol"),
        )
        with summary_file.open("a", encoding="utf-8") as fh:
            fh.write(md)

    return report
