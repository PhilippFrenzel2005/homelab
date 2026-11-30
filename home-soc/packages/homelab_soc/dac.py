"""Detection-as-Code (`dac`) compiler & fixture test harness for Sigma -> Elastic EQL, ClickHouse OCSF & Wazuh XML."""

from __future__ import annotations

import argparse
import json
import re
import sys
from html import escape as xml_escape
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field
from sigma.backends.elasticsearch import EqlBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    FieldMappingTransformation,
)

SigmaLevel = Literal["informational", "low", "medium", "high", "critical"]

LEVEL_TO_WAZUH: dict[str, int] = {
    "informational": 4,
    "low": 6,
    "medium": 8,
    "high": 12,
    "critical": 15,
}

LEVEL_TO_RISK_SCORE: dict[str, int] = {
    "informational": 21,
    "low": 35,
    "medium": 47,
    "high": 73,
    "critical": 95,
}

# Maps common Sigma field names onto ClickHouse `soc.ocsf_events` columns
SIGMA_TO_OCSF_COL: dict[str, str] = {
    "EventID": "event_code",
    "CommandLine": "cmd_line",
    "Image": "process_path",
    "ParentImage": "parent_process_path",
    "ParentCommandLine": "parent_cmd_line",
    "User": "actor_user",
    "TargetUserName": "target_user",
    "DestinationIp": "dst_ip",
    "DestinationPort": "dst_port",
    "SourceIp": "src_ip",
    "TargetFilename": "file_path",
}

# Generic ECS field mappings for Linux and non-Windows Sigma rules
LINUX_AND_GENERIC_ECS_MAP: dict[str, str] = {
    "CommandLine": "process.command_line",
    "Image": "process.executable",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "User": "user.name",
    "TargetUserName": "user.target.name",
    "SubjectUserName": "user.name",
    "TargetFilename": "file.path",
    "SourceIp": "source.ip",
    "SourcePort": "source.port",
    "DestinationIp": "destination.ip",
    "DestinationPort": "destination.port",
    "DestinationHostname": "destination.domain",
    "EventID": "event.code",
    "Hostname": "host.name",
    "Message": "message",
}

_MITRE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_COND_TOKEN_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*]+", re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-zA-Z0-9]+")


class FixtureFailureError(RuntimeError):
    """Raised when a Sigma rule misses a positive attack fixture or fires on a benign twin."""


class SigmaRuleSpec(BaseModel):
    title: str = Field(min_length=1)
    id: str = Field(min_length=1)
    status: str = "experimental"
    description: str = ""
    level: SigmaLevel = "medium"
    tags: list[str] = Field(default_factory=list)
    falsepositives: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    author: str = "Homelab SOC"
    logsource: dict[str, Any]
    detection: dict[str, Any]
    raw_yaml: str = Field(default="", exclude=True)
    source_filename: str = Field(default="", exclude=True)

    @property
    def mitre_ids(self) -> list[str]:
        ids: list[str] = []
        for tag in self.tags:
            m = _MITRE_TAG_RE.match(tag.strip())
            if m:
                ids.append(m.group(1).upper())
        return ids

    @property
    def slug(self) -> str:
        base = Path(self.source_filename).stem if self.source_filename else self.title
        cleaned = _SLUG_RE.sub("_", base).strip("_").lower()
        return cleaned[:64] or "sigma_rule"

    @property
    def kibana_rule_id(self) -> str:
        return f"sigma-{self.id}"


def parse_sigma_yaml(raw_yaml: str, *, source_filename: str = "") -> SigmaRuleSpec:
    data = yaml.safe_load(raw_yaml)
    if not isinstance(data, dict):
        raise TypeError("Sigma rule YAML must deserialize to a mapping")
    spec = SigmaRuleSpec.model_validate(data)
    if "condition" not in spec.detection:
        raise ValueError(f"Sigma rule {spec.id} missing detection.condition")
    spec.raw_yaml = raw_yaml
    spec.source_filename = source_filename
    return spec


# ---------------------------------------------------------------------------
# Fixture Evaluator
# ---------------------------------------------------------------------------


def _match_scalar(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if actual is None:
        return expected is None
    if isinstance(expected, (int, float)) and not modifiers:
        try:
            return int(actual) == int(expected)
        except (TypeError, ValueError):
            return str(actual).lower() == str(expected).lower()

    act_s = str(actual)
    exp_s = str(expected)
    if "re" in modifiers:
        flags = 0 if "cased" in modifiers else re.IGNORECASE
        return re.search(exp_s, act_s, flags=flags) is not None

    if "cased" not in modifiers:
        act_s = act_s.lower()
        exp_s = exp_s.lower()

    if "contains" in modifiers:
        return exp_s in act_s
    if "startswith" in modifiers:
        return act_s.startswith(exp_s)
    if "endswith" in modifiers:
        return act_s.endswith(exp_s)
    return act_s == exp_s


def _eval_block(block: Any, event: dict[str, Any]) -> bool:
    if isinstance(block, list):
        return any(_eval_block(item, event) for item in block)
    if not isinstance(block, dict):
        raise TypeError(f"Unsupported Sigma block structure: {type(block)}")

    for key_spec, expected in block.items():
        parts = key_spec.split("|")
        field = parts[0]
        modifiers = parts[1:]
        actual = event.get(field)

        if isinstance(expected, list):
            if "all" in modifiers:
                ok = all(_match_scalar(actual, item, modifiers) for item in expected)
            else:
                ok = any(_match_scalar(actual, item, modifiers) for item in expected)
        else:
            ok = _match_scalar(actual, expected, modifiers)

        if not ok:
            return False
    return True


def _eval_condition_expr(condition: str, block_results: dict[str, bool]) -> bool:
    tokens = _COND_TOKEN_RE.findall(condition)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while (p := peek()) is not None and p.lower() == "or":
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while (p := peek()) is not None and p.lower() == "and":
            consume()
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        if (p := peek()) is not None and p.lower() == "not":
            consume()
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        tok = consume()
        if tok == "(":
            val = parse_or()
            if consume() != ")":
                raise ValueError(f"Unbalanced parentheses in Sigma condition: {condition!r}")
            return val
        if "*" in tok:
            prefix = tok.replace("*", "")
            matched = [v for k, v in block_results.items() if k.startswith(prefix)]
            return any(matched)
        if tok not in block_results:
            raise ValueError(f"Unknown Sigma detection block {tok!r} in condition {condition!r}")
        return block_results[tok]

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"Unexpected trailing token in Sigma condition: {tokens[pos:]}")
    return result


def evaluate_sigma_rule(rule: SigmaRuleSpec, event: dict[str, Any]) -> bool:
    block_results: dict[str, bool] = {}
    for name, block in rule.detection.items():
        if name == "condition":
            continue
        block_results[name] = _eval_block(block, event)
    return _eval_condition_expr(str(rule.detection["condition"]), block_results)


# ---------------------------------------------------------------------------
# Elastic Security EQL Compiler (pySigma + pySigma-backend-elasticsearch)
# ---------------------------------------------------------------------------


def _build_homelab_ecs_pipeline() -> ProcessingPipeline:
    linux_and_generic = ProcessingPipeline(
        name="homelab_ecs_linux_and_generic",
        priority=25,
        items=[
            ProcessingItem(
                identifier="homelab_linux_ecs_fields",
                transformation=FieldMappingTransformation(LINUX_AND_GENERIC_ECS_MAP),
                rule_conditions=[LogsourceCondition(product="linux")],
            ),
            ProcessingItem(
                identifier="homelab_linux_os_condition",
                transformation=AddConditionTransformation({"host.os.type": "linux"}),
                rule_conditions=[LogsourceCondition(product="linux")],
            ),
        ],
    )
    return ecs_windows() + linux_and_generic


def _elastic_indices_for_logsource(logsource: dict[str, Any]) -> list[str]:
    product = str(logsource.get("product", "")).lower()
    category = str(logsource.get("category", "")).lower()
    service = str(logsource.get("service", "")).lower()

    if product == "windows" and service == "security":
        return [
            "winlogbeat-*",
            "logs-windows.security*",
            "logs-system.security*",
            "logs-windows.forwarded*",
        ]
    if product == "windows" and category == "process_creation":
        return [
            "logs-endpoint.events.process-*",
            "winlogbeat-*",
            "logs-windows.sysmon_operational-*",
            "logs-windows.security*",
        ]
    if product == "linux" and category == "process_creation":
        return [
            "logs-endpoint.events.process-*",
            "auditbeat-*",
            "logs-auditd.*",
            "logs-system.*",
        ]
    if product == "linux" and category in ("file_event", "file_change", "file_access"):
        return [
            "logs-endpoint.events.file-*",
            "auditbeat-*",
            "logs-system.*",
        ]
    if product == "linux" and category == "network_connection":
        return [
            "logs-endpoint.events.network-*",
            "logs-suricata.eve-*",
            "packetbeat-*",
        ]
    if product == "linux":
        return [
            "logs-endpoint.events.*",
            "logs-system.*",
            "auditbeat-*",
        ]
    return [
        "logs-endpoint.events.*",
        "logs-system.*",
        "logs-windows.*",
        "winlogbeat-*",
        "auditbeat-*",
    ]


def _ensure_raw_yaml(rule: SigmaRuleSpec) -> str:
    if rule.raw_yaml.strip():
        return rule.raw_yaml
    return yaml.safe_dump(rule.model_dump(exclude_none=True), sort_keys=False)


def compile_to_eql(rule: SigmaRuleSpec) -> str:
    """Compile a Sigma rule into an Elastic EQL query string via pySigma."""
    collection = SigmaCollection.from_yaml(_ensure_raw_yaml(rule))
    backend = EqlBackend(processing_pipeline=_build_homelab_ecs_pipeline())
    queries = backend.convert(collection, output_format="default")
    if not queries:
        raise ValueError(f"pySigma EqlBackend emitted zero queries for rule {rule.id}")

    eql = str(queries[0]).strip()
    # Promote `any where` to `process where` for process_creation rules so EQL leverages process category
    category = str(rule.logsource.get("category", "")).lower()
    if category == "process_creation" and eql.startswith("any where "):
        eql = "process where " + eql[len("any where ") :]
    elif category in ("file_event", "file_change", "file_access") and eql.startswith("any where "):
        eql = "file where " + eql[len("any where ") :]
    elif category == "network_connection" and eql.startswith("any where "):
        eql = "network where " + eql[len("any where ") :]
    return eql


def compile_to_elastic_eql_rule(rule: SigmaRuleSpec) -> dict[str, Any]:
    """Compile a Sigma rule into a Kibana 8.17 Detection Engine EQL rule API payload."""
    collection = SigmaCollection.from_yaml(_ensure_raw_yaml(rule))
    backend = EqlBackend(
        processing_pipeline=_build_homelab_ecs_pipeline(),
        index_names=_elastic_indices_for_logsource(rule.logsource),
    )
    siem_rules = backend.convert(collection, output_format="siem_rule")
    if not siem_rules:
        raise ValueError(f"pySigma EqlBackend emitted zero SIEM rules for rule {rule.id}")

    siem_params = siem_rules[0].get("params", {})
    eql_query = compile_to_eql(rule)
    indices = _elastic_indices_for_logsource(rule.logsource)

    tags = sorted(
        {
            "SOC-DaC",
            "Sigma",
            f"sigma-id:{rule.id}",
            *[f"logsource:{k}={v}" for k, v in sorted(rule.logsource.items()) if v],
            *rule.tags,
        }
    )

    severity = rule.level if rule.level in ("low", "medium", "high", "critical") else "low"
    risk_score = LEVEL_TO_RISK_SCORE.get(rule.level, 47)

    payload: dict[str, Any] = {
        "rule_id": rule.kibana_rule_id,
        "name": f"[SOC-DaC] {rule.title}",
        "description": rule.description or f"Compiled from Sigma rule {rule.id}",
        "enabled": True,
        "type": "eql",
        "language": "eql",
        "query": eql_query,
        "index": indices,
        "interval": "1m",
        "from": "now-3m",
        "to": "now",
        "max_signals": 100,
        "severity": severity,
        "risk_score": risk_score,
        "tags": tags,
        "author": [rule.author] if isinstance(rule.author, str) else list(rule.author),
        "false_positives": list(rule.falsepositives),
        "references": list(rule.references),
        "threat": siem_params.get("threat", []),
        "meta": {
            "from": "1m",
            "sigma_id": rule.id,
            "sigma_status": rule.status,
            "managed_by": "homelab-soc-dac",
        },
    }
    return payload


# ---------------------------------------------------------------------------
# ClickHouse OCSF SQL & Legacy Wazuh XML Compilers
# ---------------------------------------------------------------------------


def _sql_quote(val: Any) -> str:
    s = str(val).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{s}'"


def _field_to_sql_expr(field: str) -> str:
    if field in SIGMA_TO_OCSF_COL:
        return f"toString({SIGMA_TO_OCSF_COL[field]})"
    safe_f = field.replace("'", "")
    return f"JSONExtractString(raw_json, '{safe_f}')"


def _scalar_to_sql(col_expr: str, expected: Any, modifiers: list[str]) -> str:
    exp_q = _sql_quote(str(expected).lower())
    low_col = f"lowerUTF8({col_expr})"
    if "re" in modifiers:
        return f"match({col_expr}, {_sql_quote(expected)})"
    if "contains" in modifiers:
        return f"position({low_col}, {exp_q}) > 0"
    if "startswith" in modifiers:
        return f"startsWith({low_col}, {exp_q})"
    if "endswith" in modifiers:
        return f"endsWith({low_col}, {exp_q})"
    return f"{low_col} = {exp_q}"


def _block_to_sql(block: Any) -> str:
    if isinstance(block, list):
        return "(" + " OR ".join(_block_to_sql(item) for item in block) + ")"
    clauses: list[str] = []
    for key_spec, expected in block.items():
        parts = key_spec.split("|")
        col_expr = _field_to_sql_expr(parts[0])
        modifiers = parts[1:]
        if isinstance(expected, list):
            joiner = " AND " if "all" in modifiers else " OR "
            sub = "(" + joiner.join(_scalar_to_sql(col_expr, v, modifiers) for v in expected) + ")"
            clauses.append(sub)
        else:
            clauses.append(_scalar_to_sql(col_expr, expected, modifiers))
    return "(" + " AND ".join(clauses) + ")"


def compile_to_clickhouse_sql(rule: SigmaRuleSpec) -> str:
    block_sql: dict[str, str] = {}
    for name, block in rule.detection.items():
        if name == "condition":
            continue
        block_sql[name] = _block_to_sql(block)

    tokens = _COND_TOKEN_RE.findall(str(rule.detection["condition"]))
    out_parts: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low in ("and", "or", "not"):
            out_parts.append(low.upper())
        elif tok in ("(", ")"):
            out_parts.append(tok)
        elif tok in block_sql:
            out_parts.append(f"({block_sql[tok]})")
        else:
            raise ValueError(f"Unsupported SQL token {tok!r} in rule {rule.id}")

    where_expr = " ".join(out_parts)
    return (
        "SELECT event_uid, time_dt, host_name, actor_user, process_path, cmd_line, src_ip, dst_ip "
        f"FROM soc.ocsf_events WHERE {where_expr} ORDER BY time_dt DESC LIMIT 200"
    )


def compile_rules_to_wazuh_xml(rules: list[SigmaRuleSpec], *, base_rule_id: int = 100100) -> str:
    lines = ['<group name="soc_dac,">']
    for idx, rule in enumerate(rules):
        rid = base_rule_id + idx
        lvl = LEVEL_TO_WAZUH.get(rule.level, 8)
        lines.append(f'  <rule id="{rid}" level="{lvl}">')

        selection_blocks: list[dict[str, Any]] = []
        for name, block in rule.detection.items():
            if name == "condition" or name.startswith("filter"):
                continue
            if isinstance(block, dict):
                selection_blocks.append(block)
            elif isinstance(block, list):
                selection_blocks.extend(item for item in block if isinstance(item, dict))

        emitted_predicates = 0
        if rule.logsource.get("product") == "linux":
            lookaheads: list[str] = []
            for sel in selection_blocks:
                for expected in sel.values():
                    values = expected if isinstance(expected, list) else [expected]
                    pattern = "|".join(re.escape(str(v)) for v in values)
                    lookaheads.append(f"(?=.*({pattern}))")
            if lookaheads:
                lines.append(f'    <match type="pcre2">(?i){xml_escape("".join(lookaheads))}</match>')
                emitted_predicates += 1
        else:
            for sel in selection_blocks:
                for key_spec, expected in sel.items():
                    field = key_spec.split("|")[0]
                    values = expected if isinstance(expected, list) else [expected]
                    pattern = "|".join(re.escape(str(v)) for v in values)
                    if field == "EventID":
                        lines.append(f'    <field name="win.system.eventID">^({pattern})$</field>')
                    else:
                        lines.append(
                            f'    <field name="{xml_escape(field)}" type="pcre2">(?i)({xml_escape(pattern)})</field>'
                        )
                    emitted_predicates += 1

        if emitted_predicates == 0:
            raise ValueError(f"Sigma rule {rule.id} produced zero Wazuh match predicates")

        lines.append(f"    <description>[SOC-DaC] {xml_escape(rule.title)} ({xml_escape(rule.id)})</description>")
        if rule.mitre_ids:
            lines.append("    <mitre>")
            for mid in rule.mitre_ids:
                lines.append(f"      <id>{xml_escape(mid)}</id>")
            lines.append("    </mitre>")
        lines.append("  </rule>")
    lines.append("</group>\n")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Validation Suite & Build Bundle
# ---------------------------------------------------------------------------


def run_dac_validation_suite(*, sigma_dir: Path, fixtures_dir: Path) -> list[SigmaRuleSpec]:
    rules_by_id: dict[str, SigmaRuleSpec] = {}
    ordered_rules: list[SigmaRuleSpec] = []
    for path in sorted(sigma_dir.glob("*.y*ml")):
        spec = parse_sigma_yaml(path.read_text(encoding="utf-8"), source_filename=path.name)
        # Ensure EQL and ClickHouse SQL compile cleanly for every rule
        _ = compile_to_elastic_eql_rule(spec)
        _ = compile_to_clickhouse_sql(spec)
        rules_by_id[spec.id] = spec
        ordered_rules.append(spec)

    if not ordered_rules:
        raise FixtureFailureError(f"No Sigma rules found in {sigma_dir}")

    _ = compile_rules_to_wazuh_xml(ordered_rules)

    if fixtures_dir.exists():
        for fix_path in sorted(fixtures_dir.glob("*.json")):
            payload = json.loads(fix_path.read_text(encoding="utf-8"))
            rule_id = payload["rule_id"]
            if rule_id not in rules_by_id:
                raise FixtureFailureError(f"Fixture {fix_path.name} references unknown rule_id {rule_id}")
            rule = rules_by_id[rule_id]

            for idx, ev in enumerate(payload.get("must_match", [])):
                if not evaluate_sigma_rule(rule, ev):
                    raise FixtureFailureError(
                        f"Rule '{rule.title}' ({rule.id}) missed positive attack fixture #{idx} in {fix_path.name}"
                    )
            for idx, ev in enumerate(payload.get("must_ignore", [])):
                if evaluate_sigma_rule(rule, ev):
                    raise FixtureFailureError(
                        f"Rule '{rule.title}' ({rule.id}) triggered false positive on benign twin #{idx} in {fix_path.name}"
                    )
    return ordered_rules


def build_dac_bundle(*, sigma_dir: Path, fixtures_dir: Path, out_dir: Path) -> dict[str, Any]:
    rules = run_dac_validation_suite(sigma_dir=sigma_dir, fixtures_dir=fixtures_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    eql_dir = out_dir / "eql"
    eql_dir.mkdir(parents=True, exist_ok=True)

    # Clear stale build artifacts so removed Sigma rules don't linger in out_dir
    for old_f in list(eql_dir.glob("*.json")):
        old_f.unlink()

    manifest_rules: list[dict[str, Any]] = []
    ch_pack: dict[str, Any] = {}

    for rule in rules:
        eql_payload = compile_to_elastic_eql_rule(rule)
        eql_path = eql_dir / f"{rule.slug}.json"
        eql_path.write_text(json.dumps(eql_payload, indent=2) + "\n", encoding="utf-8")


        ch_sql = compile_to_clickhouse_sql(rule)
        ch_pack[rule.id] = {
            "title": rule.title,
            "level": rule.level,
            "mitre": rule.mitre_ids,
            "sql": ch_sql,
        }

        manifest_rules.append(
            {
                "sigma_id": rule.id,
                "slug": rule.slug,
                "title": rule.title,
                "level": rule.level,
                "mitre": rule.mitre_ids,
                "kibana_rule_id": rule.kibana_rule_id,
                "eql_query": eql_payload["query"],
                "eql_file": str(eql_path.relative_to(out_dir)),
            }
        )

    wazuh_xml = compile_rules_to_wazuh_xml(rules)
    (out_dir / "soc_dac_rules.xml").write_text(wazuh_xml, encoding="utf-8")
    (out_dir / "clickhouse_hunts.json").write_text(json.dumps(ch_pack, indent=2) + "\n", encoding="utf-8")

    manifest = {"version": 2, "rule_count": len(manifest_rules), "rules": manifest_rules}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def render_build_summary_markdown(manifest: dict[str, Any]) -> str:
    lines = [
        "## Detection-as-Code Compilation Summary (Sigma -> Elastic EQL + ClickHouse OCSF)",
        "",
        f"Compiled **{manifest['rule_count']}** Sigma rules cleanly.",
        "",
        "| Sigma Rule | Level | MITRE | Elastic EQL Rule ID |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for r in manifest.get("rules", []):
        mitre = ", ".join(r.get("mitre", [])) or "-"
        lines.append(
            f"| {r['title']} | `{r['level']}` | `{mitre}` | `{r['kibana_rule_id']}` |"
        )
    lines.append("")
    lines.append("### Compiled EQL Queries")
    for r in manifest.get("rules", []):
        lines.append(f"- **{r['title']}**: `{r['eql_query']}`")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detection-as-Code (DaC) Sigma -> Elastic EQL compiler & deployer.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Validate all Sigma rules, EQL compilation & fixtures")
    p_check.add_argument("--sigma-dir", type=Path, default=Path("rules/sigma"))
    p_check.add_argument("--fixtures-dir", type=Path, default=Path("rules/fixtures"))

    p_build = sub.add_parser("build", help="Compile Sigma rules to Elastic EQL, ClickHouse SQL & Wazuh XML")
    p_build.add_argument("--sigma-dir", type=Path, default=Path("rules/sigma"))
    p_build.add_argument("--fixtures-dir", type=Path, default=Path("rules/fixtures"))
    p_build.add_argument("--out-dir", type=Path, default=Path("rules/build"))
    p_build.add_argument("--summary-file", type=Path, default=None, help="Optional Markdown summary output path")

    p_deploy = sub.add_parser("deploy", help="Deploy compiled EQL rules to Kibana Detection Engine")
    p_deploy.add_argument("--build-dir", type=Path, default=Path("rules/build"))
    p_deploy.add_argument("--prune", action="store_true", help="Delete stale SOC-DaC Sigma rules in Kibana not present in manifest")
    p_deploy.add_argument("--skip-es-validate", action="store_true", help="Skip Elasticsearch /_eql/search pre-flight validation")
    p_deploy.add_argument("--skip-kibana", action="store_true", help="Skip Kibana Detection Engine deployment")
    p_deploy.add_argument("--summary-file", type=Path, default=None, help="Optional Markdown deployment summary output path")

    args = parser.parse_args(argv)

    if args.cmd == "check":
        rules = run_dac_validation_suite(sigma_dir=args.sigma_dir, fixtures_dir=args.fixtures_dir)
        print(f"[soc-dac] Validated {len(rules)} Sigma rules (EQL + ClickHouse + fixtures) cleanly.")
        return 0

    if args.cmd == "build":
        manifest = build_dac_bundle(sigma_dir=args.sigma_dir, fixtures_dir=args.fixtures_dir, out_dir=args.out_dir)
        print(
            f"[soc-dac] Built {manifest['rule_count']} Sigma rules -> Elastic EQL ({args.out_dir / 'eql'})."
        )
        if args.summary_file is not None:
            args.summary_file.parent.mkdir(parents=True, exist_ok=True)
            with args.summary_file.open("a", encoding="utf-8") as fh:
                fh.write(render_build_summary_markdown(manifest))
        return 0

    if args.cmd == "deploy":
        from homelab_soc.dac_deploy import deploy_dac_bundle

        report = deploy_dac_bundle(
            build_dir=args.build_dir,
            prune=args.prune,
            skip_es_validate=args.skip_es_validate,
            skip_kibana=args.skip_kibana,
            summary_file=args.summary_file,
        )
        print(json.dumps(report, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
