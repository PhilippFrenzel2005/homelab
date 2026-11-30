"""Sliding Host + Cross-Host AD Lineage Graph Assembler producing 4-Lane `OCSFWindow` objects."""

from __future__ import annotations

import shlex
from collections import deque
from dataclasses import dataclass, field

from homelab_soc.contracts import OCSFEvent, OCSFWindow

HOST_ROLE_PROFILES: dict[str, str] = {
    "win-dc01": "role=ActiveDirectoryDC domain=corp.soc.lab tier=0 expected_services=dns,kerberos,ldap,smb",
    "win-ws01": "role=DomainWorkstation domain=corp.soc.lab tier=2 expected_services=interactive_user,office",
    "lin-srv01": "role=LinuxAppSecretsHost domain=corp.soc.lab tier=1 expected_services=nginx,systemd,corp_app",
    "purple-01": "role=AdversaryRangeRunner domain=corp.soc.lab tier=untrusted",
}

SENSITIVE_MARKERS: tuple[str, ...] = (
    ".env",
    "/etc/shadow",
    "id_rsa",
    "id_ed25519",
    "lsass.exe",
    "ntds.dit",
    "sam",
    "0x17",  # RC4 Kerberoast ticket
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DCSync GUID
)

UNTRUSTED_PARENT_MARKERS: tuple[str, ...] = (
    "nginx",
    "apache2",
    "w3wp.exe",
    "wsmprovhost.exe",
    "sshd",
    "mshta.exe",
    "rundll32.exe",
)

SUSPICIOUS_TRIGGER_BINARIES: tuple[str, ...] = (
    "curl",
    "wget",
    "nc",
    "ncat",
    "base64",
    "powershell.exe",
    "pwsh",
    "cmd.exe",
    "whoami",
    "rundll32.exe",
    "reg.exe",
    "ntdsutil.exe",
    "sh",
    "bash",
)


@dataclass
class ProcessNode:
    process_uid: str
    parent_process_uid: str | None
    process_path: str
    parent_process_path: str
    actor_user: str
    cmd_line: str = ""
    touched_sensitive: list[str] = field(default_factory=list)
    untrusted_origins: list[str] = field(default_factory=list)


class LineageAssembler:
    """Maintains a bounded per-host process & lateral-logon lineage cache."""

    def __init__(self, *, max_events_per_host: int = 512) -> None:
        self.max_events_per_host = max_events_per_host
        self._procs: dict[tuple[str, str], ProcessNode] = {}
        self._host_fifo: dict[str, deque[str]] = {}
        self._recent_inbound: dict[str, deque[str]] = {}

    def _get_or_create_proc(self, ev: OCSFEvent) -> ProcessNode | None:
        if not ev.process_uid:
            return None
        key = (ev.host_name, ev.process_uid)
        node = self._procs.get(key)
        if node is None:
            fifo = self._host_fifo.setdefault(ev.host_name, deque())
            if len(fifo) >= self.max_events_per_host:
                oldest = fifo.popleft()
                self._procs.pop((ev.host_name, oldest), None)
            fifo.append(ev.process_uid)
            node = ProcessNode(
                process_uid=ev.process_uid,
                parent_process_uid=ev.parent_process_uid,
                process_path=ev.process_path or "",
                parent_process_path=ev.parent_process_path or "",
                actor_user=ev.actor_user,
                cmd_line=ev.cmd_line or "",
            )
            self._procs[key] = node
        else:
            if ev.parent_process_uid and not node.parent_process_uid:
                node.parent_process_uid = ev.parent_process_uid
            if ev.process_path and not node.process_path:
                node.process_path = ev.process_path
            if ev.parent_process_path and not node.parent_process_path:
                node.parent_process_path = ev.parent_process_path
            if ev.cmd_line:
                node.cmd_line = ev.cmd_line
        return node

    def ingest(self, ev: OCSFEvent) -> OCSFWindow | None:
        node = self._get_or_create_proc(ev)

        # Record inbound external / cross-host origins
        if ev.src_ip and ev.src_ip not in ("127.0.0.1", "::1"):
            origin = f"inbound_src={ev.src_ip} class={ev.class_name} user={ev.actor_user}"
            inbound_q = self._recent_inbound.setdefault(ev.host_name, deque(maxlen=16))
            if origin not in inbound_q:
                inbound_q.append(origin)
            if node and origin not in node.untrusted_origins:
                node.untrusted_origins.append(origin)

        if ev.parent_process_path and any(
            m in ev.parent_process_path.lower() for m in UNTRUSTED_PARENT_MARKERS
        ):
            origin = f"untrusted_parent={ev.parent_process_path}"
            if node and origin not in node.untrusted_origins:
                node.untrusted_origins.append(origin)

        # Record sensitive asset touches
        for candidate_val in (ev.file_path, ev.cmd_line, str(ev.raw_metadata or "")):
            if candidate_val and any(s in candidate_val.lower() for s in SENSITIVE_MARKERS):
                span = f"asset={ev.file_path or candidate_val[:120]}"
                if node and span not in node.touched_sensitive:
                    node.touched_sensitive.append(span)

        if not self._should_emit_window(ev):
            return None
        return self._build_window(ev, node)

    def _should_emit_window(self, ev: OCSFEvent) -> bool:
        if ev.dst_ip and ev.dst_ip not in ("127.0.0.1", "::1"):
            return True
        if ev.event_code in (4662, 4769, "4662", "4769"):
            return True
        proc_lower = (ev.process_path or "").lower()
        if any(proc_lower.endswith(b) or f"/{b}" in proc_lower or f"\\{b}" in proc_lower for b in SUSPICIOUS_TRIGGER_BINARIES):
            return True
        return bool(ev.cmd_line and any(s in ev.cmd_line.lower() for s in SENSITIVE_MARKERS))

    def _build_window(self, ev: OCSFEvent, leaf: ProcessNode | None) -> OCSFWindow:
        pchunks: list[str] = []
        uchunks: list[str] = list(self._recent_inbound.get(ev.host_name, ()))
        lineage_chain: list[str] = []

        # Walk ancestor process tree (up to depth 6)
        cur = leaf
        visited: set[str] = set()
        depth = 0
        while cur is not None and cur.process_uid not in visited and depth < 6:
            visited.add(cur.process_uid)
            lineage_chain.append(f"{cur.process_path or cur.process_uid}({cur.actor_user})")
            for p in cur.touched_sensitive:
                if p not in pchunks:
                    pchunks.append(p)
            for u in cur.untrusted_origins:
                if u not in uchunks:
                    uchunks.append(u)
            if cur.parent_process_uid:
                cur = self._procs.get((ev.host_name, cur.parent_process_uid))
            else:
                cur = None
            depth += 1

        lineage_chain.reverse()
        args: list[str] = []
        if ev.cmd_line:
            try:
                split_tokens = shlex.split(ev.cmd_line, posix=True)
            except ValueError:
                split_tokens = ev.cmd_line.split()
            args.extend(split_tokens[:14])
        if ev.dst_ip:
            dest = f"{ev.dst_ip}:{ev.dst_port}" if ev.dst_port else ev.dst_ip
            args.append(f"dst={dest}")
        if ev.target_user:
            args.append(f"target_user={ev.target_user}")

        base_profile = HOST_ROLE_PROFILES.get(
            ev.host_name, f"role=GenericEndpoint host={ev.host_name}"
        )
        intent_profile = (
            f"host={ev.host_name} {base_profile} actor={ev.actor_user} "
            f"parent={ev.parent_process_path or 'unknown'}"
        )

        return OCSFWindow(
            host_name=ev.host_name,
            trigger_event=ev,
            host_intent_profile=intent_profile,
            sensitive_pchunks=pchunks[:32],
            untrusted_uchunks=uchunks[:32],
            candidate_args=args[:16],
            lineage_chain=lineage_chain,
        )

    def get_host_lineage_snapshot(self, host_name: str) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for pid in self._host_fifo.get(host_name, ()):
            node = self._procs.get((host_name, pid))
            if node:
                out.append(
                    {
                        "process_uid": node.process_uid,
                        "parent_process_uid": node.parent_process_uid,
                        "process_path": node.process_path,
                        "parent_process_path": node.parent_process_path,
                        "actor_user": node.actor_user,
                        "cmd_line": node.cmd_line,
                        "touched_sensitive": node.touched_sensitive,
                        "untrusted_origins": node.untrusted_origins,
                    }
                )
        return out
