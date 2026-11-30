"""Cyber Range controller (`rangectl`): KVM/libvirt profiles, dual-mode nftables, and snapshots."""

from __future__ import annotations

import argparse
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

RangeNetMode = Literal["nat", "airgap"]
PowerAction = Literal["start", "pause", "resume", "stop"]


@dataclass(frozen=True)
class RangeVM:
    name: str
    ip: str
    mac: str
    ram_mib: int
    vcpus: int
    disk_gb: int
    os_family: Literal["windows", "linux"]
    role: str


RANGE_BRIDGE = "br-soc-range"
RANGE_SUBNET = "10.66.66.0/24"
RANGE_GATEWAY = "10.66.66.1"

RANGE_VMS: dict[str, RangeVM] = {
    "win-dc01": RangeVM(
        name="win-dc01",
        ip="10.66.66.10",
        mac="52:54:00:66:66:10",
        ram_mib=6144,
        vcpus=2,
        disk_gb=50,
        os_family="windows",
        role="Active Directory Domain Controller (corp.soc.lab)",
    ),
    "win-ws01": RangeVM(
        name="win-ws01",
        ip="10.66.66.11",
        mac="52:54:00:66:66:11",
        ram_mib=6144,
        vcpus=2,
        disk_gb=50,
        os_family="windows",
        role="Domain-joined Windows Workstation",
    ),
    "lin-srv01": RangeVM(
        name="lin-srv01",
        ip="10.66.66.12",
        mac="52:54:00:66:66:12",
        ram_mib=3072,
        vcpus=2,
        disk_gb=25,
        os_family="linux",
        role="Ubuntu 24.04 App/Secrets Host (Cilium Tetragon eBPF)",
    ),
    "purple-01": RangeVM(
        name="purple-01",
        ip="10.66.66.50",
        mac="52:54:00:66:66:50",
        ram_mib=3072,
        vcpus=2,
        disk_gb=25,
        os_family="linux",
        role="Adversary Emulation Runner (Atomic Red Team + Caldera + Impacket)",
    ),
}

RANGE_PROFILES: dict[str, list[str]] = {
    "full-ad": ["win-dc01", "win-ws01", "lin-srv01", "purple-01"],
    "win-light": ["win-dc01", "purple-01"],
    "linux-only": ["lin-srv01", "purple-01"],
}


def resolve_profile_vms(profile: str) -> list[str]:
    if profile not in RANGE_PROFILES:
        raise ValueError(f"Unknown range profile {profile!r}; valid: {sorted(RANGE_PROFILES)}")
    return list(RANGE_PROFILES[profile])


def render_nftables_rules(
    *,
    mode: str,
    daybreak_ip: str = "192.168.178.129",
    eclipse_ip: str = "192.168.178.130",
    uplink_iface: str = "eno1",
    bridge_iface: str = RANGE_BRIDGE,
    range_subnet: str = RANGE_SUBNET,
) -> str:
    """Render an atomic nftables table enforcing cyber range containment."""
    if mode not in ("nat", "airgap"):
        raise ValueError(f"Invalid range network mode {mode!r}; expected 'nat' or 'airgap'")

    egress_rule = (
        f'        iifname "{bridge_iface}" oifname "{uplink_iface}" accept'
        if mode == "nat"
        else f'        iifname "{bridge_iface}" oifname != "{bridge_iface}" counter drop'
    )
    masq_rule = (
        f'        ip saddr {range_subnet} oifname "{uplink_iface}" masquerade'
        if mode == "nat"
        else f'        ip saddr {range_subnet} ip daddr {daybreak_ip} tcp dport {{ 4443, 5514, 8220, 9200 }} oifname "{uplink_iface}" masquerade'
    )

    return f"""#!/usr/sbin/nft -f
table inet soc_range
delete table inet soc_range

table inet soc_range {{
    chain input {{
        type filter hook input priority -10; policy accept;
        ct state established,related accept
        # Allow DHCP/DNS from range VMs to libvirt dnsmasq on bridge, fail-closed for everything else
        iifname "{bridge_iface}" udp dport {{ 53, 67 }} accept
        iifname "{bridge_iface}" tcp dport 53 accept
        # Allow ONLY purple-01 (10.66.66.50) to reach the host-jailed purple-lab Google Drive SFTP bridge
        iifname "{bridge_iface}" ip saddr 10.66.66.50 ip daddr {RANGE_GATEWAY} tcp dport 2022 accept
        iifname "{bridge_iface}" tcp dport 22 counter drop
        iifname "{bridge_iface}" ip daddr {eclipse_ip} counter drop
        iifname "{bridge_iface}" counter drop
    }}

    chain forward {{
        type filter hook forward priority -10; policy accept;
        ct state established,related accept

        # Allow East-West traffic strictly inside the isolated cyber range
        iifname "{bridge_iface}" oifname "{bridge_iface}" accept

        # Allow management/Guacamole RDP/SSH/WinRM initiated FROM eclipse into range VMs
        oifname "{bridge_iface}" ip daddr {range_subnet} ct state new accept

        # Pinhole GRR Fleetspeak (4443) for all range VMs; restrict Elastic/Vector (5514, 8220, 9200) to monitored hosts only
        iifname "{bridge_iface}" ip saddr {range_subnet} ip daddr {daybreak_ip} tcp dport 4443 accept
        iifname "{bridge_iface}" ip saddr {{ 10.66.66.10, 10.66.66.11, 10.66.66.12 }} ip daddr {daybreak_ip} tcp dport {{ 5514, 8220, 9200 }} accept

        # HARD CONTAINMENT INVARIANT: Block ALL other RFC1918 LAN, Tailscale, and link-local destinations
        iifname "{bridge_iface}" ip daddr 192.168.178.0/24 counter drop
        iifname "{bridge_iface}" ip daddr 100.64.0.0/10 counter drop
        iifname "{bridge_iface}" ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} counter drop
        iifname "{bridge_iface}" ip6 daddr {{ fc00::/7, fe80::/10 }} counter drop

        # Mode-specific external internet rule ({mode})
{egress_rule}
        iifname "{bridge_iface}" counter drop
    }}

    chain postrouting {{
        type nat hook postrouting priority 100; policy accept;
{masq_rule}
    }}
}}
"""


def build_snapshot_reset_commands(
    vms: list[str], *, snapshot: str = "pth-baseline"
) -> list[list[str]]:
    for vm in vms:
        if vm not in RANGE_VMS:
            raise ValueError(f"Unknown range VM {vm!r}")
    return [
        ["virsh", "snapshot-revert", vm, "--snapshotname", snapshot, "--running"] for vm in vms
    ]


def build_vm_power_commands(vms: list[str], *, action: PowerAction) -> list[list[str]]:
    verb_map: dict[PowerAction, str] = {
        "start": "start",
        "pause": "suspend",
        "resume": "resume",
        "stop": "shutdown",
    }
    if action not in verb_map:
        raise ValueError(f"Unsupported power action {action!r}")
    verb = verb_map[action]
    for vm in vms:
        if vm not in RANGE_VMS:
            raise ValueError(f"Unknown range VM {vm!r}")
    return [["virsh", verb, vm] for vm in vms]


def _run_cmds(cmds: list[list[str]], *, remote_host: str | None = None) -> int:
    for cmd in cmds:
        full_cmd = ["ssh", remote_host, *cmd] if remote_host else cmd
        res = subprocess.run(full_cmd, check=False)
        if res.returncode != 0:
            return res.returncode
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage the eclipse KVM Cyber Range.")
    parser.add_argument("--host", default=None, help="Optional SSH host (e.g. 'eclipse') if run remotely")
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_up = sub.add_parser("up", help="Start VMs for a resource profile")
    p_up.add_argument("profile", choices=sorted(RANGE_PROFILES), default="linux-only", nargs="?")

    p_pause = sub.add_parser("pause", help="Suspend running range VMs to free CPU")
    p_pause.add_argument("--vms", nargs="*", default=list(RANGE_VMS))

    p_resume = sub.add_parser("resume", help="Resume suspended range VMs")
    p_resume.add_argument("--vms", nargs="*", default=list(RANGE_VMS))

    p_reset = sub.add_parser("reset", help="Revert range VMs to golden snapshot")
    p_reset.add_argument("--snapshot", default="pth-baseline")
    p_reset.add_argument("--vms", nargs="*", default=list(RANGE_VMS))

    p_net = sub.add_parser("net", help="Switch cyber range firewall between nat and airgap")
    p_net.add_argument("mode", choices=["nat", "airgap"])
    p_net.add_argument("--write-only", type=Path, default=None)

    sub.add_parser("status", help="Show libvirt VM & range firewall status")

    args = parser.parse_args(argv)
    if args.subcmd == "net":
        rules = render_nftables_rules(mode=args.mode)
        if args.write_only:
            args.write_only.write_text(rules, encoding="utf-8")
            print(f"Wrote {args.mode} nftables ruleset to {args.write_only}")
            return 0
        target_path = "/etc/nftables.d/soc-range.nft"
        docker_hook = (
            f"(iptables -C DOCKER-USER -i {RANGE_BRIDGE} -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i {RANGE_BRIDGE} -j ACCEPT || true) && "
            f"(iptables -C DOCKER-USER -o {RANGE_BRIDGE} -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -o {RANGE_BRIDGE} -j ACCEPT || true)"
        )
        if args.host:
            proc = subprocess.run(
                [
                    "ssh",
                    args.host,
                    f"mkdir -p /etc/nftables.d && cat > {target_path} && nft -f {target_path} && {docker_hook}",
                ],
                input=rules.encode("utf-8"),
                check=False,
            )
            return proc.returncode
        Path(target_path).parent.mkdir(parents=True, exist_ok=True)
        Path(target_path).write_text(rules, encoding="utf-8")
        subprocess.run(["bash", "-c", docker_hook], check=False)
        return subprocess.run(["nft", "-f", target_path], check=False).returncode

    if args.subcmd == "up":
        vms = resolve_profile_vms(args.profile)
        return _run_cmds(build_vm_power_commands(vms, action="start"), remote_host=args.host)
    if args.subcmd == "pause":
        return _run_cmds(build_vm_power_commands(args.vms, action="pause"), remote_host=args.host)
    if args.subcmd == "resume":
        return _run_cmds(build_vm_power_commands(args.vms, action="resume"), remote_host=args.host)
    if args.subcmd == "reset":
        return _run_cmds(
            build_snapshot_reset_commands(args.vms, snapshot=args.snapshot), remote_host=args.host
        )
    if args.subcmd == "status":
        cmd = ["virsh", "list", "--all"]
        return _run_cmds([cmd], remote_host=args.host)
    return 1


if __name__ == "__main__":
    sys.exit(main())
