"""TDD tests for rangectl: KVM profiles, dual-mode nftables isolation, and snapshot lifecycle."""

from __future__ import annotations

import pytest


def test_range_vm_inventory_and_profiles():
    from homelab_soc.rangectl import RANGE_PROFILES, RANGE_VMS, resolve_profile_vms

    assert set(RANGE_VMS.keys()) == {"win-dc01", "win-ws01", "lin-srv01", "purple-01"}
    assert RANGE_VMS["win-dc01"].ip == "10.66.66.10"
    assert RANGE_VMS["win-ws01"].ip == "10.66.66.11"
    assert RANGE_VMS["lin-srv01"].ip == "10.66.66.12"
    assert RANGE_VMS["purple-01"].ip == "10.66.66.50"

    total_ram_mib = sum(vm.ram_mib for vm in RANGE_VMS.values())
    assert total_ram_mib == 18 * 1024  # 18 GiB budget on eclipse

    assert resolve_profile_vms("full-ad") == ["win-dc01", "win-ws01", "lin-srv01", "purple-01"]
    assert resolve_profile_vms("linux-only") == ["lin-srv01", "purple-01"]
    assert "win-light" in RANGE_PROFILES


def test_nftables_filtered_nat_blocks_lan_and_tailscale_while_allowing_pinholes():
    from homelab_soc.rangectl import render_nftables_rules

    rules = render_nftables_rules(
        mode="nat",
        daybreak_ip="192.168.178.129",
        eclipse_ip="192.168.178.130",
        uplink_iface="eno1",
    )

    # Hard security invariants: SIEM/DFIR pinholes come before the hard RFC1918/Tailscale drop
    assert "table inet soc_range" in rules
    assert "ip daddr 192.168.178.129 tcp dport 4443 accept" in rules
    assert "ip saddr { 10.66.66.10, 10.66.66.11, 10.66.66.12 } ip daddr 192.168.178.129 tcp dport { 5514, 8220, 9200 } accept" in rules
    assert "ip daddr 192.168.178.0/24 counter drop" in rules
    assert "ip daddr 100.64.0.0/10 counter drop" in rules
    assert "tcp dport 22 counter drop" in rules  # Never allow range VMs to SSH to hypervisor gateway
    assert 'iifname "br-soc-range" counter drop' in rules  # Fail-closed input & forward
    # In NAT mode, internet egress + masquerade are enabled
    assert 'oifname "eno1" accept' in rules
    assert 'oifname "eno1" masquerade' in rules


def test_nftables_airgap_drops_all_external_egress_except_telemetry_pinholes():
    from homelab_soc.rangectl import render_nftables_rules

    rules = render_nftables_rules(
        mode="airgap",
        daybreak_ip="192.168.178.129",
        eclipse_ip="192.168.178.130",
        uplink_iface="eno1",
    )

    assert "ip daddr 192.168.178.129 tcp dport 4443 accept" in rules
    assert "ip saddr { 10.66.66.10, 10.66.66.11, 10.66.66.12 } ip daddr 192.168.178.129 tcp dport { 5514, 8220, 9200 } accept" in rules
    assert "ip daddr 192.168.178.0/24 counter drop" in rules
    assert "ip daddr 100.64.0.0/10 counter drop" in rules
    assert 'oifname "eno1" accept' not in rules
    assert 'iifname "br-soc-range" oifname != "br-soc-range" counter drop' in rules
    assert 'ip daddr 192.168.178.129 tcp dport { 4443, 5514, 8220, 9200 } oifname "eno1" masquerade' in rules


def test_nftables_rejects_unknown_mode():
    from homelab_soc.rangectl import render_nftables_rules

    with pytest.raises(ValueError, match="mode"):
        render_nftables_rules(mode="bridged-lan")


def test_build_virsh_lifecycle_and_snapshot_commands():
    from homelab_soc.rangectl import (
        build_snapshot_reset_commands,
        build_vm_power_commands,
    )

    reset_cmds = build_snapshot_reset_commands(["lin-srv01", "purple-01"])
    assert reset_cmds == [
        ["virsh", "snapshot-revert", "lin-srv01", "--snapshotname", "pth-baseline", "--running"],
        ["virsh", "snapshot-revert", "purple-01", "--snapshotname", "pth-baseline", "--running"],
    ]

    pause_cmds = build_vm_power_commands(["win-dc01", "win-ws01"], action="pause")
    assert pause_cmds == [
        ["virsh", "suspend", "win-dc01"],
        ["virsh", "suspend", "win-ws01"],
    ]
