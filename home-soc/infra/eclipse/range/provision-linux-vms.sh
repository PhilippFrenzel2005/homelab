#!/usr/bin/env bash
# Provision isolated br-soc-range network, lin-srv01 (Tetragon eBPF), and purple-01 (Adversary VM) on eclipse.
set -euo pipefail

RANGE_DIR="/srv/homelab/soc-range"
VM_DIR="/srv/homelab/vms"
BASE_IMG="/srv/homelab/isos/noble-server-cloudimg-amd64.img"
SSH_PUBKEY="$(cat /root/.ssh/authorized_keys | head -n 1)"

mkdir -p "${RANGE_DIR}" "${VM_DIR}"

# 1. Enable IPv4 forwarding (gated strictly by table inet soc_range)
sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo "net.ipv4.ip_forward=1" >/etc/sysctl.d/90-soc-range.conf

# 2. Define and start libvirt network `soc-range`
if ! virsh net-info soc-range >/dev/null 2>&1; then
  virsh net-define "${RANGE_DIR}/soc-range-net.xml"
fi
if ! virsh net-info soc-range | grep -q "Active:.*yes"; then
  virsh net-start soc-range
fi
virsh net-autostart soc-range

# 3. Apply nftables ruleset (`soc-range.nft`) and persist across boot
nft -f /etc/nftables.d/soc-range.nft
if ! grep -q '/etc/nftables.d/soc-range.nft' /etc/nftables.conf 2>/dev/null; then
  echo 'include "/etc/nftables.d/soc-range.nft"' >> /etc/nftables.conf
fi
systemctl enable nftables >/dev/null 2>&1 || true

provision_ubuntu_vm() {
  local name="$1"
  local ip="$2"
  local mac="$3"
  local ram_mib="$4"
  local vcpus="$5"
  local extra_runcmd="$6"

  if virsh dominfo "${name}" >/dev/null 2>&1; then
    echo "[range] VM ${name} already defined; skipping disk creation."
    return 0
  fi

  local disk="${VM_DIR}/${name}.qcow2"
  local seed="${VM_DIR}/${name}-seed.iso"
  qemu-img create -f qcow2 -F qcow2 -b "${BASE_IMG}" "${disk}" 25G

  local workdir
  workdir="$(mktemp -d)"
  cat >"${workdir}/meta-data" <<EOF
instance-id: ${name}-01
local-hostname: ${name}
EOF

  cat >"${workdir}/network-config" <<EOF
version: 2
ethernets:
  enp1s0:
    match:
      macaddress: "${mac}"
    addresses:
      - ${ip}/24
    routes:
      - to: default
        via: 10.66.66.1
    nameservers:
      addresses: [10.66.66.10, 10.66.66.1]
EOF

  cat >"${workdir}/user-data" <<EOF
#cloud-config
hostname: ${name}
fqdn: ${name}.corp.soc.lab
manage_etc_hosts: true
users:
  - name: root
    ssh_authorized_keys:
      - ${SSH_PUBKEY}
  - name: socadmin
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: sudo
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: "SocRangeLab!2026"
    ssh_authorized_keys:
      - ${SSH_PUBKEY}
ssh_pwauth: true
package_update: true
packages:
  - qemu-guest-agent
  - auditd
  - curl
  - jq
  - python3-pip
  - python3-venv
  - netcat-openbsd
runcmd:
  - systemctl enable --now qemu-guest-agent auditd
  - sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
  - systemctl restart ssh
${extra_runcmd}
EOF

  cloud-localds -v --network-config="${workdir}/network-config" "${seed}" "${workdir}/user-data" "${workdir}/meta-data"
  rm -rf "${workdir}"

  virt-install \
    --name "${name}" \
    --memory "${ram_mib}" \
    --vcpus "${vcpus}" \
    --cpu host-passthrough \
    --disk "path=${disk},format=qcow2,bus=virtio" \
    --disk "path=${seed},device=cdrom" \
    --os-variant ubuntu24.04 \
    --network "network=soc-range,mac=${mac},model=virtio" \
    --graphics vnc,listen=127.0.0.1 \
    --noautoconsole \
    --import
}

LIN_SRV_CMD='  - mkdir -p /opt/corp-app
  - echo "DB_PASSWORD=super_secret_prod_cred_9921" > /opt/corp-app/.env
  - echo "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" >> /opt/corp-app/.env
  - chmod 600 /opt/corp-app/.env
  - curl -sL https://github.com/cilium/tetragon/releases/download/v1.2.0/tetragon-v1.2.0-amd64.tar.gz -o /tmp/tetragon.tar.gz || true
  - if [ -s /tmp/tetragon.tar.gz ]; then tar -C /usr/local -xzf /tmp/tetragon.tar.gz && /usr/local/tetragon/install.sh || true; fi'

PURPLE_CMD='  - apt-get install -y nmap smbclient ldap-utils git freerdp2-x11 ruby sshfs
  - gem install evil-winrm --no-document || true
  - python3 -m venv /opt/purple-venv
  - /opt/purple-venv/bin/pip install -q --upgrade pip impacket pywinrm requests pyyaml
  - git clone --depth 1 https://github.com/redcanaryco/atomic-red-team.git /opt/atomic-red-team || true'

provision_ubuntu_vm "lin-srv01" "10.66.66.12" "52:54:00:66:66:12" 3072 2 "${LIN_SRV_CMD}"
provision_ubuntu_vm "purple-01" "10.66.66.50" "52:54:00:66:66:50" 3072 2 "${PURPLE_CMD}"

echo "LINUX_RANGE_VMS_PROVISIONED"
virsh list --all
