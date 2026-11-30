#!/usr/bin/env bash
# Build unattended autounattend ISOs and define KVM domains for win-dc01 and win-ws01 on eclipse.
set -euo pipefail

VM_DIR="/srv/homelab/vms"
ISO_DIR="/srv/homelab/isos"
WIN_ISO="${ISO_DIR}/win2022-eval.iso"
VIRTIO_ISO="${ISO_DIR}/virtio-win.iso"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "${VM_DIR}" "${ISO_DIR}"

if [ ! -s "${WIN_ISO}" ]; then
  echo "[win-ad] Fetching Windows Server 2022 Evaluation ISO to ${WIN_ISO}..."
  curl -L --fail --retry 3 -o "${WIN_ISO}.part" \
    "https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US"
  mv "${WIN_ISO}.part" "${WIN_ISO}"
fi

make_autounattend_iso() {
  local vm_name="$1"
  local ps_script="$2"
  local out_iso="${VM_DIR}/${vm_name}-unattend.iso"
  local stage
  stage="$(mktemp -d)"
  cp "${SCRIPT_DIR}/${ps_script}" "${stage}/postinstall.ps1"

  cat >"${stage}/autounattend.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DriverPaths>
        <PathAndCredentials wcm:action="add" wcm:keyValue="1"><Path>E:\viostor\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="2"><Path>E:\NetKVM\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="3"><Path>D:\viostor\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="4"><Path>D:\NetKVM\2k22\amd64</Path></PathAndCredentials>
      </DriverPaths>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter><Active>true</Active></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/INDEX</Key>
              <Value>2</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo><DiskID>0</DiskID><PartitionID>1</PartitionID></InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>SOC Lab</FullName>
        <Organization>Homelab SOC</Organization>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>${vm_name}</ComputerName>
      <TimeZone>W. Europe Standard Time</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword><Value>SocRangeAdmin!2026</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
      <AutoLogon>
        <Password><Value>SocRangeAdmin!2026</Value><PlainText>true</PlainText></Password>
        <Enabled>true</Enabled>
        <LogonCount>2</LogonCount>
        <Username>Administrator</Username>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-PSDrive -PSProvider FileSystem | ForEach-Object { \$p = Join-Path \$_.Root 'postinstall.ps1'; if (Test-Path \$p) { &amp; \$p } }"</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
EOF

  genisoimage -quiet -J -r -V "OEMDRV" -o "${out_iso}" "${stage}"
  rm -rf "${stage}"
}

define_windows_vm() {
  local name="$1"
  local mac="$2"
  local ps_script="$3"
  local autostart_flag="$4"

  if virsh dominfo "${name}" >/dev/null 2>&1; then
    echo "[win-ad] VM ${name} already defined."
    return 0
  fi

  make_autounattend_iso "${name}" "${ps_script}"
  qemu-img create -f qcow2 "${VM_DIR}/${name}.qcow2" 50G

  virt-install \
    --name "${name}" \
    --memory 6144 \
    --vcpus 2 \
    --cpu host-passthrough \
    --disk "path=${VM_DIR}/${name}.qcow2,format=qcow2,bus=virtio" \
    --cdrom "${WIN_ISO}" \
    --disk "path=${VIRTIO_ISO},device=cdrom" \
    --disk "path=${VM_DIR}/${name}-unattend.iso,device=cdrom" \
    --os-variant win2k22 \
    --network "network=soc-range,mac=${mac},model=virtio" \
    --graphics vnc,listen=127.0.0.1 \
    --noautoconsole \
    ${autostart_flag}
}

define_windows_vm "win-dc01" "52:54:00:66:66:10" "setup-ad-dc.ps1" ""
define_windows_vm "win-ws01" "52:54:00:66:66:11" "join-ad-ws.ps1" "--noreboot"

echo "WINDOWS_AD_VMS_DEFINED"
virsh list --all
