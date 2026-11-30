# Automated Post-Install Script for win-ws01 (Domain Workstation + Sysmon + PtH Lab Baseline)
$ErrorActionPreference = "Continue"
Start-Transcript -Path "C:\Windows\Temp\soc-ad-ws-setup.log" -Append

$adapter = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
if ($adapter) {
    New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress 10.66.66.11 -PrefixLength 24 -DefaultGateway 10.66.66.1 -ErrorAction SilentlyContinue
    # Keep 10.66.66.1 fallback during initial download in case win-dc01 DNS is still promoting
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses ("10.66.66.10", "10.66.66.1")
}

# Enable RDP (including Restricted Admin Mode for PtH lab), WinRM, SMB (445), WMI/RPC (135), and ICMP
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name "fDenyTSConnections" -Value 0
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Lsa' -Name "DisableRestrictedAdmin" -Type DWord -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
Enable-NetFirewallRule -Name "FPS-SMB-In-TCP", "FPS-ICMP4-ERQ-In" -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup "Windows Management Instrumentation (WMI)" -ErrorAction SilentlyContinue
Enable-PSRemoting -Force -SkipNetworkProfileCheck

# Enable Advanced Audit Policies (with SCENoApplyLegacyAuditPolicy=1) & NTLM Operational Auditing
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "SCENoApplyLegacyAuditPolicy" -Type DWord -Value 1
foreach ($sc in @(
    "Logon",
    "Special Logon",
    "Credential Validation",
    "Process Creation"
)) {
    auditpol /set /subcategory:"$sc" /success:enable /failure:enable
}
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
if (-not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0")) { New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" -Force | Out-Null }
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" -Name "AuditReceivingNTLMTraffic" -Type DWord -Value 2
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" -Name "RestrictSendingNTLMTraffic" -Type DWord -Value 1

# Disable Windows Defender Real-Time Protection so Elastic Defend owns prevention cleanly
if (-not (Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection")) { New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Force | Out-Null }
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableRealtimeMonitoring" -Type DWord -Value 1
Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableIOAVProtection $true -DisableScriptScanning $true -ErrorAction SilentlyContinue

$tempDir = "C:\Windows\Temp\soc-install"
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
try {
    Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$tempDir\Sysmon.zip" -UseBasicParsing -TimeoutSec 30
    Expand-Archive "$tempDir\Sysmon.zip" -DestinationPath "$tempDir\Sysmon" -Force
    Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "$tempDir\sysmonconfig.xml" -UseBasicParsing -TimeoutSec 30
    & "$tempDir\Sysmon\Sysmon64.exe" -accepteula -i "$tempDir\sysmonconfig.xml"
} catch {
    Write-Warning "Sysmon download skipped or deferred: $_"
}

# Register one-shot post-join task to delegate CORP\Workstation Admins to local Administrators
$postJoin = @'
for ($i = 0; $i -lt 30; $i++) {
    try {
        Add-LocalGroupMember -Group "Administrators" -Member "CORP\Workstation Admins" -ErrorAction Stop
        Unregister-ScheduledTask -TaskName "DelegateSocWorkstationAdmins" -Confirm:$false -ErrorAction SilentlyContinue
        break
    } catch {
        Start-Sleep -Seconds 10
    }
}
'@
Set-Content -Path "C:\Windows\Temp\delegate-admins.ps1" -Value $postJoin -Encoding UTF8
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\delegate-admins.ps1"
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "DelegateSocWorkstationAdmins" -Action $action -Trigger $trigger -User "SYSTEM" -RunLevel Highest -Force

# Point DNS strictly to win-dc01 and retry AD join up to 15 minutes until it actually succeeds
if ($adapter) {
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses ("10.66.66.10")
}
for ($i = 0; $i -lt 45; $i++) {
    if (Test-NetConnection -ComputerName 10.66.66.10 -Port 389 -InformationLevel Quiet) {
        try {
            $domPass = ConvertTo-SecureString "SocRangeAdmin!2026" -AsPlainText -Force
            $cred = New-Object System.Management.Automation.PSCredential("CORP\Administrator", $domPass)
            Add-Computer -DomainName "corp.soc.lab" -Credential $cred -Restart -Force -ErrorAction Stop
            break
        } catch {
            Write-Warning "AD join attempt $($i + 1) failed; retrying: $_"
        }
    }
    Start-Sleep -Seconds 20
}
Stop-Transcript
