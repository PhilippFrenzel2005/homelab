# Automated Post-Install Script for win-dc01 (corp.soc.lab Domain Controller + Sysmon + PtH Lab Baseline)
$ErrorActionPreference = "Continue"
Start-Transcript -Path "C:\Windows\Temp\soc-ad-dc-setup.log" -Append

# 1. Configure static IP 10.66.66.10/24 & gateway 10.66.66.1
$adapter = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
if ($adapter) {
    New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress 10.66.66.10 -PrefixLength 24 -DefaultGateway 10.66.66.1 -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses ("127.0.0.1", "10.66.66.1")
}

# 2. Enable RDP & WinRM for Guacamole HTML5 Console and Adversary Lab Testing
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name "fDenyTSConnections" -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
Enable-PSRemoting -Force -SkipNetworkProfileCheck

# 3. Enable Advanced Audit Policies (with SCENoApplyLegacyAuditPolicy=1) & NTLM Operational (8001-8004)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "SCENoApplyLegacyAuditPolicy" -Type DWord -Value 1
foreach ($sc in @(
    "Logon",
    "Special Logon",
    "Credential Validation",
    "Kerberos Service Ticket Operations",
    "Kerberos Authentication Service",
    "Directory Service Access",
    "Process Creation"
)) {
    auditpol /set /subcategory:"$sc" /success:enable /failure:enable
}
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
if (-not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0")) { New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" -Force | Out-Null }
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" -Name "AuditReceivingNTLMTraffic" -Type DWord -Value 2
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" -Name "RestrictSendingNTLMTraffic" -Type DWord -Value 1
if (-not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters")) { New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" -Force | Out-Null }
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" -Name "AuditNTLMInDomain" -Type DWord -Value 7

# Disable Windows Defender Real-Time Protection so Elastic Defend owns prevention cleanly
if (-not (Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection")) { New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Force | Out-Null }
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableRealtimeMonitoring" -Type DWord -Value 1
Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableIOAVProtection $true -DisableScriptScanning $true -ErrorAction SilentlyContinue

# 4. Install Sysmon64 if reachable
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

# 5. Promote to corp.soc.lab Domain Controller & register post-reboot AD seed task
$seedScript = @'
$ErrorActionPreference = "Stop"
for ($i = 0; $i -lt 30; $i++) {
    try {
        Import-Module ActiveDirectory
        Get-ADDomain | Out-Null
        break
    } catch {
        Start-Sleep -Seconds 10
    }
}
try {
    Add-DnsServerForwarder -IPAddress 10.66.66.1 -ErrorAction SilentlyContinue
    $secPass = ConvertTo-SecureString "CorpUser!2026" -AsPlainText -Force
    $svcPass = ConvertTo-SecureString "SqlService!2026" -AsPlainText -Force
    $hdPass  = ConvertTo-SecureString "HelpdeskLab!2026" -AsPlainText -Force
    if (-not (Get-ADGroup -Filter "Name -eq 'Workstation Admins'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name "Workstation Admins" -SamAccountName "Workstation Admins" -GroupCategory Security -GroupScope Global -Description "Tier-1 delegated local administrators for workstations"
    }
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'jdoe'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name "Jane Doe" -SamAccountName "jdoe" -UserPrincipalName "jdoe@corp.soc.lab" -AccountPassword $secPass -Enabled $true -PasswordNeverExpires $true
    }
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc_sql'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name "SQL Service" -SamAccountName "svc_sql" -UserPrincipalName "svc_sql@corp.soc.lab" -AccountPassword $svcPass -Enabled $true -PasswordNeverExpires $true
    }
    if (-not (Get-ADUser -Filter "SamAccountName -eq 't1_helpdesk'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name "Tier-1 Helpdesk" -GivenName "Tier1" -Surname "Helpdesk" -SamAccountName "t1_helpdesk" -UserPrincipalName "t1_helpdesk@corp.soc.lab" -AccountPassword $hdPass -Enabled $true -PasswordNeverExpires $true -Description "Tier-1 Helpdesk (delegated workstation local admin, non-DA)"
    }
    Add-ADGroupMember -Identity "Workstation Admins" -Members "t1_helpdesk" -ErrorAction SilentlyContinue
    setspn -S MSSQLSvc/win-dc01.corp.soc.lab:1433 CORP\svc_sql
    Unregister-ScheduledTask -TaskName "SeedCorpSocAD" -Confirm:$false -ErrorAction SilentlyContinue
} catch {
    Write-Warning "SeedCorpSocAD failed and will retry on next boot: $_"
}
'@
Set-Content -Path "C:\Windows\Temp\seed-ad.ps1" -Value $seedScript -Encoding UTF8
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\seed-ad.ps1"
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "SeedCorpSocAD" -Action $action -Trigger $trigger -User "SYSTEM" -RunLevel Highest -Force

Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
$safeModePass = ConvertTo-SecureString "SocRangeAdmin!2026" -AsPlainText -Force
Install-ADDSForest -DomainName "corp.soc.lab" -DomainNetbiosName "CORP" -SafeModeAdministratorPassword $safeModePass -InstallDns:$true -Force:$true
Stop-Transcript
