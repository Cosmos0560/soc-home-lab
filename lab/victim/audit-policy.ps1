# Audit policy for the soc-home-lab victim (PLAN.md Phase 2, runbook docs/lab/03-victim-baseline.md).
# Runs on: victim only, in an elevated Windows PowerShell. Never on the host.
#
# Enables success and failure auditing for the subcategories the detections need:
#   Logon                       -> 4624 / 4625 (T1110.001)
#   User Account Management     -> 4720 (T1136.001)
#   Other Object Access Events  -> 4698 (T1053.005)
#   Process Creation            -> 4688, with the command line
#   Audit Policy Change         -> 4719 (changes to this policy are themselves visible)
# Security 1102 (log cleared, T1685.005) is written regardless of the audit policy.
#
# VERIFY: subcategory names are those printed by `auditpol /list /subcategory:*` on an
# English-language Windows 10; on another display language, use the names that command prints.

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

if ($env:COMPUTERNAME -ne 'WIN10-VICTIM') {
    throw 'This script is for the lab victim (win10-victim) only.'
}

# Subcategory settings must win over the legacy category settings, or auditpol changes can be
# silently overridden.
reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' /v SCENoApplyLegacyAuditPolicy /t REG_DWORD /d 1 /f
if ($LASTEXITCODE -ne 0) { throw 'Could not set SCENoApplyLegacyAuditPolicy.' }

$subcategories = @(
    'Logon',
    'User Account Management',
    'Other Object Access Events',
    'Process Creation',
    'Audit Policy Change'
)
foreach ($subcategory in $subcategories) {
    auditpol.exe /set /subcategory:"$subcategory" /success:enable /failure:enable
    if ($LASTEXITCODE -ne 0) { throw "auditpol could not set '$subcategory'." }
}

# Include the command line in process creation events (4688).
reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
if ($LASTEXITCODE -ne 0) { throw 'Could not enable the command line in 4688 events.' }

foreach ($subcategory in $subcategories) {
    auditpol.exe /get /subcategory:"$subcategory"
}
