# PowerShell script block logging for the soc-home-lab victim (PLAN.md Phase 2, runbook
# docs/lab/03-victim-baseline.md).
# Runs on: victim only, in an elevated Windows PowerShell. Never on the host.
#
# Script block logging writes event 4104 to Microsoft-Windows-PowerShell/Operational, which is
# where an encoded command (T1059.001) shows up decoded.
#
# VERIFY: the policy key and value name match Microsoft's about_Logging_Windows page for
# Windows PowerShell 5.1.

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

if ($env:COMPUTERNAME -ne 'WIN10-VICTIM') {
    throw 'This script is for the lab victim (win10-victim) only.'
}

$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
if (-not (Test-Path $key)) {
    New-Item -Path $key -Force | Out-Null
}
Set-ItemProperty -Path $key -Name EnableScriptBlockLogging -Value 1 -Type DWord

Get-ItemProperty -Path $key | Select-Object EnableScriptBlockLogging
