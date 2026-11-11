# Defender lab mode for the soc-home-lab victim (PLAN.md D16, runbook docs/lab/09-atomic.md).
# Runs on: victim only, in an elevated Windows PowerShell. Never on the host: the host's
# Defender is never touched.
#
# Default: adds a path exclusion for C:\AtomicRedTeam and turns real-time protection off, so the
# techniques execute and the SIEMs can be tested. With -Restore: removes the exclusion and turns
# real-time protection back on (used for the Defender-on run of T1003.001 in Phase 5).
#
# The script refuses to run when the victim has a default route (NAT connected): lab mode is only
# for the isolated VMnet10 state. Tamper Protection must be off first; it can only be turned off
# in the Windows Security app (risk R9).
#
# VERIFY: the Set-MpPreference, Add-MpPreference and Remove-MpPreference parameters and the
# Get-MpComputerStatus property names against Microsoft's Defender PowerShell module reference.

#Requires -RunAsAdministrator
param([switch]$Restore)
$ErrorActionPreference = 'Stop'

if ($env:COMPUTERNAME -ne 'WIN10-VICTIM') {
    throw 'This script changes Defender settings and is for the lab victim (win10-victim) only.'
}

$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
if ($routes.Count -gt 0) {
    throw 'A default route exists: disconnect the NAT adapter (Network Adapter 2) first.'
}

$status = Get-MpComputerStatus
if ($status.IsTamperProtected) {
    throw 'Tamper Protection is on: turn it off in Windows Security first (GUI only).'
}

$exclusion = 'C:\AtomicRedTeam'
if ($Restore) {
    Remove-MpPreference -ExclusionPath $exclusion
    Set-MpPreference -DisableRealtimeMonitoring $false
} else {
    Add-MpPreference -ExclusionPath $exclusion
    Set-MpPreference -DisableRealtimeMonitoring $true
}

Get-MpPreference | Select-Object DisableRealtimeMonitoring, ExclusionPath
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IsTamperProtected, AMProductVersion, AMEngineVersion
