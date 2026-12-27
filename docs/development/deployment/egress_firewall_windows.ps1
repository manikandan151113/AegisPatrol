<#
.SYNOPSIS
    AegisPatrol Person B — Windows Defender Firewall Egress Block Template.

.DESCRIPTION
    STATUS: TEMPLATE ONLY — NOT EXECUTED OR ACTIVE.
    Review carefully and run in an elevated PowerShell session ONLY on a dedicated
    investigation worker host after replacing $WorkerProgram with the exact path to
    the Python / Chromium executable used for passive investigation.

    Provides OS-layer defense-in-depth alongside LocalEgressProxy (egress_proxy.py).
    Note: Windows Firewall rules evaluate per executable path; for full isolation
    of Chromium child processes, prefer running workers inside a dedicated Linux
    container / VM with egress_firewall_linux.nft.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$WorkerProgram,

    [switch]$Apply
)

$ErrorActionPreference = "Stop"

$BlockedRanges = @(
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "fc00::/7",
    "fe80::/10",
    "::ffff:127.0.0.0/104",
    "::ffff:10.0.0.0/104",
    "::ffff:169.254.0.0/112",
    "::ffff:172.16.0.0/108",
    "::ffff:192.168.0.0/112"
)

if (-not $Apply) {
    Write-Output "DRY RUN ONLY (pass -Apply in an elevated shell to create rules)."
    Write-Output "Target program: $WorkerProgram"
    Write-Output "Blocked outbound remote CIDRs: $($BlockedRanges -join ', ')"
    Write-Output "Approved ports: TCP 80, 443 (plus local loopback 127.0.0.1 for LocalEgressProxy)."
    exit 0
}

$RuleName = "AegisPatrol-PersonB-BlockPrivateEgress"
if ($PSCmdlet.ShouldProcess($RuleName, "Create outbound block firewall rule")) {
    New-NetFirewallRule `
        -DisplayName $RuleName `
        -Direction Outbound `
        -Action Block `
        -Program $WorkerProgram `
        -RemoteAddress $BlockedRanges `
        -Protocol Any `
        -Profile Any
    Write-Output "Created firewall rule: $RuleName"
}
