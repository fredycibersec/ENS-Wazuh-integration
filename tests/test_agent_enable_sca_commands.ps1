# SPDX-License-Identifier: GPL-2.0-or-later
# Tests for tools/agent_enable_sca_commands.ps1. Runs on PowerShell 7 (pwsh) on
# Linux or Windows; nothing outside a temporary directory is touched.
#
# Usage: pwsh -NoProfile -File tests/test_agent_enable_sca_commands.ps1
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot '..' 'tools' 'agent_enable_sca_commands.ps1'
$marker = '# ENS-Wazuh-integration: allow command checks in group-pushed SCA policies'

# The script restarts the agent service; record the call instead.
$global:Restarted = @()
function Restart-Service { param($Name) $global:Restarted += $Name }

$failures = 0
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { Write-Output "ok   $name" } else { Write-Output "FAIL $name $detail"; $script:failures++ }
}

function New-Case([string[]]$lines) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) ("ens-sca-test-" + [guid]::NewGuid())
    New-Item -ItemType Directory $dir | Out-Null
    $file = Join-Path $dir 'local_internal_options.conf'
    if ($lines.Count) { Set-Content -Path $file -Value $lines } else { New-Item -ItemType File $file | Out-Null }
    $env:WAZUH_AGENT_DIR = $dir
    return $file
}

# Single-line and empty files are the review's case: Where-Object returns a
# scalar or $null there, and `+` used to glue everything into one line.
$cases = [ordered]@{
    'empty file'                 = @()
    'one other line'             = @('logcollector.remote_commands=0')
    'other line + old flag'      = @('logcollector.remote_commands=0', 'sca.remote_commands=0')
    'only old flag'              = @('sca.remote_commands=0')
    'several lines + old flag'   = @('# comment', 'a=1', 'sca.remote_commands = 0', 'b=2')
}
foreach ($name in $cases.Keys) {
    $kept = @($cases[$name] | Where-Object { $_ -notmatch '^\s*sca\.remote_commands\s*=' })
    $file = New-Case $cases[$name]
    $global:Restarted = @()
    & $script | Out-Null
    $lines = @(Get-Content $file)
    $expected = @($kept) + '' + $marker + 'sca.remote_commands=1'
    Check "$name -> lines kept, flag appended" (($lines -join "`n") -eq ($expected -join "`n")) ("got: " + ($lines -join ' | '))
    Check "$name -> one backup" (@(Get-ChildItem "$file.bak-*").Count -eq 1)
    Check "$name -> service restarted" ($global:Restarted -contains 'WazuhSvc')
    Remove-Item -Recurse -Force (Split-Path $file)
}

# Already enabled: no change, no restart, no backup.
$file = New-Case @('a=1', 'sca.remote_commands=1')
$before = Get-Content $file -Raw
$global:Restarted = @()
$out = & $script
Check 'already set -> unchanged' ((Get-Content $file -Raw) -eq $before)
Check 'already set -> no restart' ($global:Restarted.Count -eq 0)
Check 'already set -> message' ("$out" -match 'already set')
Check 'already set -> no backup' (@(Get-ChildItem "$file.bak-*" -ErrorAction SilentlyContinue).Count -eq 0)
Remove-Item -Recurse -Force (Split-Path $file)

# Dry run: no change, no restart.
$file = New-Case @('a=1')
$before = Get-Content $file -Raw
$global:Restarted = @()
$out = & $script -DryRun
Check 'dry run -> unchanged' ((Get-Content $file -Raw) -eq $before)
Check 'dry run -> no restart' ($global:Restarted.Count -eq 0)
Check 'dry run -> message' ("$out" -match 'DRY-RUN')
Remove-Item -Recurse -Force (Split-Path $file)

if ($failures) { Write-Output "$failures failure(s)"; exit 1 }
Write-Output 'OK'
