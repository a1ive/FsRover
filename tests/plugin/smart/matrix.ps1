# SPDX-License-Identifier: GPL-3.0-or-later
# Run once unelevated with explicit whole disks, then elevated with -Run.
# This script never requests elevation or starts the legacy scanner.
[CmdletBinding(DefaultParameterSetName='Prepare')]
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory,ParameterSetName='Prepare')][int[]]$Numbers,
    [Parameter(Mandatory,ParameterSetName='Run')][switch]$Run
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path
$tools = Join-Path $Root 'tools'
$manifest = Join-Path $Root 'plan.json'
$log = Join-Path $Root 'hardware.log'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin -ne $Run.IsPresent) { throw 'Prepare as a normal user. Run requires an elevated prompt.' }

function Get-TargetIdentity([int]$n) {
    $d = Get-Disk -Number $n
    $bus = ([string]$d.BusType).ToLowerInvariant()
    if ($n -lt 0 -or $bus -notin 'sata','nvme' -or ($bus -eq 'sata' -and $n -gt 25) -or
        $d.IsOffline -or !$d.UniqueId -or !$d.Size -or $d.LogicalSectorSize -ne 512) {
        throw "hd$n is not an eligible direct disk"
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $tag = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($d.UniqueId)))
    } finally { $sha.Dispose() }
    [ordered]@{number=$n; bus=$bus; model=$d.FriendlyName.Trim(); firmware=$d.FirmwareVersion.Trim()
               size=$d.Size; identity=$tag}
}

function Assert-Target($disk) {
    $now = Get-TargetIdentity $disk.number
    foreach ($key in $now.Keys) {
        if ($now[$key] -cne $disk.$key) { throw "hd$($disk.number) changed ($key)" }
    }
}

$files = 'live.exe','capture.exe','CliRover.exe','smartctl.exe','sample.tar',
         'plugins\smart\smart.dll','plugins\smart\plugin.json'
$hashes = foreach ($name in $files) { (Get-FileHash -LiteralPath (Join-Path $tools $name)).Hash }
if (!$Run) {
    if ((Test-Path $manifest) -or !$Numbers.Count -or
        ($Numbers | Sort-Object -Unique).Count -ne $Numbers.Count) { throw 'Use a fresh directory and unique disk numbers' }
    $targets = foreach ($n in $Numbers) { Get-TargetIdentity $n }
    @{targets=@($targets); hashes=$hashes} | ConvertTo-Json -Depth 5 | Set-Content $manifest -Encoding UTF8
    $targets | ForEach-Object { "hd$($_.number) $($_.bus) $($_.model) $($_.firmware) $($_.size)" }
    return
}

function Read-Reference($disk, [string]$phase) {
    Assert-Target $disk
    $n = $disk.number
    if ($disk.bus -eq 'sata') {
        $type = 'ata'
        $path = '/dev/sd' + [char](97 + $n) + ':a'
    } else {
        $type = 'nvme'
        $path = "/dev/pd$n"
    }
    $result = & "$tools\smartctl.exe" -q noserial -j -i -H -A -d $type $path
    $code = $LASTEXITCODE
    "hd$n $phase smartctl=$code" | Add-Content $log
    $result | Set-Content "$phase.json" -Encoding UTF8
    if ($code -band 7) { throw "smartctl $phase failed" }
}

try {
    if (Test-Path $log) { throw 'Use a fresh run directory' }
    $plan = Get-Content $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
    if (($plan.hashes -join ',') -cne ($hashes -join ',')) { throw 'Tool changed' }
    foreach ($disk in $plan.targets) { Assert-Target $disk }
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $failed = 0
    foreach ($disk in $plan.targets) {
        $n = [int]$disk.number
        $dest = New-Item -ItemType Directory -Path (Join-Path $Root "hd$n")
        Push-Location $dest.FullName
        try {
            Copy-Item -LiteralPath "$tools\sample.tar" -Destination .
            Read-Reference $disk 'before'
            Assert-Target $disk
            & "$tools\capture.exe" $disk.bus $n $disk.size | Add-Content $log
            if ($LASTEXITCODE) { throw 'capture failed' }
            Assert-Target $disk
            $json = & "$tools\CliRover.exe" --inspect org.fsrover.smart/health --json --allow-device org.fsrover.smart "(hd$n)"
            if ($LASTEXITCODE) { throw 'CLI failed' }
            $report = ($json -join '') | ConvertFrom-Json
            if (!$report.records) { throw 'missing CLI report' }
            $report.records = @($report.records | Where-Object { $_.label -ne 'Serial number' })
            $report | ConvertTo-Json -Compress -Depth 10 | Set-Content cli.json -Encoding UTF8
            Assert-Target $disk
            & "$tools\live.exe" $disk.bus $n $disk.size | Add-Content $log
            if ($LASTEXITCODE) { throw 'GUI failed' }
            Read-Reference $disk 'after'
            Assert-Target $disk
            "hd$n completed" | Add-Content $log
        } catch {
            "hd$n failed $($_.Exception.Message)" | Add-Content $log
            ++$failed
        } finally { Pop-Location }
    }
    "Finished $($plan.targets.Count) disks, $failed failures" | Add-Content $log
    if ($failed) { exit 1 }
} catch {
    $_.Exception.Message | Add-Content $log
    exit 2
}
