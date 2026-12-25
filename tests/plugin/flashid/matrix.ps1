# SPDX-License-Identifier: GPL-3.0-or-later
# Run once unelevated with explicit whole disks, then elevated with -Run.
# This script never requests elevation or runs SMART.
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
    $ssd = @(Get-PhysicalDisk | Where-Object { $_.DeviceId -eq "$n" -and $_.MediaType -eq 'SSD' })
    if ($n -lt 0 -or $bus -notin 'sata','nvme' -or $ssd.Count -ne 1 -or
        $ssd[0].UniqueId -cne $d.UniqueId -or $d.IsOffline -or !$d.UniqueId -or !$d.Size) {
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

$files = 'live.exe','CliRover.exe','plugins\flashid\flashid.dll','plugins\flashid\plugin.json'
$hashes = foreach ($name in $files) { (Get-FileHash -LiteralPath (Join-Path $tools $name)).Hash }
if (!$Run) {
    if ((Test-Path $manifest) -or !$Numbers.Count -or
        ($Numbers | Sort-Object -Unique).Count -ne $Numbers.Count) { throw 'Use a fresh directory and unique disk numbers' }
    $targets = foreach ($n in $Numbers) { Get-TargetIdentity $n }
    @{targets=@($targets); hashes=$hashes} | ConvertTo-Json -Depth 5 | Set-Content $manifest -Encoding UTF8
    $targets | ForEach-Object { "hd$($_.number) $($_.bus) $($_.model) $($_.firmware) $($_.size)" }
    return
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
            Assert-Target $disk
            $lines = & "$tools\live.exe" $disk.bus $n $disk.size $disk.model $disk.firmware
            $code = $LASTEXITCODE
            $lines | Add-Content $log
            if ($code -or $lines[0] -notmatch ' (No verified NAND ID .+)$') { throw "capture/GUI failed ($code)" }
            $expected = 'CliRover: Unsupported handler, format or device (-3): ' + $Matches[1]
            Assert-Target $disk
            $cliArgs = @{
                ArgumentList = "--inspect org.fsrover.flashid/identify --json --allow-device org.fsrover.flashid (hd$n)"
                RedirectStandardOutput = Join-Path $dest.FullName 'cli.out'
                RedirectStandardError = Join-Path $dest.FullName 'cli.err'
            }
            $proc = Start-Process -FilePath "$tools\CliRover.exe" -WindowStyle Hidden -PassThru -Wait @cliArgs
            $detail = Get-Content cli.err -Raw -Encoding UTF8
            if ($proc.ExitCode -ne 1 -or (Get-Item cli.out).Length -or $detail.TrimEnd() -cne $expected) {
                throw "unexpected CLI outcome ($($proc.ExitCode))"
            }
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
