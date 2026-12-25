# SPDX-License-Identifier: GPL-3.0-or-later
# A reviewed P5.6 matrix supplies identity and LPA. Never issue Identify or a vendor command.
[CmdletBinding(DefaultParameterSetName='Prepare')]
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory,ParameterSetName='Prepare')][string]$Baseline,
    [Parameter(Mandatory,ParameterSetName='Prepare')][int[]]$Numbers,
    [Parameter(Mandatory,ParameterSetName='Run')][switch]$Run
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path
$exe = Join-Path $Root 'effects.exe'
$manifest = Join-Path $Root 'plan.json'
$log = Join-Path $Root 'hardware.log'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin -ne $Run.IsPresent) { throw 'Prepare unelevated and run with administrator privileges' }

function Confirm-Target($target) {
    $n = [int]$target.number
    $d = Get-Disk -Number $n
    $ssd = @(Get-PhysicalDisk | Where-Object { $_.DeviceId -eq "$n" -and $_.MediaType -eq 'SSD' })
    if ($n -lt 0 -or $target.bus -ne 'nvme' -or $d.BusType -ne 'NVMe' -or !$d.UniqueId -or $d.IsOffline -or
        $ssd.Count -ne 1 -or $ssd[0].UniqueId -cne $d.UniqueId -or $d.FriendlyName.Trim() -cne $target.model -or
        $d.FirmwareVersion.Trim() -cne $target.firmware -or $d.Size -ne $target.size) {
        throw "hd$n is not the expected NVMe SSD"
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $id = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($d.UniqueId)))
    } finally { $sha.Dispose() }
    if ($id -cne $target.identity) { throw "hd$n identity changed" }
}

function Get-Topology([int]$n) {
    $drive = Get-CimInstance Win32_DiskDrive -Filter "Index=$n"
    $parent = (Get-PnpDeviceProperty -InstanceId $drive.PNPDeviceID -KeyName DEVPKEY_Device_Parent).Data
    $port = $drive.SCSIPort
    $driver = (Get-ItemProperty "HKLM:\HARDWARE\DEVICEMAP\Scsi\Scsi Port $port").Driver
    if ($driver -ne 'stornvme' -or $parent -notmatch '^PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})&') {
        throw "hd$n is not direct PCI stornvme"
    }
    [pscustomobject]@{port=$port; pci=($Matches[1]+':'+$Matches[2]); driver=$driver}
}

$hash = (Get-FileHash -LiteralPath $exe).Hash
$version = (Get-Item "$env:windir\System32\drivers\stornvme.sys").VersionInfo.FileVersion
if (!$Run) {
    if ((Test-Path $manifest) -or !$Numbers.Count -or ($Numbers | Sort-Object -Unique).Count -ne $Numbers.Count) {
        throw 'Use unique disk numbers and a fresh output directory'
    }
    $old = Get-Content (Join-Path $Baseline 'plan.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $targets = foreach ($n in $Numbers) {
        $selected = @($old.targets | Where-Object number -eq $n)
        if ($selected.Count -ne 1) { throw "Missing or duplicate hd$n" }
        $t = $selected[0]
        Confirm-Target $t
        $top = Get-Topology $n
        $page = [IO.File]::ReadAllBytes((Resolve-Path (Join-Path $Baseline "hd$n/nvme.id")).Path)
        if ($page.Length -ne 4096 -or !($page[261] -band 2) -or
            [Text.Encoding]::ASCII.GetString($page,24,40).Trim() -cne $t.model -or
            [Text.Encoding]::ASCII.GetString($page,64,8).Trim() -cne $t.firmware -or
            [BitConverter]::ToUInt16($page,0).ToString('X4') -ne $top.pci.Substring(0,4)) {
            throw "hd$n P5.6 Identify mismatch or missing command effects log capability"
        }
        $t | Add-Member -NotePropertyMembers @{port=$top.port; pci=$top.pci; lpa=$page[261]} -PassThru
    }
    if (($targets.port | Sort-Object -Unique).Count -ne $Numbers.Count) { throw 'Shared adapter port' }
    @{targets=@($targets); sha256=$hash; stornvme=$version} | ConvertTo-Json -Depth 4 | Set-Content $manifest -Encoding UTF8
    $targets | Format-Table number,model,firmware,port,pci,lpa
    return
}

if (Test-Path $log) { throw 'Use a fresh run directory' }
try {
    $plan = Get-Content $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($hash -cne $plan.sha256 -or $version -cne $plan.stornvme) { throw 'Tool or driver changed' }
    foreach ($t in $plan.targets) {
        Confirm-Target $t
        $top = Get-Topology $t.number
        if ($top.port -ne $t.port -or $top.pci -cne $t.pci) { throw 'Topology changed' }
    }
    $failed = 0
    foreach ($t in $plan.targets) {
        $n = [int]$t.number
        $dest = New-Item -ItemType Directory -Path (Join-Path $Root "hd$n")
        Push-Location $dest.FullName
        try {
            Confirm-Target $t
            $result = & $exe $n $t.port
            $code = $LASTEXITCODE
            $result | Set-Content sdk.txt -Encoding ASCII
            if ($code) { throw ($result -join ' ') }
            Confirm-Target $t
            $digest = (Get-FileHash -LiteralPath ./effects.bin).Hash
            "$($result[0]) sha256=$digest" | Add-Content $log -Encoding ASCII
        } catch {
            "hd$n failed $($_.Exception.Message)" | Add-Content $log -Encoding ASCII
            ++$failed
        } finally { Pop-Location }
    }
    "Finished $($plan.targets.Count) disks, $failed failures" | Add-Content $log -Encoding ASCII
    if ($failed) { exit 1 }
} catch {
    $_.Exception.Message | Add-Content $log -Encoding ASCII
    exit 2
}
