#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z]:?$')][string]$WindowsDrive,
    [ValidatePattern('^[A-Za-z]:?$')][string]$EfiDrive,
    [ValidatePattern('^[A-Za-z]:?$')][string]$InstalledDriveLetter,
    [switch]$SkipSignatures
)
$ErrorActionPreference = 'Stop'
$pe = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\MiniNT')
if (-not $pe) { throw 'This entry point only runs from a separately booted Windows PE.' }
$pe.Dispose()
$ram = [IO.Path]::GetPathRoot([Environment]::SystemDirectory)
if ($ram -ine 'X:\' -or $PSScriptRoot -ine 'X:\BootAudit') { throw 'Start from the packaged RAM-booted checker, not another volume.' }

function Test-AuditWindows([string]$DriveRoot) {
    try {
        $p = $DriveRoot
        $segments = @('', 'Windows','System32','config','SYSTEM')
        for ($i = 0; $i -lt $segments.Length; $i++) {
            $p = [IO.Path]::Combine($p,$segments[$i])
            $a = [IO.File]::GetAttributes($p)
            if (($a -band [IO.FileAttributes]::ReparsePoint) -or
                (($i -lt ($segments.Length - 1)) -ne [bool]($a -band [IO.FileAttributes]::Directory))) { return $false }
        }
        return $true
    } catch { return $false }
}

Write-Host ''
Write-Host 'OFFLINE BOOT CHECKER  |  Installed Windows is not running.' -ForegroundColor Cyan
Write-Host 'Report only. No repair, quarantine, or restart. Reports go to this RAM disk.'
Write-Host 'Looking for accessible offline Windows volumes...'
$choices = @([IO.DriveInfo]::GetDrives() | Where-Object {
    $_.Name -ine $ram -and $_.DriveType -in @([IO.DriveType]::Fixed,[IO.DriveType]::Removable) -and $_.IsReady -and
    (Test-AuditWindows $_.Name)
} | Sort-Object Name)
if ($WindowsDrive) { $choices = @($choices | Where-Object Name -IEQ ($WindowsDrive.TrimEnd(':') + ':\')) }
if (-not $choices.Count) {
    Write-Host 'NO SCAN: no accessible offline Windows SYSTEM hive. The volume may be locked (BitLocker), offline, or missing a storage driver.' -ForegroundColor Yellow
    exit 2
}
if ($choices.Count -gt 1) {
    Write-Host 'Multiple Windows installations are accessible. Select the intended target; nothing has been scanned.'
    for ($i = 0; $i -lt $choices.Count; $i++) { Write-Host ('  {0}: {1}Windows' -f ($i+1),$choices[$i].Name) }
    $answer = Read-Host 'Enter the target number, or Q to stop'
    $index = 0
    if ($answer -notmatch '^[0-9]{1,3}$' -or -not [int]::TryParse($answer,[ref]$index) -or $index -lt 1 -or $index -gt $choices.Count) {
        Write-Host 'NO SCAN: no Windows target selected.'
        exit 2
    }
    $choice = $choices[$index - 1]
} else { $choice = $choices[0] }

# EFI partitions normally have no drive letter. When there is exactly one ESP
# on the same GPT disk and it has a volume name, create a volatile DOS alias.
# This does not change GPT attributes, firmware variables, or boot settings.
$aliasName = $null
$aliasTarget = $null
$efiRoot = $null
try {
    if ($EfiDrive) {
        $efiRoot = $EfiDrive.TrimEnd(':').ToUpperInvariant() + ':\'
    } else {
        try {
            $letter = [char]$choice.Name[0]
            $partition = Get-Partition -DriveLetter $letter -ErrorAction Stop
            $espType = [Guid]'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
            $esp = @(Get-Partition -DiskNumber $partition.DiskNumber -ErrorAction Stop |
                Where-Object { $_.GptType -and [Guid]$_.GptType -eq $espType })
            if ($esp.Count -eq 1) {
                if ($esp[0].DriveLetter -match '^[A-Za-z]$') { $efiRoot = [string]$esp[0].DriveLetter + ':\' }
                else {
                    $volume = @($esp[0].AccessPaths | Where-Object { $_ -match '^\\\\\?\\Volume\{[0-9a-f-]{36}\}\\$' })
                    if ($volume.Count -eq 1) {
                        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace OfflineBootPe {
    public static class VolumeAlias {
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern uint QueryDosDevice(string name, StringBuilder path, uint size);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DefineDosDevice(uint flags, string name, string path);
    }
}
'@
                        $buffer = New-Object Text.StringBuilder 4096
                        $volName = $volume[0].Substring(4).TrimEnd('\')
                        if ([OfflineBootPe.VolumeAlias]::QueryDosDevice($volName,$buffer,4096)) {
                            $device = $buffer.ToString().Split([char]0)[0]
                            if ($device -match '^\\Device\\HarddiskVolume\d+$') {
                                foreach ($code in (90..68)) {
                                    $candidate = [string][char]$code + ':'
                                    $null = $buffer.Clear()
                                    $n = [OfflineBootPe.VolumeAlias]::QueryDosDevice($candidate,$buffer,4096)
                                    if ($n -or [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 2) { continue }
                                    if ([OfflineBootPe.VolumeAlias]::DefineDosDevice(9,$candidate,$device)) {
                                        $aliasName = $candidate; $aliasTarget = $device
                                        if ([IO.Directory]::Exists($candidate + '\EFI')) { $efiRoot = $candidate + '\' }
                                        break
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch { Write-Host 'Could not reliably identify a same-disk EFI partition. The Windows-volume scan will continue.' }
    }
    if ($efiRoot) { Write-Host "EFI candidate: $efiRoot (not proof of firmware boot selection)." }
    else { Write-Host 'EFI/BCD coverage unavailable: no uniquely identifiable, readable EFI partition. This is a coverage gap.' -ForegroundColor Yellow }

    $dest = Join-Path $ram 'BootAuditReports'
    $null = [IO.Directory]::CreateDirectory($dest)
    $source = $choice.Name + 'Windows'
    $params = @{ WindowsRoot=$source; ReportParent=$dest; SkipSignatures=$SkipSignatures }
    if ($efiRoot) { $params.EfiRoot = $efiRoot }
    if ($InstalledDriveLetter) { $params.InstalledDriveLetter = $InstalledDriveLetter }
    Write-Host "Checking $source offline. This can take a few minutes..."
    $report = & (Join-Path $PSScriptRoot 'Invoke-OfflineBootAudit.ps1') @params
    $summary = Join-Path $report 'report.txt'
    Write-Host ''
    Get-Content -LiteralPath $summary | ForEach-Object { Write-Host $_ }
    Write-Host ''
    Write-Host "SCAN FINISHED. Review coverage above; this is not a clean bill of health." -ForegroundColor Cyan
    Write-Host "RAM report: $report"
    Write-Host 'To keep it, copy that directory to separate trusted media before shutting down. Do not save it to the target.'
} catch {
    $msg = $_.Exception.Message -replace '[\p{Cc}\p{Cf}]',' '
    Write-Host "SCAN FAILED: $msg" -ForegroundColor Red
    exit 1
} finally {
    if ($aliasName) {
        if (-not [OfflineBootPe.VolumeAlias]::DefineDosDevice(15,$aliasName,$aliasTarget)) {
            Write-Warning 'The temporary EFI alias could not be released. It disappears when the RAM environment shuts down.'
        }
    }
}
