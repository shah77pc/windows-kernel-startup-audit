#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MediaDirectory,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [string]$QemuImg = 'C:\Program Files\qemu\qemu-img.exe'
)
$ErrorActionPreference = 'Stop'
$media = (Resolve-Path -LiteralPath $MediaDirectory).ProviderPath
if ($media -notmatch '^[A-Za-z]:\\[^\\]' -or -not (Test-Path -LiteralPath (Join-Path $media 'EFI\Boot\bootx64.efi') -PathType Leaf) -or
    -not (Test-Path -LiteralPath (Join-Path $media 'sources\boot.wim') -PathType Leaf)) { throw 'Pass the generated WinPE media directory, not a drive root.' }
$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDirectory)
if ($work -notmatch '^[A-Za-z]:\\[^"\r\n]+$' -or (Test-Path -LiteralPath $work)) { throw 'WorkDirectory must be a new local directory.' }
if ($work.StartsWith($media.TrimEnd('\') + '\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Put WorkDirectory outside the media tree.' }
$qemu = (Resolve-Path -LiteralPath $QemuImg).ProviderPath
$null = [IO.Directory]::CreateDirectory($work)
$vhdx = Join-Path $work 'build-only.vhdx'
$raw = Join-Path $work 'OfflineBootAudit-amd64-usb.img'
# DiskPart is limited to creating this new named file. Never SELECT or format
# a physical disk. A QEMU-created VHDX may be marked sparse, which Windows
# refuses to attach; use the native Windows virtual disk file creator instead.
if ($vhdx -match '[^\u0020-\u007e]') { throw 'Use an ASCII WorkDirectory for the DiskPart script.' }
$create = Join-Path $work 'create-virtual-file.txt'
[IO.File]::WriteAllText($create, (('create vdisk file="{0}" maximum=1024 type=expandable' -f $vhdx) + "`r`nexit`r`n"), [Text.Encoding]::ASCII)
& "$env:SystemRoot\System32\diskpart.exe" /s $create
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $vhdx -PathType Leaf)) { throw "New VHDX creation failed ($LASTEXITCODE)." }
$mounted = $false
try {
    $image = Mount-DiskImage -ImagePath $vhdx -Access ReadWrite -NoDriveLetter -PassThru
    $mounted = $true
    $disks = @($image | Get-Disk)
    if ($disks.Count -ne 1) { throw 'Could not uniquely identify the new file-backed disk; stopping before formatting.' }
    $d = $disks[0]
    if ([string]$d.BusType -ne 'File Backed Virtual' -or $d.IsBoot -or $d.IsSystem -or $d.IsReadOnly -or
        $d.PartitionStyle -ne 'RAW' -or $d.Size -ne 1GB -or $image.ImagePath -ine $vhdx -or
        $image.DevicePath -ine ('\\.\PhysicalDrive' + $d.Number)) {
        throw 'Safety check failed. No disk will be initialized.'
    }
    $null = Initialize-Disk -InputObject $d -PartitionStyle GPT -Confirm:$false
    $p = New-Partition -DiskNumber $d.Number -UseMaximumSize -AssignDriveLetter
    if ($p.DiskNumber -ne $d.Number -or $p.DriveLetter -notmatch '^[A-Za-z]$') { throw 'Virtual partition did not acquire its own drive letter.' }
    $null = Format-Volume -Partition $p -FileSystem FAT32 -NewFileSystemLabel BOOT_AUDIT -Confirm:$false
    $check = Get-Partition -DriveLetter $p.DriveLetter
    if ($check.DiskNumber -ne $d.Number -or $check.PartitionNumber -ne $p.PartitionNumber) { throw 'Virtual partition changed, aborting.' }
    $dest = [string]$p.DriveLetter + ':\'
    foreach ($item in Get-ChildItem -LiteralPath $media -Force) { Copy-Item -LiteralPath $item.FullName -Destination $dest -Recurse -Force }
    foreach ($required in 'EFI\Boot\bootx64.efi','sources\boot.wim') {
        $original = (Get-FileHash -LiteralPath (Join-Path $media $required)).Hash
        if ((Get-FileHash -LiteralPath (Join-Path $dest $required)).Hash -ne $original) { throw "VHDX verification failed for $required" }
    }
    Set-Partition -InputObject $check -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
} finally {
    if ($mounted) { Dismount-DiskImage -ImagePath $vhdx -Confirm:$false }
}
& $qemu convert -f vhdx -O raw $vhdx $raw
if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $raw).Length -ne 1GB) { throw "Raw USB image creation failed ($LASTEXITCODE)." }
$sum = Get-FileHash -LiteralPath $raw -Algorithm SHA256
$sum.Hash.ToLowerInvariant() + ' *' + [IO.Path]::GetFileName($raw) | Set-Content -LiteralPath "$raw.sha256" -Encoding ASCII
$sum
