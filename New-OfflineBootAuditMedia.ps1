#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WinPeWim,
    [Parameter(Mandatory)][string]$BaseMedia,
    [Parameter(Mandatory)][string]$OptionalComponents,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [string]$Dism = "$env:SystemRoot\System32\Dism.exe",
    [string]$OffRegDll,
    [switch]$OpticalIso2011,
    [string]$Oscdimg
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Run in native x64 Windows PowerShell.' }
function Existing([string]$Path,[string]$Kind) {
    if (-not (Test-Path -LiteralPath $Path -PathType $Kind)) { throw "Required $Kind not found: $Path" }
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ($resolved -notmatch '^[A-Za-z]:\\') { throw "Use local trusted build inputs: $resolved" }
    return $resolved
}
function Assert-MicrosoftSigned([string]$Path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
        throw "Build input is not verified as Microsoft signed: $Path ($($sig.Status))"
    }
}
$WinPeWim = Existing $WinPeWim Leaf
$BaseMedia = Existing $BaseMedia Container
$OptionalComponents = Existing $OptionalComponents Container
$Dism = Existing $Dism Leaf
Assert-MicrosoftSigned $Dism
if ($OpticalIso2011) {
    if (-not $Oscdimg) { throw 'Supply the signed ADK Oscdimg executable for -OpticalIso2011.' }
    $Oscdimg = Existing $Oscdimg Leaf
    Assert-MicrosoftSigned $Oscdimg
}
if ($OffRegDll) { $OffRegDll = Existing $OffRegDll Leaf; Assert-MicrosoftSigned $OffRegDll }
$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDirectory)
if ($work -notmatch '^[A-Za-z]:\\[^#,"\r\n]+$' -or (Test-Path -LiteralPath $work)) {
    throw 'WorkDirectory must be a new, non-root local directory, without # or commas. Use a drive with at least 15 GB free.'
}
$packages = @('WMI','NetFx','Scripting','PowerShell','StorageWMI','SecureStartup') | ForEach-Object {
    Existing (Join-Path $OptionalComponents "WinPE-$_.cab") Leaf
    Existing (Join-Path $OptionalComponents "en-us\WinPE-${_}_en-us.cab") Leaf
}
$payload = @('Start-OfflineBootAudit.ps1','Invoke-OfflineBootAudit.ps1','OfflineRegistry.cs','WinPE-NoNetwork.xml')
foreach ($n in $payload) {
    $p = Existing (Join-Path $PSScriptRoot $n) Leaf
    if ($n -like '*.ps1') {
        $tokens = $null; $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($p,[ref]$tokens,[ref]$errors)
        if ($errors.Count) { throw "PowerShell parse error in ${n}: $($errors[0].Message)" }
    }
}
$mount = Join-Path $work 'mount'
$scratch = Join-Path $work 'scratch'
$media = Join-Path $work 'media'
$stage = Join-Path $work 'payload'
$log = Join-Path $work 'dism.log'
$iso = Join-Path $work 'OfflineBootAudit-amd64-uefi-2011.iso'
$partialIso = Join-Path $work 'building.iso'
$wim = Join-Path $work 'custom.wim'
$bootWim = Join-Path $media 'sources\boot.wim'
$null = [IO.Directory]::CreateDirectory($mount)
$null = [IO.Directory]::CreateDirectory($scratch)
$null = [IO.Directory]::CreateDirectory($stage)
foreach ($n in $payload) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $n) -Destination $stage }
function Invoke-Dism([string[]]$Options) {
    & $Dism /English "/LogPath:$log" "/ScratchDir:$scratch" @Options
    if ($LASTEXITCODE -ne 0) { throw "DISM exit ${LASTEXITCODE}; see $log" }
}
$info = @(Invoke-Dism @('/Get-WimInfo',"/WimFile:$WinPeWim",'/Index:1')) -join "`n"
if ($info -notmatch '(?im)^Architecture\s*:\s*x64\s*$' -or $info -notmatch '(?im)^Edition\s*:\s*WindowsPE\s*$') {
    throw 'Index 1 must be Microsoft amd64 Windows PE (not the installed Windows or a Setup WIM).'
}
Copy-Item -LiteralPath $BaseMedia -Destination $media -Recurse
$null = [IO.Directory]::CreateDirectory((Split-Path -Parent $bootWim))
if (Test-Path -LiteralPath $bootWim) { Remove-Item -LiteralPath $bootWim -Force }
Copy-Item -LiteralPath $WinPeWim -Destination $wim
[IO.File]::SetAttributes($wim,[IO.FileAttributes]::Normal)
$mounted = $false
try {
    Invoke-Dism @('/Mount-Image',"/ImageFile:$wim",'/Index:1',"/MountDir:$mount")
    $mounted = $true
    foreach ($package in $packages) { Invoke-Dism @("/Image:$mount",'/Add-Package',"/PackagePath:$package",'/NoRestart') }
    Invoke-Dism @("/Image:$mount",'/Set-ScratchSpace:256')
    $win = Join-Path $mount 'Windows'
    $system = Join-Path $win 'System32'
    $offline = Join-Path $system 'offreg.dll'
    if (-not (Test-Path -LiteralPath $offline -PathType Leaf)) {
        if (-not $OffRegDll) { throw 'WinPE lacks offreg.dll. Supply the Microsoft Windows SDK x64 redistributable with -OffRegDll.' }
        Copy-Item -LiteralPath $OffRegDll -Destination $offline
    }
    if (-not (Test-Path -LiteralPath (Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe') -PathType Leaf)) {
        throw 'WinPE PowerShell was not staged.'
    }
    Copy-Item -LiteralPath $stage -Destination (Join-Path $mount 'BootAudit') -Recurse
    $startup = @'
@echo off
setlocal
cd /d "%SystemDrive%\BootAudit"
echo Starting the custom offline boot checker. Installed Windows is not running.
"%SystemRoot%\System32\wpeinit.exe" -unattend:"%SystemDrive%\BootAudit\WinPE-NoNetwork.xml"
if errorlevel 1 (
    echo WinPE hardware initialization failed; no scan started.
    exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%SystemDrive%\BootAudit\Start-OfflineBootAudit.ps1"
'@
    [IO.File]::WriteAllText((Join-Path $system 'startnet.cmd'),(($startup -replace '\r?\n',"`r`n") + "`r`n"),[Text.Encoding]::ASCII)
    $bootMode = if ($OpticalIso2011) { '2011' } else { '2023' }
    if ($OpticalIso2011) {
        $efiImage = Join-Path $work 'efi-boot.bin'
        $efiSource = Join-Path $win 'Boot\DVD\EFI\en-US\efisys_noprompt.bin'
        Copy-Item -LiteralPath $efiSource -Destination $efiImage
        $manager = Join-Path $win 'Boot\EFI\bootmgfw.efi'
        $rootManager = Join-Path $win 'Boot\EFI\bootmgr.efi'
    } else {
        $manager = Join-Path $win 'Boot\EFI_EX\bootmgfw_EX.efi'
        $rootManager = $manager
    }
    Assert-MicrosoftSigned $manager
    $fw = Join-Path $media 'EFI\Boot'
    $null = [IO.Directory]::CreateDirectory($fw)
    Copy-Item -LiteralPath $manager -Destination (Join-Path $fw 'bootx64.efi') -Force
    Copy-Item -LiteralPath $manager -Destination (Join-Path $media 'EFI\Microsoft\Boot\bootmgfw.efi') -Force
    Copy-Item -LiteralPath $rootManager -Destination (Join-Path $media 'bootmgr.efi') -Force
    if (-not (Test-Path -LiteralPath (Join-Path $media 'Boot\boot.sdi') -PathType Leaf)) {
        $sdi = Join-Path $win 'Boot\DVD\EFI\boot.sdi'
        if (-not (Test-Path -LiteralPath $sdi -PathType Leaf)) { $sdi = Join-Path $win 'Boot\DVD\PCAT\boot.sdi' }
        Copy-Item -LiteralPath $sdi -Destination (Join-Path $media 'Boot\boot.sdi')
    }
    Invoke-Dism @('/Unmount-Image',"/MountDir:$mount",'/Commit')
    $mounted = $false
} finally {
    if ($mounted) {
        try { Invoke-Dism @('/Unmount-Image',"/MountDir:$mount",'/Discard') }
        catch { Write-Warning "Could not discard the WIM mounted at $mount. See $log and unmount only that path." }
    }
}
Invoke-Dism @('/Export-Image',"/SourceImageFile:$wim",'/SourceIndex:1',"/DestinationImageFile:$bootWim",'/Compress:max','/Bootable','/CheckIntegrity')
if ($OpticalIso2011) {
    & $Oscdimg "-bootdata:1#pEF,e,b$efiImage" -m -o -u1 -udfver102 -lBOOT_AUDIT $media $partialIso
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $partialIso -PathType Leaf)) { throw "Oscdimg failed ($LASTEXITCODE)." }
    Move-Item -LiteralPath $partialIso -Destination $iso
    $checksum = Get-FileHash -LiteralPath $iso -Algorithm SHA256
    $checksum.Hash.ToLowerInvariant() + ' *' + [IO.Path]::GetFileName($iso) | Set-Content -LiteralPath "$iso.sha256" -Encoding ASCII
} else { $iso = $null; $checksum = $null }
[pscustomobject]@{ Iso=$iso; SHA256=$checksum.Hash; UefiBootManagerCA=$bootMode; UsbSourceTree=$media } | Format-List
