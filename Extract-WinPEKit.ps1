#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AddOnInstallers,
    [Parameter(Mandatory)][string]$Destination
)
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $AddOnInstallers).ProviderPath
$dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if ($dest -notmatch '^[a-z]:\\[^"\r\n]+$' -or (Test-Path -LiteralPath $dest)) {
    throw 'Destination must be a new local directory.'
}
$name = @(
    'Windows PE Boot Files (DesktopEditions)-x86_en-us.msi',
    'Windows PE wims (DesktopEditions)-x86_en-us.msi',
    'Windows PE Optional Packages (DesktopEditions)-x86_en-us.msi'
)
$packages = @($name | ForEach-Object {
    $path = Join-Path $source $_
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'Microsoft Corporation') {
        throw "The Windows PE MSI is not verified as Microsoft-signed: $path"
    }
    $path
})
$null = [IO.Directory]::CreateDirectory($dest)
for ($i = 0; $i -lt $packages.Count; $i++) {
    $package = $packages[$i]
    $target = Join-Path $dest ("package-$i")
    $log = Join-Path $dest ("extract-$i.log")
    $args = '/a "{0}" TARGETDIR="{1}" /qn /norestart /l*v "{2}"' -f $package,$target,$log
    Write-Output "Extracting $([IO.Path]::GetFileName($package)) (administrative image only)."
    $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $args -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "MSI extraction failed ($($process.ExitCode)); see $log" }
}
Get-ChildItem -LiteralPath $dest -Recurse -File | Where-Object Name -in 'winpe.wim','WinPE-PowerShell.cab','efisys_noprompt_EX.bin','bootmgfw_EX.efi' | Select-Object -ExpandProperty FullName
