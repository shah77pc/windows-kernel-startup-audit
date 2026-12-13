#requires -Version 5.1
param([string]$ReportDirectory)
$ErrorActionPreference = 'Stop'
function Assert($Condition,[string]$Name) { if (-not $Condition) { throw "Failed: $Name" }; "PASS: $Name" }

# Load only the pure/helper functions from the actual script, not its inventory top level.
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-KernelStartupAudit.ps1'
$tokens = $null; $problems = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$problems)
Assert ($problems.Count -eq 0) 'PowerShell script parses'
foreach ($node in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Resolve-ImagePath','Get-LocalFile','Read-LastBootLogSection' },$true)) {
    . ([scriptblock]::Create($node.Extent.Text))
}
$windowsDir = [IO.Directory]::GetParent([Environment]::SystemDirectory).FullName
$deviceMap = @{ '\Device\HarddiskVolume999' = $windowsDir.Substring(0,2) }
$diskPath = Join-Path $windowsDir 'System32\drivers\disk.sys'
Assert ((Resolve-ImagePath '\SystemRoot\System32\drivers\disk.sys' '').Path -eq $diskPath) 'SystemRoot path'
Assert ((Resolve-ImagePath "\??\$diskPath" '').Path -eq $diskPath) 'NT DOS prefix'
Assert ((Resolve-ImagePath "\\?\$diskPath" '').Path -eq $diskPath) 'Extended local DOS prefix'
Assert ((Resolve-ImagePath ("\Device\HarddiskVolume999" + $diskPath.Substring(2)) '').Path -eq $diskPath) 'Mapped NT volume path'
Assert ((Resolve-ImagePath '' 'disk').Path -eq $diskPath) 'Default service driver path'
Assert ((Resolve-ImagePath ('"' + $diskPath + '"') '').Path -eq $diskPath) 'Quoted path'
Assert (-not (Resolve-ImagePath '\??\UNC\host\share\file.sys' '').Path) 'UNC is not read'
Assert (-not (Resolve-ImagePath '\Device\Unknown\file.sys' '').Path) 'Unknown device path is not read'
Assert (-not (Resolve-ImagePath ($diskPath + ':stream') '').Path) 'Alternate stream is not read'
Assert (-not (Resolve-ImagePath 'C:\Temp\..\NUL.sys' '').Path) 'Ambiguous path is not read'
Assert (-not (Resolve-ImagePath 'C:\Temp\NUL.sys' '').Path) 'DOS device name is not read'
Assert ((Get-LocalFile (Join-Path $windowsDir "System32\drivers\$([Guid]::NewGuid()).sys")).State -eq 'Missing') 'Absent file is reported as missing'

$boot = Read-LastBootLogSection @(
    'Microsoft (R) Windows (R) Version 10.0 (Build 26200)',
    'BOOTLOG_LOADED \SystemRoot\System32\drivers\old.sys',
    'Microsoft (R) Windows (R) Version 10.0 (Build 26200)',
    'BOOTLOG_LOADED \SystemRoot\System32\drivers\disk.sys',
    'BOOTLOG_NOT_LOADED \SystemRoot\System32\drivers\test.sys'
)
Assert ($boot.FoundHeader -and $boot.Rows.Count -eq 2) 'Boot log returns only the last recognizable section'
Assert ($boot.Rows[0].Kind -eq 'BootLogLoaded' -and $boot.Rows[0].Path -match '\\disk\.sys$' -and $boot.Rows[1].Kind -eq 'BootLogNotLoaded') 'Boot loaded and not-loaded are distinct'
Assert (-not (Read-LastBootLogSection @('BOOTLOG_LOADED unrelated.sys')).FoundHeader) 'Unattributed boot log is not accepted'

if ($ReportDirectory) {
    $report = Get-Content -LiteralPath (Join-Path $ReportDirectory 'audit.json') -Raw | ConvertFrom-Json
    Assert ($report.Summary.PSAPIImages -eq @($report.LoadedImages).Count) 'PSAPI count matches structured report'
    Assert ($report.Summary.RegisteredFileSystemFilters -eq @($report.Minifilters).Count) 'Filter count matches structured report'
    Assert ($report.Summary.BootStart -eq @($report.Drivers | Where-Object { $null -ne $_.Start -and $_.Start -eq 0 }).Count) 'Boot configuration count agrees'
    Assert ($report.Summary.ReportedBootFailures -eq @($report.Evidence | Where-Object Evidence -eq 'BootOrSystemStartDidNotLoad').Count) 'SCM boot non-loads counted separately'
    Assert ($report.Summary.DriverInstallEvents -eq @($report.Evidence | Where-Object Evidence -eq 'DriverServiceInstallRecord').Count) 'Install records not conflated with loads'
    $modulePath = @{}; foreach ($image in $report.LoadedImages) { if ($image.ImagePath) { $modulePath[$image.ImagePath] = $true } }
    foreach ($driver in ($report.Drivers | Where-Object KernelImageMatch -eq 'ExactPath')) {
        if (-not $modulePath.ContainsKey($driver.ImagePath)) { throw "Inconsistent exact image path: $($driver.Service)" }
    }
    'PASS: every exact-path match has a corresponding loaded image record'
}
