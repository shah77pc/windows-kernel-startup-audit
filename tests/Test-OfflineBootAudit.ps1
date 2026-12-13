#requires -Version 5.1
[CmdletBinding()]
param([switch]$TestBcd)

$ErrorActionPreference = 'Stop'
function Assert($Condition,[string]$Name) { if (-not $Condition) { throw "Failed: $Name" }; Write-Output "PASS: $Name" }
function Read-Audit([string]$Directory) { Get-Content -LiteralPath (Join-Path $Directory 'audit.json') -Raw | ConvertFrom-Json }
function Find-Row($Audit,[string]$Kind,[string]$Name) {
    $rows = @($Audit.Inventory | Where-Object { $_.Kind -eq $Kind -and $_.Name -eq $Name })
    if ($rows.Count -ne 1) { throw "Expected one $Kind / $Name row, found $($rows.Count)." }
    return $rows[0]
}
function Source-Snapshot($Fixture) {
    foreach ($parent in @($Fixture.TargetVolumeRoot,$Fixture.EfiRoot)) {
        Get-ChildItem -LiteralPath $parent -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
            $_.FullName + ' ' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
        }
    }
}

$main = Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-OfflineBootAudit.ps1'
$create = Join-Path $PSScriptRoot 'New-OfflineBootAuditFixture.ps1'
$root = Join-Path $env:TEMP ('offline-boot-test-' + [Guid]::NewGuid().ToString('N'))
$fixture = & $create -FixtureDirectory $root
try {
    $before = @(Source-Snapshot $fixture)
    $output = & $main -WindowsRoot $fixture.WindowsRoot -EfiRoot $fixture.EfiRoot -InstalledDriveLetter C -ReportParent $fixture.ReportParent -SkipSignatures
    Assert ($output -is [string] -and [IO.Directory]::Exists($output)) 'new report directory returned'
    $audit = Read-Audit $output
    Assert ($audit.ControlSetSelection.Current -eq 1 -and $audit.ControlSetSelection.Default -eq 1 -and $audit.ControlSetSelection.LastKnownGood -eq 2 -and $audit.ControlSets.Count -eq 2) 'offline control-set selection and recovery set read'
    Assert ($audit.Coverage.RecordedLoads -like 'Not collected*') 'nothing is labelled a recorded boot load'
    $net = Find-Row $audit 'DriverService' 'NetExample'
    Assert ($net.Start -eq 0 -and $net.ControlSetRole -eq 'Current; Default' -and $net.EarlyCandidate -and $net.FileState -eq 'Present' -and $net.Sha256 -match '^[0-9A-F]{64}$' -and -not $net.Reasons) 'boot driver mapped and hashed without a spurious flag'
    $temp = Find-Row $audit 'DriverService' 'TempExample'
    Assert ($temp.Path -eq (Join-Path $fixture.TargetVolumeRoot 'Users\Fixture\AppData\Local\Temp\odd.sys') -and $temp.FileState -eq 'Present' -and $temp.Reasons -match 'UserOrTemporaryImagePath') 'installed C: maps to the offline tree and a temp path is flagged'
    $missing = Find-Row $audit 'DriverService' 'MissingExample'
    Assert ($missing.FileState -eq 'Missing' -and $missing.Resolution -eq 'Inferred default driver path' -and $missing.Reasons -match 'ReferencedOrExpectedFileMissing') 'missing boot driver inferred and queued for review'
    $auto = Find-Row $audit 'AutomaticService' 'AutoExample'
    Assert ($auto.Path -eq (Join-Path $fixture.WindowsRoot 'System32\example.exe') -and $auto.FileState -eq 'Present') 'SCM service executable separated from arguments without running it'
    $unc = Find-Row $audit 'DriverService' 'UncExample'
    Assert (-not $unc.Path -and $unc.Resolution -eq 'DeviceUncOrAmbiguousPathNotOpened' -and $unc.Reasons -match 'DeviceUncOrAmbiguousPathNotOpened') 'UNC path recorded, never followed'
    $disabled = Find-Row $audit 'DriverService' 'DisabledExample'
    Assert (-not $disabled.EarlyCandidate -and -not $disabled.Reasons) 'missing disabled driver does not generate an early-start warning'
    $recovery = Find-Row $audit 'DriverService' 'RecoveryOnly'
    Assert ($recovery.ControlSetRole -eq 'LastKnownGood' -and $recovery.Location -like 'ControlSet002*') 'recovery driver is explicitly marked as a different control set'
    $bootCommands = @($audit.Inventory | Where-Object { $_.Kind -eq 'EarlyCommand' -and $_.Name -eq 'BootExecute' })
    Assert ($bootCommands.Count -eq 2 -and @($bootCommands | Where-Object { -not $_.Reasons -and $_.ConfiguredValue -eq 'autocheck autochk *' }).Count -eq 1 -and @($bootCommands | Where-Object { $_.Reasons -eq 'NonDefaultEarlyCommand' -and $_.ConfiguredValue -eq $fixture.NovelBootExecute }).Count -eq 1) 'both BootExecute values preserved, only non-default one flagged'
    $vendor = Find-Row $audit 'EfiExecutable' 'EFI\Vendor\ThirdParty.efi'
    Assert ($vendor.Sha256 -match '^[0-9A-F]{64}$' -and $vendor.Reasons -match 'OtherVendorOrCustomEfiPath') 'third-party EFI binary hashed and identified for review'
    Assert ($audit.Coverage.Bcd -like 'Not read: Missing*') 'missing EFI BCD is not treated as verified'
    $review = @(Import-Csv -LiteralPath (Join-Path $output 'review.csv'))
    Assert ($review.Count -eq @($audit.Inventory | Where-Object Reasons).Count -and $review.Name -contains 'TempExample') 'triage CSV matches the flagged JSON records'

    $userOutput = & $main -WindowsRoot $fixture.WindowsRoot -InstalledDriveLetter C -UserHivePath $fixture.UserHivePath -ReportParent $fixture.ReportParent -SkipSignatures
    $userAudit = Read-Audit $userOutput
    $logon = Find-Row $userAudit 'UserLogonScript' 'UserInitMprLogonScript'
    Assert ($userAudit.Coverage.UserLogonScript -like '*1/1 selected*' -and $logon.ConfiguredValue -eq $fixture.LogonScript -and $logon.FileState -eq 'Present' -and $logon.Reasons -eq 'ConfiguredUserLogonScript') 'selected offline user hive exposes logon lead without presenting it as an actual process start'

    $output2 = & $main -WindowsRoot $fixture.WindowsRoot -ReportParent $fixture.ReportParent -SkipSignatures
    $audit2 = Read-Audit $output2
    $noMapping = Find-Row $audit2 'DriverService' 'TempExample'
    Assert ($noMapping.Resolution -eq 'InstalledDriveLetterNotProvided' -and -not $noMapping.Path -and $audit2.Coverage.EfiPartition -eq 'Not supplied') 'omitted installed mapping and EFI selection leave explicit gaps'

    $failed = $false
    try { $null = & $main -WindowsRoot $fixture.WindowsRoot -ReportParent $fixture.TargetVolumeRoot -SkipSignatures }
    catch { $failed = $_.Exception.Message -like 'Put reports on separate known-clean media*' }
    Assert $failed 'refuses a report directory under the selected target tree'
    $failed = $false
    try { $null = & $main -WindowsRoot $env:SystemRoot -ReportParent $fixture.ReportParent -SkipSignatures }
    catch { $failed = $_.Exception.Message -like 'The running Windows installation is not an offline source*' }
    Assert $failed 'refuses to pass off the running OS as offline'
    Assert (-not (Compare-Object -ReferenceObject $before -DifferenceObject @(Source-Snapshot $fixture))) 'the offline scans added no source files and changed no source file bytes'

    if ($TestBcd) {
        # Explicitly create and edit a new synthetic store under the fixture; never the system BCD.
        $bcd = Join-Path $fixture.EfiRoot 'EFI\Microsoft\Boot\BCD'
        $edit = Join-Path ([Environment]::SystemDirectory) 'bcdedit.exe'
        & $edit /createstore $bcd | Out-Null; if ($LASTEXITCODE) { throw 'Could not create synthetic BCD' }
        & $edit /store $bcd /create '{bootmgr}' /d 'Synthetic offline fixture' | Out-Null; if ($LASTEXITCODE) { throw 'Could not create test BCD object' }
        & $edit /store $bcd /set '{bootmgr}' bootdebug on | Out-Null; if ($LASTEXITCODE) { throw 'Could not set test marker in disposable BCD' }
        $bcdSnapshot = @(Source-Snapshot $fixture)
        $bcdReport = & $main -WindowsRoot $fixture.WindowsRoot -EfiRoot $fixture.EfiRoot -ReportParent $fixture.ReportParent -SkipSignatures
        $bcdAudit = Read-Audit $bcdReport
        Assert ($bcdAudit.Coverage.Bcd -like 'Enumerated a copy*') 'synthetic BCD successfully decoded from an explicit copy'
        Assert (-not (Compare-Object -ReferenceObject $bcdSnapshot -DifferenceObject @(Source-Snapshot $fixture))) 'BCD enumeration leaves source files unchanged'
        $bcdText = Get-Content -LiteralPath (Join-Path $bcdReport 'bcd-enumeration.txt') -Raw
        if ($bcdText -match '(?im)^\s*bootdebug\s+Yes\b') {
            $option = Find-Row $bcdAudit 'BcdOption' 'bootdebug'
            Assert ($option.Reasons -eq 'BootSecurityOptionForReview' -and $option.Location -eq '{9dea862c-5cdd-4e70-acc1-f32b344d4795}') 'recognized BCD option is bound to the correct BCD object and flagged'
        }
        Assert (-not (Get-ChildItem -LiteralPath $bcdReport -Filter 'BCD.working-copy*')) 'BCD working files do not remain in the report'
    }

    # Change only the disposable fixture to exercise the incomplete/dirty-hive branch.
    $bytes = [IO.File]::ReadAllBytes($fixture.SystemHivePath)
    $bytes[4] = $bytes[4] -bxor 1
    [IO.File]::WriteAllBytes($fixture.SystemHivePath,$bytes)
    $dirty = Read-Audit (& $main -WindowsRoot $fixture.WindowsRoot -ReportParent $fixture.ReportParent -SkipSignatures)
    Assert ($dirty.Coverage.OfflineSystemHive -like '*hive is dirty*' -and @($dirty.Inventory | Where-Object Kind -eq 'DriverService').Count -eq 0) 'dirty hive is a coverage gap, not a clean scan'
} finally {
    [IO.Directory]::Delete($root,$true)
}
