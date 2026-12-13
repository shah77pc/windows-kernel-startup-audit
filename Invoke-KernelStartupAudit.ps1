#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [ValidateRange(0,365)][int]$InstallHistoryDays = 30,
    [switch]$SkipFileChecks
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)) {
    throw 'Use native 64-bit Windows PowerShell on a 64-bit Windows installation.'
}
$systemDir = [Environment]::SystemDirectory
$windowsDir = [IO.Directory]::GetParent($systemDir).FullName
if (-not $OutputDirectory) {
    $id = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,6)
    $OutputDirectory = Join-Path (Join-Path $PSScriptRoot 'reports') $id
}
$reportDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if ($reportDir -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($reportDir.Substring(0,3)).DriveType -ne 'Fixed') {
    throw 'Use a directory on a local fixed drive for audit output.'
}
if (Test-Path -LiteralPath $reportDir) { throw "Output path already exists: $reportDir" }
$null = [IO.Directory]::CreateDirectory($reportDir)
$coverage = [ordered]@{}
$startedAt = [DateTime]::UtcNow
$bootUtc = $null
$os = $null
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption,BuildNumber,LastBootUpTime
    if (-not $os.LastBootUpTime) { throw 'LastBootUpTime is unavailable' }
    $bootUtc = ([DateTime]$os.LastBootUpTime).ToUniversalTime()
    $coverage.BootClock = 'Win32_OperatingSystem.LastBootUpTime'
} catch { $coverage.BootClock = 'Unavailable: ' + $_.Exception.Message }

$nativeOk = $false
$deviceMap = @{}
try {
    if (-not ('KernelStartupAudit.Native' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'Native.cs') }
    $nativeOk = $true
    foreach ($drive in [IO.DriveInfo]::GetDrives()) {
        if ($drive.DriveType -ne 'Fixed') { continue }
        $letter = $drive.Name.Substring(0,2)
        $ntName = [KernelStartupAudit.Native]::DeviceForDrive($letter)
        if ($ntName -match '^\\Device\\HarddiskVolume\d+$' -and -not $deviceMap.ContainsKey($ntName)) { $deviceMap[$ntName] = $letter }
    }
    $coverage.DevicePaths = "Mapped $($deviceMap.Count) local NT volumes"
} catch { $coverage.DevicePaths = 'Partial or unavailable: ' + $_.Exception.Message }

function Resolve-ImagePath([string]$Raw, [string]$ServiceName) {
    $text = $Raw.Trim()
    $method = 'Configured or reported path'
    if (-not $text) {
        if (-not $ServiceName) { return @{ Path=$null; Method='No path supplied' } }
        if ($ServiceName -match '[\\/:]' -or $ServiceName -in '.','..') { return @{ Path=$null; Method='Unsafe service name for default path' } }
        $text = 'System32\drivers\' + $ServiceName + '.sys'
        $method = 'Default service path (inferred)'
    }
    if ($text -match '^"([^"\r\n]+)"$') { $text = $Matches[1] }
    $text = [Environment]::ExpandEnvironmentVariables($text).Replace('/','\')
    if ($text -match '^(?:\\\?\?\\|\\\\\?\\|\\DosDevices\\)(.*)$') { $text = $Matches[1] }
    if ($text -match '^\\SystemRoot\\(.*)$') { $text = $windowsDir + '\' + $Matches[1] }
    elseif ($text -match '^System32\\') { $text = $windowsDir + '\' + $text }
    elseif ($text -match '^(\\Device\\HarddiskVolume\d+)(\\.*)$' -and $deviceMap.ContainsKey($Matches[1])) {
        $text = $deviceMap[$Matches[1]] + $Matches[2]
    }
    # Do not follow UNC paths, NT device objects, alternate data streams, wildcards, or ambiguous relative paths.
    if ($text -notmatch '^[A-Za-z]:\\.+' -or $text.Substring(3) -match '[\x00-\x1f\x7f<>:"|?*]' -or $text -match '%[^%]+%') {
        return @{ Path=$null; Method='Unresolved or nonlocal path; not opened' }
    }
    foreach ($component in ($text.Substring(3) -split '\\')) {
        if (-not $component -or $component -match '[. ]$' -or $component -match '^(?:CON|PRN|AUX|NUL|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3]|CONIN\$|CONOUT\$)(?:\.|$)') {
            return @{ Path=$null; Method='Ambiguous path component; not opened' }
        }
    }
    try { return @{ Path=[IO.Path]::GetFullPath($text); Method=$method } }
    catch { return @{ Path=$null; Method='Invalid file path; not opened' } }
}

function Get-LocalFile([string]$Path) {
    try {
        $root = $Path.Substring(0,3)
        if ([IO.DriveInfo]::new($root).DriveType -ne 'Fixed') { return @{ State='SkippedNonFixedDrive'; Item=$null } }
        $partPath = $root
        foreach ($component in ($Path.Substring(3) -split '\\')) {
            $partPath = [IO.Path]::Combine($partPath,$component)
            if ([IO.File]::GetAttributes($partPath) -band [IO.FileAttributes]::ReparsePoint) { return @{ State='SkippedReparsePoint'; Item=$null } }
        }
        $item = [IO.FileInfo]::new($Path)
        if ($item.Attributes -band [IO.FileAttributes]::Directory) { return @{ State='NotAFile'; Item=$null } }
        return @{ State='Present'; Item=$item }
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $reason = if ($ex -is [IO.FileNotFoundException] -or $ex -is [IO.DirectoryNotFoundException]) { 'Missing' } else { 'ReadError' }
        return @{ State=$reason; Item=$null; Detail=$ex.Message }
    }
}

$fileCache = @{}
function Read-FileEvidence([string]$Path) {
    if (-not $Path) { return $null }
    if ($fileCache.ContainsKey($Path)) { return $fileCache[$Path] }
    $row = [pscustomobject][ordered]@{
        Path=$Path; State='NotChecked'; Bytes=$null; LastWriteUtc=$null; Sha256=$null; Signature='NotChecked';
        SignatureType=$null; Signer=$null; IsOSBinary=$null; FileVersionCompany=$null; OriginalFileName=$null; Detail=$null
    }
    $fileCache[$Path] = $row
    if ($SkipFileChecks) { return $row }
    $checked = Get-LocalFile $Path
    $row.State = $checked.State
    if ($checked.ContainsKey('Detail')) { $row.Detail = $checked.Detail }
    if ($checked.State -ne 'Present') { return $row }
    try {
        $item = $checked.Item
        $row.Bytes = $item.Length
        $row.LastWriteUtc = $item.LastWriteTimeUtc.ToString('o')
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        $row.FileVersionCompany = $version.CompanyName
        $row.OriginalFileName = $version.OriginalFilename
        if ($row.Bytes -gt 256MB) { $row.Detail = 'Signature and hash skipped for file over 256 MiB'; return $row }
        # Windows validates catalog-signed as well as embedded-signed files.
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path
            $row.Signature = [string]$sig.Status
            $row.SignatureType = [string]$sig.SignatureType
            $row.IsOSBinary = $sig.IsOSBinary
            if ($sig.SignerCertificate) { $row.Signer = $sig.SignerCertificate.Subject }
            if ($row.Signature -ne 'Valid') { $row.Detail = $sig.StatusMessage }
        } catch { $row.Signature = 'CheckError'; $row.Detail = $_.Exception.Message }
        try { $row.Sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
        catch { $row.Detail = ($row.Detail + '; SHA256: ' + $_.Exception.Message).TrimStart(';',' ') }
        $item.Refresh()
        if (-not $item.Exists -or $item.Length -ne $row.Bytes -or $item.LastWriteTimeUtc.ToString('o') -ne $row.LastWriteUtc) {
            $row.State = 'ChangedDuringRead'
            $row.Detail = 'File changed while reading; rerun before drawing conclusions about this file'
        }
    } catch { $row.State = 'ReadError'; $row.Detail = $_.Exception.Message }
    return $row
}

function Read-Number($Value) {
    if ($Value -is [int] -or $Value -is [long]) { return [long]$Value }
    return $null
}

$startNames = @('Boot loader','Kernel initialization','Automatic (SCM)','Demand/PnP','Disabled')
$services = @{}
$regErrors = New-Object 'System.Collections.Generic.List[string]'
$regBase = $null
try {
    $regBase = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    foreach ($name in $regBase.GetSubKeyNames()) {
        $key = $null
        $overrideKey = $null
        try {
            $key = $regBase.OpenSubKey($name)
            if (-not $key) { throw 'subkey no longer available' }
            $kind = Read-Number ($key.GetValue('Type'))
            if ($null -eq $kind -or ($kind -band 0xB) -eq 0) { continue }
            $overrideKey = $key.OpenSubKey('StartOverride')
            $overrides = @{}
            if ($overrideKey) { foreach ($valueName in $overrideKey.GetValueNames()) { $overrides[$valueName] = $overrideKey.GetValue($valueName) } }
            $start = Read-Number ($key.GetValue('Start'))
            $startLabel = if ($null -eq $start) { 'Missing or nonnumeric' } elseif ($start -in 0..4) { $startNames[[int]$start] } else { 'Unexpected value' }
            $raw = [string]$key.GetValue('ImagePath','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $resolved = Resolve-ImagePath $raw $name
            $lastWrite = $null
            if ($nativeOk) { try { $lastWrite = [KernelStartupAudit.Native]::RegistryLastWriteUtc($key) } catch {} }
            $services[$name] = [pscustomobject][ordered]@{
                Service=$name; RegistryType=$kind; Start=$start; StartLabel=$startLabel;
                Group=[string]$key.GetValue('Group',''); Tag=Read-Number ($key.GetValue('Tag'));
                BootFlags=Read-Number ($key.GetValue('BootFlags')); StartOverride=($overrides.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; ';
                HasEarlyOverride=(@($overrides.Values | Where-Object { ($null -ne (Read-Number $_)) -and $_ -in 0,1,2 }).Count -gt 0);
                RegistryLastWriteUtc=if ($lastWrite) { $lastWrite.ToString('o') } else { $null };
                ImagePathRaw=$raw; ImagePath=$resolved.Path; PathResolution=$resolved.Method
            }
        } catch { $regErrors.Add("${name}: $($_.Exception.Message)") }
        finally { if ($overrideKey) { $overrideKey.Dispose() }; if ($key) { $key.Dispose() } }
    }
    $coverage.Registry = if ($regErrors.Count) { "Partial: $($regErrors.Count) inaccessible/changed subkeys" } else { 'Read CurrentControlSet\Services (driver type mask 0xB)' }
} catch { $coverage.Registry = 'Partial or unavailable: ' + $_.Exception.Message }
finally { if ($regBase) { $regBase.Dispose() } }

$cimDrivers = @{}
try {
    foreach ($driver in (Get-CimInstance -ClassName Win32_SystemDriver -Property Name,DisplayName,State,Started,StartMode,PathName)) { $cimDrivers[$driver.Name] = $driver }
    $coverage.DriverState = "Win32_SystemDriver: $($cimDrivers.Count) records"
} catch { $coverage.DriverState = 'Unavailable: ' + $_.Exception.Message }

$byImagePath = @{}
$byImageName = @{}
$modulePathComplete = $false
$modules = @(if ($nativeOk) {
    try {
        $snapshot = [KernelStartupAudit.Native]::LoadedImages()
        if ($snapshot.Images.Length -eq 0) {
            $coverage.KernelImages = "Unavailable: PSAPI returned $($snapshot.Slots) slots, none visible; $($snapshot.PrivilegeNote). Try an elevated shell."
        } else {
            $unidentified = @($snapshot.Images | Where-Object { -not $_.Name -and -not $_.Path }).Count
            $unnamedPaths = @($snapshot.Images | Where-Object { -not $_.Path }).Count
            $coverage.KernelImages = "PSAPI: $($snapshot.Images.Length) visible images, $($snapshot.NullSlots) null slots, $unidentified unidentified, $unnamedPaths without paths; $($snapshot.PrivilegeNote)"
            $modulePathComplete = $snapshot.NullSlots -eq 0 -and $unnamedPaths -eq 0
            foreach ($image in $snapshot.Images) {
                $resolved = Resolve-ImagePath $image.Path ''
                $name = $image.Name
                if (-not $name -and $resolved.Path) { $name = [IO.Path]::GetFileName($resolved.Path) }
                if (-not $resolved.Path) { $modulePathComplete = $false }
                $module = [pscustomobject][ordered]@{ Name=$name; ReportedPath=$image.Path; ImagePath=$resolved.Path; PathResolution=$resolved.Method; RegistryServiceMatches=$null }
                if ($name) { $byImageName[$name] = @($byImageName[$name] | Where-Object { $_ }) + @($module) }
                if ($resolved.Path) { $byImagePath[$resolved.Path] = @($byImagePath[$resolved.Path] | Where-Object { $_ }) + @($module) }
                $module
            }
        }
    } catch { $coverage.KernelImages = 'Unavailable: ' + $_.Exception.Message }
} else { $coverage.KernelImages = 'Unavailable: native helper not loaded' })

$filtersByName = @{}
$filters = @(try {
    $filterText = & (Join-Path $systemDir 'fltmc.exe') filters 2>&1
    $rc = $LASTEXITCODE
    if ($rc -ne 0) { throw "fltmc filters exited with $rc (elevation may be required)" }
    foreach ($line in $filterText) {
        if ([string]$line -match '^\s*(?<n>\S(?:.*?\S)?)\s+(?<i>\d+)\s+(?<a>[\w.\-]+)\s+(?<f>\d+|<[^>]+>)\s*$') {
            $row = [pscustomobject]@{ Name=$Matches.n; Instances=[int]$Matches.i; Altitude=$Matches.a; Frame=$Matches.f }
            $filtersByName[$row.Name] = $row
            $row
        }
    }
    $coverage.Minifilters = if ($filtersByName.Count) { "fltmc: $($filtersByName.Count) registered file-system filters" } else { 'fltmc: no parseable rows (not proof that no filters are registered)' }
} catch { $coverage.Minifilters = 'Unavailable: ' + $_.Exception.Message })

function Read-AuditEvents($Filter, [string]$Label) {
    try {
        $records = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents 1001)
        $coverage[$Label] = if ($records.Count -gt 1000) { 'Partial: capped at the newest 1000 records' } else { "Read $($records.Count) records before driver filtering" }
        $records | Select-Object -First 1000
    } catch {
        $err = $_
        $coverage[$Label] = if ($err.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            try {
                $log = Get-WinEvent -ListLog $Filter.LogName
                if (-not $log.IsEnabled) { 'Log disabled; no records returned' } else { 'No records in queried period' }
            } catch { 'No records returned; could not confirm that log is enabled' }
        } else { 'Unavailable: ' + $err.Exception.Message }
    }
}

$eventErrors = New-Object 'System.Collections.Generic.List[string]'
function Get-EventData($Record) {
    $data = @{}
    try {
        $xml = [xml]$Record.ToXml()
        foreach ($value in $xml.Event.EventData.Data) { if ($value -and $value.Name) { $data[[string]$value.Name] = [string]$value.'#text' } }
    } catch { $eventErrors.Add("$($Record.LogName)/$($Record.RecordId): $($_.Exception.Message)") }
    return $data
}

function New-Evidence([string]$Kind,[string]$Target,[string]$Detail,$Record,[string]$ImagePathRaw) {
    $when = if ($Record -and $Record.TimeCreated) { $Record.TimeCreated.ToUniversalTime() } else { $null }
    [pscustomobject][ordered]@{
        Evidence=$Kind; Target=$Target; TimeUtc=if ($when) { $when.ToString('o') } else { $null };
        SecondsFromBoot=if ($when -and $bootUtc) { [math]::Round(($when - $bootUtc).TotalSeconds,3) } else { $null };
        Channel=if ($Record) { $Record.LogName } else { 'ntbtlog.txt' }; EventId=if ($Record) { $Record.Id } else { $null };
        RecordId=if ($Record) { $Record.RecordId } else { $null }; ImagePathRaw=$ImagePathRaw; Detail=$Detail
    }
}

function Read-LastBootLogSection([string[]]$Lines) {
    $lastHeader = -1
    for ($i=0; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match '^\s*Microsoft.*Windows.*Version') { $lastHeader = $i } }
    $rows = @(if ($lastHeader -ge 0) {
        for ($i=$lastHeader+1; $i -lt $Lines.Count; $i++) {
            if ($Lines[$i] -match '^\s*(BOOTLOG_NOT_LOADED|BOOTLOG_LOADED|Did not load driver|Loaded driver)\s+(.+?)\s*\z') {
                $kind = if ($Matches[1] -in 'BOOTLOG_LOADED','Loaded driver') { 'BootLogLoaded' } else { 'BootLogNotLoaded' }
                [pscustomobject]@{ Kind=$kind; Path=$Matches[2] }
            }
        }
    })
    return @{ FoundHeader=($lastHeader -ge 0); Rows=$rows }
}

$bootLogPath = Join-Path $windowsDir 'ntbtlog.txt'
$bootLogHits = @{}
$evidence = @(if ($bootUtc) {
    $cutoff = $bootUtc.AddSeconds(-2).ToLocalTime()
    $filterEvents = @(Read-AuditEvents @{LogName='System';ProviderName='Microsoft-Windows-FilterManager';Id=1,6;StartTime=$cutoff} 'FilterManagerEvents')
    foreach ($evt in $filterEvents) {
        $data = Get-EventData $evt
        if ($data.DeviceName) {
            if ($evt.Id -eq 6 -and $data.FinalStatus -in '0x0','0') { $kind = 'FilterRegisteredThisBoot' }
            elseif ($evt.Id -eq 6) { $kind = 'FilterRegistrationEvent' }
            else { $kind = 'FilterUnloadEvent' }
            New-Evidence $kind $data.DeviceName ("FinalStatus=" + $data.FinalStatus) $evt
        }
    }
    $bootFailures = @(Read-AuditEvents @{LogName='System';ProviderName='Service Control Manager';Id=7026;StartTime=$cutoff} 'BootFailureEvents')
    foreach ($evt in $bootFailures) {
        $data = Get-EventData $evt
        foreach ($name in ([string]$data.param1 -split '[\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            New-Evidence 'BootOrSystemStartDidNotLoad' $name 'SCM reported driver did not load; this is not a malware verdict' $evt
        }
    }
    $pnpEvents = @(Read-AuditEvents @{LogName='Microsoft-Windows-Kernel-PnP/Configuration';Id=410,411;StartTime=$cutoff} 'KernelPnpEvents')
    foreach ($evt in $pnpEvents) {
        $data = Get-EventData $evt
        $name = $data.ServiceName
        if ($name -and ($services.ContainsKey($name) -or $cimDrivers.ContainsKey($name))) {
            $kind = if ($evt.Id -eq 410) { 'PnpDeviceStartedWithService' } else { 'PnpDeviceStartProblem' }
            New-Evidence $kind $name ("INF=$($data.DriverName); Problem=$($data.Problem); Status=$($data.Status)") $evt
        }
    }
    $ciEvents = @(Read-AuditEvents @{LogName='Microsoft-Windows-CodeIntegrity/Operational';StartTime=$cutoff} 'CodeIntegrityEvents')
    foreach ($evt in $ciEvents) {
        $data = Get-EventData $evt
        foreach ($key in 'FileName','FileNameBuffer','ImageName','DriverName','FilePath','ImagePath') {
            if ($data[$key] -match '\.sys(?:"|\s)*$') {
                $message = try { [string]$evt.Message } catch { 'Message unavailable; use the event record ID' }
                New-Evidence 'CodeIntegrityDriverFileEvent' $data[$key] $message $evt $data[$key]
                break
            }
        }
    }
    $logCheck = Get-LocalFile $bootLogPath
    if ($logCheck.State -ne 'Present') { $coverage.Ntbtlog = "$($logCheck.State): $bootLogPath" }
    elseif ($logCheck.Item.LastWriteTimeUtc -lt $bootUtc.AddSeconds(-2)) {
        $coverage.Ntbtlog = 'Stale: older than current boot; ignored (last write UTC ' + $logCheck.Item.LastWriteTimeUtc.ToString('o') + ')'
    } elseif ($logCheck.Item.Length -gt 16MB) { $coverage.Ntbtlog = 'Not parsed: more than 16 MiB' }
    else {
        try {
            $section = Read-LastBootLogSection @(Get-Content -LiteralPath $bootLogPath)
            if (-not $section.FoundHeader) { $coverage.Ntbtlog = 'Not attributed: no recognizable boot section header' }
            else {
                foreach ($row in $section.Rows) {
                    if ($row.Kind -eq 'BootLogLoaded') { $resolved = Resolve-ImagePath $row.Path ''; if ($resolved.Path) { $bootLogHits[$resolved.Path] = $true } }
                    New-Evidence $row.Kind $row.Path 'Last ntbtlog section, attributed by file timestamp (not a per-entry timestamp)' $null $row.Path
                }
                $coverage.Ntbtlog = "Last section: $($section.Rows.Count) parseable records; file timestamp is within this boot, no per-entry times"
            }
        } catch { $coverage.Ntbtlog = 'Unavailable: ' + $_.Exception.Message }
    }
} else {
    foreach ($field in 'FilterManagerEvents','BootFailureEvents','KernelPnpEvents','CodeIntegrityEvents','Ntbtlog') { $coverage[$field] = 'Not attributed: current boot time unavailable' }
}
if ($InstallHistoryDays -gt 0) {
    $events = @(Read-AuditEvents @{LogName='System';ProviderName='Service Control Manager';Id=7045;StartTime=(Get-Date).AddDays(-$InstallHistoryDays)} 'DriverInstallHistory')
    foreach ($evt in $events) {
        $data = Get-EventData $evt
        if ($data.ServiceName -and ($data.ServiceType -match '(?i)driver' -or $services.ContainsKey($data.ServiceName) -or $cimDrivers.ContainsKey($data.ServiceName))) {
            New-Evidence 'DriverServiceInstallRecord' $data.ServiceName ("Type=$($data.ServiceType); Start=$($data.StartType)") $evt $data.ImagePath
        }
    }
} else { $coverage.DriverInstallHistory = 'Skipped' })

$serviceEvents = @{}
foreach ($event in $evidence) {
    if ($event.Evidence -in 'FilterRegisteredThisBoot','PnpDeviceStartedWithService','BootOrSystemStartDidNotLoad','DriverServiceInstallRecord') {
        $target = $event.Target
        if (-not $serviceEvents.ContainsKey($target)) { $serviceEvents[$target] = New-Object 'System.Collections.Generic.List[object]' }
        $serviceEvents[$target].Add($event)
    }
}

function Test-UserOrTempPath([string]$Path) {
    return $Path -match '(?i)(?:\\Users\\[^\\]+\\|\\(?:Temp|Tmp|Downloads)\\)'
}

$installPathCandidates = @(foreach ($event in $evidence) {
    if ($event.Evidence -ne 'DriverServiceInstallRecord' -or -not $event.ImagePathRaw) { continue }
    $resolved = Resolve-ImagePath $event.ImagePathRaw ''
    if ((Test-UserOrTempPath $resolved.Path) -or (Test-UserOrTempPath $event.ImagePathRaw)) {
        [pscustomobject]@{ Service=$event.Target; PathRaw=$event.ImagePathRaw; Path=$resolved.Path; TimeUtc=$event.TimeUtc; RecordId=$event.RecordId }
    }
})
$installPathReview = @(foreach ($group in ($installPathCandidates | Group-Object Service, PathRaw)) {
    $items = @($group.Group | Sort-Object TimeUtc, RecordId)
    $first = $items[0]; $last = $items[-1]
    $path = $last.Path
    $file = Read-FileEvidence $path
    $cim = $cimDrivers[$last.Service]
    $pathKind = if ($path -match '\\(?:Temp|Tmp)\\' -or $last.PathRaw -match '\\(?:Temp|Tmp)\\') { 'Temp' } else { 'UserProfileOrDownloads' }
    [pscustomobject][ordered]@{
        Service=$last.Service; PathKind=$pathKind; Records=$items.Count; FirstUtc=$first.TimeUtc; LastUtc=$last.TimeUtc;
        FirstRecordId=$first.RecordId; LastRecordId=$last.RecordId; RegistryKeyNow=$services.ContainsKey($last.Service);
        CimStateNow=$cim.State; ExactImagePathSeenNow=[bool]($path -and $byImagePath.ContainsKey($path));
        FileState=$file.State; Signature=$file.Signature; Signer=$file.Signer; FileVersionCompany=$file.FileVersionCompany;
        OriginalFileName=$file.OriginalFileName; Sha256=$file.Sha256; ImagePathRaw=$last.PathRaw; ImagePath=$path
    }
})
$installPathReview = @($installPathReview | Sort-Object @{Expression={ $_.PathKind -eq 'Temp' };Descending=$true}, @{Expression='Records';Descending=$true}, Service, ImagePathRaw)

$registryPathMatches = @{}
$allNames = @((@($services.Keys) + @($cimDrivers.Keys)) | Sort-Object -Unique)
$drivers = @(foreach ($name in $allNames) {
    $reg = $services[$name]
    $cim = $cimDrivers[$name]
    $raw = if ($reg) { $reg.ImagePathRaw } else { [string]$cim.PathName }
    $resolved = if ($reg) { @{ Path=$reg.ImagePath; Method=$reg.PathResolution } } else { Resolve-ImagePath $raw '' }
    $path = $resolved.Path
    $file = Read-FileEvidence $path
    if ($reg -and $path) {
        if (-not $registryPathMatches.ContainsKey($path)) { $registryPathMatches[$path] = New-Object 'System.Collections.Generic.List[string]' }
        $registryPathMatches[$path].Add($name)
    }
    $baseName = if ($path) { [IO.Path]::GetFileName($path) } else { '' }
    $kernelMatch = if ($path -and $byImagePath.ContainsKey($path)) { 'ExactPath' }
        elseif ($baseName -and $byImageName.ContainsKey($baseName)) { 'BaseNameOnly (not verified)' }
        elseif ($path -and $modulePathComplete) { 'No exact path seen' } else { 'Unknown' }
    $modulePathHint = if ($baseName -and $kernelMatch -like 'BaseNameOnly*') { ($byImageName[$baseName] | ForEach-Object { $_.ReportedPath }) -join ' | ' } else { $null }
    $registeredFilter = $filtersByName.ContainsKey($name)
    $running = $cim -and ($cim.Started -eq $true -or $cim.State -eq 'Running')
    $active = $running -or $registeredFilter -or $kernelMatch -eq 'ExactPath'
    $configuredEarly = $reg -and $null -ne $reg.Start -and $reg.Start -in 0,1,2
    $pathNeedsReview = (Test-UserOrTempPath $path) -or (Test-UserOrTempPath $raw)
    $bootLogMatch = $path -and $bootLogHits.ContainsKey($path)
    $evt = $serviceEvents[$name]
    $startMissing = $reg -and ($null -eq $reg.Start -or $reg.Start -notin 0..4)
    $flags = New-Object 'System.Collections.Generic.List[string]'
    $priority = 0
    if ($pathNeedsReview) { $flags.Add('UserProfileOrTempImagePath'); $priority = if ($active -or $configuredEarly) { 3 } else { 2 } }
    if ($startMissing) { $flags.Add('MissingOrInvalidStart'); $priority = [Math]::Max($priority,2) }
    if (-not $reg) { $flags.Add('NoMatchingDriverRegistryEntry'); $priority = [Math]::Max($priority,1) }
    if (-not $path -and ($active -or $configuredEarly -or $pathNeedsReview)) { $flags.Add('ImagePathUnresolved'); $priority = [Math]::Max($priority,1) }
    if ($file.State -eq 'Missing' -and ($active -or $configuredEarly -or $pathNeedsReview)) {
        $flags.Add('ImageFileNotFound'); $priority = [Math]::Max($priority, $(if ($active) { 3 } else { 1 }))
    }
    if ($file.State -eq 'ChangedDuringRead') { $flags.Add('FileChangedDuringRead'); $priority = [Math]::Max($priority,2) }
    if ($file.Signature -in 'NotSigned','HashMismatch','NotTrusted','UnknownError','NotSupportedFileFormat','Incompatible','CheckError' -and ($active -or $configuredEarly -or $pathNeedsReview)) {
        $flags.Add('SignatureNeedsReview:' + $file.Signature); $priority = [Math]::Max($priority, $(if ($active) { 3 } else { 2 }))
    }
    $failedBoot = @($evt | Where-Object { $_.Evidence -eq 'BootOrSystemStartDidNotLoad' }).Count -gt 0
    if ($failedBoot) { $flags.Add('BootOrSystemStartDidNotLoad'); $priority = [Math]::Max($priority,1) }
    [pscustomobject][ordered]@{
        Service=$name; DisplayName=$cim.DisplayName; Start=$reg.Start; StartLabel=$reg.StartLabel; RegistryType=$reg.RegistryType;
        Group=$reg.Group; Tag=$reg.Tag; BootFlags=$reg.BootFlags; StartOverride=$reg.StartOverride; HasEarlyOverride=[bool]$reg.HasEarlyOverride;
        RegistryLastWriteUtc=$reg.RegistryLastWriteUtc; CimState=$cim.State; CimStarted=$cim.Started; CimStartMode=$cim.StartMode;
        KernelImageMatch=$kernelMatch; ModulePathHint=$modulePathHint; RegisteredFilter=$registeredFilter; NtbtlogLoadedPathMatch=[bool]$bootLogMatch;
        RecentFilterRegistrations=@($evt | Where-Object { $_.Evidence -eq 'FilterRegisteredThisBoot' }).Count;
        PnpDevicesStarted=@($evt | Where-Object { $_.Evidence -eq 'PnpDeviceStartedWithService' }).Count;
        ReportedBootFailure=$failedBoot; InstallEventCount=@($evt | Where-Object { $_.Evidence -eq 'DriverServiceInstallRecord' }).Count;
        ImagePathRaw=$raw; ImagePath=$path; PathResolution=$resolved.Method; CimPathRaw=$cim.PathName;
        FileState=$file.State; Signature=$file.Signature; IsOSBinary=$file.IsOSBinary; Signer=$file.Signer;
        FileVersionCompany=$file.FileVersionCompany; Sha256=$file.Sha256; ReviewPriority=$priority; ReviewFlags=($flags -join '; ')
    }
})

$systemDriversDir = Join-Path $systemDir 'drivers'
foreach ($module in $modules) {
    if ($module.ImagePath -and $registryPathMatches.ContainsKey($module.ImagePath)) { $module.RegistryServiceMatches = $registryPathMatches[$module.ImagePath] -join '; ' }
    $file = Read-FileEvidence $module.ImagePath
    $dumpCounterpart = $null
    if ($file.State -eq 'Missing' -and [IO.Path]::GetDirectoryName($module.ImagePath) -eq $systemDriversDir -and
        $module.Name -match '^dump_([A-Za-z0-9_-]+\.sys)\z') {
        $candidate = Join-Path $systemDriversDir $Matches[1]
        $backingFile = Read-FileEvidence $candidate
        if ($backingFile.State -eq 'Present' -and $backingFile.Signature -eq 'Valid') { $dumpCounterpart = $candidate }
    }
    foreach ($field in 'State','Signature','IsOSBinary','Signer','FileVersionCompany','Sha256') {
        $module | Add-Member -NotePropertyName "File_$field" -NotePropertyValue $file.$field
    }
    $module | Add-Member -NotePropertyName PossibleCrashDumpAliasOf -NotePropertyValue $dumpCounterpart
    $flags = @(if ((Test-UserOrTempPath $module.ImagePath) -or (Test-UserOrTempPath $module.ReportedPath)) { 'UserProfileOrTempImagePath' }
               if ($file.State -in 'Missing','ChangedDuringRead' -and -not $dumpCounterpart) { 'DiskFile:' + $file.State }
               if ($file.Signature -in 'NotSigned','HashMismatch','NotTrusted','UnknownError','NotSupportedFileFormat','Incompatible','CheckError') { 'SignatureNeedsReview:' + $file.Signature })
    $module | Add-Member -NotePropertyName ReviewFlags -NotePropertyValue ($flags -join '; ')
}

$review = @($drivers | Where-Object ReviewPriority -gt 0 | Sort-Object @{Expression='ReviewPriority';Descending=$true}, Service)
$imageReview = @($modules | Where-Object ReviewFlags | Sort-Object Name)
$files = @($fileCache.Values | Sort-Object Path)
$evidence = @($evidence | Sort-Object TimeUtc, RecordId, Target)
$summary = [ordered]@{
    RegistryDriverKeys=$services.Count; BootStart=@($drivers | Where-Object { $null -ne $_.Start -and $_.Start -eq 0 }).Count;
    SystemStart=@($drivers | Where-Object Start -eq 1).Count; ScmAutomatic=@($drivers | Where-Object Start -eq 2).Count;
    BootStartExactImages=@($drivers | Where-Object { $null -ne $_.Start -and $_.Start -eq 0 -and $_.KernelImageMatch -eq 'ExactPath' }).Count;
    SystemStartExactImages=@($drivers | Where-Object { $_.Start -eq 1 -and $_.KernelImageMatch -eq 'ExactPath' }).Count;
    ScmAutomaticExactImages=@($drivers | Where-Object { $_.Start -eq 2 -and $_.KernelImageMatch -eq 'ExactPath' }).Count;
    DriverStatesRunning=@($cimDrivers.Values | Where-Object { $_.Started -eq $true -or $_.State -eq 'Running' }).Count;
    PSAPIImages=$modules.Count; RegisteredFileSystemFilters=$filters.Count;
    BootLogLoadedRows=@($evidence | Where-Object Evidence -eq 'BootLogLoaded').Count;
    FilterRegistrationEvents=@($evidence | Where-Object Evidence -eq 'FilterRegisteredThisBoot').Count;
    PnpStartEvents=@($evidence | Where-Object Evidence -eq 'PnpDeviceStartedWithService').Count;
    ReportedBootFailures=@($evidence | Where-Object Evidence -eq 'BootOrSystemStartDidNotLoad').Count;
    DriverInstallEvents=@($evidence | Where-Object Evidence -eq 'DriverServiceInstallRecord').Count;
    HistoricalUserOrTempImagePaths=$installPathReview.Count;
    PossibleCrashDumpAliases=@($modules | Where-Object PossibleCrashDumpAliasOf).Count;
    ReviewDriverRows=$review.Count; ReviewImageRows=$imageReview.Count
}
if ($eventErrors.Count) { $coverage.EventParsing = "Partial: $($eventErrors.Count) unreadable event records (see audit.json)" }
$coverage.FileChecks = if ($SkipFileChecks) { 'Skipped by option' } else { "Examined $($files.Count) distinct resolved file paths; signatures and hashes describe disk files, not live memory" }
$bootText = if ($bootUtc) { $bootUtc.ToString('o') } else { 'unknown' }
$result = [ordered]@{
    SchemaVersion=1; StartedUtc=$startedAt.ToString('o'); BootUtc=$bootText; Windows=$os.Caption; Build=$os.BuildNumber;
    Coverage=$coverage; Summary=$summary; RegistryReadErrors=@($regErrors.ToArray()); Drivers=$drivers; LoadedImages=$modules;
    Minifilters=$filters; Evidence=$evidence; EventReadErrors=@($eventErrors.ToArray()); Files=$files; HistoricalUserOrTempImagePaths=$installPathReview
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $reportDir 'audit.json') -Encoding UTF8

function Export-AuditCsv([object[]]$Rows,[string]$Name) {
    $dest = Join-Path $reportDir $Name
    if (-not $Rows.Count) { Set-Content -LiteralPath $dest -Encoding UTF8 -Value ''; return }
    # Registry and event text is untrusted; do not hand formulas to spreadsheet software.
    $Rows | ForEach-Object {
        $cells = [ordered]@{}
        foreach ($property in $_.PSObject.Properties) {
            $value = $property.Value
            if ($value -is [string] -and ($value -match '^[\s\p{Cf}]*[=+@\-]' -or $value -match '^[\r\n\t]')) { $value = "'" + $value }
            $cells[$property.Name] = $value
        }
        [pscustomobject]$cells
    } | Export-Csv -LiteralPath $dest -Encoding UTF8 -NoTypeInformation
}
Export-AuditCsv $drivers 'driver-services.csv'
Export-AuditCsv $modules 'loaded-kernel-images.csv'
Export-AuditCsv $filters 'loaded-file-system-filters.csv'
Export-AuditCsv $evidence 'boot-and-install-evidence.csv'
Export-AuditCsv $files 'files.csv'
Export-AuditCsv $review 'driver-review.csv'
Export-AuditCsv $installPathReview 'historical-driver-path-review.csv'

function One-Line([string]$Text) { return ($Text -replace '[\p{Cc}\p{Cf}]',' ').Trim() }
$report = @(
    'WINDOWS KERNEL STARTUP AUDIT (read-only inventory, not a clean bill of health)'
    "Scan started UTC: $($startedAt.ToString('o')); boot UTC: $bootText; Windows build: $($os.BuildNumber)"
    ''
    "Configured in the registry: $($summary.BootStart) boot-loader, $($summary.SystemStart) kernel-initialization, $($summary.ScmAutomatic) SCM automatic. StartOverride/BootFlags may change behavior."
    "At scan time: $($summary.PSAPIImages) visible kernel images, $($summary.DriverStatesRunning) SCM/WMI running drivers, $($summary.RegisteredFileSystemFilters) registered file-system filters (views overlap)."
    "Configured services whose exact path was visible: $($summary.BootStartExactImages) boot, $($summary.SystemStartExactImages) system, $($summary.ScmAutomaticExactImages) automatic (snapshot matches, not startup times)."
    "Recorded evidence: $($summary.BootLogLoadedRows) boot-log loaded rows, $($summary.FilterRegistrationEvents) successful filter-registration events, $($summary.PnpStartEvents) PnP device-start events associated with a driver, $($summary.ReportedBootFailures) boot/system driver non-load reports."
    ''
    'Coverage (zero counts are not meaningful when a source is unavailable):'
    foreach ($entry in $coverage.GetEnumerator()) { '  ' + $entry.Key + ': ' + (One-Line $entry.Value) }
    ''
    "Driver review: $($review.Count) rows (not malware detections); highest-priority entries first:"
    foreach ($row in ($review | Select-Object -First 25)) {
        $pathText = if ($row.ImagePath) { $row.ImagePath } else { $row.ImagePathRaw }
        '  ' + (One-Line $row.Service) + ' | ' + (One-Line $row.ReviewFlags) + ' | CIM=' + $row.CimState + ' | module=' + $row.KernelImageMatch + ' | ' + (One-Line $pathText)
    }
    "Loaded-image review: $($imageReview.Count) rows; name without a matching registry path alone is not an alarm."
    foreach ($row in ($imageReview | Select-Object -First 20)) { '  ' + (One-Line $row.Name) + ' | ' + (One-Line $row.ReviewFlags) + ' | ' + (One-Line $row.ReportedPath) }
    "Possible crash-dump aliases: $($summary.PossibleCrashDumpAliases). The corresponding on-disk file validated; this does not validate the loaded image in memory."
    ''
    "Historical driver installs from user or temporary paths ($($summary.HistoricalUserOrTempImagePaths) service/path combinations; install is not load):"
    foreach ($row in ($installPathReview | Select-Object -First 8)) {
        '  ' + (One-Line $row.Service) + ' | installs=' + $row.Records + ' | exact path seen now=' + $row.ExactImagePathSeenNow + ' | file=' + $row.FileState + ' ' + (One-Line $row.Signature) + ' ' + (One-Line $row.OriginalFileName) + ' | ' + (One-Line $row.ImagePathRaw)
    }
    ''
    'Use boot-and-install-evidence.csv for time/record IDs; an install is not a load. A current snapshot does not identify exact load time.'
    'A kernel rootkit can falsify all live Windows views. This does not inspect raw memory, the EFI/firmware chain, or drivers that left no accessible records.'
)
$report | Set-Content -LiteralPath (Join-Path $reportDir 'report.txt') -Encoding UTF8
$report | Write-Output
"Reports: $reportDir"
