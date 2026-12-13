#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WindowsRoot,
    [Parameter(Mandatory)][string]$ReportParent,
    [string]$EfiRoot,
    [string[]]$UserHivePath,
    [ValidatePattern('^[A-Za-z]:?$')][string]$InstalledDriveLetter,
    [switch]$SkipSignatures
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)) {
    throw 'Use native Windows PowerShell, normally 64-bit Windows PowerShell 5.1 in trusted WinPE.'
}

function Is-PathComponent([string]$Value) {
    return ($Value -and $Value -notmatch '[\x00-\x1f\x7f<>:"/|?*\\]' -and $Value -notmatch '[. ]$' -and
        $Value -notmatch '^(?:CON|PRN|AUX|NUL|COM[0-9\u00b9\u00b2\u00b3]|LPT[0-9\u00b9\u00b2\u00b3]|CONIN\$|CONOUT\$)(?:[. ]|$)')
}

function Normalize-LocalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\') { throw 'Expected an absolute drive-letter path.' }
    if ($Path.Length -gt 3) { $Path = $Path.TrimEnd('\') }
    if ($Path.Length -lt 3) { throw 'Invalid drive root.' }
    if ($Path.Length -gt 3) {
        foreach ($part in ($Path.Substring(3) -split '\\')) {
            if (-not (Is-PathComponent $part)) { throw 'Ambiguous or unsafe path component.' }
        }
    }
    return [IO.Path]::GetFullPath($Path)
}

function Is-InTree([string]$Path,[string]$Root) {
    return ($Path.Equals($Root,[StringComparison]::OrdinalIgnoreCase) -or
        $Path.StartsWith($Root.TrimEnd('\') + '\',[StringComparison]::OrdinalIgnoreCase))
}

function Get-PathFact([string]$Path) {
    try {
        $Path = Normalize-LocalPath $Path
        $current = $Path.Substring(0,3)
        if ([IO.DriveInfo]::new($current).DriveType -notin @([IO.DriveType]::Fixed,[IO.DriveType]::Removable,[IO.DriveType]::Ram)) {
            return @{ State='SkippedNonlocalOrUnsupportedDrive' }
        }
        $attributes = [IO.File]::GetAttributes($current)
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return @{ State='SkippedReparsePoint' } }
        if ($Path.Length -gt 3) {
            foreach ($part in ($Path.Substring(3) -split '\\')) {
                $current = [IO.Path]::Combine($current,$part)
                $attributes = [IO.File]::GetAttributes($current)
                if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return @{ State='SkippedReparsePoint' } }
            }
        }
        if ($attributes -band [IO.FileAttributes]::Directory) { return @{ State='Directory' } }
        return @{ State='Present' }
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        if ($ex -is [IO.FileNotFoundException] -or $ex -is [IO.DirectoryNotFoundException]) { return @{ State='Missing' } }
        return @{ State='ReadError'; Detail=$ex.Message }
    }
}

function Require-Directory([string]$Path,[string]$Label) {
    $full = Normalize-LocalPath $Path
    $fact = Get-PathFact $full
    if ($fact.State -ne 'Directory') { throw "${Label} must be an existing local directory without reparse points ($($fact.State)): $full" }
    return $full
}

$windows = Require-Directory $WindowsRoot 'WindowsRoot'
if ($windows.Length -le 3) { throw 'WindowsRoot must name the installed Windows directory, not a drive root.' }
$volume = [IO.Directory]::GetParent($windows).FullName
$running = [IO.Directory]::GetParent([Environment]::SystemDirectory).FullName
if ((Is-InTree $running $volume) -or (Is-InTree $windows $running)) {
    throw 'The running Windows installation is not an offline source. Boot trusted WinPE or use a mounted offline image.'
}
$efi = if ($EfiRoot) { Require-Directory $EfiRoot 'EfiRoot' } else { $null }
if ($efi -and ((Is-InTree $efi $volume) -or (Is-InTree $volume $efi) -or (Is-InTree $efi $running) -or (Is-InTree $running $efi))) {
    throw 'EfiRoot must be a separate EFI volume or mounted EFI image, not the Windows or scanner tree.'
}
$destination = Require-Directory $ReportParent 'ReportParent'
if ((Is-InTree $destination $volume) -or ($efi -and (Is-InTree $destination $efi)) -or (Is-InTree $destination $running)) {
    throw 'Put reports on separate known-clean media, not under a source volume or the scanner Windows directory.'
}
$userHives = @(
    foreach ($requested in ($UserHivePath | Select-Object -Unique)) {
        $full = Normalize-LocalPath $requested
        if (-not (Is-InTree $full $volume) -or (Is-InTree $full $windows) -or [IO.Path]::GetFileName($full) -ine 'NTUSER.DAT') {
            throw 'UserHivePath must name an offline NTUSER.DAT inside the selected Windows volume, outside its Windows directory.'
        }
        $full
    }
)
$installed = if ($InstalledDriveLetter) { $InstalledDriveLetter.TrimEnd(':').ToUpperInvariant() } else { $null }
$reportDir = Join-Path $destination ('offline-boot-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8))
$null = [IO.Directory]::CreateDirectory($reportDir)
$started = [DateTime]::UtcNow.ToString('o')

$signatureCommand = if (-not $SkipSignatures) { Get-Command Get-AuthenticodeSignature -CommandType Cmdlet -ErrorAction SilentlyContinue }
$coverage = [ordered]@{
    OfflineSystemHive='Not read'; UserLogonScript='Not checked: no offline user hives selected'; EfiPartition='Not supplied'; Bcd='Not checked'; RecordedLoads='Not collected by offline scan';
    Signatures=if ($SkipSignatures) { 'Skipped as requested' } elseif ($signatureCommand) { 'Authenticode using only the scanner trust context (not the installed OS catalog or firmware policy). Work disconnected.' } else { 'Unavailable in scanner environment; hashes only' }
}
$specimens = New-Object 'System.Collections.Generic.List[object]'
$diagnostics = New-Object 'System.Collections.Generic.List[string]'
$fileCache = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$selection = [ordered]@{ Current=$null; Default=$null; LastKnownGood=$null; Failed=$null }
$sets = @()

function File-Fact([string]$Path,[bool]$CheckSignature=$true) {
    if (-not $Path) { return @{ State='NotResolved' } }
    if ($fileCache.ContainsKey($Path)) { return $fileCache[$Path] }
    if (-not ((Is-InTree $Path $volume) -or ($efi -and (Is-InTree $Path $efi)))) { throw 'Internal error: file read outside the selected sources.' }
    $result = Get-PathFact $Path
    $fileCache[$Path] = $result
    if ($result.State -ne 'Present') { return $result }
    try {
        $item = [IO.FileInfo]::new($Path)
        $result.Bytes = $item.Length
        $result.LastWriteUtc = $item.LastWriteTimeUtc.ToString('o')
        if ($result.Bytes -gt 256MB) { $result.State = 'SkippedSizeLimit'; return $result }
        $stream = [IO.File]::OpenRead($Path)
        try {
            $hash = [Security.Cryptography.SHA256]::Create()
            try { $result.Sha256 = [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','') }
            finally { $hash.Dispose() }
        } finally { $stream.Dispose() }
        if ($CheckSignature -and $signatureCommand) {
            try {
                $sig = & $signatureCommand -LiteralPath $Path
                $result.Signature = [string]$sig.Status
                $result.SignatureType = [string]$sig.SignatureType
                if ($sig.SignerCertificate) { $result.Signer = $sig.SignerCertificate.Subject }
            } catch { $result.Signature = 'CheckError'; $result.Detail = $_.Exception.Message }
        }
        $item.Refresh()
        if (-not $item.Exists -or $item.Length -ne $result.Bytes -or $item.LastWriteTimeUtc.ToString('o') -ne $result.LastWriteUtc) {
            $result.State = 'ChangedDuringRead'; $result.Sha256 = $null; $result.Signature = $null; $result.Signer = $null; $result.SignatureType = $null
        }
    } catch { $result.State = 'ReadError'; $result.Detail = $_.Exception.Message }
    return $result
}

function Add-Evidence {
    param(
        [string]$Kind,[string]$Location,[string]$ControlSetRole,[string]$Name,[string]$Phase,
        $RegistryType,$Start,$BootFlags,$DelayedAutoStart,[string]$StartOverride,[string]$Group,
        [string]$ConfiguredValue,[string]$Path,[string]$Resolution,[string[]]$Reasons,
        [bool]$EarlyCandidate=$false,[bool]$ReviewMissing=$false,[bool]$ExpectedEfiSignature=$false,[bool]$CheckSignature=$true
    )
    $fact = if ($Path) { File-Fact $Path $CheckSignature } else { @{ State='NotResolved' } }
    $flags = @($Reasons | Where-Object { $_ })
    if ($ReviewMissing -and $fact.State -eq 'Missing') { $flags += 'ReferencedOrExpectedFileMissing' }
    if ($fact.State -in 'ReadError','ChangedDuringRead','SkippedReparsePoint','SkippedSizeLimit','SkippedNonlocalOrUnsupportedDrive','Directory') {
        $flags += 'FileNotVerified:' + $fact.State
    }
    if ($fact.Signature -eq 'HashMismatch') { $flags += 'AuthenticodeHashMismatch' }
    elseif ($ExpectedEfiSignature -and $fact.Signature -and $fact.Signature -ne 'Valid') { $flags += 'EfiSignatureNotVerifiedByScanner' }
    $specimens.Add([pscustomobject][ordered]@{
        Kind=$Kind; Location=$Location; ControlSetRole=$ControlSetRole; Name=$Name; Phase=$Phase; EarlyCandidate=$EarlyCandidate;
        RegistryType=$RegistryType; Start=$Start; StartOverride=$StartOverride; BootFlags=$BootFlags; DelayedAutoStart=$DelayedAutoStart;
        Group=$Group; ConfiguredValue=$ConfiguredValue; Path=$Path; Resolution=$Resolution; FileState=$fact.State;
        Bytes=$fact.Bytes; LastWriteUtc=$fact.LastWriteUtc; Sha256=$fact.Sha256; Signature=$fact.Signature;
        SignatureType=$fact.SignatureType; Signer=$fact.Signer; FileDetail=$fact.Detail; Reasons=$flags -join '; '
    })
}

function Resolve-OfflineImage([string]$Raw,[string]$Type,[string]$DefaultDriver,[string]$OfflineProfile) {
    $candidate = $Raw.Trim()
    $method = 'Configured file'
    if (-not $candidate) {
        if (-not $DefaultDriver) { return @{ Reason='ImagePathNotSpecified' } }
        if (-not (Is-PathComponent ($DefaultDriver + '.sys'))) { return @{ Reason='UnsafeDefaultDriverName' } }
        $candidate = 'System32\drivers\' + $DefaultDriver + '.sys'
        $method = 'Inferred default driver path'
    } elseif ($Type -eq 'Win32') {
        if ($candidate -match '^"([^"\r\n]+)"(?:\s.*)?$') { $candidate = $Matches[1] }
        elseif ($candidate -match '^([^"\r\n]+?\.exe)(?:\s.*)?$') {
            $candidate = $Matches[1]
            if ($candidate -match '\s') { return @{ Reason='UnquotedServiceImagePathWithSpaces' } }
        } else { return @{ Reason='UnparsedServiceCommand' } }
        $method = 'Executable parsed from service command (not executed)'
    } elseif ($candidate -match '^"([^"\r\n]+)"$') { $candidate = $Matches[1] }

    $candidate = $candidate.Replace('/','\')
    if ($candidate -match '^(?:\\\?\?\\|\\\\\?\\|\\DosDevices\\)(.*)$') { $candidate = $Matches[1] }
    if ($candidate -match '^(?:\\SystemRoot|%SystemRoot%|%windir%)\\(.+)$') {
        $base = $windows; $relative = $Matches[1]
    } elseif ($candidate -match '^System32\\.+$') {
        $base = $windows; $relative = $candidate
    } elseif ($candidate -match '^%SystemDrive%\\(.+)$') {
        $base = $volume; $relative = $Matches[1]
    } elseif ($OfflineProfile -and $candidate -match '^%USERPROFILE%\\(.+)$') {
        $base = $OfflineProfile; $relative = $Matches[1]
    } elseif ($candidate -match '^([A-Za-z]):\\(.+)$') {
        if (-not $installed) { return @{ Reason='InstalledDriveLetterNotProvided' } }
        if ($Matches[1] -ne $installed) { return @{ Reason='OtherInstalledVolumeNotMapped' } }
        $base = $volume; $relative = $Matches[2]
    } elseif ($candidate -match '^(?:\\|[A-Za-z]:|(?:GLOBALROOT|UNC)\\)') {
        return @{ Reason='DeviceUncOrAmbiguousPathNotOpened' }
    } elseif ($candidate -match '%') { return @{ Reason='UnsupportedEnvironmentVariable' } }
    else { return @{ Reason='RelativeOrAmbiguousPathNotOpened' } }
    if ($relative -match '%') { return @{ Reason='UnsupportedEnvironmentVariable' } }
    foreach ($part in ($relative -split '\\')) {
        if (-not (Is-PathComponent $part)) { return @{ Reason='UnsafePathComponentNotOpened' } }
    }
    try {
        $mapped = Normalize-LocalPath ([IO.Path]::Combine($base,$relative))
        if (-not (Is-InTree $mapped $base)) { return @{ Reason='PathEscapesSelectedVolume' } }
        return @{ Path=$mapped; Method=$method }
    } catch { return @{ Reason='UnsafePathComponentNotOpened' } }
}

function Registry-UInt($Value) {
    if ($Value -is [uint32] -or ($Value -is [int] -and $Value -ge 0)) { return [long]$Value }
    return $null
}

function Role-OfControlSet([string]$SetName) {
    $label = @('Current','Default','LastKnownGood','Failed' | Where-Object {
        $null -ne $selection[$_] -and ('ControlSet{0:000}' -f $selection[$_]) -ieq $SetName
    })
    if ($label.Count) { return ($label -join '; ') }
    return 'Other'
}

function Read-Service($Service,[string]$SetName,[string]$Role,[string]$Name) {
    $type = Registry-UInt ($Service.GetValue('Type'))
    if ($null -eq $type) { return }
    $driver = ($type -band 0xb) -ne 0
    $win32 = ($type -band 0x30) -ne 0
    if (-not ($driver -or $win32)) { return }
    $start = Registry-UInt ($Service.GetValue('Start'))
    if (-not $driver -and $start -ne 2) { return }
    $bootFlags = Registry-UInt ($Service.GetValue('BootFlags'))
    $delayed = Registry-UInt ($Service.GetValue('DelayedAutoStart'))
    $overrides = New-Object 'System.Collections.Generic.List[string]'
    $hasEarlyOverride = $false
    $key = $Service.OpenKey('StartOverride')
    if ($null -ne $key) {
        try {
            foreach ($valueName in $key.ValueNames()) {
                $value = Registry-UInt ($key.GetValue($valueName))
                if ($value -in 0,1,2) { $hasEarlyOverride = $true }
                if ($null -eq $value) { $value = '(not DWORD)' }
                $overrides.Add("$valueName=$value")
            }
        } finally { $key.Dispose() }
    }
    $early = $start -in 0,1,2 -or ($driver -and ($hasEarlyOverride -or $bootFlags -gt 0))
    $phase = if ($start -eq 0) { 'Boot-loader configuration' } elseif ($start -eq 1) { 'System-start configuration' }
        elseif ($start -eq 2 -and $delayed -eq 1) { 'Delayed automatic configuration' } elseif ($start -eq 2) { 'Automatic configuration' }
        elseif ($early) { 'Possible scenario-specific early start' } elseif ($start -eq 3) { 'Demand/PnP configuration' }
        elseif ($start -eq 4) { 'Disabled configuration' } else { 'Unknown start configuration' }
    $raw = $Service.GetValue('ImagePath')
    $group = $Service.GetValue('Group')
    $issues = @()
    $kind = if ($driver) { 'DriverService' } else { 'AutomaticService' }
    if ($null -eq $start -or $start -notin 0..4) { $issues += 'MissingOrInvalidStart' }
    if ($null -ne $raw -and $raw -isnot [string]) { $resolution = @{ Reason='UnexpectedImagePathType' }; $raw = '(not a string)' }
    elseif ($driver) { $resolution = Resolve-OfflineImage $raw 'Driver' $Name }
    else { $resolution = Resolve-OfflineImage $raw 'Win32' '' }
    # Disk paths refer only to the selected offline tree, even when the raw service value names C:.
    if ($early -or ($driver -and $start -ne 4)) {
        if ($raw -match '(?i)(?:[\\/](?:Users|Documents and Settings|Temp|AppData|Downloads)[\\/]|%TEMP%|%TMP%|%USERPROFILE%|%LOCALAPPDATA%|%APPDATA%)' -or
            ($resolution.Path -and ($resolution.Path.Substring($volume.TrimEnd('\').Length) -match '(?i)\\(?:Users|Documents and Settings|Temp|AppData|Downloads)\\'))) {
            $issues += 'UserOrTemporaryImagePath'
        }
        if ($resolution.Reason -and $resolution.Reason -notin 'InstalledDriveLetterNotProvided','OtherInstalledVolumeNotMapped') { $issues += $resolution.Reason }
    }
    $row = @{
        Kind=$kind; Location="$SetName\Services\$Name"; ControlSetRole=$Role; Name=$Name; Phase=$phase;
        RegistryType=$type; Start=$start; Group=if ($group -is [string]) { $group } else { '' };
        BootFlags=$bootFlags; StartOverride=$overrides -join '; '; DelayedAutoStart=$delayed;
        ConfiguredValue=$raw; Path=$resolution.Path; Resolution=if ($resolution.Path) { $resolution.Method } else { $resolution.Reason };
        Reasons=$issues; EarlyCandidate=$early; ReviewMissing=$early
    }
    Add-Evidence @row
    if ($kind -eq 'AutomaticService') {
        $key = $Service.OpenKey('Parameters')
        if ($null -ne $key) {
            try {
                $dll = $key.GetValue('ServiceDll')
                if ($null -ne $dll) {
                    $dllIssues = @()
                    if ($dll -isnot [string]) { $target = @{ Reason='UnexpectedServiceDllType' }; $dll = '(not a string)' }
                    else { $target = Resolve-OfflineImage $dll 'Dll' '' }
                    if ($dll -match '(?i)(?:[\\/](?:Users|Documents and Settings|Temp|AppData|Downloads)[\\/]|%TEMP%|%TMP%|%USERPROFILE%|%LOCALAPPDATA%|%APPDATA%)') { $dllIssues += 'UserOrTemporaryImagePath' }
                    if ($target.Reason -and $target.Reason -notin 'InstalledDriveLetterNotProvided','OtherInstalledVolumeNotMapped') { $dllIssues += $target.Reason }
                    $row.Kind = 'ServiceDll'; $row.Location += '\Parameters'; $row.ConfiguredValue = $dll; $row.Path = $target.Path
                    $row.Resolution = if ($target.Path) { $target.Method } else { $target.Reason }; $row.Reasons = $dllIssues
                    Add-Evidence @row
                }
            } finally { $key.Dispose() }
        }
    }
}

function Read-EarlyCommands($Key,[string]$Location,[string]$Role,[string[]]$Names) {
    foreach ($name in $Names) {
        $value = $Key.GetValue($name)
        if ($null -eq $value) { continue }
        if ($value -isnot [string] -and $value -isnot [string[]]) {
            Add-Evidence -Kind 'EarlyCommand' -Location $Location -ControlSetRole $Role -Name $name -Phase 'Configured command only' -ConfiguredValue '(unexpected registry type)' -Reasons 'UnexpectedEarlyCommandType' -EarlyCandidate $true
            continue
        }
        foreach ($line in @($value)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $flags = @()
            if (-not ($name -eq 'BootExecute' -and $line.Trim() -ieq 'autocheck autochk *')) { $flags += 'NonDefaultEarlyCommand' }
            Add-Evidence -Kind 'EarlyCommand' -Location $Location -ControlSetRole $Role -Name $name -Phase 'Configured command only' -ConfiguredValue $line -Reasons $flags -EarlyCandidate $true
        }
    }
}

function Open-AuditHive([string]$Path,[string]$Label) {
    $hiveFact = File-Fact $Path $false
    if ($hiveFact.State -ne 'Present') { throw "$Label is $($hiveFact.State). Check the source path and unlock BitLocker if applicable." }
    # Offreg reads the hive file, not its transaction logs. A dirty snapshot is not silently treated as complete.
    $header = [byte[]]::new(12)
    $stream = [IO.File]::OpenRead($Path)
    try { $n = $stream.Read($header,0,$header.Length) } finally { $stream.Dispose() }
    if ($n -ne 12 -or [Text.Encoding]::ASCII.GetString($header,0,4) -ne 'regf') { throw "Invalid $Label hive header." }
    if ([BitConverter]::ToUInt32($header,4) -ne [BitConverter]::ToUInt32($header,8)) {
        throw "The $Label hive is dirty (sequence numbers differ); this scanner does not replay logs. Use a clean snapshot or have a forensic tool replay logs on a copy."
    }
    if (-not ('KernelStartupAudit.OfflineHive' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'OfflineRegistry.cs') }
    return [KernelStartupAudit.OfflineHive]::Open($Path)
}

$hivePath = Join-Path $windows 'System32\config\SYSTEM'
Add-Evidence -Kind 'RegistryHive' -Location 'Windows volume' -Name 'SYSTEM' -Phase 'Offline source' -Path $hivePath -ReviewMissing $true -CheckSignature $false
try {
    $hive = Open-AuditHive $hivePath 'SYSTEM'
    try {
        $selectKey = $hive.OpenKey('Select')
        if ($null -ne $selectKey) {
            try { foreach ($name in @($selection.Keys)) { $selection[$name] = Registry-UInt ($selectKey.GetValue($name)) } }
            finally { $selectKey.Dispose() }
        }
        $sets = @($hive.SubKeyNames() | Where-Object { $_ -match '^ControlSet[0-9]{3}$' } | Sort-Object)
        if (-not $sets.Count) { throw 'No ControlSetNNN keys were found.' }
        if (-not $selection.Current -or -not $selection.Default) { $diagnostics.Add('SYSTEM Select\Current or Select\Default is unavailable. Control set roles are incomplete.') }
        foreach ($label in 'Current','Default') {
            if ($selection[$label] -and ('ControlSet{0:000}' -f $selection[$label]) -notin $sets) { $diagnostics.Add("SYSTEM Select\$label refers to a missing control set.") }
        }
        foreach ($setName in $sets) {
            $role = Role-OfControlSet $setName
            $key = $hive.OpenKey("$setName\Services")
            if ($null -ne $key) {
                try {
                    foreach ($name in ($key.SubKeyNames() | Sort-Object)) {
                        $service = $null
                        try {
                            $service = $key.OpenKey($name)
                            if ($null -eq $service) { throw 'Service key could not be opened' }
                            Read-Service $service $setName $role $name
                        } catch { $diagnostics.Add("$setName\Services\${name}: $($_.Exception.Message)") }
                        finally { if ($null -ne $service) { $service.Dispose() } }
                    }
                } finally { $key.Dispose() }
            } else { $diagnostics.Add("$setName is missing the Services key.") }
            $key = $hive.OpenKey("$setName\Control\Session Manager")
            if ($null -ne $key) {
                try { Read-EarlyCommands $key "$setName\Control\Session Manager" $role @('BootExecute','SetupExecute','Execute','S0InitialCommand') }
                finally { $key.Dispose() }
            } else { $diagnostics.Add("$setName is missing the Session Manager key.") }
        }
        $key = $hive.OpenKey('Setup')
        if ($null -ne $key) {
            try { Read-EarlyCommands $key 'SYSTEM\Setup' '' @('CmdLine') }
            finally { $key.Dispose() }
        }
        $coverage.OfflineSystemHive = if ($diagnostics.Count) { "Partial: $($sets -join ', '); see diagnostics" } else { "Read $($sets -join ', ') via offline registry API" }
    } finally { $hive.Dispose() }
} catch {
    $coverage.OfflineSystemHive = 'Unavailable or incomplete: ' + $_.Exception.Message
}

if ($userHives.Count) {
    $userComplete = 0
    $valueName = 'UserInitMprLogonScript'
    foreach ($userPath in $userHives) {
        Add-Evidence -Kind 'RegistryHive' -Location 'Selected offline profile' -Name 'NTUSER.DAT' -Phase 'Offline source' -Path $userPath -ReviewMissing $true -CheckSignature $false
        try {
            $hive = Open-AuditHive $userPath 'NTUSER.DAT'
            try {
                $key = $hive.OpenKey('Environment')
                if ($null -ne $key) {
                    try {
                        $raw = $key.GetValue($valueName)
                        if ($null -ne $raw -and ($raw -isnot [string] -or -not [string]::IsNullOrWhiteSpace($raw))) {
                            $flags = @('ConfiguredUserLogonScript')
                            if ($raw -isnot [string]) { $raw = '(not a string)'; $resolved = @{ Reason='UnexpectedUserLogonScriptType' } }
                            else { $resolved = Resolve-OfflineImage $raw 'Win32' '' ([IO.Path]::GetDirectoryName($userPath)) }
                            if ($resolved.Reason) { $flags += $resolved.Reason }
                            $how = if ($resolved.Path) { 'Executable parsed from configured logon value (not executed)' } else { $resolved.Reason }
                            Add-Evidence -Kind 'UserLogonScript' -Location ($userPath + '\Environment') -Name $valueName -Phase 'User-logon configuration, not a recorded start' `
                                -ConfiguredValue $raw -Path $resolved.Path -Resolution $how -Reasons $flags -ReviewMissing $true
                        }
                    } finally { $key.Dispose() }
                }
                $userComplete++
            } finally { $hive.Dispose() }
        } catch { $diagnostics.Add("Could not review ${userPath}: $($_.Exception.Message)") }
    }
    $coverage.UserLogonScript = "Checked Environment\$valueName in $userComplete/$($userHives.Count) selected NTUSER.DAT hive(s); not a complete user autorun audit."
}

foreach ($path in 'System32\winload.efi','System32\winresume.efi','System32\ntoskrnl.exe','System32\ci.dll','Boot\EFI\bootmgfw.efi') {
    Add-Evidence -Kind 'WindowsBootFile' -Location 'Windows volume' -Name $path -Phase 'File on disk, not proof of use' `
        -Path (Join-Path $windows $path) -ReviewMissing $true -ExpectedEfiSignature ($path.EndsWith('.efi'))
}

function Read-Bcd([string]$Path) {
    Add-Evidence -Kind 'BcdStore' -Location 'Selected EFI volume' -Name 'EFI\Microsoft\Boot\BCD' -Phase 'Configuration store, not proof of use' `
        -Path $Path -ReviewMissing $true -CheckSignature $false
    $fact = File-Fact $Path $false
    if ($fact.State -ne 'Present') { return "Not read: $($fact.State) at EFI\Microsoft\Boot\BCD (check selected partition)" }
    if ($fact.Bytes -gt 16MB) { return 'Not decoded: BCD exceeds the 16 MiB decoder limit (hash only)' }
    $bcdEdit = Join-Path ([Environment]::SystemDirectory) 'bcdedit.exe'
    if (-not [IO.File]::Exists($bcdEdit)) { return 'bcdedit unavailable in scanner; hash only' }
    $copy = Join-Path $reportDir 'BCD.working-copy'
    $process = $null
    try {
        [IO.File]::Copy($Path,$copy,$false)
        # Enumerate an explicit disposable copy only. Never query or modify the scanner's system store.
        $startInfo = [Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = $bcdEdit
        $startInfo.Arguments = '/store "' + $copy + '" /enum all /v'
        $startInfo.UseShellExecute = $false; $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true; $startInfo.RedirectStandardError = $true
        $process = [Diagnostics.Process]::Start($startInfo)
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(20000)) { $process.Kill(); $process.WaitForExit(); return 'BCD enumeration timed out; hash only' }
        $text = $stdout.GetAwaiter().GetResult(); $errors = $stderr.GetAwaiter().GetResult()
        [IO.File]::WriteAllText((Join-Path $reportDir 'bcd-enumeration.txt'), $text + $errors, [Text.Encoding]::UTF8)
        if ($process.ExitCode -ne 0) { return "BCD enumeration exit $($process.ExitCode); see bcd-enumeration.txt (hash still recorded)" }
        $objectId = '(see bcd-enumeration.txt)'
        foreach ($line in ($text -split '\r?\n')) {
            if ($line -match '^\s*identifier\s+(\{[0-9a-f-]{36}\})\s*$') { $objectId = $Matches[1] }
            if ($line -match '^\s*(testsigning|nointegritychecks|disableelamdrivers|bootdebug|debug|hypervisorlaunchtype)\s+(.+?)\s*$') {
                $option = $Matches[1]; $value = $Matches[2]
                $risk = if ($option -eq 'hypervisorlaunchtype') { $value -ieq 'Off' } else { $value -in @('Yes','On','True','1') }
                if ($risk) {
                    Add-Evidence -Kind 'BcdOption' -Location $objectId -Name $option -Phase 'BCD setting (may not govern the selected boot entry)' `
                        -ConfiguredValue $value -Reasons 'BootSecurityOptionForReview' -CheckSignature $false
                }
            }
        }
        return 'Enumerated a copy (bcd-enumeration.txt); option flags match English names and values only. Review raw enumeration.'
    } catch { return 'BCD enumeration incomplete: ' + $_.Exception.Message }
    finally {
        if ($process) { $process.Dispose() }
        foreach ($scratch in $copy,($copy + '.LOG'),($copy + '.LOG1'),($copy + '.LOG2')) {
            if ([IO.File]::Exists($scratch)) {
                try { [IO.File]::Delete($scratch) } catch { $diagnostics.Add('Could not remove an audit scratch copy from report output: ' + $_.Exception.Message) }
            }
        }
    }
}

if ($efi) {
    $efiDir = Join-Path $efi 'EFI'
    $issues = 0; $visited = 0; $efiCount = 0; $bootManagerSeen = $false
    $queue = New-Object 'System.Collections.Generic.Stack[string]'
    $queue.Push($efiDir)
    while ($queue.Count -and $visited -lt 10000) {
        $dir = $queue.Pop()
        $good = Get-PathFact $dir
        if ($good.State -ne 'Directory') { $issues++; $diagnostics.Add("EFI directory not read ($($good.State)): $dir"); continue }
        try {
            foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
                if ($visited -ge 10000) { break }
                $visited++
                if (-not (Is-PathComponent ([IO.Path]::GetFileName($path)))) { $issues++; $diagnostics.Add("EFI path skipped (ambiguous name): $path"); continue }
                $attr = [IO.File]::GetAttributes($path)
                if ($attr -band [IO.FileAttributes]::ReparsePoint) { $issues++; $diagnostics.Add("EFI path skipped (reparse point): $path"); continue }
                if ($attr -band [IO.FileAttributes]::Directory) { $queue.Push($path); continue }
                if ([IO.Path]::GetExtension($path) -ine '.efi') { continue }
                $efiCount++
                $relative = $path.Substring($efi.TrimEnd('\').Length).TrimStart('\')
                if ($relative -ieq 'EFI\Microsoft\Boot\bootmgfw.efi') { $bootManagerSeen = $true }
                $flags = @()
                if ($relative -notmatch '^EFI\\(?:Microsoft\\Boot\\|Boot\\boot(?:x64|aa64|ia32)\.efi$)') { $flags += 'OtherVendorOrCustomEfiPath' }
                Add-Evidence -Kind 'EfiExecutable' -Location 'Selected EFI volume' -Name $relative -Phase 'File on disk, not proof of use' `
                    -Path $path -Reasons $flags -ExpectedEfiSignature $true
            }
        } catch { $issues++; $diagnostics.Add("EFI directory partially read: ${dir}: $($_.Exception.Message)") }
    }
    if ($visited -ge 10000) { $issues++; $diagnostics.Add('EFI inventory stopped at the 10,000-entry inspection limit.') }
    if (-not $bootManagerSeen) {
        $expected = 'EFI\Microsoft\Boot\bootmgfw.efi'
        Add-Evidence -Kind 'EfiExecutable' -Location 'Selected EFI volume (expected path)' -Name $expected -Phase 'File on disk, not proof of use' `
            -Path (Join-Path $efi $expected) -ReviewMissing $true -ExpectedEfiSignature $true
    }
    $coverage.EfiPartition = "Enumerated $efiCount .efi file(s) under $efiDir in $visited directory entries; $issues enumeration gap(s). Not a firmware or boot-order check."
    $coverage.Bcd = Read-Bcd (Join-Path $efi 'EFI\Microsoft\Boot\BCD')
} else { $coverage.Bcd = 'Not checked: supply the selected EFI partition' }

$records = $specimens.ToArray()
$review = @($records | Where-Object { $_.Reasons } | Sort-Object `
    @{Expression={if ($_.Reasons -match 'AuthenticodeHashMismatch|BootSecurityOptionForReview|UserOrTemporaryImagePath|NonDefaultEarlyCommand|ConfiguredUserLogonScript') { 0 } else { 1 }}}, `
    @{Expression={if (-not $_.ControlSetRole -or $_.ControlSetRole -match 'Current|Default') { 0 } else { 1 }}}, `
    @{Expression={if ($_.EarlyCandidate) { 0 } else { 1 }}}, Kind,Location,Name)
$columns = @('Kind','Location','ControlSetRole','Name','Phase','EarlyCandidate','RegistryType','Start','StartOverride','BootFlags','DelayedAutoStart','Group','ConfiguredValue','Path','Resolution','FileState','Bytes','LastWriteUtc','Sha256','Signature','SignatureType','Signer','FileDetail','Reasons')
function Safe-Display([string]$Value) { return ($Value -replace '[\p{Cc}\p{Cf}]',' ') }
function Export-AuditCsv([object[]]$Rows,[string]$Name) {
    $out = Join-Path $reportDir $Name
    if (-not $Rows.Count) { ('"' + ($columns -join '","') + '"') | Set-Content -LiteralPath $out -Encoding UTF8; return }
    $Rows | ForEach-Object {
        $safe = [ordered]@{}
        foreach ($col in $columns) {
            $v = $_.$col
            if ($v -is [string]) {
                $v = Safe-Display $v
                if ($v -match '^\s*[=+@\-\uFF1D\uFF0B\uFF20\uFF0D]') { $v = "'" + $v }
            }
            $safe[$col] = $v
        }
        [pscustomobject]$safe
    } | Export-Csv -LiteralPath $out -NoTypeInformation -Encoding UTF8
}
Export-AuditCsv $review 'review.csv'
Export-AuditCsv $records 'inventory.csv'
[pscustomobject][ordered]@{
    SchemaVersion=1; ScanUtc=$started; WindowsRoot=$windows; EfiRoot=$efi; InstalledDriveLetter=$installed; UserHivePaths=$userHives;
    Coverage=$coverage; ControlSetSelection=$selection; ControlSets=$sets; Diagnostics=$diagnostics.ToArray(); Inventory=$records
} | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $reportDir 'audit.json') -Encoding UTF8
$earlyDrivers = @($records | Where-Object { $_.Kind -eq 'DriverService' -and $_.EarlyCandidate }).Count
$autoServices = @($records | Where-Object { $_.Kind -eq 'AutomaticService' }).Count
$unmapped = @($records | Where-Object { $_.Resolution -in 'InstalledDriveLetterNotProvided','OtherInstalledVolumeNotMapped' }).Count
$summary = @('OFFLINE WINDOWS BOOT AUDIT (read-only triage, not a malware verdict)', "Scan started UTC: $started", "Windows source: $windows", "Selected EFI source: $efi", '',
    "Configured early driver rows: $earlyDrivers; automatic service rows: $autoServices (per control set, not load counts).",
    "Registry image references not mapped to an installed volume: $unmapped (see inventory.csv).",
    "Rows to review: $($review.Count). Start with review.csv. No files or startup entries were removed.", '', 'Coverage:')
$summary += @($coverage.GetEnumerator() | ForEach-Object { '  ' + $_.Key + ': ' + $_.Value })
if ($diagnostics.Count) { $summary += '', 'Diagnostics (full list in audit.json):'; $summary += @($diagnostics | Select-Object -First 20 | ForEach-Object { '  ' + $_ }) }
$summary += '', 'Review preview (full list in review.csv):'
$summary += @($review | Select-Object -First 20 | ForEach-Object { '  {0} | {1} | {2}' -f $_.Name,$_.Reasons,$_.Location })
$summary += '', 'Files and configuration do not prove what executed. A signed file is not necessarily safe.',
    'Firmware, raw memory, and complete startup execution are not inspected. Review unexpected entries before changing anything.'
$summary | ForEach-Object { Safe-Display $_ } | Set-Content -LiteralPath (Join-Path $reportDir 'report.txt') -Encoding UTF8
Write-Output $reportDir
