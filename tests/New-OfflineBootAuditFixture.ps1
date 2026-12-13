#requires -Version 5.1
<#
.SYNOPSIS
Creates a completely synthetic on-disk fixture for Offline Boot Audit tests.

.DESCRIPTION
The caller must supply a path that does not exist.  The script creates three
separate children beneath it: a simulated target volume (whose Windows
installation is returned as WindowsRoot), a simulated EFI volume (returned as
EfiRoot), and an empty report parent.  Every file bearing an executable-style
extension is harmless plain text.

The SYSTEM and NTUSER.DAT hives are created from scratch with the Microsoft
offreg.dll in the current process's Windows system directory. Neither is mounted;
this script never opens the live registry or any real Windows/EFI boot file.

.EXAMPLE
$root = Join-Path $env:TEMP ('offline-boot-fixture-' + [Guid]::NewGuid())
$fixture = & .\New-OfflineBootAuditFixture.ps1 -FixtureDirectory $root
# Pass $fixture.WindowsRoot, $fixture.EfiRoot and $fixture.ReportParent to the
# offline audit. It will create a new report directory. Remove $root after the test.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true, Position=0)]
    [Alias('Path','Root')]
    [ValidateNotNullOrEmpty()]
    [string]$FixtureDirectory
)

$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw 'The synthetic SYSTEM hive requires the Windows Offline Registry library.'
}

# Resolve only a local filesystem path.  In particular, do not let the UNC
# service test case turn fixture creation itself into network access.
$fixtureRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FixtureDirectory)
$fixtureRoot = [IO.Path]::GetFullPath($fixtureRoot)
if ($fixtureRoot -notmatch '^[A-Za-z]:\\') {
    throw 'FixtureDirectory must resolve to a local drive path, not a provider or UNC path.'
}
if ([IO.Directory]::Exists($fixtureRoot) -or [IO.File]::Exists($fixtureRoot)) {
    throw "FixtureDirectory must be new and must not already exist: $fixtureRoot"
}

$offregPath = [IO.Path]::GetFullPath((Join-Path ([Environment]::SystemDirectory) 'offreg.dll'))
if (-not [IO.File]::Exists($offregPath)) {
    throw "Microsoft Offline Registry library was not found in the Windows system directory: $offregPath"
}

$targetVolumeRoot = Join-Path $fixtureRoot 'target-volume'
$windowsRoot = Join-Path $targetVolumeRoot 'Windows'
$efiRoot = Join-Path $fixtureRoot 'efi-root'
$reportParent = Join-Path $fixtureRoot 'report-parent'
$systemHivePath = Join-Path $windowsRoot 'System32\config\SYSTEM'
$userHivePath = Join-Path $targetVolumeRoot 'Users\Fixture\NTUSER.DAT'
$logonScript = 'C:\Users\Fixture\AppData\Local\Temp\logon-test.exe'
$novelBootExecute = 'fixture-novel-command.exe /synthetic'
$createdRoot = $false

# DllImport receives an absolute system-directory path rather than a bare DLL
# name, so normal DLL search order cannot select a copy beside this test.
$nativeTypeName = 'OfflineBootFixtureOffreg_' + [Guid]::NewGuid().ToString('N')
$offregForCSharp = $offregPath.Replace('"','""')
$nativeSource = @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class $nativeTypeName
{
    private const uint REG_EXPAND_SZ = 2;
    private const uint REG_DWORD = 4;
    private const uint REG_MULTI_SZ = 7;

    [DllImport(@"$offregForCSharp", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ORCreateHive(out IntPtr hive);

    [DllImport(@"$offregForCSharp", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ORCloseHive(IntPtr hive);

    [DllImport(@"$offregForCSharp", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ORSaveHive(IntPtr hive, string path, uint osMajorVersion, uint osMinorVersion);

    [DllImport(@"$offregForCSharp", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ORCreateKey(
        IntPtr parent,
        string subKey,
        string keyClass,
        uint options,
        IntPtr securityDescriptor,
        out IntPtr result,
        IntPtr disposition);

    [DllImport(@"$offregForCSharp", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ORCloseKey(IntPtr key);

    [DllImport(@"$offregForCSharp", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ORSetValue(IntPtr key, string valueName, uint type, byte[] data, uint dataBytes);

    private static void Check(uint status, string operation)
    {
        if (status != 0)
            throw new Win32Exception((int)status, operation + " failed");
    }

    private static byte[] Utf16String(string value)
    {
        return Encoding.Unicode.GetBytes(value + "\0");
    }

    private static byte[] Utf16MultiString(string[] values)
    {
        return Encoding.Unicode.GetBytes(String.Join("\0", values) + "\0\0");
    }

    private static IntPtr CreatePath(IntPtr hive, string path)
    {
        IntPtr current = hive;
        bool closeCurrent = false;
        try
        {
            foreach (string component in path.Split('\\'))
            {
                if (component.Length == 0)
                    throw new ArgumentException("Empty registry path component", "path");
                IntPtr child;
                Check(ORCreateKey(current, component, null, 0, IntPtr.Zero, out child, IntPtr.Zero),
                      "ORCreateKey(" + path + ")");
                if (closeCurrent)
                    Check(ORCloseKey(current), "ORCloseKey(" + path + ")");
                current = child;
                closeCurrent = true;
            }
            return current;
        }
        catch
        {
            if (closeCurrent && current != IntPtr.Zero)
                ORCloseKey(current);
            throw;
        }
    }

    private static void WithKey(IntPtr hive, string path, Action<IntPtr> write)
    {
        IntPtr key = CreatePath(hive, path);
        try
        {
            write(key);
        }
        finally
        {
            Check(ORCloseKey(key), "ORCloseKey(" + path + ")");
        }
    }

    private static void SetDword(IntPtr key, string name, uint value)
    {
        byte[] data = BitConverter.GetBytes(value);
        Check(ORSetValue(key, name, REG_DWORD, data, (uint)data.Length),
              "ORSetValue(" + name + ")");
    }

    private static void SetExpandString(IntPtr key, string name, string value)
    {
        byte[] data = Utf16String(value);
        Check(ORSetValue(key, name, REG_EXPAND_SZ, data, (uint)data.Length),
              "ORSetValue(" + name + ")");
    }

    private static void WriteService(IntPtr hive, string controlSet, string name,
                                     uint type, uint start, string imagePath)
    {
        string path = controlSet + @"\Services\" + name;
        WithKey(hive, path, delegate(IntPtr key)
        {
            SetDword(key, "Type", type);
            SetDword(key, "Start", start);
            if (imagePath != null)
                SetExpandString(key, "ImagePath", imagePath);
        });
    }

    public static void BuildUserHive(string destination, string logonScript)
    {
        IntPtr hive = IntPtr.Zero;
        Check(ORCreateHive(out hive), "ORCreateHive(test NTUSER)");
        try
        {
            WithKey(hive, "Environment", delegate(IntPtr key)
            {
                SetExpandString(key, "UserInitMprLogonScript", logonScript);
            });
            Check(ORSaveHive(hive, destination, 10, 0), "ORSaveHive(test NTUSER)");
        }
        finally
        {
            if (hive != IntPtr.Zero)
                ORCloseHive(hive);
        }
    }

    public static void BuildHive(string destination, string novelBootExecute)
    {
        IntPtr hive = IntPtr.Zero;
        Check(ORCreateHive(out hive), "ORCreateHive");
        try
        {
            WithKey(hive, "Select", delegate(IntPtr key)
            {
                SetDword(key, "Current", 1);
                SetDword(key, "Default", 1);
                SetDword(key, "LastKnownGood", 2);
            });

            WriteService(hive, "ControlSet001", "NetExample", 1, 0,
                         @"\SystemRoot\System32\drivers\netexample.sys");
            WriteService(hive, "ControlSet001", "TempExample", 1, 1,
                         @"C:\Users\Fixture\AppData\Local\Temp\odd.sys");
            WriteService(hive, "ControlSet001", "MissingExample", 1, 0, null);
            WriteService(hive, "ControlSet001", "AutoExample", 0x10, 2,
                         @"%SystemRoot%\System32\example.exe -arg");
            WriteService(hive, "ControlSet001", "UncExample", 1, 1,
                         @"\\invalid-host\share\test.sys");
            WriteService(hive, "ControlSet001", "DisabledExample", 1, 4, null);

            WithKey(hive, @"ControlSet001\Control\Session Manager", delegate(IntPtr key)
            {
                byte[] data = Utf16MultiString(new string[] {
                    "autocheck autochk *",
                    novelBootExecute
                });
                Check(ORSetValue(key, "BootExecute", REG_MULTI_SZ, data, (uint)data.Length),
                      "ORSetValue(BootExecute)");
            });

            WriteService(hive, "ControlSet002", "RecoveryOnly", 1, 0, null);

            // 10.0 selects the current Windows hive serialization format.  The
            // result is still purely synthetic and is never loaded here.
            Check(ORSaveHive(hive, destination, 10, 0), "ORSaveHive");
        }
        finally
        {
            if (hive != IntPtr.Zero)
                ORCloseHive(hive);
        }
    }
}
"@

function Write-SyntheticTextFile {
    param(
        [Parameter(Mandatory=$true)][string]$LiteralPath,
        [Parameter(Mandatory=$true)][string]$Label,
        [Parameter(Mandatory=$true)][Text.Encoding]$Encoding
    )
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($LiteralPath))
    $text = "SYNTHETIC OFFLINE BOOT AUDIT FIXTURE`r`n$Label`r`nPlain text only; this is not an executable image.`r`n"
    [IO.File]::WriteAllText($LiteralPath, $text, $Encoding)
}

try {
    $null = [IO.Directory]::CreateDirectory($fixtureRoot)
    $createdRoot = $true
    $null = [IO.Directory]::CreateDirectory($reportParent)
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($systemHivePath))

    $utf8NoBom = [Text.UTF8Encoding]::new($false)
    $textFiles = [ordered]@{
        (Join-Path $windowsRoot 'System32\drivers\netexample.sys') = 'present NetExample driver placeholder'
        (Join-Path $targetVolumeRoot 'Users\Fixture\AppData\Local\Temp\odd.sys') = 'present TempExample driver placeholder on the simulated installed C drive'
        (Join-Path $targetVolumeRoot 'Users\Fixture\AppData\Local\Temp\logon-test.exe') = 'synthetic image referenced by the optional NTUSER logon check'
        (Join-Path $windowsRoot 'System32\example.exe') = 'present AutoExample program placeholder'
        (Join-Path $windowsRoot 'System32\winload.efi') = 'Windows loader placeholder'
        (Join-Path $windowsRoot 'System32\winresume.efi') = 'Windows resume loader placeholder'
        (Join-Path $windowsRoot 'System32\ntoskrnl.exe') = 'Windows kernel placeholder'
        (Join-Path $windowsRoot 'System32\ci.dll') = 'Windows code-integrity library placeholder'
        (Join-Path $windowsRoot 'Boot\EFI\bootmgfw.efi') = 'Windows boot-manager-tree placeholder'
        (Join-Path $efiRoot 'EFI\Microsoft\Boot\bootmgfw.efi') = 'selected EFI Microsoft boot-manager placeholder'
        (Join-Path $efiRoot 'EFI\Vendor\ThirdParty.efi') = 'selected EFI third-party placeholder'
    }
    foreach ($entry in $textFiles.GetEnumerator()) {
        Write-SyntheticTextFile -LiteralPath $entry.Key -Label $entry.Value -Encoding $utf8NoBom
    }

    $nativeTypes = @(Add-Type -TypeDefinition $nativeSource -Language CSharp -PassThru -ErrorAction Stop)
    $nativeType = @($nativeTypes | Where-Object { $_.FullName -eq $nativeTypeName })[0]
    if (-not $nativeType) { throw "Compiled offreg helper type was not returned: $nativeTypeName" }
    $nativeType::BuildHive($systemHivePath, $novelBootExecute)
    $nativeType::BuildUserHive($userHivePath, $logonScript)

    foreach ($path in $systemHivePath,$userHivePath) {
        if (-not [IO.File]::Exists($path) -or ([IO.FileInfo]::new($path)).Length -eq 0) {
            throw "offreg.dll did not produce a nonempty synthetic hive: $path"
        }
    }
    foreach ($path in $textFiles.Keys) {
        if (-not [IO.File]::Exists($path)) {
            throw "Synthetic placeholder was not created: $path"
        }
    }
}
catch {
    $failure = $_
    if ($createdRoot) {
        try { [IO.Directory]::Delete($fixtureRoot, $true) } catch { }
    }
    throw $failure
}

# Deliberately emit exactly one pipeline object so integration tests can bind
# the three audit input locations without filtering helper output.
[pscustomobject][ordered]@{
    WindowsRoot       = $windowsRoot
    EfiRoot           = $efiRoot
    ReportParent      = $reportParent
    FixtureRoot       = $fixtureRoot
    TargetVolumeRoot  = $targetVolumeRoot
    SystemHivePath    = $systemHivePath
    UserHivePath      = $userHivePath
    LogonScript       = $logonScript
    NovelBootExecute  = $novelBootExecute
}
