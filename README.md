# Windows Kernel Startup Audit

A read-only audit toolkit for two evidence sources: the running Windows installation and an offline Windows volume. The live audit inventories what Windows reports at scan time. The offline audit reads startup configuration and files from a separate, trusted Windows environment or a mounted disk image. Both produce structured evidence for analyst review.

## Audit modes

| Mode | Entry point | Evidence collected |
| --- | --- | --- |
| Live Windows | `Invoke-KernelStartupAudit.ps1` | Driver services and start configuration, loaded kernel images, file system filters, selected event and boot-log evidence, file hashes, and signatures. |
| Offline volume | `Invoke-OfflineBootAudit.ps1` | Offline SYSTEM-hive control sets, configured drivers and early commands, selected automatic services, available EFI files and BCD, file hashes, and source coverage. |
| WinPE launcher | `Start-OfflineBootAudit.ps1` | Locates a Windows target in a WinPE session and invokes the offline audit with explicit coverage decisions. |

`Native.cs` provides the live audit's Windows API calls. `OfflineRegistry.cs` reads an offline registry hive through the scanner environment's Microsoft Offline Registry Library. Both audits run as user-mode scripts.

The audit commands read target evidence and write reports to a separate destination. The media builders create new WinPE and virtual-disk output artifacts.

## Run the live audit

From an Administrator Windows PowerShell 5.1 prompt in this directory:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Invoke-KernelStartupAudit.ps1
```

The script writes to a new local `reports/<time>-<id>` directory by default. It supports `-OutputDirectory`, `-SkipFileChecks`, and `-InstallHistoryDays`. Reports can contain machine paths and software inventory; review them before sharing.

## Run the offline audit

Use a trusted WinPE environment or a read-only disk image mounted on another trusted Windows computer. Give the scanner an already identified Windows directory and a separate report destination:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Invoke-OfflineBootAudit.ps1 `
  -WindowsRoot 'D:\Windows' -EfiRoot 'S:\' -InstalledDriveLetter C `
  -ReportParent 'R:\AuditReports'
```

The letters are examples. `-InstalledDriveLetter C` refers to the drive letter used by the offline installation when it ran. Supply `-EfiRoot` when the matching EFI partition is known. Mount and unlock targets before running the script; it rejects a report destination under the selected target. For evidence preservation, mount a disk image read-only or use a write blocker because the surrounding OS may write during volume mounting.

`New-OfflineBootAuditMedia.ps1`, `New-OfflineBootAuditUsbImage.ps1`, `Extract-WinPEKit.ps1`, and `WinPE-NoNetwork.xml` are source helpers for preparing trusted WinPE media. They use Microsoft ADK/WinPE files and, for image creation, additional tools. `tests/smoke_winpe_qemu.py` is a QEMU test harness for separately built media and a synthetic fixture.

## Interpret reports

The live report distinguishes configured driver services, loaded images, and load-failure events. It records source status and coverage gaps, including a missing boot log. Interpret path matches and signatures alongside the other evidence; the running OS supplies the live view.

The offline report inventories configured entries and accessible files, with explicit source coverage. Review flagged paths or startup options as investigation leads and compare them with trusted evidence about actual boot activity.

## Verification

Run the source checks from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-KernelStartupAudit.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-OfflineBootAudit.ps1 -TestBcd
```

The live helper test passed 16 checks for path handling and synthetic boot-log parsing. The offline test passed 24 checks using disposable synthetic registry, driver, EFI, and BCD data; it verified that audited source bytes were unchanged.

## Included source

The toolkit includes PowerShell, C#, XML, and Python source plus synthetic tests. Audit output is written locally when the scripts run.
