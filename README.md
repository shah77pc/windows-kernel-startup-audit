# Windows Kernel Startup Audit

A read-only audit toolkit for two different evidence sources: the running Windows installation and an offline Windows volume. The live audit inventories what Windows reports at scan time. The offline audit reads startup configuration and files from a separate, trusted Windows environment or a mounted disk image. Neither mode is a continuous pre-boot monitor or a rootkit verdict.

## Audit modes

| Mode | Entry point | Evidence collected |
| --- | --- | --- |
| Live Windows | `Invoke-KernelStartupAudit.ps1` | Driver services and start configuration, loaded kernel images, file system filters, selected event and boot-log evidence, file hashes, and signatures. |
| Offline volume | `Invoke-OfflineBootAudit.ps1` | Offline SYSTEM-hive control sets, configured drivers and early commands, selected automatic services, available EFI files and BCD, file hashes, and source coverage. |
| WinPE launcher | `Start-OfflineBootAudit.ps1` | Locates a Windows target in a WinPE session and invokes the offline audit with explicit coverage decisions. |

`Native.cs` provides the live audit's Windows API calls. `OfflineRegistry.cs` reads an offline registry hive through the scanner environment's Microsoft Offline Registry Library. The tools do not install a kernel driver or service.

## Run the live audit

From an Administrator Windows PowerShell 5.1 prompt in this directory:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Invoke-KernelStartupAudit.ps1
```

The script writes to a new local `reports/<time>-<id>` directory by default. It supports `-OutputDirectory`, `-SkipFileChecks`, and `-InstallHistoryDays`. Reports can contain machine paths and software inventory; review them before sharing. This repository includes no generated reports.

## Run the offline audit

Use a trusted WinPE environment or a read-only disk image mounted on another trusted Windows computer. Give the scanner an already identified Windows directory and a separate report destination:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Invoke-OfflineBootAudit.ps1 `
  -WindowsRoot 'D:\Windows' -EfiRoot 'S:\' -InstalledDriveLetter C `
  -ReportParent 'R:\AuditReports'
```

The letters are examples. `-InstalledDriveLetter C` refers to the drive letter used by the offline installation when it ran. Omit `-EfiRoot` when the matching EFI partition is unknown. The script does not mount or unlock target volumes, and it rejects a report destination under the selected target. The scanner itself does not modify selected source files; for strict evidence preservation, mount a disk image read-only or use a write blocker because the surrounding OS may write during volume mounting.

`New-OfflineBootAuditMedia.ps1`, `New-OfflineBootAuditUsbImage.ps1`, `Extract-WinPEKit.ps1`, and `WinPE-NoNetwork.xml` are source helpers for preparing trusted WinPE media. They require external Microsoft ADK/WinPE files and, for image creation, additional tools. No boot image or Microsoft binary is included here. `tests/smoke_winpe_qemu.py` is an optional QEMU test harness requiring separately built media and a synthetic fixture; it is not part of the default test run.

## Interpret reports

The live report distinguishes a configured driver service from a loaded image and from an event saying a load failed. A path match or valid signature is not a clean bill of health. A missing event or boot log is a coverage gap. Live results can be tampered with by a compromised running OS.

The offline report inventories configured entries and accessible files. It does not prove that a particular entry executed, identify which EFI partition firmware used, inspect all memory or firmware, or certify an installation as clean. A flagged path or startup option is a review lead rather than proof of malware.

## Verification

Run the source checks from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-KernelStartupAudit.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-OfflineBootAudit.ps1 -TestBcd
```

On the staged source, the live helper test passed 16 checks for path handling and synthetic boot-log parsing. The offline test passed 24 checks using disposable synthetic registry, driver, EFI, and BCD data; it verified that audited source bytes were unchanged. A live scan of this computer and a WinPE boot were outside this publication check.

## Repository scope

Only PowerShell, C#, XML, and Python source plus synthetic tests are included. Host reports, hardware identifiers, raw dumps, boot images, binaries, and local logs are excluded. There is no project-level license file in the source tree.
