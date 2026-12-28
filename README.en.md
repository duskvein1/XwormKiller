# XwormKiller for Windows

XwormKiller is an Arabic-language desktop scanner for XWorm and other remote access trojans. Each finding includes the signals that triggered it so you can review the evidence before acting.

**[Download for Windows x64](https://github.com/duskvein1/XwormKiller/releases/latest)** · **[الدليل العربي](README.md)** · **[Report a problem or false positive](https://github.com/duskvein1/XwormKiller/issues/new/choose)**

![XwormKiller — Windows x64](docs/xwormkiller-ar.png)

The Windows interface showing a pending decision. The test assigned a score to a harmless fixture to illustrate the review process.

## First scan

1. Download **XwormKiller.exe** and **SHA256SUMS.txt** from the release. Run the following PowerShell command and compare the hash with the published value.

   ```powershell
   Get-FileHash .\XwormKiller.exe -Algorithm SHA256
   ```

2. Open the executable on Windows 10 or 11, x64. The release includes the .NET runtime. Windows prompts for administrator access.
3. Choose **فحص سريع** (quick scan) to inspect startup entries, services, processes and network connections. **فحص كامل** (full scan) adds file analysis. After a clean full scan, up to four workers look deeper in common user-writable locations. They stop taking new files after eight seconds and complete work already underway.
4. Review the reasons attached to each finding. Safe scans leave flagged files in place. **الحجر** opens quarantine and recovery. **معالجة** starts an automatic remediation scan after confirmation. It can permanently delete files, stop processes and remove services or tasks.

## Coverage

| Area | Evidence and controls |
| --- | --- |
| Persistence | Startup folders, registry launch entries, scheduled tasks, services, WMI consumers and IFEO debugger entries |
| Files and processes | Authenticode trust, PE and .NET structure, entropy, static indicators, command lines and process ancestry |
| Network and system settings | Local TCP listeners, connection owners, Defender exclusions, browser policies, hosts entries and COM overrides |
| Ongoing protection | Real-time monitoring, file and folder inspection, trusted paths, scheduled scans, text and JSON reports, quarantine and restore |

## Maintenance

Open **أدوات الصيانة**. Preview filters temporary, cache and Prefetch folders by filename. Files start unchecked. Deletion requires confirmation and verifies the file identity against the preview. The Recycle Bin opens separately in Explorer for individual review.

The port view shows local TCP listeners matching the monitored list. Legitimate software also uses these ports. The firewall controls can add a pair of Windows Firewall rules for one port, covering the inbound local port and outbound remote port. Undo removes the rules owned by this edition.

## Background operation

The tray menu contains the real-time guard, scan schedule and trusted-path settings. Automatic remediation for the real-time guard is opt-in on a fresh install. Enabling it allows quarantine or permanent deletion based on severity. To use the optional Windows service or elevated sign-in task, place the executable in its own directory under **Program Files**, retain the default Windows permissions and launch it from there. Use the reports button to open the logs directory.

## Build and check

Use the .NET 8 SDK on Windows. The checks exercise the RTL dialogs, safe scan and cleanup with harmless temporary fixtures.

```powershell
dotnet run --project tests/Checks/Checks.csproj -c Release
dotnet publish XwormKiller.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:DebugType=None -o dist
```

## Credits

The application is based on Manyl123's Windows scanner and incorporates defensive features informed by slenderhold / XeoTeam. Copyright © 2026 Po7 for the Arabic edition contributions. To read the bundled license texts, open Help (المساعدة) and choose Licenses (التراخيص). Share the release page so readers can obtain the executable, checksum and release notes together. [Base project](https://github.com/Manyl123/XwormKiller/tree/aa0f56d431ef3a83befaefefa6eaf4cb643308d2) · [Additional feature reference](https://github.com/slenderhold/XwormKiller/tree/63a822a9ca0f4841bfdc6bd360d5578e561a303e) · [Upstream licenses](licenses/) · [Repository license](LICENSE)
