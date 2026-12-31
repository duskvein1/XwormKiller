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

## Continuous protection in 5.0.0

Open **الحماية → 24/7 → تفعيل التشغيل المستمر** as administrator and confirm the installation path. The standalone executable is copied to its version directory in Program Files when needed. The app refuses a conflicting installation. Verify both the running service and the sign-in task in this tab.

- The automatic Windows service watches selected user folders before sign-in. It starts an hourly scan after one minute, with one worker and up to 20,000 eligible files per pass, three levels deep and 96 MiB per file.
- At sign-in the tray app runs a quick system scan every hour. Its interval is configurable in the tray. The tray handles USB, live connections, activity and optional feed updates. Exiting the tray leaves the service active. Sleep and shutdown suspend scanning.
- **إلغاء التشغيل المستمر** removes the service and sign-in task and disables scheduled quick scans. App files, history and firewall rules remain. The installed service and interactive account use separate settings.

## Servers and firewall

Select a row in **السيرفرات**, click **حظر IP** and review the target before confirming. A single address block covers inbound and outbound traffic on all ports for all applications. Shared IPs can affect other sites. **سجل واتصالات التطبيقات** keeps up to 2,000 destinations for seven days and shows observed TCP transfers per application if Windows provides counters. Optional import reads up to 1,000 Windows Security events with ID 5156 from the past hour, covering outbound TCP and UDP where connection auditing was already enabled.

In **الحظر** enter an IP, a port or an inclusive range such as 8000-8010. Choose a permanent rule or a 15-minute, one-hour or one-day duration before blocking. The app and service check for expired rules once per minute. If both are stopped, overdue rules remain until restart. Select a rule to undo it. There can be two rules for both directions. On supported Windows systems you can block an exact DNS name outbound using dynamic firewall keywords. These permanent rules depend on Windows name resolution and do not automatically cover subdomains.

## Eight sources

**الحماية → المصادر** shows local indicator counts, update status and source switches. External datasets and ClamAV require setup.

- **MalwareBazaar, ThreatFox and URLhaus** receive requests for recent metadata using your abuse.ch Auth-Key. No samples are downloaded. Enabling daily updates saves the key with current-user Windows DPAPI. Disable and save to remove it. Local SQLite indexes deduplicate each source, keep one previous version, and expire indicators after 90 days for MalwareBazaar or 14 days for the other feeds.
- **Po7** accepts one local indicator per line, including SHA256, IP, endpoint, domain or URL. **NIST NSRL** accepts local RDSv3 databases with FILE.sha256 or SHA256 text lists. A known-file match cannot override other detections.
- **YARA-X** includes rules for remote control, keylogging and browser data collection indicators. Import trusted rule source manually and roll back when needed. **ClamAV** is optional. Install it in Program Files, configure freshclam and enable explicitly. Starting clamscan for each file can be slow.
- **VirusTotal** lets you query a SHA256 on demand from a file or a deep scan result. Confirmation is required.

## On-demand deep scan

Use **فحص عميق** to select fixed or removable drives. The scan checks startup, services, drivers, running processes, loaded modules, proxy, hosts, DNS and changes to trusted roots since the last check. It reviews up to 200 Sysmon event 25 entries from seven days when available for evidence of image tampering. It does not dump process memory.

It hashes readable files, including hidden and system files, and reviews PE structure, signatures, scripts, macro indicators, PDF actions and extension permissions. It reads suspicious hashes again. It skips links, unavailable cloud files, exclusions, quarantine and its own data. Content scanning is limited to 32 MiB per file, text to 2 MiB and URL checks to 100 links. Supported ZIP, RAR and 7z archives are inspected in memory up to four levels, 1,500 entries and 128 MiB of expanded data per outer archive. Partial coverage is recorded.

CPU settings are approximate. Pause or save and resume on the same drives. Changed sizes or modification times invalidate prior work. A change to the source profile restarts inspection. Leave optional digest caching off when fresh hashes are required. Double-click a finding for Arabic evidence. JSONL reports, the SQLite database and server history under <code>%LOCALAPPDATA%\XwormKiller</code> can contain private paths or addresses. The live watcher alerts on changes to 40 distinct supported personal files within 15 seconds, which can also occur during synchronization.

The separate Microsoft Defender Offline action can restart immediately and remediate threats after confirmation. Save your work and check WinRE, Defender and BitLocker recovery access first.

## Protection center

Open **الحماية** in the Windows GUI. Background checks run while the GUI or tray is active with real-time protection enabled. Service-only mode does not run the center.

- The network view samples established non-loopback IPv4/IPv6 TCP connections about every five seconds, with owner and path when available. Alerts correlate process evidence, monitored ports and recent capture activity. Short connections may be missed. The process tree is a refreshable WMI snapshot.
- **الحظر** blocks TCP or UDP ports 1–65535, inbound (local port), outbound (destination port), or both, for all programs. Select a connection to block all outbound traffic for its executable path. Permanent rules persist until removed. Select rules in the block list to undo. Windows Firewall policy determines enforcement.
- Activity includes Defender events 5001, 5010, 5012 and 5013, changes to eight system files relative to a session baseline, and read-only removable drive checks. The camera and microphone page reads the current user's Windows ConsentStore timestamps, which can be incomplete or stale. It does not capture media.
- USB scanning is on by default with real-time protection. Toggle it in **سجل النشاط**. Only volumes reported as removable are covered, including those mounted at startup. Discovery stops after 90 seconds, 2,000 scanned files or 20,000 visited files. Depth is limited to eight and supported files to 32 MiB each.
- Comparisons keep quick and full scans separate. Run a full scan after cleanup or reboot to check for recurring indicators and files at treated paths. Absence of a finding does not guarantee safety. The latest comparison, 500 activity entries, and up to 200 follow-ups for 30 days are stored under `%LOCALAPPDATA%\XwormKiller\activity.json`. This may include personal paths and remote addresses.
- **فحص ملف** runs local YARA-X rules on a selected file. Rules also apply to eligible files in full GUI scans and removable media checks, up to 32 MiB per file. Matches alone never trigger remediation. Use the update button to replace extra rules with trusted UTF-8 .yar or .yara source up to 1 MiB. Compare its SHA256 with the publisher before confirming. Includes are disabled. Invalid updates retain the prior rules. Reset removes the extra rules.
- External lookups require confirmation. VirusTotal receives the file SHA256 and your session-only API key. No file upload occurs. The browser report remains accessible without a key. IP geolocation sends the selected public address to ipwho.is. Results are approximate. Provider terms and quotas apply.

## Maintenance

Open **الصيانة**. Preview filters temporary, cache and Prefetch folders by filename. Files start unchecked. Deletion requires confirmation and verifies the file identity against the preview. The Recycle Bin opens separately in Explorer for individual review.

The port view lists local TCP listeners and offers the same port controls as the protection center.

## Background operation

The tray menu contains the real-time guard, scan schedule and trusted-path settings. Automatic remediation for the real-time guard is opt-in on a fresh install. Enabling it allows quarantine or permanent deletion based on severity. To install either component separately from the tray, place the executable in its own directory under **Program Files**, retain the default Windows permissions and launch it from there. Use the reports button to open the logs directory.

## Build and check

Use the .NET 8 SDK on Windows. The checks exercise the RTL dialogs, safe scan and cleanup with harmless temporary fixtures.

```powershell
dotnet run --project tests/Protection/Protection.csproj -c Release
dotnet run --project tests/Checks/Checks.csproj -c Release
dotnet publish XwormKiller.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:DebugType=None -o dist
```

## Credits

The application is based on Manyl123's Windows scanner and incorporates defensive features informed by slenderhold / XeoTeam. Copyright © 2026 Po7 for the Arabic edition contributions. To read the bundled license texts, open Help (المساعدة) and choose Licenses (التراخيص). Share the release page so readers can obtain the executable, checksum and release notes together. [Base project](https://github.com/Manyl123/XwormKiller/tree/aa0f56d431ef3a83befaefefa6eaf4cb643308d2) · [Additional feature reference](https://github.com/slenderhold/XwormKiller/tree/63a822a9ca0f4841bfdc6bd360d5578e561a303e) · [Upstream licenses](licenses/) · [Repository license](LICENSE)
