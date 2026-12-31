<h1 align="center">
  <img src="docs/header.svg" width="100%" alt="XwormKiller | Arabic edition by Po7 | Windows 10 and 11 x64">
</h1>

<p align="center">
  <strong>Scan Windows for signs of XWorm and other remote access trojans.</strong><br>
  Review evidence in Arabic and trace a program’s connections before quarantining a file or blocking traffic.
</p>

<p align="center">
  <a href="https://github.com/duskvein1/XwormKiller/releases/download/v5.0.0-ar.1/XwormKiller.exe"><img src="docs/download-en.svg" width="218" alt="Download XwormKiller.exe for Windows x64"></a>
  &nbsp;
  <a href="https://github.com/duskvein1/XwormKiller/releases/download/v5.0.0-ar.1/SHA256SUMS.txt"><img src="docs/checksum.svg" width="124" alt="Download SHA-256 checksum"></a>
</p>

<p align="center">
  <a href="https://github.com/duskvein1/XwormKiller/releases/tag/v5.0.0-ar.1">Release 5.0.0</a> &nbsp; · &nbsp;
  <a href="docs/guide-en.md">User guide</a> &nbsp; · &nbsp;
  <a href="https://github.com/duskvein1/XwormKiller/issues/new/choose">Report an issue or false positive</a> &nbsp; · &nbsp;
  <a href="README.md">العربية</a>
</p>

## First scan

1. **Verify the download.** The executable is unsigned. Save both files in the same folder. Open PowerShell there and run the command below. If the hash differs from the value in `SHA256SUMS.txt`, do not run the executable.

   ```powershell
   Get-FileHash .\XwormKiller.exe -Algorithm SHA256
   ```

2. **Start with a quick scan.** Run `XwormKiller.exe` as administrator on Windows 10 or 11 x64. The .NET 8 runtime is included. Choose **فحص سريع** to check running processes, network connections and startup entries.
3. **Review the evidence.** Open a finding to check the reasons and file path. You can restore quarantined files from **الحجر**. Confirming **معالجة** can permanently delete files or stop processes.

<p align="center">
  <img src="docs/xwormkiller-ar.png" width="100%" alt="Arabic XwormKiller 5.0.0 interface with one test file awaiting review">
  <br>
  <sub>The 5.0.0 interface during testing. A harmless file received a synthetic score to illustrate a pending decision.</sub>
</p>

## Choose what to inspect

| Task | Where to start |
| --- | --- |
| **Scan files** | **فحص كامل** adds file analysis to system checks. Choose [deep scan](docs/guide-en.md#on-demand-deep-scan) to select drives, inspect archives, save progress and resume later. |
| **Review connections** | [Servers](docs/guide-en.md#servers-and-firewall) lists established TCP connections with their owners. Select a row to block an IP or application. Use **الحظر** to block a port or range for a chosen duration. |
| **Schedule hourly scans** | Enable [continuous protection](docs/guide-en.md#continuous-protection) under **الحماية → 24/7**. The service scans selected folders every hour. After sign-in, the tray app also runs hourly quick scans. |
| **Check activity** | The [protection center](docs/guide-en.md#protection-center) shows the process tree, Defender events, automatic USB checks and available Windows camera and microphone usage records. |
| **Follow up after cleanup** | Compare the two latest scans of the same type. Run a full scan after cleanup to check for recurring indicators or new files at previously treated paths. |

### Eight scan sources

Built-in **YARA-X** rules run locally. You can import **Po7** and **NIST NSRL** lists, update **MalwareBazaar**, **ThreatFox** and **URLhaus** feeds, or enable **ClamAV** after installation. With your confirmation, a **VirusTotal** lookup sends the file hash and your API key. The file stays on your device.

[Set up sources and updates](docs/guide-en.md#eight-sources) · [Manage rules and reputation checks](docs/guide-en.md#protection-center)

## Version 5.0.0 test results

The deep scan engine flagged **all eight test indicators** in each of ten runs, with **no alerts on 1,000 benign controls**. This exercise used inert test files and cannot establish a detection rate for live malware.

<details>
<summary><strong>Scan times, memory and CPU usage</strong></summary>

We measured performance on Windows Server 2025 in GitHub Actions. The table shows elapsed time ranges and the highest sampled working set across three runs of each scan type.

| Scan | Elapsed time | Peak sampled memory |
| --- | ---: | ---: |
| Quick | 6.46–10.33 s | 516 MiB |
| Full | 13.79–23.39 s | 602 MiB |

- **Deep scan.** We ran the file engine in isolation on 1,010 files totaling about 317 MiB, including two test cases for analysis limits. The engine recorded partial coverage for three files. At the 50% CPU effort setting, scan time averaged 9.23 seconds across two runs.
- **Background protection.** During the first minute after the automatic quick scan, the tray app averaged 551 MiB of working memory and 0.16% CPU. Hardware and file sets affect performance. These measurements cover a short interval and cannot predict 24-hour usage.

[Scan benchmark](https://github.com/duskvein1/XwormKiller/actions/runs/52924128874) · [Startup benchmark](https://github.com/duskvein1/XwormKiller/actions/runs/52925058839) · [Windows checks](https://github.com/duskvein1/XwormKiller/actions/runs/52874441379)

</details>

## Credits and license

Arabic edition contributions © 2026 **[Po7](https://github.com/duskvein1)**. Based on [Manyl123’s project](https://github.com/Manyl123/XwormKiller/tree/aa0f56d431ef3a83befaefefa6eaf4cb643308d2) with additional features informed by [slenderhold / XeoTeam](https://github.com/slenderhold/XwormKiller/tree/63a822a9ca0f4841bfdc6bd360d5578e561a303e). In the app, open **المساعدة → التراخيص** to read bundled licenses.

[Build and test](docs/guide-en.md#build-and-check) · [MIT license](LICENSE) · [Component licenses](licenses/)

---

<p align="center" dir="ltr">
  <a href="https://github.com/duskvein1/XwormKiller">#XwormKiller</a> &nbsp;
  <a href="https://github.com/duskvein1">#Po7</a> &nbsp;
  <a href="https://github.com/topics/windows-security">#WindowsSecurity</a> &nbsp;
  <a href="https://github.com/topics/malware-detection">#MalwareDetection</a> &nbsp;
  <a href="https://github.com/topics/yara-x">#YARAX</a> &nbsp;
  <a href="https://github.com/topics/virustotal">#VirusTotal</a>
</p>
<p align="center" dir="rtl">
  <a href="https://github.com/topics/cybersecurity">#الأمن_السيبراني</a> &nbsp;
  <a href="https://github.com/topics/endpoint-security">#حماية_الأجهزة</a> &nbsp;
  <a href="https://github.com/topics/malware-analysis">#تحليل_البرمجيات_الخبيثة</a>
</p>
