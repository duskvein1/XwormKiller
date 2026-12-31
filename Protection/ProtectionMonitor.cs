using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace WormKiller;

internal record Connection(NetConnection Tcp, string Name, string Path, string Reason)
{
    public string Identity => $"{Path}|{Tcp.Pid}|{Tcp.RemoteAddress}|{Tcp.RemotePort}";
}

internal sealed class ProtectionMonitor : IDisposable
{
    readonly WindowsSignals signals;
    readonly CancellationTokenSource shutdown = new();
    readonly HashSet<string> seenDrives = new(StringComparer.OrdinalIgnoreCase);
    readonly SemaphoreSlim usbQueue = new(1);
    readonly HashSet<string> usbInProgress = new(StringComparer.OrdinalIgnoreCase);
    HashSet<string> lastAlerts = new();
    int refreshing;
    DateTime nextSystem, nextSignals, nextPoll;
    string lastError;
    volatile bool enabled, scanUsb;

    internal ProtectionHistory History { get; }
    internal RuleEngine Rules { get; }
    internal Connection[] Connections { get; private set; } = Array.Empty<Connection>();
    internal DeviceUse[] Devices => signals.Devices;
    internal ProcessMeta[] Processes { get; private set; } = Array.Empty<ProcessMeta>();
    internal string Status { get; private set; } = "جارٍ قراءة نشاط Windows…";

    internal ProtectionMonitor(string folder)
    {
        History = new(folder);
        signals = new(History);
        Rules = new(folder);
    }

    internal void Configure(bool realtime, bool usb)
    {
        enabled = realtime;
        scanUsb = usb;
    }

    internal void Start() => _ = Task.Run(async () =>
    {
        try
        {
            while (!shutdown.IsCancellationRequested)
            {
                if (enabled && DateTime.UtcNow >= nextPoll) await Refresh();
                await Task.Delay(1000, shutdown.Token);
            }
        }
        catch (OperationCanceledException) { }
    });

    internal Task Refresh() => Task.Run(() =>
    {
        if (Interlocked.Exchange(ref refreshing, 1) != 0) return;
        try
        {
            if (shutdown.IsCancellationRequested) return;
            var now = DateTime.UtcNow;
            if (enabled && scanUsb)
            {
                try { UpdateDrives(); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    History.Log("USB", "Windows", "تعذّر تعداد الأقراص. " + e.Message);
                }
            }
            else seenDrives.Clear();
            if (now >= nextSignals || !enabled)
            {
                signals.Refresh();
                nextSignals = now.AddSeconds(12);
            }
            if (now >= nextSystem)
            {
                signals.CheckSystemFiles();
                nextSystem = now.AddMinutes(1);
            }
            ReadNetwork();
            Status = $"{DateTime.Now:T} • {Connections.Length} اتصال TCP خارجي • " +
                (enabled ? "تحديث كل 5 ثوانٍ تقريبًا" : "الحماية الفورية متوقفة • تحديث يدوي");
            lastError = null;
        }
        catch (Exception ex)
        {
            Status = "تعذّر التحديث. قد تكون البيانات قديمة. " + ex.Message;
            if (Status != lastError) History.Log("المراقبة", "Windows", Status);
            lastError = Status;
        }
        finally
        {
            nextPoll = DateTime.UtcNow.AddSeconds(5);
            Interlocked.Exchange(ref refreshing, 0);
            History.Save();
        }
    });

    void ReadNetwork()
    {
        var tcp = TcpTable.Read();
        var meta = ThreatAnalyzer.SnapshotProcesses(false);
        Processes = meta.Values.ToArray();
        var settings = GuardSettings.Load();
        var scores = Program.SnapshotFindings().Where(x => x.Kind == FindingKind.Process &&
                x.Action == FindingAction.None && !string.IsNullOrEmpty(x.ImagePath))
            .GroupBy(x => (x.Pid, x.ImagePath)).ToDictionary(g => g.Key, g => g.Max(x => x.Score));
        var current = new HashSet<string>();
        var rows = new List<Connection>();
        foreach (var c in tcp.Where(x => x.State == "ESTABLISHED" && Detection.PublicAddress(x.RemoteAddress)))
        {
            meta.TryGetValue(c.Pid, out var owner);
            string path = owner?.ExecutablePath ?? "";
            bool watched = NetworkInspector.IsRatPort(c.RemotePort);
            string device = string.Join(" و", Devices.Where(x => x.Active &&
                x.App.Equals(path, StringComparison.OrdinalIgnoreCase)).Select(x => x.Device));
            bool writable = ThreatAnalyzer.IsUserWritablePath(path);
            bool verified = writable && (watched || device.Length > 0) && ThreatAnalyzer.IsSignatureChainValid(path);
            string reason = settings.IsTrusted(path) || Program.IsOwnAppFile(path) ? "" :
                Detection.Explain(watched, writable, verified, device, scores.GetValueOrDefault((c.Pid, path)));
            var row = new Connection(c, owner?.Name ?? "غير متاح", path, reason);
            rows.Add(row);
            if (reason != "" && current.Add(row.Identity) && !lastAlerts.Contains(row.Identity))
                History.Log("اتصال يستحق المراجعة", $"{row.Name} • {c.RemoteAddress}:{c.RemotePort}",
                    reason + " • " + path, enabled);
        }
        Connections = rows.OrderByDescending(x => x.Reason.Length > 0).ThenBy(x => x.Name).ToArray();
        lastAlerts = current;
        if (meta.Count == 0) throw new InvalidOperationException("بيانات العمليات غير متاحة عبر WMI.");
    }

    void UpdateDrives()
    {
        var mounted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (drive.DriveType != DriveType.Removable || !drive.IsReady) continue;
                mounted.Add(drive.Name);
                if (seenDrives.Add(drive.Name))
                {
                    lock (usbInProgress)
                        if (usbInProgress.Add(drive.Name))
                            _ = Task.Run(() => InspectDrive(drive, shutdown.Token));
                }
            }
            catch (IOException) { }
        }
        seenDrives.IntersectWith(mounted);
    }

    async Task InspectDrive(DriveInfo drive, CancellationToken token)
    {
        try
        {
            await usbQueue.WaitAsync(token);
            try
            {
                if (!enabled || !scanUsb || !drive.IsReady || drive.DriveType != DriveType.Removable) return;
                History.Log("USB", drive.Name, "بدأ فحص وسائط قابلة للإزالة للقراءة فقط");
                var time = Stopwatch.StartNew();
                int scanned = 0, skipped = 0, found = 0, visited = 0;
                bool Stop() => !enabled || !scanUsb || token.IsCancellationRequested ||
                    time.Elapsed.TotalSeconds >= 90 || scanned >= 2000 || visited >= 20000;
                var settings = GuardSettings.Load();
                foreach (var path in Program.EnumerateFilesSafe(drive.Name, 8, Stop))
                {
                    visited++;
                    if (!DeepScan.IsScannable(Path.GetExtension(path).ToLowerInvariant()) ||
                        settings.IsTrusted(path) || Program.IsOwnAppFile(path)) continue;
                    try
                    {
                        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0 ||
                            new FileInfo(path).Length > RuleEngine.FileLimit) { skipped++; continue; }
                        var report = ThreatAnalyzer.AnalyzeFile(path, true);
                        scanned++;
                        var matches = new List<string>();
                        if (report.WorthReporting) matches.AddRange(report.Reasons.Take(3));
                        try { matches.AddRange(Rules.Scan(path).Select(x => "YARA • " + x)); }
                        catch (Exception ex)
                        {
                            if (skipped++ == 0) History.Log("USB", drive.Name, "فحص YARA غير مكتمل. " + ex.Message);
                        }
                        if (matches.Count == 0) continue;
                        found++;
                        History.Log("USB", path, string.Join(" • ", matches.Take(6)), true);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { skipped++; }
                }
                string state = Stop() || !drive.IsReady ? "توقف الفحص مبكرًا" : "انتهى الفحص المحدود";
                History.Log("USB", drive.Name, $"{state} • ملفات {scanned} • نتائج {found} • تخطٍّ أو نقص {skipped}");
            }
            finally { usbQueue.Release(); }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { History.Log("USB", drive.Name, "تعذّر إكمال الفحص. " + ex.Message); }
        finally
        {
            lock (usbInProgress) usbInProgress.Remove(drive.Name);
            History.Save();
        }
    }

    public void Dispose()
    {
        shutdown.Cancel();
        enabled = false;
        Rules.Dispose();
        History.Save();
    }
}
