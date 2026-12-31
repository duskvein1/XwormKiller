using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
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
    ChangeWatch changeWatch;
    readonly CancellationTokenSource shutdown = new();
    readonly HashSet<string> seenDrives = new(StringComparer.OrdinalIgnoreCase);
    readonly SemaphoreSlim usbQueue = new(1);
    readonly HashSet<string> usbInProgress = new(StringComparer.OrdinalIgnoreCase);
    HashSet<string> lastAlerts = new();
    int refreshing;
    DateTime nextSystem, nextSignals, nextPoll, nextExpire;
    string lastError;
    volatile bool enabled, scanUsb;

    internal IntelStore Intel { get; }
    internal EngineUpdates Updates { get; }
    DateTime nextUpdate;
    internal ServerBook Servers { get; }
    internal string Folder { get; }
    internal ProtectionHistory History { get; }
    internal RuleEngine Rules { get; }
    internal Connection[] Connections { get; private set; } = Array.Empty<Connection>();
    internal DeviceUse[] Devices => signals.Devices;
    internal ProcessMeta[] Processes { get; private set; } = Array.Empty<ProcessMeta>();
    internal string Status { get; private set; } = "جارٍ قراءة نشاط Windows…";

    internal ProtectionMonitor(string folder)
    {
        Folder = folder;
        Servers = new(folder);
        History = new(folder);
        Intel = new IntelStore(folder);
        Updates = new EngineUpdates(Intel, History);
        try { Intel.Initialize(); }
        catch (Exception e) { History.Log("قواعد البيانات", "SQLite", e.Message); }
        signals = new(History);
        Rules = new(folder);
    }

    internal void Configure(bool realtime, bool usb)
    {
        enabled = realtime;
        scanUsb = usb;
        if (enabled) changeWatch ??= new ChangeWatch(History);
        else { changeWatch?.Dispose(); changeWatch = null; }
    }

    internal void Start() => _ = Task.Run(async () =>
    {
        try
        {
            while (!shutdown.IsCancellationRequested)
            {
                if (Updates.Daily && DateTime.UtcNow >= nextUpdate)
                {
                    nextUpdate = DateTime.UtcNow.AddHours(1);
                    _ = Task.Run(async () =>
                    {
                        try { await Updates.Update("", false, shutdown.Token); }
                        catch (Exception e) { History.Log("تحديث المصادر", "التحديث الآلي", e.Message); }
                    });
                }
                if (DateTime.UtcNow >= nextExpire)
                {
                    try { Firewall.Expire(); }
                    catch (Exception e) { History.Log("جدار الحماية", "الحظر المؤقت", e.Message); }
                    nextExpire = DateTime.UtcNow.AddMinutes(1);
                }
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
            Status = $"{DateTime.Now:T} • {Connections.Length} اتصال TCP بعيد • " +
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
        var matches = new Dictionary<(string, int), string>();
        bool unavailable = false;
        foreach (var c in tcp.Where(x => x.State == "ESTABLISHED" && IPAddress.TryParse(x.RemoteAddress, out var ip) && !IPAddress.IsLoopback(ip)))
        {
            meta.TryGetValue(c.Pid, out var owner);
            string path = owner?.ExecutablePath ?? "";
            bool watched = NetworkInspector.IsRatPort(c.RemotePort);
            string device = string.Join(" و", Devices.Where(x => x.Active &&
                x.App.Equals(path, StringComparison.OrdinalIgnoreCase)).Select(x => x.Device));
            bool writable = ThreatAnalyzer.IsUserWritablePath(path);
            bool verified = writable && (watched || device.Length > 0) && ThreatAnalyzer.IsSignatureChainValid(path);
            string reason = !Detection.PublicAddress(c.RemoteAddress) || settings.IsTrusted(path) || Program.IsOwnAppFile(path) ? "" :
                Detection.Explain(watched, writable, verified, device, scores.GetValueOrDefault((c.Pid, path)));
            try
            {
                if (!unavailable && !matches.TryGetValue((c.RemoteAddress, c.RemotePort), out _))
                    matches[(c.RemoteAddress, c.RemotePort)] = Intel.NetworkMatch(c.RemoteAddress, c.RemotePort);
                string result = matches.GetValueOrDefault((c.RemoteAddress, c.RemotePort)) ?? "";
                if (result.Length > 0) reason = "تطابق مؤشر شبكة • " + result + " " + reason;
            }
            catch (Microsoft.Data.Sqlite.SqliteException) { unavailable = true; }
            var row = new Connection(c, owner?.Name ?? "غير متاح", path, reason);
            rows.Add(row);
            if (reason != "" && current.Add(row.Identity) && !lastAlerts.Contains(row.Identity))
                History.Log("اتصال يستحق المراجعة", $"{row.Name} • {c.RemoteAddress}:{c.RemotePort}",
                    reason + " • " + path, enabled);
        }
        Connections = rows.OrderByDescending(x => x.Reason.Length > 0).ThenBy(x => x.Name).ToArray();
        Servers.Observe(Connections);
        lastAlerts = current;
        if (unavailable) throw new InvalidOperationException("تعذّر فحص العناوين مقابل قاعدة المؤشرات المحلية.");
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
                        try
                        {
                            if (Intel.Enabled("YARA-X")) matches.AddRange(Rules.Scan(path).Select(x => "YARA • " + RuleEngine.Explain(x)));
                            var hash = Program.Sha256OfFile(path);
                            if (hash.Length > 0) matches.AddRange(Intel.Match(IntelStore.Parse(hash)).Where(x => x != "NSRL"));
                        }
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
        changeWatch?.Dispose();
        Servers.Save();
        Rules.Dispose();
        History.Save();
    }
}
