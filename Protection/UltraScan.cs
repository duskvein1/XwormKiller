using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace WormKiller;

internal record ReviewRow(string Target, string Hash, string Signature, string[] Reasons, string[] Providers,
    string[] Limits, string Verification)
{
    public string State => Reasons.Length > 0 ? "للمراجعة" : Limits.Length > 0 ? "غير مكتمل" : "دون تطابق";
    public string Recommendation => Reasons.Length == 0 ? "راجع حدود التغطية" :
        "راجع الأدلة وتحقّق من المصدر. استخدم الحجر القابل للاستعادة للملفات المؤكدة.";
}

internal sealed class UltraScan : IDisposable
{
    readonly ProtectionMonitor monitor;
    readonly GuardSettings settings;
    readonly ManualResetEventSlim gate = new(true);
    readonly CancellationTokenSource stop = new();
    readonly object sync = new();
    readonly Stopwatch clock = new();
    readonly bool useCache, useClam, useYara;
    readonly int cpu;
    static readonly JsonSerializerOptions Readable = new()
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Create(
            System.Text.Unicode.UnicodeRanges.BasicLatin, System.Text.Unicode.UnicodeRanges.Arabic)
    };
    StreamWriter report;
    internal string ReportPath { get; private set; }
    internal readonly ConcurrentQueue<ReviewRow> Rows = new();
    internal long Total, Visited, Hits, Partial, Cached, Restored, Entries;
    internal string Phase = "تحضير";
    internal bool Paused => !gate.IsSet;
    internal double Seconds => clock.Elapsed.TotalSeconds;

    internal UltraScan(ProtectionMonitor monitor, int cpu, bool cache)
    {
        this.monitor = monitor;
        settings = GuardSettings.Load();
        this.cpu = Math.Clamp(cpu, 10, 100);
        useCache = cache;
        useClam = monitor.Intel.Enabled("ClamAV");
        useYara = monitor.Intel.Enabled("YARA-X");
    }

    internal void Pause(bool value)
    {
        if (value) { gate.Reset(); clock.Stop(); }
        else { gate.Set(); clock.Start(); }
    }
    internal void Stop() { stop.Cancel(); gate.Set(); }
    void Checkpoint() => gate.Wait(stop.Token);

    internal static string Scope(IEnumerable<string> roots) => string.Join("|", roots.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
    internal void Run(string[] roots, bool resume, bool system)
    {
        clock.Start();
        using var journal = new ScanJournal(monitor.Intel);
        if (useYara) monitor.Rules.Load();
        var sources = monitor.Intel.Sources();
        string profile = RuleEngine.Digest(JsonSerializer.SerializeToUtf8Bytes(new
        {
            Program.AppVersion, revision = monitor.Intel.Revision(), sources, useCache, system,
            rules = useYara ? monitor.Rules.Status : ""
        }));
        bool restored = journal.Begin(Scope(roots), resume, profile);
        if (resume && !restored)
            monitor.History.Log("الفحص العميق", "تغيّرت المصادر أو الإعدادات", "أُعيد الفحص من البداية لضمان تطبيق القواعد الحالية.");
        var folder = Path.Combine(monitor.Folder, "reviews");
        Directory.CreateDirectory(folder);
        ReportPath = Path.Combine(folder, $"scan-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}.jsonl");
        using var output = new FileStream(ReportPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        using var writer = new StreamWriter(output, new UTF8Encoding(false)) { AutoFlush = true };
        report = writer;
        report.WriteLine(JsonSerializer.Serialize(new { started = DateTimeOffset.Now, roots, cpu, useCache,
            sources, resume, restored, system }, Readable));
        try
        {
            if (system)
            {
                Phase = "بدء التشغيل والعمليات والخدمات والذاكرة والشبكة";
                bool complete = Program.StartGuiScan(ScanMode.Safe, true, false, monitor);
                var all = Program.SnapshotFindings();
                if (!complete) Skip("Windows", "مرحلة أو أكثر من فحص النظام لم تكتمل");
                foreach (var item in all.Where(x => !x.FromMonitor))
                    Emit(new ReviewRow(item.Target, "", "", item.Reasons.ToArray(), new[] { Ui.KindName(item.Kind) },
                        Array.Empty<string>(), "نتيجة فحص النظام"));
                foreach (var item in WindowsReview.Inspect(monitor.Intel)) Emit(item);
            }
            Phase = "حصر الملفات والمجلدات المخفية";
            foreach (var file in Files(roots, false)) Interlocked.Increment(ref Total);
            Phase = "البصمات والمحتويات والأرشيفات والتوقيعات";
            var options = new ParallelOptions { CancellationToken = stop.Token,
                MaxDegreeOfParallelism = Math.Clamp((int)Math.Ceiling(Environment.ProcessorCount * cpu / 100.0), 1, 4) };
            Parallel.ForEach(Files(roots, true), options, path =>
            {
                Checkpoint();
                var started = Stopwatch.GetTimestamp();
                try
                {
                    var info = new FileInfo(path);
                    if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) { Skip(path, "رابط"); return; }
                    long size = info.Length, stamp = info.LastWriteTimeUtc.Ticks;
                    if (restored && journal.Done(path, size, stamp, out string saved))
                    {
                        if (saved.Length > 0) Emit(JsonSerializer.Deserialize<ReviewRow>(saved));
                        Interlocked.Increment(ref Restored);
                        return;
                    }
                    var row = Inspect(path, size, stamp);
                    info.Refresh();
                    if (!info.Exists || info.Length != size || info.LastWriteTimeUtc.Ticks != stamp)
                    { Skip(path, "تغيّر الملف أثناء القراءة"); return; }
                    bool record = row.Reasons.Length + row.Limits.Length > 0;
                    if (record) Emit(row);
                    if (row.Limits.Length == 0)
                        journal.Record(path, size, stamp, record ? JsonSerializer.Serialize(row) : "");
                }
                catch (Exception e) when (e is not OperationCanceledException and not OutOfMemoryException)
                { Skip(path, e.Message); }
                finally { Interlocked.Increment(ref Visited); }

                // A duty-cycle target, not a hard OS quota. Keep I/O concurrency bounded as well.
                if (cpu < 100)
                {
                    var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                    int delay = (int)Math.Min(500, elapsed * (100 - cpu) / cpu);
                    if (delay > 0) stop.Token.WaitHandle.WaitOne(delay);
                }
            });
            Checkpoint();
            journal.Complete();
            Phase = Partial == 0 ? "انتهى الفحص" : "انتهى مع عناصر لم تُفحص بالكامل";
        }
        catch (OperationCanceledException) { Phase = "توقف وحُفظ التقدم"; }
        finally
        {
            clock.Stop();
            writer.WriteLine(JsonSerializer.Serialize(new { finished = DateTimeOffset.Now, Phase, Visited, Total,
                Hits, Partial, Entries, Cached, Restored, Seconds }, Readable));
            monitor.History.Log("فحص عميق", ReportPath, $"{Phase} • {Visited} ملف • {Hits} مراجعة • {Partial} غير مكتمل");
            monitor.History.Save();
        }
    }

    IEnumerable<string> Files(string[] roots, bool log)
    {
        var stack = new Stack<string>(roots);
        while (stack.TryPop(out var dir))
        {
            Checkpoint();
            string[] items;
            try
            {
                if (File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))
                { if (log) Skip(dir, "رابط مجلد"); continue; }
                items = Directory.GetFileSystemEntries(dir);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            { if (log) Skip(dir, e.Message); continue; }
            foreach (var item in items)
            {
                Checkpoint();
                FileAttributes attr;
                try { attr = File.GetAttributes(item); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                { if (log) Skip(item, e.Message); continue; }
                if ((attr & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0 ||
                    string.Equals(monitor.Folder, item, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(Program.quarantineDir, item, StringComparison.OrdinalIgnoreCase) ||
                    Program.IsOwnAppFile(item) || settings.IsTrusted(item))
                {
                    if (log) Skip(item, "عنصر مستثنى أو رابط أو غير متاح محليًا");
                    continue;
                }
                if (attr.HasFlag(FileAttributes.Directory)) stack.Push(item);
                else yield return item;
            }
        }
    }

    string Hash(Stream stream)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(128 * 1024);
        try
        {
            int n;
            while ((n = stream.Read(buffer)) > 0)
            {
                Checkpoint();
                sha.AppendData(buffer, 0, n);
            }
            return Convert.ToHexString(sha.GetHashAndReset());
        }
        finally { ArrayPool<byte>.Shared.Return(buffer); }
    }

    ReviewRow Inspect(string path, long size, long stamp)
    {
        var intel = monitor.Intel;
        var content = new ContentReview(intel, useYara ? monitor.Rules : null, stop.Token, Checkpoint);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
        string digest = useCache ? intel.Cached(path, size, stamp) : null;
        bool cached = digest != null;
        if (cached) Interlocked.Increment(ref Cached);
        else
        {
            digest = Hash(stream);
            if (useCache) intel.Remember(path, size, stamp, digest);
        }
        string name = Path.GetFileName(path);
        content.CheckHash(name, digest);
        stream.Position = 0;
        byte[] header = new byte[Math.Min(16, size)];
        stream.ReadExactly(header);
        stream.Position = 0;
        bool pe = header.AsSpan().StartsWith("MZ"u8);
        if (size <= RuleEngine.FileLimit)
        {
            var bytes = new byte[(int)size];
            stream.ReadExactly(bytes);
            content.Inspect(name, bytes);
        }
        else
        {
            content.Limit("تجاوز 32 MiB • فُحصت البصمة دون تحليل المحتوى كاملًا");
            if (ContentReview.Archive(header)) content.Unpack(name, stream, 0);
        }
        Interlocked.Add(ref Entries, content.Entries);
        string ext = Path.GetExtension(path).ToLowerInvariant();
        string signature = "";
        if (pe)
        {
            var publisher = ThreatAnalyzer.GetAuthenticodePublisher(path);
            signature = ThreatAnalyzer.IsSignatureChainValid(path) ? "موثّق • " + publisher : "غير موثّق";
        }
        if ((pe || DeepScan.IsScannable(ext)) && size is > 0 and <= 268435456)
        {
            var findings = ThreatAnalyzer.AnalyzeFile(path, true);
            if (findings.WorthReporting)
            {
                content.Providers.Add("Po7 • تحليل بنية وسلوك");
                content.Evidence.AddRange(findings.Reasons.Take(8));
            }
        }
        if (useClam)
        {
            try
            {
                string response = ClamEngine.Invoke(path, stop.Token).GetAwaiter().GetResult();
                if (response.Length > 0)
                {
                    content.Providers.Add("ClamAV");
                    content.Evidence.Add(response);
                }
            }
            catch (Exception e) when (e is not OperationCanceledException) { content.Limit(e.Message); }
        }
        string verification = cached ? "بصمة مخزنة للملف غير المتغيّر" : "قراءة جديدة";
        if (content.Evidence.Count > 0)
        {
            stream.Position = 0;
            string fresh = Hash(stream);
            verification = fresh == digest ? "تطابقت البصمة عند إعادة القراءة" : "اختلفت البصمة، أعد الفحص";
            if (fresh != digest) content.Limit(verification);
        }
        return new ReviewRow(path, digest, signature, content.Evidence.ToArray(), content.Providers.ToArray(),
            content.Limits.ToArray(), verification);
    }

    void Skip(string target, string reason) => Emit(new ReviewRow(target, "", "", Array.Empty<string>(),
        Array.Empty<string>(), new[] { reason }, ""));

    void Emit(ReviewRow row)
    {
        lock (sync)
        {
            if (row.Reasons.Length > 0) Hits++;
            if (row.Limits.Length > 0) Partial++;
            report.WriteLine(JsonSerializer.Serialize(row, Readable));
            if (row.Reasons.Length > 0 || Partial <= 200) Rows.Enqueue(row);
        }
    }

    public void Dispose()
    {
        stop.Dispose();
        gate.Dispose();
    }
}
