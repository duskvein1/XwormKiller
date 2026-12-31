using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace WormKiller;

internal record Activity(DateTime At, string Category, string Target, string Detail, bool Warning);
internal record FollowUp(DateTime At, Entry Item, string Path);
internal record Snapshot(DateTime At, Entry[] Findings);

internal sealed class HistoryData
{
    public List<Activity> Events { get; set; } = new();
    public List<FollowUp> Treated { get; set; } = new();
    public Snapshot Fast { get; set; }
    public Snapshot Full { get; set; }
    public List<Difference> Changes { get; set; } = new();
    public string Summary { get; set; } = "أجرِ فحصين من النوع نفسه لعرض التغييرات.";
}

internal sealed partial class ProtectionHistory
{
    readonly string path;
    readonly object gate = new();
    readonly HistoryData data;
    bool dirty;
    internal string Error { get; private set; } = "";
    internal event Action<Activity> Alert;

    internal ProtectionHistory(string folder)
    {
        path = Path.Combine(folder, "activity.json");
        try
        {
            var info = new FileInfo(path);
            if (info.Exists && info.Length < 16 * 1024 * 1024 && (info.Attributes & FileAttributes.ReparsePoint) == 0)
            {
                var saved = JsonSerializer.Deserialize<HistoryData>(File.ReadAllBytes(path));
                if (saved?.Events != null && saved.Treated != null && saved.Changes != null &&
                    saved.Events.All(x => x != null) && saved.Treated.All(x => x?.Item?.Key != null) &&
                    saved.Changes.All(x => x?.Item != null) &&
                    Valid(saved.Fast) && Valid(saved.Full))
                    data = saved;
            }
        }
        catch (Exception e) { Error = e.Message; }
        data ??= new();
    }

    static bool Valid(Snapshot s) => s == null || s.Findings?.All(x => x?.Key != null) == true;
    internal Activity[] Events { get { lock (gate) return data.Events.OrderByDescending(x => x.At).ToArray(); } }
    internal Difference[] Changes { get { lock (gate) return data.Changes.ToArray(); } }
    internal string Summary { get { lock (gate) return data.Summary; } }

    internal void Log(string category, string target, string detail, bool warning = false, DateTime? at = null)
    {
        var item = new Activity(at ?? DateTime.Now, category, target, detail, warning);
        lock (gate)
        {
            if (at.HasValue && data.Events.Contains(item)) return;
            data.Events.Insert(0, item);
            if (data.Events.Count > 500) data.Events.RemoveRange(500, data.Events.Count - 500);
            dirty = true;
        }
        if (warning) Alert?.Invoke(item);
    }

    internal void Save()
    {
        lock (gate)
        {
            if (!dirty) return;
            string stage = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                using (var stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    JsonSerializer.Serialize(stream, data);
                File.Move(stage, path, true);
                dirty = false;
                Error = "";
            }
            catch (Exception ex)
            {
                Error = ex.Message;
                try { File.Delete(stage); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    internal void Track(Entry item, string path)
    {
        lock (gate)
        {
            data.Treated.RemoveAll(x => string.Equals(x.Item.Key, item.Key, StringComparison.OrdinalIgnoreCase));
            data.Treated.Insert(0, new FollowUp(DateTime.Now, item, path));
            if (data.Treated.Count > 200) data.Treated.RemoveRange(200, data.Treated.Count - 200);
            dirty = true;
        }
    }

    internal void FinishSnapshot(Entry[] entries, bool fast, bool complete, string coverage = "")
    {
        string title = fast ? "سريع" : "كامل";
        if (complete)
        {
            FollowUp[] tracked;
            lock (gate)
            {
                var previous = fast ? data.Fast : data.Full;
                var next = new Snapshot(DateTime.Now, entries);
                data.Changes = previous == null ? new() : Comparison.Compare(previous.Findings, entries);
                data.Summary = previous == null ? $"حُفظ أول فحص {title} للمقارنة." :
                    $"فحص {title} • {previous.At:g} ← {next.At:g} • النتائج الحالية {entries.Length}";
                if (coverage != "") data.Summary += " • " + coverage;
                if (fast) data.Fast = next; else data.Full = next;
                data.Treated.RemoveAll(x => x.At < DateTime.Now.AddDays(-30));
                tracked = data.Treated.ToArray();
                dirty = true;
            }
            if (coverage != "") Log("تغطية الفحص", title, coverage);
            if (!fast) Verify(tracked, entries);
        }
        else
        {
            const string incomplete = "تعذّر إكمال بعض المراحل. لم تتغير المقارنة ولم يُؤكَّد التنظيف.";
            lock (gate) data.Summary = incomplete;
            Log("الفحص", title, incomplete);
        }
    }

    void Verify(FollowUp[] tracked, Entry[] current)
    {
        var keys = current.Select(x => x.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var prior in tracked)
        {
            bool returned = keys.Contains(prior.Item.Key);
            string result = returned ? "رُصد المؤشر مجددًا" : "لم يُرصد المؤشر في هذا الفحص";
            if (!returned && !string.IsNullOrEmpty(prior.Path))
            {
                result = CheckPath(prior.Path);
                returned = result == FileReturned;
            }
            Log("بعد التنظيف", prior.Item.Target, result, returned);
        }
    }

    const string FileReturned = "عاد ملف إلى المسار المعالَج. راجع هويته";
    internal static string CheckPath(string path)
    {
        // Saved history is untrusted. Never follow network locations or reparse points.
        const string unknown = "لم يمكن التحقق من المسار";
        try
        {
            if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") ||
                !string.Equals(path, Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase) ||
                new DriveInfo(Path.GetPathRoot(path)).DriveType != DriveType.Fixed) return unknown;
            string current = Path.GetPathRoot(path);
            foreach (string part in path[current.Length..].Split(Path.DirectorySeparatorChar))
            {
                current = Path.Combine(current, part);
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return unknown;
            }
            return FileReturned;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return "المسار ما زال خاليًا"; }
        catch { return unknown; }
    }
}
