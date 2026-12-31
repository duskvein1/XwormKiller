using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Xml.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace WormKiller;

internal static class WindowsReview
{
    internal static List<ReviewRow> Inspect(IntelStore intel)
    {
        var rows = new List<ReviewRow>();
        void Incomplete(string title, Exception error) => rows.Add(new(title, "", "", Array.Empty<string>(),
            Array.Empty<string>(), new[] { error.Message }, ""));
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
                foreach (var dns in adapter.GetIPProperties().DnsAddresses)
                {
                    var match = intel.NetworkMatch(dns.ToString(), 53);
                    if (match.Length > 0) rows.Add(new(adapter.Name + " • " + dns, "", "",
                        new[] { "عنوان DNS يطابق قائمة مؤشرات محلية" }, new[] { match }, Array.Empty<string>(), "DNS"));
                }
        }
        catch (Exception ex) { Incomplete("خوادم DNS", ex); }

        // Record public certificate fingerprints only, without exporting certificates or keys.
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            string label = location == StoreLocation.LocalMachine ? "الجهاز" : "الحساب";
            try
            {
                using var store = new X509Store(StoreName.Root, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                var roots = new Dictionary<string, string>();
                foreach (var certificate in store.Certificates)
                {
                    using (certificate)
                        roots[certificate.GetCertHashString(HashAlgorithmName.SHA256)] = certificate.Subject;
                }
                if (roots.Count == 0) throw new InvalidDataException("مخزن الثقة فارغ، لم تُعدّل المقارنة.");
                string path = Path.Combine(intel.Folder, $"roots-{location}.json");
                if (File.Exists(path))
                {
                    var info = new FileInfo(path);
                    if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.Length > 2_000_000)
                        throw new InvalidDataException("تعذّرت قراءة مرجع الشهادات.");
                    var previous = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllBytes(path));
                    if (previous == null) throw new InvalidDataException("تعذّرت قراءة مرجع الشهادات.");
                    foreach (string id in roots.Keys.Except(previous.Keys).Concat(previous.Keys.Except(roots.Keys)))
                    {
                        bool added = roots.ContainsKey(id);
                        string name = (added ? roots : previous)[id];
                        rows.Add(new(name, "", id, new[] {
                            (added ? "أُضيفت شهادة جذر موثوقة" : "أُزيلت شهادة جذر") + " من مخزن " + label +
                            ". راجع تحديثات Windows وسياسات المؤسسة." }, new[] { "Windows Root" }, Array.Empty<string>(),
                            "مقارنة مع الفحص العميق السابق"));
                    }
                }
                string stage = path + "." + Guid.NewGuid().ToString("N");
                try
                {
                    using (var output = new FileStream(stage, FileMode.CreateNew, FileAccess.Write))
                        JsonSerializer.Serialize(output, roots);
                    File.Move(stage, path, true);
                }
                finally { File.Delete(stage); }
            }
            catch (Exception ex) { Incomplete("شهادات الجذر • " + label, ex); }
        }

        // Sysmon provides evidence of process image tampering without reading process memory.
        try
        {
            var query = new EventLogQuery("Microsoft-Windows-Sysmon/Operational", PathType.LogName,
                "*[System[EventID=25 and TimeCreated[timediff(@SystemTime) <= 604800000]]]") { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (int i = 0; i < 200; i++)
            {
                using var e = reader.ReadEvent();
                if (e == null) break;
                var fields = XDocument.Parse(e.ToXml()).Descendants().Where(x => x.Name.LocalName == "Data");
                string Field(string key) => fields.FirstOrDefault(x => (string)x.Attribute("Name") == key)?.Value ?? "";
                rows.Add(new(Field("Image"), "", "", new[] { "مؤشر عبث بصورة العملية في الذاكرة • " + Field("Type") },
                    new[] { "Sysmon 25" }, Array.Empty<string>(), e.TimeCreated.ToString()));
            }
        }
        catch (Exception ex) { Incomplete("مؤشرات العبث بالذاكرة • يلزم سجل Sysmon", ex); }
        return rows;
    }

    internal static void Offline()
    {
        using var service = new ManagementClass(@"\\.\root\Microsoft\Windows\Defender:MSFT_MpWDOScan");
        using var result = service.InvokeMethod("Start", null, null);
        if (result?["ReturnValue"] == null || Convert.ToUInt32(result["ReturnValue"]) != 0)
            throw new InvalidOperationException("لم يتمكّن Microsoft Defender من بدء الفحص دون اتصال.");
    }
}

internal sealed class ChangeWatch : IDisposable
{
    readonly List<FileSystemWatcher> watchers = new();
    readonly ProtectionHistory history;
    readonly Dictionary<string, DateTime> changes = new(StringComparer.OrdinalIgnoreCase);
    DateTime lastNotice;

    internal ChangeWatch(ProtectionHistory history)
    {
        this.history = history;
        foreach (var folder in new[] { Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.DesktopDirectory,
                     Environment.SpecialFolder.MyPictures }.Select(Environment.GetFolderPath).Distinct())
        {
            if (folder.Length == 0 || !Directory.Exists(folder)) continue;
            try
            {
                var w = new FileSystemWatcher(folder) { IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName };
                w.Changed += Changed;
                w.Renamed += Changed;
                w.Deleted += Changed;
                w.Error += (_, e) => history.Log("مراقبة الملفات", folder, e.GetException().Message);
                w.EnableRaisingEvents = true;
                watchers.Add(w);
            }
            catch (Exception ex) { history.Log("مراقبة الملفات", folder, ex.Message); }
        }
    }

    void Changed(object sender, FileSystemEventArgs e)
    {
        string path = e is RenamedEventArgs renamed ? renamed.OldFullPath : e.FullPath;
        if (Path.GetExtension(path).ToLowerInvariant() is not
            (".pdf" or ".docx" or ".xlsx" or ".pptx" or ".jpg" or ".png" or ".txt" or ".doc" or ".zip")) return;
        var now = DateTime.UtcNow;
        lock (changes)
        {
            if (now - lastNotice < TimeSpan.FromMinutes(3)) return;
            changes[path] = now;
            if (changes.Count < 40) return;
            foreach (var item in changes.Where(x => now - x.Value > TimeSpan.FromSeconds(15)).ToArray()) changes.Remove(item.Key);
            if (changes.Count < 40) return;
            changes.Clear();
            lastNotice = now;
        }
        history.Log("تغييرات جماعية", Path.GetDirectoryName(path),
            "تغيّر 40 ملفًا شخصيًا خلال 15 ثانية. راجع النسخ والمزامنة واحتمال نشاط فدية.", true);
    }

    public void Dispose()
    {
        foreach (var watcher in watchers) watcher.Dispose();
    }
}
