using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;

namespace WormKiller;

internal record DeviceUse(string Device, string App, long Start, long Stop)
{
    internal bool Active => Detection.InUse(Start, Stop);
    internal DateTime Last => DateTime.FromFileTime(Active ? Start : Stop);
}

internal sealed class WindowsSignals
{
    readonly ProtectionHistory history;
    readonly Dictionary<string, string> baseline = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> unavailable = new();
    DateTime defenderSince;
    public DeviceUse[] Devices { get; private set; } = Array.Empty<DeviceUse>();

    internal WindowsSignals(ProtectionHistory history) => this.history = history;

    internal void Refresh()
    {
        Read("Microsoft Defender", ReadDefender);
        var devices = new List<DeviceUse>();
        Read("الكاميرا", () => ReadDevice("webcam", "الكاميرا", devices));
        Read("الميكروفون", () => ReadDevice("microphone", "الميكروفون", devices));
        var previous = Devices.ToHashSet();
        Devices = devices.OrderByDescending(x => x.Last).ToArray();
        foreach (var item in Devices.Where(x => !previous.Contains(x)).Take(50))
            history.Log(item.Device, item.App, item.Active ? "بدء استخدام مسجّل" : "انتهاء استخدام مسجّل", false, item.Last);
    }

    void Read(string name, Action action)
    {
        try { action(); unavailable.Remove(name); }
        catch (Exception e)
        {
            if (unavailable.Add(name)) history.Log("مصدر غير متاح", name, e.Message);
        }
    }

    void ReadDefender()
    {
        const string channel = "Microsoft-Windows-Windows Defender/Operational";
        var query = new EventLogQuery(channel, PathType.LogName,
            "*[System[(EventID=5001 or EventID=5010 or EventID=5012 or EventID=5013)]]") { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        var now = DateTime.Now;
        var since = defenderSince == default ? now.AddHours(-24) : defenderSince;
        for (int i = 0; i < 100; i++)
        {
            using var record = reader.ReadEvent();
            if (record == null || record.TimeCreated < since) break;
            if (record.TimeCreated is not DateTime time) continue;
            history.Log("Defender", $"Event ID {record.Id}", Detection.DefenderEvent(record.Id),
                defenderSince != default || time >= now.AddMinutes(-2), time);
        }
        defenderSince = now.AddSeconds(-3);
    }

    // Windows maintains per-app consent timestamps, not a guaranteed live feed.
    // Only metadata is read. No access is requested to either capture device.
    static void ReadDevice(string key, string label, List<DeviceUse> result)
    {
        using var root = Registry.CurrentUser.OpenSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\" + key);
        if (root == null) throw new InvalidOperationException("لم يتوفر سجل استخدام ضمن حساب Windows الحالي.");
        void Collect(RegistryKey parent, bool desktop)
        {
            foreach (var name in parent.GetSubKeyNames())
            {
                try
                {
                    using var app = parent.OpenSubKey(name);
                    if (app == null) continue;
                    if (!desktop && name.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                    {
                        Collect(app, true);
                        continue;
                    }
                    if (app.GetValue("LastUsedTimeStart") is not long start || start <= 0 ||
                        app.GetValue("LastUsedTimeStop") is not long stop || stop < 0) continue;
                    var item = new DeviceUse(label, desktop ? name.Replace('#', '\\') : name, start, stop);
                    if (item.Last <= DateTime.Now.AddMinutes(1)) result.Add(item);
                }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException or ArgumentOutOfRangeException) { }
            }
        }
        Collect(root, false);
    }

    internal void CheckSystemFiles()
    {
        foreach (var suffix in new[] { @"drivers\etc\hosts", "winlogon.exe", "services.exe", "lsass.exe",
            "svchost.exe", "userinit.exe", "cmd.exe", @"drivers\tcpip.sys" })
        {
            string file = Path.Combine(Environment.SystemDirectory, suffix);
            Read(file, () =>
            {
                string hash;
                try
                {
                    if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                        hash = "رابط";
                    else if (new FileInfo(file).Length > 64 * 1024 * 1024)
                        hash = "حجم غير متوقع";
                    else
                    {
                        hash = Program.Sha256OfFile(file);
                        if (hash.Length == 0) throw new IOException("تعذّرت قراءة بصمة ملف النظام.");
                    }
                }
                catch (FileNotFoundException) { hash = "مفقود"; }
                if (baseline.TryGetValue(file, out var old) && old != hash)
                    history.Log("تغيّر ملف نظام", file, $"تغيّرت البصمة أو حالة الملف. تحقّق من تحديثات Windows. {hash}", true);
                baseline[file] = hash;
            });
        }
    }
}
