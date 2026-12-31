using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace WormKiller
{
    // Плановая проверка файлов внутри службы. Реестр, службы, задачи и сеть
    // проверяет окно (там есть отчёт и действия), а файлы — самая тяжёлая
    // часть, и она работает без пользователя.
    internal static class ServiceScanner
    {
        const int MaxFilesPerRun = 20000;

        internal static void Loop(ManualResetEvent stop, GuardSettings settings)
        {
            // Даём наблюдателю спокойно запуститься и не грузим диск сразу.
            // Для диагностики задержку можно убрать: XWORMKILLER_SCAN_NOW=1.
            bool scanNow = Environment.GetEnvironmentVariable("XWORMKILLER_SCAN_NOW") == "1";

            if (!scanNow && stop.WaitOne(TimeSpan.FromMinutes(1))) return;

            while (true)
            {
                var started = DateTime.UtcNow;
                try { RunOnce(stop, settings); }
                catch (Exception ex) { ServiceMode.LogCrash(ex); }

                // One sequential worker. Skip missed intervals if a scan ran longer than an hour.
                if (stop.WaitOne(ScheduleClock.UntilNext(started, DateTime.UtcNow))) return;
            }
        }

        static void RunOnce(ManualResetEvent stop, GuardSettings settings)
        {
            DateTime started = DateTime.Now;
            int scanned = 0, found = 0, quarantined = 0;

            foreach (string root in CollectRoots())
            {
                if (scanned >= MaxFilesPerRun) break;
                if (stop.WaitOne(0)) break;

                foreach (string file in Enumerate(root, 3))
                {
                    if (scanned >= MaxFilesPerRun) break;
                    if (stop.WaitOne(0)) break;

                    if (!IsInteresting(file)) continue;
                    if (SkipPath(file)) continue;
                    if (settings.IsTrusted(file)) continue;

                    long length;
                    try { if (File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint)) continue; length = new FileInfo(file).Length; } catch { continue; }
                    if (length == 0 || length > 96L * 1024 * 1024) continue;

                    scanned++;

                    ThreatReport report;
                    try { report = ThreatAnalyzer.AnalyzeFile(file, true); }
                    catch { continue; }

                    if (!report.WorthReporting) continue;

                    found++;
                    bool quarantinedNow = false;
                    bool deletedNow = false;

                    if (settings.AutoQuarantine && report.Verdict >= FileVerdict.Suspicious
                        && report.Score > Program.AutoQuarantineScore)
                    {
                        var finding = new Finding
                        {
                            Kind = FindingKind.File,
                            Target = file,
                            Score = report.Score,
                            Reasons = report.Reasons,
                            FilePath = file,
                            ActionNote = "الفحص المجدول للخدمة",
                            Verdict = report.Verdict,
                            HasVerdict = true
                        };

                        try
                        {
                            if (report.Score > Program.AutoDeleteScore)
                                deletedNow = Program.GuardDelete(finding);
                            else
                                quarantinedNow = Program.GuardQuarantine(finding);
                        }
                        catch { }

                        if (quarantinedNow) quarantined++;
                    }

                    ServiceNotify.Threat(report.Score, file);
                    Program.GuardLog("فحص الخدمة: الدرجة " + report.Score + " · " + file
                        + " · " + Ui.VerdictLabel(report.Verdict)
                        + (deletedNow ? " ← تم الحذف" : quarantinedNow ? " ← نُقل إلى الحجر" : ""));
                }
            }

            Program.GuardLog("عدد الملفات المفحوصة: " + scanned + "، النتائج " + found
                + (quarantined > 0 ? "، في الحجر " + quarantined : "")
                + ", " + (DateTime.Now - started).TotalSeconds.ToString("F0") + " c");
        }

        internal static IEnumerable<string> CollectRoots()
        {
            var roots = new List<string>();

            try
            {
                foreach (string profile in Directory.GetDirectories(@"C:\Users"))
                {
                    string name = Path.GetFileName(profile);
                    if (string.Equals(name, "All Users", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(name, "Default User", StringComparison.OrdinalIgnoreCase))
                        continue;

                    AddIfExists(roots, Path.Combine(profile, "Downloads"));
                    AddIfExists(roots, Path.Combine(profile, "Desktop"));
                    AddIfExists(roots, Path.Combine(profile, "Documents"));
                    AddIfExists(roots, Path.Combine(profile, "AppData", "Local", "Temp"));
                    AddIfExists(roots, Path.Combine(profile, "AppData", "Roaming"));
                }
            }
            catch { }

            AddIfExists(roots, @"C:\Users\Public\Downloads");
            AddIfExists(roots, @"C:\Users\Public\Desktop");
            AddIfExists(roots, @"C:\ProgramData\Temp");

            return roots;
        }

        static void AddIfExists(List<string> roots, string path)
        {
            try
            {
                if (!Directory.Exists(path)) return;
                for (var dir = new DirectoryInfo(path); dir != null; dir = dir.Parent)
                    if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) return;
                roots.Add(path);
            }
            catch { }
        }

        static IEnumerable<string> Enumerate(string root, int maxDepth)
        {
            var stack = new Stack<KeyValuePair<string, int>>();
            stack.Push(new KeyValuePair<string, int>(root, 0));

            while (stack.Count > 0)
            {
                var entry = stack.Pop();

                string[] files;
                try { files = Directory.GetFiles(entry.Key); } catch { continue; }
                foreach (string file in files) yield return file;

                if (entry.Value >= maxDepth) continue;

                string[] dirs;
                try { dirs = Directory.GetDirectories(entry.Key); } catch { continue; }

                foreach (string dir in dirs)
                {
                    try
                    {
                        // Символические ссылки и junction-ы могут увести
                        // в бесконечный обход — пропускаем.
                        var info = new DirectoryInfo(dir);
                        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    }
                    catch { continue; }

                    stack.Push(new KeyValuePair<string, int>(dir, entry.Value + 1));
                }
            }
        }

        static bool IsInteresting(string path)
        {
            string ext;
            try { ext = Path.GetExtension(path).ToLowerInvariant(); }
            catch { return false; }

            return DeepScan.IsScannable(ext);
        }

        static bool SkipPath(string path)
        {
            try
            {
                string lower = path.ToLowerInvariant();

                if (lower.Contains("\\xwormkiller\\")) return true;
                if (lower.Contains("\\quarantine\\")) return true;
                if (lower.Contains("\\windows\\winsxs\\")) return true;
                if (lower.Contains("\\$recycle.bin\\")) return true;
                if (lower.Contains("\\node_modules\\")) return true;

                return false;
            }
            catch { return true; }
        }
    }
}
