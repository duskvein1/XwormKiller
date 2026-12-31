using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace WormKiller
{
    partial class Program
    {
        // The primary stages already examine processes, network owners and WMI.
        // After a clean full scan, extend file coverage without racing the report writer.
        static void ScanFallback()
        {
            if (CountFindings() != 0) return;
            var roots = new[] {
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            };
            var clock = Stopwatch.StartNew();
            int examined = 0;
            var settings = GuardSettings.Load();
            bool Expired() => clock.Elapsed >= TimeSpan.FromSeconds(8);
            var options = new ParallelOptions { MaxDegreeOfParallelism = Math.Min(4, Environment.ProcessorCount) };
            Parallel.ForEach(roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase), options, (root, loop) =>
            {
                foreach (var path in EnumerateFilesSafe(root, 8, Expired))
                {
                    if (Expired()) { loop.Stop(); break; }
                    if (!DeepScan.IsScannable(Path.GetExtension(path).ToLowerInvariant()) || settings.IsTrusted(path) || IsOwnAppFile(path)) continue;
                    try
                    {
                        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) continue;
                        InspectRules(path);
                        var report = ThreatAnalyzer.AnalyzeFile(path, true);
                        Interlocked.Increment(ref examined);
                        if (report.WorthReporting)
                            ReportAndHandle(new Finding { Kind = FindingKind.File, Target = path,
                                FilePath = path, Score = report.Score, Reasons = report.Reasons,
                                Verdict = report.Verdict, HasVerdict = true });
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            });
            WriteInfo($"البحث الإضافي: فُحص {examined} ملفًا في {clock.Elapsed.TotalSeconds:F1} ثانية.");
        }
    }
}
