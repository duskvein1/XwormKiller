// ============================================================================
// XwormKiller 4.4 — резидентная защита (MVP)
//
// Настройки: %APPDATA%\XwormKiller\settings.json
// Журнал:    logs\guard.log рядом с программой
//
// Что делает:
//   • FileSystemWatcher на Temp / AppData / Downloads / Desktop / Startup;
//   • опрос Run/RunOnce в HKCU и HKLM (новые значения автозапуска);
//   • опрос новых процессов из пользовательских папок;
//   • анализ через ThreatAnalyzer.AnalyzeFile, уведомление при score >= порога.
//
// Защита НЕ переиспользует ExecuteScan: у него статические mode/fastMode,
// которые ломаются при параллельном вызове из окна.
// ============================================================================

#nullable disable

using Microsoft.Win32;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace WormKiller
{
    // ------------------------------------------------------------------------
    //                          Настройки
    // ------------------------------------------------------------------------
    internal sealed class GuardSettings
    {
        public bool Realtime { get; set; } = true;
        public bool ScanUsb { get; set; } = true;
        public bool AutoQuarantine { get; set; }
        public bool ScanOnStart { get; set; } = true;
        public bool AutoStart { get; set; }
        public bool AutoStartTask { get; set; }
        public bool TrayHintShown { get; set; }
        public int ScanIntervalHours { get; set; } = 1;        // 0 = по расписанию не проверять
        public int NotifyScore { get; set; } = 80;
        public DateTime LastScan { get; set; } = DateTime.MinValue;

        // Доверенные файлы и папки: наблюдатель их не проверяет.
        public List<string> TrustedPaths { get; set; } = new List<string>();

        // Служба работает под LocalSystem, у неё нет пользовательского
        // %APPDATA%. В этом режиме данные лежат в %ProgramData%\XwormKiller.
        internal static string DataOverride;

        public static string Folder
        {
            get
            {
                if (!string.IsNullOrEmpty(DataOverride)) return DataOverride;

                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "XwormKiller");
            }
        }

        public static string SettingsPath
        {
            get { return Path.Combine(Folder, "settings.json"); }
        }

        public static GuardSettings Load()
        {
            try
            {
                if (File.Exists(SettingsPath))
                {
                    var s = JsonSerializer.Deserialize<GuardSettings>(
                        File.ReadAllText(SettingsPath, Encoding.UTF8));
                    if (s != null)
                    {
                        if (s.NotifyScore < 40 || s.NotifyScore > 200) s.NotifyScore = 80;
                        if (s.ScanIntervalHours is < 0 or > 720) s.ScanIntervalHours = 0;
                        if (s.TrustedPaths == null) s.TrustedPaths = new List<string>();
                        s.TrustedPaths = CleanPaths(s.TrustedPaths);
                        return s;
                    }
                }
            }
            catch { }
            return new GuardSettings();
        }

        static string Normalize(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return "";
            try
            {
                string p = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
                p = Path.GetFullPath(p);
                return p.TrimEnd('\\');
            }
            catch { return path.Trim(); }
        }

        static List<string> CleanPaths(List<string> source)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in source)
            {
                string p = Normalize(raw);
                if (string.IsNullOrEmpty(p)) continue;
                if (seen.Add(p)) result.Add(p);
            }
            return result;
        }

        public bool IsTrusted(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string p = Normalize(path);
            if (p.Length == 0) return false;

            foreach (string trusted in TrustedPaths)
            {
                if (string.IsNullOrEmpty(trusted)) continue;
                if (string.Equals(p, trusted, StringComparison.OrdinalIgnoreCase)) return true;
                if (p.StartsWith(trusted + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public bool AddTrusted(string path)
        {
            string p = Normalize(path);
            if (p.Length == 0) return false;
            if (TrustedPaths == null) TrustedPaths = new List<string>();
            if (IsTrusted(p)) return false;
            TrustedPaths.Add(p);
            Save();
            return true;
        }

        public bool RemoveTrusted(string path)
        {
            string p = Normalize(path);
            if (p.Length == 0 || TrustedPaths == null) return false;
            int removed = TrustedPaths.RemoveAll(t =>
                string.Equals(Normalize(t), p, StringComparison.OrdinalIgnoreCase));
            if (removed > 0) Save();
            return removed > 0;
        }

        public void Save()
        {
            try { SaveChecked(); } catch { }
        }

        internal void SaveChecked()
        {
            Directory.CreateDirectory(Folder);
            TrustedPaths = CleanPaths(TrustedPaths ?? new List<string>());
            var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
            string stage = SettingsPath + "." + Guid.NewGuid().ToString("N");
            try
            {
                using (var stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write))
                    stream.Write(Encoding.UTF8.GetBytes(json));
                File.Move(stage, SettingsPath, true);
            }
            finally { File.Delete(stage); }
        }
    }

    // ------------------------------------------------------------------------
    //                       Наблюдатель в реальном времени
    // ------------------------------------------------------------------------
    internal sealed class RealtimeGuard : IDisposable
    {
        static readonly string[] InterestingExtensions =
        {
            ".exe", ".dll", ".scr", ".com", ".sys", ".bat", ".cmd", ".ps1",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".cpl",
            ".msi", ".jar", ".py", ".pif", ".reg",
            // архивы, образы и документы — типичная доставка malware
            ".zip", ".rar", ".7z", ".iso", ".img", ".vhd", ".vhdx",
            ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm",
            ".ppt", ".pptx", ".pptm", ".url", ".scf", ".msc", ".chm"
        };

        // Ключи автозапуска, которые опрашиваются каждые несколько секунд.
        static readonly (RegistryHive Hive, string Path)[] RunKeys =
        {
            (RegistryHive.CurrentUser,  @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHive.CurrentUser,  @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryHive.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHive.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
            (RegistryHive.CurrentUser,  @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")
        };

        sealed class PendingFile
        {
            public string Path = "";
            public int Attempt;
        }

        readonly GuardSettings settings;
        readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        readonly ConcurrentQueue<PendingFile> pending = new ConcurrentQueue<PendingFile>();

        readonly HashSet<string> alerted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, DateTime> cooldown =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        readonly object stateLock = new object();

        readonly HashSet<string> runValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<int> seenPids = new HashSet<int>();
        bool runSeeded, pidSeeded;

        readonly System.Threading.Timer pumpTimer;
        readonly System.Threading.Timer pollTimer;
        int draining;
        volatile bool disposed;
        bool started;

        public event Action<Finding> ThreatDetected;
        public event Action<string> Log;

        public RealtimeGuard(GuardSettings settings)
        {
            this.settings = settings;
            pumpTimer = new System.Threading.Timer(_ => DrainQueue(), null,
                Timeout.Infinite, Timeout.Infinite);
            pollTimer = new System.Threading.Timer(_ => Poll(), null,
                Timeout.Infinite, Timeout.Infinite);
        }

        public bool IsRunning
        {
            get { return started && !disposed; }
        }

        public void Start()
        {
            if (disposed || started) return;
            started = true;

            SetupWatchers();
            SeedRegistry();
            SeedProcesses();
            SeedRecentFiles();

            pumpTimer.Change(700, 700);
            pollTimer.Change(3000, 3000);

            int dirs = watchers.Count;
            LogLine($"الحماية مفعّلة · المجلدات المراقبة: {dirs}");
        }

        public void Stop()
        {
            started = false;
            try { pumpTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
            try { pollTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }

            foreach (var w in watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            watchers.Clear();

            PendingFile tmp;
            while (pending.TryDequeue(out tmp)) { }

            LogLine("الحماية معطّلة");
        }

        // --------------------------------------------------------------------
        //                          Папки
        // --------------------------------------------------------------------
        void SetupWatchers()
        {
            var dirs = new List<KeyValuePair<string, bool>>();

            AddDir(dirs, Path.GetTempPath(), true);
            AddDir(dirs, Path.Combine(UserProfile, "Downloads"), true);
            AddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), false);
            AddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), false);
            AddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), false);
            AddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.Startup), false);
            AddDir(dirs, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), false);

            if (ServiceMode.DataDir != null)
                foreach (string root in ServiceScanner.CollectRoots()) AddDir(dirs, root, true);

            foreach (var d in dirs)
            {
                try
                {
                    var w = new FileSystemWatcher(d.Key)
                    {
                        IncludeSubdirectories = d.Value,
                        InternalBufferSize = 64 * 1024,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName
                                       | NotifyFilters.LastWrite | NotifyFilters.CreationTime
                    };
                    w.Created += (s, e) => Enqueue(e.FullPath);
                    w.Changed += (s, e) => Enqueue(e.FullPath);
                    w.Renamed += (s, e) => Enqueue(e.FullPath);
                    w.Error += (s, e) =>
                    {
                        try { LogLine("المراقب: " + e.GetException().Message); } catch { }
                    };
                    w.EnableRaisingEvents = true;
                    watchers.Add(w);
                }
                catch (Exception ex)
                {
                    LogLine($"تعذرت مراقبة المجلد ({d.Key}): {ex.Message}");
                }
            }
        }

        static string UserProfile
        {
            get { return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile); }
        }

        static void AddDir(List<KeyValuePair<string, bool>> dirs, string path, bool recursive)
        {
            try
            {
                if (string.IsNullOrEmpty(path)) return;
                if (!Directory.Exists(path)) return;
                string full = Path.GetFullPath(path).TrimEnd('\\');
                if (full.Length <= 3) return;                       // корень диска не наблюдаем
                if (dirs.Any(d => string.Equals(d.Key.TrimEnd('\\'), full,
                        StringComparison.OrdinalIgnoreCase))) return;
                dirs.Add(new KeyValuePair<string, bool>(full, recursive));
            }
            catch { }
        }

        // --------------------------------------------------------------------
        //                        Очередь проверки файлов
        // --------------------------------------------------------------------
        void Enqueue(string path)
        {
            if (disposed || !started || string.IsNullOrEmpty(path)) return;
            try
            {
                string ext = Path.GetExtension(path).ToLowerInvariant();
                if (Array.IndexOf(InterestingExtensions, ext) < 0) return;
                if (IsOwnFile(path)) return;
                if (pending.Count > 1500) return;                   // защита от шторма
                pending.Enqueue(new PendingFile { Path = path });
            }
            catch { }
        }

        // Файлы, скачанные до запуска программы, иначе остаются незамеченными.
        void SeedRecentFiles()
        {
            try
            {
                var roots = new List<string>
                {
                    Path.Combine(UserProfile, "Downloads"),
                    Path.Combine(UserProfile, "Desktop"),
                    Path.GetTempPath()
                };

                DateTime cutoff = DateTime.UtcNow.AddDays(-7);
                int queued = 0;

                foreach (string root in roots)
                {
                    if (queued >= 300) break;
                    if (!Directory.Exists(root)) continue;

                    foreach (string file in SafeEnumerate(root, 3))
                    {
                        if (queued >= 300) break;
                        try
                        {
                            var fi = new FileInfo(file);
                            if (!fi.Exists || fi.Length == 0 || fi.Length > 96L * 1024 * 1024) continue;
                            if (fi.LastWriteTimeUtc < cutoff) continue;

                            string ext = Path.GetExtension(file).ToLowerInvariant();
                            if (!DeepScan.IsScannable(ext)) continue;
                            if (settings.IsTrusted(file)) continue;

                            pending.Enqueue(new PendingFile { Path = file });
                            queued++;
                        }
                        catch { }
                    }
                }

                if (queued > 0)
                    LogLine($"فحص الخلفية للملفات الحديثة: {queued}");
            }
            catch { }
        }

        static IEnumerable<string> SafeEnumerate(string root, int depth)
        {
            var stack = new Stack<(string Dir, int Level)>();
            stack.Push((root, 0));

            while (stack.Count > 0)
            {
                var entry = stack.Pop();

                string[] files;
                try { files = Directory.GetFiles(entry.Dir); } catch { files = new string[0]; }
                foreach (string f in files) yield return f;

                if (entry.Level >= depth) continue;

                string[] dirs;
                try { dirs = Directory.GetDirectories(entry.Dir); } catch { dirs = new string[0]; }
                foreach (string d in dirs) stack.Push((d, entry.Level + 1));
            }
        }

        static bool IsOwnFile(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path)) return true;

                string self = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(self)
                    && string.Equals(path, self, StringComparison.OrdinalIgnoreCase)) return true;

                // Только служебные папки программы, а не вся папка, где лежит exe:
                // портативная копия может стоять в Downloads или Temp.
                if (UnderFolder(path, Program.logsDir)) return true;
                if (UnderFolder(path, Program.quarantineDir)) return true;
                return false;
            }
            catch { return false; }
        }

        static bool UnderFolder(string path, string folder)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(folder)) return false;
                string root = folder.TrimEnd('\\') + "\\";
                return path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        // --------------------------------------------------------------------
        //                          Очередь файлов
        // --------------------------------------------------------------------
        void DrainQueue()
        {
            if (disposed || !started) return;
            if (Interlocked.Exchange(ref draining, 1) == 1) return;
            try
            {
                var batch = new List<PendingFile>();
                PendingFile item;
                for (int i = 0; i < 10 && pending.TryDequeue(out item); i++)
                    batch.Add(item);
                if (batch.Count == 0) return;

                foreach (var p in batch)
                {
                    if (disposed || !started) return;
                    InspectFile(p);
                }
            }
            catch (Exception ex)
            {
                LogLine("قائمة الانتظار: " + ex.Message);
            }
            finally
            {
                Interlocked.Exchange(ref draining, 0);
            }
        }

        void InspectFile(PendingFile p)
        {
            string path = p.Path;
            try
            {
                if (!File.Exists(path)) return;
                if (settings.IsTrusted(path)) return;

                var fi = new FileInfo(path);
                if (fi.Length == 0 || fi.Length > 96L * 1024 * 1024) return;

                if (!IsReadyToRead(path))
                {
                    if (p.Attempt < 3)
                    {
                        p.Attempt++;
                        pending.Enqueue(p);
                        return;
                    }
                }

                lock (stateLock)
                {
                    DateTime last;
                    if (cooldown.TryGetValue(path, out last)
                        && (DateTime.UtcNow - last).TotalSeconds < 45) return;
                    cooldown[path] = DateTime.UtcNow;

                    if (cooldown.Count > 1200)
                    {
                        var stale = cooldown
                            .Where(kv => (DateTime.UtcNow - kv.Value).TotalMinutes > 10)
                            .Select(kv => kv.Key).Take(300).ToList();
                        foreach (string k in stale) cooldown.Remove(k);
                    }
                }

                ThreatReport rep = ThreatAnalyzer.AnalyzeFile(path, true);
                if (rep.Score < settings.NotifyScore) return;

                // Показываем только то, что подтвердили дополнительные проверки.
                if (!rep.WorthReporting) return;

                Emit(new Finding
                {
                    Kind = FindingKind.File,
                    Target = path,
                    Score = rep.Score,
                    Reasons = rep.Reasons,
                    FilePath = path,
                    ActionNote = "الحماية الفورية",
                    Verdict = rep.Verdict,
                    HasVerdict = true
                });
            }
            catch { }
        }

        static bool IsReadyToRead(string path)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete))
                    return fs.Length > 0;
            }
            catch { return false; }
        }

        // --------------------------------------------------------------------
        //                        Автозапуск (реестр)
        // --------------------------------------------------------------------
        void SeedRegistry()
        {
            try
            {
                runValues.Clear();
                foreach (var key in RunKeys)
                {
                    foreach (var pair in ReadRunValues(key.Hive, key.Path))
                        runValues.Add(pair.Key);
                }
                runSeeded = true;
            }
            catch { runSeeded = true; }
        }

        static List<KeyValuePair<string, string>> ReadRunValues(RegistryHive hive, string path)
        {
            var list = new List<KeyValuePair<string, string>>();
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(path, false))
                {
                    if (key == null) return list;
                    foreach (string name in key.GetValueNames())
                    {
                        string raw = null;
                        try { raw = key.GetValue(name)?.ToString(); } catch { }
                        if (string.IsNullOrEmpty(raw)) continue;
                        list.Add(new KeyValuePair<string, string>(
                            Signature(hive, path, name, raw), name + "\t" + raw));
                    }
                }
            }
            catch { }
            return list;
        }

        static string Signature(RegistryHive hive, string path, string name, string raw)
        {
            return hive + "|" + path + "|" + name + "|" + raw;
        }

        void PollRegistry()
        {
            if (!runSeeded) { SeedRegistry(); return; }

            var current = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var key in RunKeys)
            {
                foreach (var pair in ReadRunValues(key.Hive, key.Path))
                {
                    current.Add(pair.Key);
                    if (runValues.Contains(pair.Key)) continue;

                    int tab = pair.Value.IndexOf('\t');
                    if (tab <= 0) continue;
                    string name = pair.Value.Substring(0, tab);
                    string raw = pair.Value.Substring(tab + 1);

                    Finding f = Program.EvaluateAutorunValue(key.Hive, key.Path, name, raw,
                        key.Hive == RegistryHive.CurrentUser ? " (user)" : "", 60, true);
                    if (f == null) continue;
                    if (f.Score < settings.NotifyScore) continue;
                    if (!string.IsNullOrEmpty(f.FilePath) && settings.IsTrusted(f.FilePath)) continue;

                    f.ActionNote = "عنصر تشغيل تلقائي جديد";
                    Emit(f);
                }
            }

            runValues.Clear();
            foreach (string s in current) runValues.Add(s);
        }

        // --------------------------------------------------------------------
        //                          Новые процессы
        // --------------------------------------------------------------------
        void SeedProcesses()
        {
            try
            {
                seenPids.Clear();
                foreach (var proc in Process.GetProcesses())
                {
                    try { seenPids.Add(proc.Id); } catch { }
                    finally { try { proc.Dispose(); } catch { } }
                }
                pidSeeded = true;
            }
            catch { pidSeeded = true; }
        }

        void PollProcesses()
        {
            if (!pidSeeded) { SeedProcesses(); return; }

            Process[] all;
            try { all = Process.GetProcesses(); }
            catch { return; }

            var alive = new HashSet<int>();
            foreach (var proc in all)
            {
                try
                {
                    int pid = proc.Id;
                    alive.Add(pid);
                    if (!seenPids.Add(pid)) continue;
                    if (pid == Program.CurrentPid) continue;

                    string path = ThreatAnalyzer.ProcessPath(proc);
                    if (!IsWatchedLocation(path)) continue;
                    if (settings.IsTrusted(path)) continue;

                    ThreatReport rep = ThreatAnalyzer.AnalyzeProcess(proc, null);
                    if (rep.Score < settings.NotifyScore) continue;

                    Emit(new Finding
                    {
                        Kind = FindingKind.Process,
                        Target = $"{proc.ProcessName} (PID {pid})",
                        Score = rep.Score,
                        Reasons = rep.Reasons,
                        Pid = pid,
                        ProcessName = proc.ProcessName,
                        ImagePath = path,
                        ActionNote = "عملية جديدة"
                    });
                }
                catch { }
                finally { try { proc.Dispose(); } catch { } }
            }

            // Сбрасываем завершившиеся PID, иначе их номера не проверятся снова.
            seenPids.IntersectWith(alive);
        }

        static bool IsWatchedLocation(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                string lower = path.ToLowerInvariant();
                if (lower.StartsWith(@"\??\")) lower = lower.Substring(4);
                return lower.Contains(@"\appdata\")
                    || lower.Contains(@"\temp\")
                    || lower.Contains(@"\downloads\")
                    || lower.Contains(@"\desktop\")
                    || lower.Contains(@"\startup\")
                    || lower.Contains(@"\public\");
            }
            catch { return false; }
        }

        // Разрешает повторное уведомление, если файл появился снова после
        // карантина или удаления (строка в таблице к этому моменту снята).
        public void Forget(Finding f)
        {
            if (f == null) return;
            lock (stateLock)
            {
                alerted.Remove(f.Kind + "|" + f.Target);
                if (!string.IsNullOrEmpty(f.FilePath)) cooldown.Remove(f.FilePath);
            }
        }

        // --------------------------------------------------------------------
        //                          События и журнал
        // --------------------------------------------------------------------
        void Poll()
        {
            if (disposed || !started) return;
            try { PollRegistry(); }
            catch (Exception ex) { LogLine("السجل: " + ex.Message); }
            try { PollProcesses(); }
            catch (Exception ex) { LogLine("العمليات: " + ex.Message); }
        }

        void Emit(Finding f)
        {
            if (disposed || f == null) return;

            lock (stateLock)
            {
                string key = f.Kind + "|" + f.Target;
                if (!alerted.Add(key)) return;
                if (alerted.Count > 2000) alerted.Clear();
            }

            LogLine($"نتيجة: الدرجة {f.Score} · {f.Target}");
            var handler = ThreatDetected;
            if (handler != null)
            {
                try { handler(f); }
                catch (Exception ex) { LogLine("المعالج: " + ex.Message); }
            }
        }

        void LogLine(string message)
        {
            Program.GuardLog(message);

            var handler = Log;
            if (handler != null)
            {
                try { handler(message); }
                catch { }
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            Stop();
            disposed = true;
            try { pumpTimer.Dispose(); } catch { }
            try { pollTimer.Dispose(); } catch { }
        }
    }
}
