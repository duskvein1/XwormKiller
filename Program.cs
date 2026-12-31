// ============================================================================
// XwormKiller v4.6 - умный сканер + резидентная защита
// Без ключей открывается окно (WinForms); с ключами — консольный режим.
// Сборка: dotnet publish -c Release -r win-x64 --self-contained true
//         -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true
// (PublishTrimmed НЕ включать - сломает System.Management/WMI)
//
// Резидентная часть: иконка в трее, окно сворачивается вместо закрытия,
// защита в реальном времени (Temp/AppData/Downloads/Desktop/Startup + Run-
// ключи + новые процессы), проверка при старте и по расписанию, карантин,
// уведомления, автоочистка, автозапуск (реестр или задача планировщика),
// доверенные исключения, второй экземпляр поднимает окно первого.
//
// Что проверяет: автозапуск (Run/RunOnce/Policies), Active Setup, Winlogon
// Notify/GinaDLL, AppCertDlls, IFEO + SilentProcessExit, службы и драйверы,
// задачи планировщика, WMI-подписки, COM-хайджеки, политики браузеров,
// AppInit_DLLs, пакеты LSA, мониторы печати, netsh helpers, исключения
// Defender, прокси и ассоциации файлов, hosts, процессы (маскировка, LOLBin,
// энтропия, подпись и цепочка), сеть, файлы в Temp/AppData/Downloads/Public,
// PE-секции (UPX/W+X/битый entry point). Скрипты разбираются по тексту.
// Глубокая эвристика: импорты (инжекция, кейлоггер, обход AMSI), строки
// краж и выгрузки, упаковщики и оверлеи, архивы, макросы Office, ярлыки,
// образы дисков, подмена расширения. Подписи семейств лежат в base64
// (Sigs.cs), чтобы антивирусы не принимали сканер за malware.
// Есть карантин с индексом и восстановлением (включая бэкап значений
// реестра), точка восстановления, TXT- и JSON-отчёты.
//
// Служба Windows: --service-install ставит XwormKiller как службу LocalSystem
// (автозапуск при загрузке, без входа пользователя и без UAC). Работает тот же
// RealtimeGuard, данные — в %ProgramData%\XwormKiller. Пока служба работает,
// трей не поднимает второй наблюдатель.
// ============================================================================

#nullable disable

using Microsoft.Win32;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Xml.Linq;

namespace WormKiller
{
    enum ScanMode { Safe, Aggressive }

    enum FindingKind
    {
        Process,
        File,
        RegistryValue,
        ScheduledTask,
        StartupEntry,
        WmiConsumer,
        NetworkConnection,
        Service,
        Driver,
        DefenderExclusion,
        HostsEntry,
        ComHijack,
        BrowserPolicy,
        RuleMatch
    }

    enum FindingAction
    {
        None, Killed, Deleted, Quarantined,
        RegistryClean, TaskDeleted, Ignored, Failed
    }

    class Finding
    {
        public FindingKind Kind;
        public string Target = "";
        public int Score;
        public List<string> Reasons = new List<string>();
        public FindingAction Action = FindingAction.None;
        public string ActionNote = "";
        public DateTime Time = DateTime.Now;

        // Для файлов: итоговый вердикт после подтверждающих проверок.
        // HasVerdict = false у находок реестра/процессов/сети.
        public FileVerdict Verdict = FileVerdict.Clean;
        public bool HasVerdict;

        // Для действий над процессами (никакого парсинга PID из строки).
        public int Pid;
        public string ProcessName = "";
        public string ImagePath = "";
        public string Peer = "";
        public bool FromMonitor;

        // Для действий над файлами.
        public string FilePath = "";

        // Для действий над реестром достаточно ветки, пути и имени значения.
        public RegistryHive Hive = RegistryHive.CurrentUser;
        public string RegPath = "";
        public string RegValue = "";
        public object RegRestoreData;                              // null = удалить значение
        public RegistryValueKind RegRestoreKind = RegistryValueKind.String;

        // Для служб.
        public string ServiceName = "";
    }

    class QuarantineEntry
    {
        public string File = "";
        public string Original = "";
        public string Hash = "";
        public int Score;
        public DateTime At;
        public long Size;
    }

    partial class Program
    {
        [DllImport("ntdll.dll")]
        static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        const uint PROCESS_TERMINATE = 0x0001;
        const uint PROCESS_SUSPEND_RESUME = 0x0800;

        static int currentPid = 0;
        internal const string AppVersion = "5.0.0";
        internal static readonly string EditionPublisher =
            typeof(Program).Assembly.GetCustomAttribute<AssemblyCompanyAttribute>().Company;
        static ScanMode mode = ScanMode.Safe;
        static readonly List<Finding> allFindings = new List<Finding>();
        static readonly object findingsLock = new object();
        static readonly HashSet<string> findingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        internal static readonly object consoleLock = new object();
        internal static readonly object quarantineLock = new object();
        internal static string logsDir = "";
        internal static string quarantineDir = "";
        static bool nonInteractive = false;
        internal static bool isElevated = false;
        static DateTime scanStarted = DateTime.Now;


        // Ключи командной строки.
        internal static bool fastMode = false;
        static bool jsonReport = false;
        static bool makeRestorePoint = true;
        static bool listQuarantineOnly = false;
        static string restoreSelector = null;
        static bool asciiOnly = false;

        // Статистика для отчёта.
        internal static int statFilesAnalyzed = 0;
        internal static int statProcessesScanned = 0;
        internal static int statConnections = 0;
        internal static int statTasks = 0;
        internal static int statServices = 0;
        internal static int statDrivers = 0;

        // Файлы, которые проверки признали «низким риском»: для блока
        // «Почему вердикт низкий» в отчёте.
        internal sealed class LowNote
        {
            public string Path;
            public int Score;
            public int Strong;
            public int Medium;
            public int Passes;
            public bool KnownGood;
            public string Details;
        }

        static readonly List<LowNote> lowNotes = new List<LowNote>();
        static readonly object lowNotesLock = new object();
        const int LowNotesMax = 3000;

        internal static void NoteLowVerdict(ThreatReport rep)
        {
            if (rep == null || rep.Confirmation == null) return;
            if (rep.Confirmation.Verdict != FileVerdict.Low) return;
            if (rep.Score < 40) return;

            string details = "";
            try
            {
                var notes = rep.Confirmation.Notes;
                if (notes != null && notes.Count > 0)
                    details = string.Join("; ", notes.Take(4));
            }
            catch { }

            lock (lowNotesLock)
            {
                if (lowNotes.Count >= LowNotesMax) return;
                foreach (var n in lowNotes)
                    if (string.Equals(n.Path, rep.Target, StringComparison.OrdinalIgnoreCase))
                        return;

                lowNotes.Add(new LowNote
                {
                    Path = rep.Target,
                    Score = rep.Score,
                    Strong = rep.Confirmation.Strong,
                    Medium = rep.Confirmation.Medium,
                    Passes = rep.Confirmation.Passes,
                    KnownGood = rep.Confirmation.KnownGood,
                    Details = details
                });
            }
        }

        internal static List<LowNote> LowVerdicts(int max)
        {
            lock (lowNotesLock)
            {
                return lowNotes
                    .OrderByDescending(n => n.Score)
                    .ThenBy(n => n.Path, StringComparer.OrdinalIgnoreCase)
                    .Take(max).ToList();
            }
        }

        internal static int LowVerdictCount
        {
            get { lock (lowNotesLock) return lowNotes.Count; }
        }

        // ====================================================================
        //                        Вывод (через адаптивный Ui)
        // ====================================================================
        static void WriteColoredLine(string text) { Ui.Write(text, ConsoleColor.Cyan); }
        static void WriteInfo(string s) => Ui.Write(s, ConsoleColor.Gray);
        static void WriteOk(string s)   => Ui.Write(s, ConsoleColor.Green);
        static void WriteWarn(string s) => Ui.Write(s, ConsoleColor.Yellow);
        static void WriteBad(string s)  => Ui.Write(s, ConsoleColor.Red);
        static void WriteHead(string s) => Ui.Write(s, ConsoleColor.Magenta);

        static void PrintBanner() => Ui.Banner();

        // ====================================================================
        //                        Работа с процессами
        // ====================================================================
        static bool IsSelfProcess(int pid, string processName)
        {
            return pid == currentPid;
        }

        static bool IsSelfProcessPid(int pid) => pid == currentPid;

        static bool NameMatches(string actual, string expected)
        {
            if (string.IsNullOrEmpty(expected)) return true;
            string e = expected.Trim();
            int cut = e.IndexOfAny(new[] { ' ', '(', '|', '\t' });
            if (cut > 0) e = e.Substring(0, cut);
            if (e.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) e = e.Substring(0, e.Length - 4);
            return string.Equals(actual, e, StringComparison.OrdinalIgnoreCase);
        }

        static bool KillProcess(int pid, string expectedName, out string note)
        {
            note = "";
            if (pid <= 0) { note = "معرّف العملية غير صالح"; return false; }
            if (IsSelfProcess(pid, expectedName)) { note = "العملية تخص الأداة"; return false; }

            Process p = null;
            try
            {
                p = Process.GetProcessById(pid);

                // Защита от PID-reuse: если процесс уже завершился и PID достался
                // другому процессу, убивать его нельзя.
                string actual = p.ProcessName;
                if (!string.IsNullOrEmpty(expectedName) && !NameMatches(actual, expectedName))
                {
                    note = $"أُعيد استخدام معرّف العملية {pid} بواسطة {actual}";
                    return false;
                }

                p.Kill();
                if (p.WaitForExit(3000)) { note = "أُنهيت العملية"; return true; }
            }
            catch (Exception ex) { note = ex.Message; }
            finally { try { if (p != null) p.Dispose(); } catch { } }

            if (string.IsNullOrEmpty(note)) note = "تعذّر إنهاء العملية";
            return false;
        }

        // ====================================================================
        //                        Регистрация находок
        // ====================================================================
        // Своя программа: не считаем её находкой и не ругаем собственный
        // автозапуск. Проверяем и путь процесса, и портативные копии.
        internal static bool IsOwnAppFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                string full = Path.GetFullPath(path);
                string self = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(self)
                    && string.Equals(full, Path.GetFullPath(self), StringComparison.OrdinalIgnoreCase))
                    return true;

                return false;
            }
            catch { return false; }
        }

        static void AddFinding(Finding f)
        {
            // Доверенные файлы и папки не попадают в отчёт ни в realtime,
            // ни при обычной проверке.
            if (!string.IsNullOrEmpty(f.FilePath) && GuardSettings.Load().IsTrusted(f.FilePath))
                return;
            if (IsOwnAppFile(f.FilePath)) return;

            lock (findingsLock)
            {
                // Один и тот же объект может встретиться в нескольких сканерах —
                // в отчёте он должен быть один раз.
                if (!findingKeys.Add(f.Kind + "|" + f.Target)) return;
                allFindings.Add(f);
            }
        }

        internal static int CurrentPid
        {
            get { return currentPid; }
        }

        // Находка от резидентной защиты. Отдельный вход нужен, чтобы
        // наблюдатель не зависел от статических mode/fastMode сканера.
        internal static bool AddRealtimeFinding(Finding f)
        {
            if (f == null) return false;
            f.FromMonitor = true;
            lock (findingsLock)
            {
                if (!findingKeys.Add(f.Kind + "|" + f.Target)) return false;
                allFindings.Add(f);
            }
            return true;
        }

        // После карантина файл может появиться снова — снимаем блокировку
        // дубликата, иначе повторное обнаружение останется незамеченным.
        internal static void ClearRealtimeKey(Finding f)
        {
            if (f == null) return;
            lock (findingsLock) findingKeys.Remove(f.Kind + "|" + f.Target);
        }

        // Находка стала доверенной (исключение) — убираем её из таблицы.
        internal static void RemoveFinding(Finding f)
        {
            if (f == null) return;
            lock (findingsLock)
            {
                allFindings.Remove(f);
                findingKeys.Remove(f.Kind + "|" + f.Target);
            }
        }

        internal static bool GuardQuarantine(Finding f)
        {
            if (f == null || string.IsNullOrEmpty(f.FilePath)) return false;
            string note;
            if (!TryQuarantine(f.FilePath, out note, f)) return false;
            f.Action = FindingAction.Quarantined;
            f.ActionNote = "الحجر: " + Path.GetFileName(note);
            return true;
        }

        internal static bool GuardDelete(Finding f)
        {
            if (f == null || string.IsNullOrEmpty(f.FilePath)) return false;

            try
            {
                if (!File.Exists(f.FilePath))
                {
                    f.Action = FindingAction.Ignored;
                    f.ActionNote = "الملف محذوف مسبقًا";
                    return false;
                }

                try { File.SetAttributes(f.FilePath, FileAttributes.Normal); } catch { }
                File.Delete(f.FilePath);

                f.Action = FindingAction.Deleted;
                f.ActionNote = "حُذف تلقائيًا (الدرجة " + f.Score + ")";
                return true;
            }
            catch (Exception ex)
            {
                f.Action = FindingAction.Failed;
                f.ActionNote = ex.Message;
                return false;
            }
        }

        // Порог автоматических действий по файлам.
        internal const int AutoQuarantineScore = 110;
        internal const int AutoDeleteScore = 120;

        // Файл можно трогать автоматически, только если подтверждающие
        // проверки не сказали «низкий риск» (иначе снова пострадают
        // Cygwin, Inno-деинсталляторы и подписанные драйверы).
        internal static bool AutoActionAllowed(Finding f)
        {
            if (f == null || string.IsNullOrEmpty(f.FilePath)) return false;
            if (f.HasVerdict && f.Verdict < FileVerdict.Suspicious) return false;
            return true;
        }

        // 111-120 — карантин, 121+ — удаление. Возвращает true, если действие
        // выполнено (тогда находка уже добавлена и напечатана).
        internal static bool HandleAutoFile(Finding f)
        {
            if (!AutoActionAllowed(f) || f.Score <= AutoQuarantineScore) return false;

            bool ok = f.Score > AutoDeleteScore
                ? GuardDelete(f)
                : GuardQuarantine(f);

            if (!ok) return false;

            AddFinding(f);
            PrintAction(f);
            return true;
        }

        static void PrintAction(Finding f)
        {
            Ui.ActionLine(f);
        }

        internal static void ReportAndHandle(Finding f)
        {
            if (IsOwnAppFile(f.FilePath) || (!string.IsNullOrEmpty(f.FilePath) && GuardSettings.Load().IsTrusted(f.FilePath))) return;
            // Сканер уже выполнил действие сам (WMI) — не повторяем его.
            if (f.Action != FindingAction.None)
            {
                AddFinding(f);
                PrintAction(f);
                return;
            }

            // Автоматические действия по файлам: score > 110 — карантин,
            // score > 120 — удаление. Файлы с вердиктом «низкий риск» не трогаем.
            if (mode == ScanMode.Aggressive && (f.Kind == FindingKind.File || f.Kind == FindingKind.StartupEntry)
                && HandleAutoFile(f))
                return;

            // A network observation on its own never authorizes terminating its owner.
            if (mode == ScanMode.Safe || f.Kind == FindingKind.NetworkConnection)
            {
                f.Action = FindingAction.None;
                f.ActionNote = "بانتظار قرار";
                AddFinding(f);
                return;
            }

            // Автоматически трогаем только то, в чём уверены. Для файлов это
            // вердикт "برمجية خبيثة محتملة" после трёх независимых проверок.
            bool certain = f.HasVerdict
                ? f.Verdict == FileVerdict.Malware
                : f.Score >= 100;

            if (!certain)
            {
                f.ActionNote = f.HasVerdict
                    ? (f.Verdict == FileVerdict.Suspicious
                        ? "مشتبه به — يحتاج مراجعة"
                        : "خطورة منخفضة — يحتاج مراجعة")
                    : $"الدرجة {f.Score} أقل من 100 — يحتاج مراجعة";
                AddFinding(f);
                return;
            }

            switch (f.Kind)
            {
                case FindingKind.Process:
                case FindingKind.NetworkConnection:
                    {
                        string note;
                        string name = string.IsNullOrEmpty(f.ProcessName) ? f.Target : f.ProcessName;
                        if (KillProcess(f.Pid, name, out note)) { f.Action = FindingAction.Killed; f.ActionNote = note; }
                        else { f.Action = FindingAction.Failed; f.ActionNote = note; }
                        break;
                    }

                case FindingKind.File:
                case FindingKind.StartupEntry:
                    {
                        string note;
                        string path = string.IsNullOrEmpty(f.FilePath) ? f.Target : f.FilePath;
                        if (!File.Exists(path)) { f.Action = FindingAction.Ignored; f.ActionNote = "الملف محذوف مسبقًا"; break; }
                        if (TryQuarantine(path, out note, f)) { f.Action = FindingAction.Quarantined; f.ActionNote = note; }
                        else { f.Action = FindingAction.Failed; f.ActionNote = note; }
                        break;
                    }

                case FindingKind.RegistryValue:
                case FindingKind.DefenderExclusion:
                case FindingKind.ComHijack:
                case FindingKind.BrowserPolicy:
                    {
                        string note;
                        if (TryRemoveRegistry(f, out note)) { f.Action = FindingAction.RegistryClean; f.ActionNote = note; }
                        else { f.Action = FindingAction.Failed; f.ActionNote = note; }
                        break;
                    }

                case FindingKind.ScheduledTask:
                    {
                        bool ok = DeleteScheduledTask(f.Target);
                        f.Action = ok ? FindingAction.TaskDeleted : FindingAction.Failed;
                        f.ActionNote = ok ? "تمت الإزالة" : "خطأ في الحذف";
                        break;
                    }

                case FindingKind.Service:
                case FindingKind.Driver:
                    {
                        string note;
                        if (DeleteService(f.ServiceName, out note)) { f.Action = FindingAction.TaskDeleted; f.ActionNote = note; }
                        else { f.Action = FindingAction.Failed; f.ActionNote = note; }
                        break;
                    }

                case FindingKind.WmiConsumer:
                case FindingKind.HostsEntry:
                    f.Action = FindingAction.Ignored;
                    f.ActionNote = "للعلم";
                    break;
            }

            AddFinding(f);
            PrintAction(f);
        }

        // ====================================================================
        //                     Карантин / задачи / реестр
        // ====================================================================
        static bool TryQuarantine(string file, out string note, Finding source = null)
        {
            note = "";
            try
            {
                if (string.IsNullOrEmpty(file)) { note = "empty path"; return false; }
                if (!File.Exists(file)) { note = "file already gone"; return false; }
                Directory.CreateDirectory(quarantineDir);

                string hash = Sha256OfFile(file);
                string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss_fff");
                string baseName = Path.GetFileName(file);
                if (string.IsNullOrEmpty(baseName)) baseName = "file";
                string dest = Path.Combine(quarantineDir, baseName + "." + stamp + ".quarantine");
                int n = 1;
                while (File.Exists(dest))
                    dest = Path.Combine(quarantineDir, baseName + "." + stamp + "_" + (n++) + ".quarantine");

                try { File.Move(file, dest); }
                catch (IOException)
                {
                    // Другой том или файл занят — копируем и пытаемся удалить.
                    File.Copy(file, dest, true);
                    try { File.Delete(file); } catch { }
                }
                try { File.SetAttributes(dest, FileAttributes.Hidden | FileAttributes.ReadOnly); } catch { }

                // Метаданные рядом с файлом: что это было, откуда, хеш, причина.
                // Позволяет вернуть файл и проверить его на VirusTotal.
                try
                {
                    var sb = new StringBuilder();
                    sb.AppendLine("original_path=" + file);
                    sb.AppendLine("quarantined_at=" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                    sb.AppendLine("sha256=" + hash);
                    if (source != null)
                    {
                        sb.AppendLine("kind=" + source.Kind);
                        sb.AppendLine("score=" + source.Score);
                        foreach (var r in source.Reasons) sb.AppendLine("reason=" + r);
                    }
                    File.WriteAllText(dest + ".info.txt", sb.ToString(), Encoding.UTF8);
                    try { File.SetAttributes(dest + ".info.txt", FileAttributes.Hidden); } catch { }
                }
                catch { }

                AppendQuarantineIndex(Path.GetFileName(dest), file, hash,
                    source?.Score ?? 0, "quarantined");

                note = dest;
                return true;
            }
            catch (Exception ex)
            {
                note = "quarantine failed: " + ex.Message;
                return false;
            }
        }

        // Журнал карантина: даже если .info.txt потеряется, останется история.
        static void AppendQuarantineIndex(string stored, string original, string hash, int score, string action)
        {
            try
            {
                Directory.CreateDirectory(quarantineDir);
                string clean(string s) => (s ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
                string line = string.Join("\t",
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                    clean(stored), clean(original), hash, score.ToString(), action);

                lock (quarantineLock)
                {
                    string index = Path.Combine(quarantineDir, "index.tsv");
                    if (!File.Exists(index))
                        File.WriteAllText(index,
                            "time\tstored\toriginal\tsha256\tscore\taction" + Environment.NewLine,
                            new UTF8Encoding(false));
                    File.AppendAllText(index, line + Environment.NewLine, new UTF8Encoding(false));
                }
            }
            catch { }
        }

        static Dictionary<string, string> ReadQuarantineInfo(string infoPath)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (string line in File.ReadAllLines(infoPath, Encoding.UTF8))
                {
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq);
                    if (!map.ContainsKey(key)) map[key] = line.Substring(eq + 1);
                }
            }
            catch { }
            return map;
        }

        internal static List<QuarantineEntry> GetQuarantineEntries()
        {
            var list = new List<QuarantineEntry>();
            try
            {
                if (!Directory.Exists(quarantineDir)) return list;
                foreach (string file in Directory.GetFiles(quarantineDir, "*.quarantine"))
                {
                    try
                    {
                        var e = new QuarantineEntry { File = file };
                        string info = file + ".info.txt";
                        if (File.Exists(info))
                        {
                            var map = ReadQuarantineInfo(info);
                            e.Original = map.TryGetValue("original_path", out var p) ? p : "";
                            e.Hash = map.TryGetValue("sha256", out var h) ? h : "";
                            if (map.TryGetValue("score", out var s)) int.TryParse(s, out e.Score);
                            if (map.TryGetValue("quarantined_at", out var d) && DateTime.TryParse(d, out var dt))
                                e.At = dt;
                        }
                        var fi = new FileInfo(file);
                        e.Size = fi.Length;
                        if (e.At == default(DateTime)) e.At = fi.LastWriteTime;
                        if (string.IsNullOrEmpty(e.Original)) e.Original = "(المسار غير معروف)";
                        list.Add(e);
                    }
                    catch { }
                }
            }
            catch { }
            return list.OrderByDescending(e => e.At).ToList();
        }

        static void ListQuarantine()
        {
            List<QuarantineEntry> items = GetQuarantineEntries();

            Ui.Section("الحجر");
            Ui.KeyValue("المجلد", quarantineDir, ConsoleColor.Gray);
            if (items.Count == 0)
            {
                Ui.Write("  الحجر فارغ.", ConsoleColor.Green);
                return;
            }

            Ui.Write($"  عدد الملفات: {items.Count}", ConsoleColor.Yellow);
            for (int i = 0; i < items.Count; i++)
            {
                QuarantineEntry e = items[i];
                string size = e.Size < 1024 ? e.Size + " بايت"
                            : e.Size < 1024 * 1024 ? (e.Size / 1024.0).ToString("0.0") + " ك.ب."
                            : (e.Size / (1024.0 * 1024.0)).ToString("0.0") + " م.ب.";

                Console.WriteLine();
                Ui.EntryTitle(i + 1, Path.GetFileName(e.File));
                Ui.KeyValue("عُزل", e.At.ToString("yyyy-MM-dd HH:mm"), ConsoleColor.Gray);
                Ui.KeyValue("الحجم", $"{size} · score {e.Score}", ConsoleColor.Gray);
                Ui.KeyValue("الموقع الأصلي", e.Original, ConsoleColor.White);
                if (!string.IsNullOrEmpty(e.Hash))
                    Ui.KeyValue("SHA256", e.Hash, ConsoleColor.DarkGray);
            }

            Console.WriteLine();
            Ui.Write("  للاستعادة: XwormKiller.exe --restore <N|all>", ConsoleColor.DarkGray);
        }

        internal static void RestoreQuarantine(string selector)
        {
            List<QuarantineEntry> items = GetQuarantineEntries();
            Ui.Section("الاستعادة من الحجر");

            if (items.Count == 0)
            {
                Ui.Write("  الحجر فارغ.", ConsoleColor.Yellow);
                return;
            }

            var selected = new List<QuarantineEntry>();
            string sel = (selector ?? "").Trim().ToLowerInvariant();

            if (sel == "all" || sel == "все" || sel == "*")
            {
                selected.AddRange(items);
            }
            else if (int.TryParse(sel, out int index) && index >= 1 && index <= items.Count)
            {
                selected.Add(items[index - 1]);
            }
            else
            {
                selected.AddRange(items.Where(e =>
                    Path.GetFileName(e.File).IndexOf(sel, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    e.Original.IndexOf(sel, StringComparison.OrdinalIgnoreCase) >= 0));
            }

            if (selected.Count == 0)
            {
                Ui.Write("  لا توجد نتائج للبحث: " + selector, ConsoleColor.Yellow);
                Ui.Write("  القائمة: XwormKiller.exe --quarantine", ConsoleColor.Gray);
                return;
            }

            int ok = 0, failed = 0;
            foreach (var e in selected)
            {
                try
                {
                    string target = e.Original;
                    if (string.IsNullOrEmpty(target) || target == "(المسار غير معروف)")
                        throw new IOException("مسار الملف الأصلي غير معروف");

                    Directory.CreateDirectory(Path.GetDirectoryName(target));

                    if (File.Exists(target))
                    {
                        string alt = target + ".restored";
                        int n = 1;
                        while (File.Exists(alt)) alt = target + ".restored" + (n++);
                        Ui.Write($"  المسار مستخدم؛ سيُحفظ في: {alt}", ConsoleColor.Yellow);
                        target = alt;
                    }

                    try { File.SetAttributes(e.File, FileAttributes.Normal); } catch { }
                    try
                    {
                        File.Move(e.File, target);
                    }
                    catch (IOException)
                    {
                        File.Copy(e.File, target, true);
                        File.Delete(e.File);
                    }

                    try { if (File.Exists(e.File + ".info.txt")) File.Delete(e.File + ".info.txt"); } catch { }

                    AppendQuarantineIndex(Path.GetFileName(e.File), target, e.Hash, e.Score, "restored");
                    Ui.Write($"  [+] تمت الاستعادة: {target}", ConsoleColor.Green);
                    ok++;
                }
                catch (Exception ex)
                {
                    Ui.Write($"  [!] تعذرت استعادة {Path.GetFileName(e.File)}: {ex.Message}", ConsoleColor.Yellow);
                    failed++;
                }
            }

            Console.WriteLine();
            Ui.Write($"  عدد الملفات المستعادة: {ok}" + (failed > 0 ? $" · أخطاء: {failed}" : ""),
                failed > 0 ? ConsoleColor.Yellow : ConsoleColor.Green);
        }

        internal static string Sha256OfFile(string path)
        {
            try
            {
                using (var sha = System.Security.Cryptography.SHA256.Create())
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    return Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
            }
            catch { return ""; }
        }

        static string ExpandEnv(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            try
            {
                string e = Environment.ExpandEnvironmentVariables(s.Trim().Trim('"'));
                e = e.Replace(@"\??\", "");
                if (e.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                    e = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + e.Substring(@"\SystemRoot".Length);
                return e;
            }
            catch { return s; }
        }

        static bool RunCommand(string fileName, string arguments, int timeoutMs, out string output)
        {
            output = "";
            try
            {
                var psi = new ProcessStartInfo(fileName, arguments)
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return false;
                    Task<string> err = p.StandardError.ReadToEndAsync();
                    output = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        return false;
                    }
                    try { output += err.Result; } catch { }
                    return p.ExitCode == 0;
                }
            }
            catch (Exception ex) { output = ex.Message; return false; }
        }

        static bool TryRemoveRegistry(Finding f, out string note)
        {
            note = "";
            if (string.IsNullOrEmpty(f.RegPath)) { note = "no registry target"; return false; }
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(f.Hive, RegistryView.Default))
                {
                    using (RegistryKey key = baseKey.OpenSubKey(f.RegPath, true))
                    {
                        if (key == null) { note = "key not found (or no access)"; return false; }

                        // Перед удалением сохраняем значение в карантин: откат
                        // реестра иначе невозможен.
                        BackupRegistryValue(f, key);

                        if (f.RegRestoreData != null)
                        {
                            key.SetValue(f.RegValue, f.RegRestoreData, f.RegRestoreKind);
                            note = "restored";
                        }
                        else
                        {
                            key.DeleteValue(f.RegValue, false);
                            note = "value deleted (backup saved)";
                        }
                        return true;
                    }
                }
            }
            catch (Exception ex) { note = ex.Message; return false; }
        }

        // Текстовая копия значения реестра в quarantine\registry\.
        static void BackupRegistryValue(Finding f, RegistryKey key)
        {
            try
            {
                if (key == null || string.IsNullOrEmpty(f.RegValue)) return;
                string dir = Path.Combine(quarantineDir, "registry");
                Directory.CreateDirectory(dir);

                object data = key.GetValue(f.RegValue, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (data == null) return;

                var sb = new StringBuilder();
                sb.AppendLine("; XwormKiller registry backup");
                sb.AppendLine("; " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("Hive=" + f.Hive);
                sb.AppendLine("Key=" + f.RegPath);
                sb.AppendLine("Value=" + f.RegValue);
                sb.AppendLine("Kind=" + key.GetValueKind(f.RegValue));
                if (data is string[] arr)
                {
                    sb.AppendLine("Data:");
                    foreach (string s in arr) sb.AppendLine("  " + s);
                }
                else
                {
                    sb.AppendLine("Data=" + data);
                }

                string safe = Regex.Replace(f.RegPath + "_" + f.RegValue, @"[^A-Za-z0-9_.-]+", "_");
                if (safe.Length > 80) safe = safe.Substring(safe.Length - 80);
                string file = Path.Combine(dir, DateTime.Now.ToString("yyyyMMdd_HHmmss_fff") + "_" + safe + ".txt");
                File.WriteAllText(file, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }


        static bool DeleteScheduledTask(string taskName)
        {
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), $"/delete /tn \"{taskName}\" /f")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return false;
                    p.WaitForExit(10000);
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        static bool DeleteService(string serviceName, out string note)
        {
            note = "";
            if (string.IsNullOrEmpty(serviceName)) { note = "no service name"; return false; }
            try
            {
                string ignored;
                RunCommand("sc.exe", $"stop \"{serviceName}\"", 20000, out ignored);
                string output;
                if (RunCommand("sc.exe", $"delete \"{serviceName}\"", 20000, out output))
                {
                    note = "service deleted";
                    return true;
                }
                note = "sc delete failed: " + output.Trim();
                return false;
            }
            catch (Exception ex) { note = ex.Message; return false; }
        }

        // ====================================================================
        //                        Автозапуск
        // ====================================================================
        static readonly string[] AutorunBadWords =
            { "xworm", "xwormmm", "xlogger", "svhost", "svchosts", "winupdate", "winlogon32" };

        static string ExtractExecutablePath(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return "";
            string s = commandLine.Trim();
            if (s.StartsWith("\""))
            {
                int end = s.IndexOf('"', 1);
                if (end > 1) return s.Substring(1, end - 1);
                return s.Trim('"');
            }

            int space = s.IndexOf(' ');
            string first = space > 0 ? s.Substring(0, space) : s;
            if (first.IndexOf('.') > 1) return first;   // rundll32.exe, cmd.exe, ...

            // Путь без кавычек с пробелами: "C:\Program Files\evil.exe -arg".
            string[] exts = { ".exe", ".dll", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta" };
            string best = "";
            foreach (var ext in exts)
            {
                int idx = s.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
                while (idx > 0)
                {
                    int cut = idx + ext.Length;
                    if (cut >= s.Length || s[cut] == ' ' || s[cut] == ',' || s[cut] == '"' || s[cut] == '\t')
                    {
                        string candidate = s.Substring(0, cut).Trim('"');
                        if (candidate.Length > best.Length) best = candidate;
                    }
                    idx = s.IndexOf(ext, idx + 1, StringComparison.OrdinalIgnoreCase);
                }
            }
            return string.IsNullOrEmpty(best) ? first : best;
        }

        // Оценка одного значения автозапуска. Используется и полной проверкой,
        // и наблюдателем в реальном времени — логика не должна разъезжаться.
        internal static Finding EvaluateAutorunValue(RegistryHive hive, string path,
            string valueName, string raw, string scope, int minScore = 60, bool deep = false)
        {
            if (string.IsNullOrEmpty(raw)) return null;

            string lower = raw.ToLowerInvariant();
            int score = 0;
            var reasons = new List<string>();

            foreach (var bad in AutorunBadWords)
                if (lower.Contains(bad)) { score += 80; reasons.Add($"يتضمن الأمر '{bad}'"); break; }

            string vnLower = valueName.ToLowerInvariant();
            foreach (var bad in AutorunBadWords)
                if (vnLower.Contains(bad)) { score += 60; reasons.Add($"اسم قيمة التشغيل التلقائي يتضمن '{bad}'"); break; }

            string exePath = ExpandEnv(ExtractExecutablePath(raw));
            if (IsOwnAppFile(exePath)) return null;     // наша же запись автозапуска
            string head = "";
            try { head = Path.GetFileName(exePath).ToLowerInvariant(); } catch { }

            // LOLBin в автозапуске — уже подозрительно, а с URL или
            // закодированной командой — почти наверняка загрузчик.
            bool lolbin = head == "powershell.exe" || head == "pwsh.exe" || head == "mshta.exe"
                       || head == "wscript.exe" || head == "cscript.exe" || head == "rundll32.exe"
                       || head == "regsvr32.exe" || head == "cmd.exe" || head == "bitsadmin.exe";
            if (lolbin) { score += 30; reasons.Add($"يبدأ التشغيل التلقائي بواسطة {head}"); }
            if (lolbin && (lower.Contains("-enc") || lower.Contains("encodedcommand")
                           || lower.Contains("frombase64") || lower.Contains("http://")
                           || lower.Contains("https://") || lower.Contains("javascript:")))
            {
                score += 60;
                reasons.Add("يمرّر التشغيل التلقائي تعليمات بعيدة أو مرمّزة إلى مفسّر الأوامر");
            }

            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            {
                ThreatReport rep = ThreatAnalyzer.AnalyzeFile(exePath, deep ? true : (bool?)null);
                score += rep.Score;
                reasons.AddRange(rep.Reasons);
            }

            if (score < Math.Max(1, minScore)) return null;

            return new Finding
            {
                Kind = FindingKind.RegistryValue,
                Target = $"{hive}\\{path} :: {valueName} = {raw}{scope}",
                Score = score,
                Reasons = reasons,
                Hive = hive,
                RegPath = path,
                RegValue = valueName
            };
        }

        static void ScanAutorunKey(RegistryHive hive, string path, string scope)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(path, false))
                {
                    if (key == null) return;

                    foreach (string valueName in key.GetValueNames())
                    {
                        string raw = key.GetValue(valueName)?.ToString();
                        Finding f = EvaluateAutorunValue(hive, path, valueName, raw, scope);
                        if (f != null) ReportAndHandle(f);
                    }
                }
            }
            catch { }
        }

        static void ScanAutorun()
        {
            var keys = new (RegistryHive Hive, string Path, string Scope)[]
            {
                (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", ""),
                (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", ""),
                (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices", ""),
                (RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", " (x86)"),
                (RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", " (x86)"),
                (RegistryHive.CurrentUser,   @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", " (user)"),
                (RegistryHive.CurrentUser,   @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", " (user)"),
                (RegistryHive.LocalMachine,  @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", " (policy)"),
                (RegistryHive.CurrentUser,   @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", " (user policy)"),
            };
            foreach (var k in keys) ScanAutorunKey(k.Hive, k.Path, k.Scope);

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            ScanSingleRegistryValue(RegistryHive.LocalMachine,
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "Userinit", winDir + @"\system32\userinit.exe,", "تغيير معالج تسجيل الدخول (Userinit)");
            ScanSingleRegistryValue(RegistryHive.LocalMachine,
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "Shell", "explorer.exe", "تغيير واجهة Windows في Winlogon Shell");
            ScanSingleRegistryValue(RegistryHive.LocalMachine,
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
                "AppInit_DLLs", "", "تحميل DLL في عمليات الواجهة عبر AppInit_DLLs");
        }

        static void ScanSingleRegistryValue(RegistryHive hive, string path, string name, string expected, string hint)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(path, false))
                {
                    if (key == null) return;
                    string value = key.GetValue(name)?.ToString();
                    if (string.IsNullOrEmpty(value)) return;

                    bool bad = string.IsNullOrEmpty(expected)
                        ? value.Trim().Length > 0
                        : !value.StartsWith(expected, StringComparison.OrdinalIgnoreCase);
                    if (!bad) return;

                    RegistryValueKind kind = RegistryValueKind.String;
                    try { kind = key.GetValueKind(name); } catch { }

                    var f = new Finding
                    {
                        Kind = FindingKind.RegistryValue,
                        Target = $"{hive}\\{path} :: {name} = {value}",
                        Score = 90,
                        Reasons = new List<string> { $"{hint}؛ القيمة المتوقعة '{expected}'" },
                        Hive = hive,
                        RegPath = path,
                        RegValue = name,
                        RegRestoreData = expected,
                        RegRestoreKind = kind
                    };

                    ReportAndHandle(f);
                }
            }
            catch { }
        }

        // ====================================================================
        //                        Active Setup
        // ====================================================================
        static void ScanActiveSetup()
        {
            ScanActiveSetupKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Active Setup\Installed Components");
            ScanActiveSetupKey(RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components");
            ScanActiveSetupKey(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Active Setup\Installed Components");
        }

        static void ScanActiveSetupKey(RegistryHive hive, string path)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey root = baseKey.OpenSubKey(path, false))
                {
                    if (root == null) return;
                    foreach (string sub in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey k = root.OpenSubKey(sub, false))
                            {
                                if (k == null) continue;
                                string stub = k.GetValue("StubPath")?.ToString();
                                if (string.IsNullOrWhiteSpace(stub)) continue;

                                string exe = ExpandEnv(ExtractExecutablePath(stub));
                                bool exists = !string.IsNullOrEmpty(exe) && File.Exists(exe);

                                // Штатные компоненты Windows живут в system32 / Program Files.
                                if (exists && ThreatAnalyzer.IsTrustedSystemPath(exe)) continue;

                                int score = 0;
                                var reasons = new List<string>();
                                string lowerStub = stub.ToLowerInvariant();

                                if (lowerStub.Contains("powershell") || lowerStub.Contains("mshta")
                                    || lowerStub.Contains("wscript") || lowerStub.Contains("rundll32")
                                    || lowerStub.Contains("cmd /c") || lowerStub.Contains("cmd.exe /c"))
                                {
                                    score += 45;
                                    reasons.Add("يشغّل StubPath مفسّر أوامر بواسطة إحدى أدوات النظام");
                                }

                                if (exists)
                                {
                                    if (ThreatAnalyzer.IsUserWritablePath(exe))
                                    {
                                        score += 40;
                                        reasons.Add("يشير StubPath إلى مجلد قابل للكتابة من حساب المستخدم");
                                    }
                                    var rep = ThreatAnalyzer.AnalyzeFile(exe);
                                    score += rep.Score;
                                    reasons.AddRange(rep.Reasons);
                                }
                                else
                                {
                                    score += 20;
                                    reasons.Add("المسار المسجّل في StubPath غير موجود");
                                }

                                if (score < 60) continue;

                                var f = new Finding
                                {
                                    Kind = FindingKind.RegistryValue,
                                    Target = $"ActiveSetup\\{hive}\\{sub} StubPath = {stub}",
                                    Score = score,
                                    Reasons = reasons,
                                    Hive = hive,
                                    RegPath = path + "\\" + sub,
                                    RegValue = "StubPath"
                                };
                                ReportAndHandle(f);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // ====================================================================
        //                        Startup folders
        // ====================================================================
        static void ScanStartupFolders()
        {
            ScanStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "startup");
            ScanStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "common startup");
        }

        static void ScanStartupFolder(string folder, string label)
        {
            try
            {
                if (!Directory.Exists(folder)) return;
                foreach (string file in Directory.GetFiles(folder))
                {
                    try
                    {
                        string name = Path.GetFileName(file).ToLowerInvariant();
                        int score = 0;
                        bool confirmed = true;   // цель подтверждена доп. проверками
                        var reasons = new List<string>();

                        foreach (var bad in AutorunBadWords)
                            if (name.Contains(bad)) { score += 80; reasons.Add($"يتضمن اسم الملف '{bad}'"); break; }

                        if (name.EndsWith(".lnk"))
                        {
                            // Ярлык сам по себе безобиден — важно, куда он ведёт.
                            string resolved = ResolveShortcut(file);
                            if (!string.IsNullOrEmpty(resolved))
                            {
                                reasons.Add("وجهة الاختصار: " + resolved);
                                string t = ExpandEnv(ExtractExecutablePath(resolved));
                                if (File.Exists(t))
                                {
                                    var trep = ThreatAnalyzer.AnalyzeFile(t);
                                    confirmed = trep.WorthReporting;
                                    score += trep.Score;
                                    reasons.AddRange(trep.Reasons);
                                    if (ThreatAnalyzer.IsUserWritablePath(t) && !trep.IsSigned
                                        && !ThreatAnalyzer.IsWhitelistedPath(t)
                                        && !ThreatAnalyzer.IsTrustedSystemPath(t))
                                    {
                                        score += 25;
                                        reasons.Add("يشير الاختصار إلى ملف تنفيذي غير موقّع في مجلد يملك المستخدم صلاحية الكتابة فيه");
                                    }
                                }
                            }
                        }
                        else if (name.EndsWith(".url"))
                        {
                            reasons.Add("اختصار إنترنت داخل مجلد بدء التشغيل");
                            score += 45;
                            try
                            {
                                string txt = File.ReadAllText(file);
                                if (txt.IndexOf("http://", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    txt.IndexOf("https://", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    score += 40;
                                    reasons.Add("يفتح الاختصار عنوان إنترنت خارجيًا");
                                }
                            }
                            catch { }
                        }
                        else if (name.EndsWith(".exe") || name.EndsWith(".scr") || name.EndsWith(".com")
                              || name.EndsWith(".bat") || name.EndsWith(".cmd") || name.EndsWith(".vbs")
                              || name.EndsWith(".js") || name.EndsWith(".ps1") || name.EndsWith(".hta"))
                        {
                            var rep = ThreatAnalyzer.AnalyzeFile(file);
                            confirmed = rep.WorthReporting;
                            score += rep.Score;
                            reasons.AddRange(rep.Reasons);
                        }

                        if (score < 60) continue;

                        // Цель сама по себе «низкий риск» и в имени нет ничего
                        // плохого — автозапуск портативной утилиты не считаем
                        // находкой (иначе каждый ярлык на рабочем столе шумит).
                        if (!confirmed && score < 90) continue;

                        var f = new Finding
                        {
                            Kind = FindingKind.StartupEntry,
                            Target = $"[{label}] {file}",
                            Score = score,
                            Reasons = reasons,
                            FilePath = file
                        };

                        ReportAndHandle(f);
                    }
                    catch { }
                }
            }
            catch { }
        }

        static string ResolveShortcut(string lnkPath)
        {
            object shell = null, shortcut = null;
            try
            {
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) return "";
                shell = Activator.CreateInstance(t);
                shortcut = t.InvokeMember("CreateShortcut", System.Reflection.BindingFlags.InvokeMethod,
                    null, shell, new object[] { lnkPath });
                if (shortcut == null) return "";

                Type st = shortcut.GetType();
                object target = st.InvokeMember("TargetPath", System.Reflection.BindingFlags.GetProperty, null, shortcut, null);
                object args = st.InvokeMember("Arguments", System.Reflection.BindingFlags.GetProperty, null, shortcut, null);

                string result = (target?.ToString() ?? "").Trim();
                string a = (args?.ToString() ?? "").Trim();
                if (!string.IsNullOrEmpty(a)) result += " " + a;
                return result;
            }
            catch { return ""; }
            finally
            {
                try { if (shortcut != null && Marshal.IsComObject(shortcut)) Marshal.ReleaseComObject(shortcut); } catch { }
                try { if (shell != null && Marshal.IsComObject(shell)) Marshal.ReleaseComObject(shell); } catch { }
            }
        }

        // ====================================================================
        //                        Task Scheduler
        // ====================================================================
        static void ScanScheduledTasks()
        {
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), "/query /xml ONE")
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8
                };

                string output;
                using (var p = Process.Start(psi))
                {
                    if (p == null) return;
                    output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(15000);
                }
                if (string.IsNullOrWhiteSpace(output)) return;

                foreach (Match m in Regex.Matches(output, @"<Task\b[\s\S]*?</Task>", RegexOptions.IgnoreCase))
                {
                    try
                    {
                        XDocument doc = XDocument.Parse(m.Value);
                        XNamespace ns = doc.Root?.Name.Namespace ?? XNamespace.None;

                        string name = doc.Descendants(ns + "URI").FirstOrDefault()?.Value ?? "";
                        var actions = doc.Descendants(ns + "Exec")
                            .Select(e => (e.Element(ns + "Command")?.Value ?? "") + " " + (e.Element(ns + "Arguments")?.Value ?? ""))
                            .ToList();
                        bool hidden = string.Equals(doc.Descendants(ns + "Hidden").FirstOrDefault()?.Value,
                                                    "true", StringComparison.OrdinalIgnoreCase);
                        string principal = doc.Descendants(ns + "UserId").FirstOrDefault()?.Value ?? "";

                        statTasks++;
                        EvaluateTask(name, actions, hidden, principal);
                    }
                    catch { }
                }
            }
            catch { }
        }

        static void EvaluateTask(string taskName, List<string> actions, bool hidden, string principal)
        {
            if (string.IsNullOrEmpty(taskName)) return;
            string haystack = (taskName + " " + string.Join(" ", actions)).ToLowerInvariant();

            int score = 0;
            var reasons = new List<string>();

            // Ищем "rat" только как ОТДЕЛЬНОЕ слово, не подстроку.
            // "Orchestrator", "Registration", "Maintenance" больше не срабатывают.
            string wordRat = " " + Regex.Replace(haystack, @"[^a-z0-9]+", " ") + " ";
            if (wordRat.Contains(" rat ") || wordRat.Contains(" xworm ") || wordRat.Contains(" xclient ") ||
                wordRat.Contains(" xlogger ") || wordRat.Contains(" xwormmm "))
            {
                score += 80;
                reasons.Add("يتضمن اسم المهمة أو أمرها كلمة مرتبطة بأحصنة طروادة للتحكم عن بُعد");
            }

            if (hidden)
            {
                score += 30;
                reasons.Add("المهمة مخفية");
            }

            bool runsAsSystem = principal.ToLowerInvariant().Contains("system");
            bool userWritableAction = false;

            foreach (var action in actions)
            {
                string path = ExpandEnv(ExtractExecutablePath(action));
                if (string.IsNullOrEmpty(path)) continue;

                bool userWritable = ThreatAnalyzer.IsUserWritablePath(path);
                if (userWritable) userWritableAction = true;

                string ext = "";
                try { ext = Path.GetExtension(path).ToLowerInvariant(); } catch { }
                if (userWritable && (ext == ".vbs" || ext == ".js" || ext == ".ps1" || ext == ".bat"
                                     || ext == ".cmd" || ext == ".hta"))
                {
                    score += 35;
                    reasons.Add($"تشغّل المهمة برنامجًا نصيًا من مجلد قابل للكتابة: {path}");
                }

                if (!File.Exists(path)) continue;

                var rep = ThreatAnalyzer.AnalyzeFile(path);
                if (rep.Score >= 60)
                {
                    score += rep.Score;
                    reasons.AddRange(rep.Reasons);
                    break;
                }
            }

            // Задача от SYSTEM, запускающая файл из папки пользователя — классика закрепления.
            if (runsAsSystem && userWritableAction)
            {
                score += 35;
                reasons.Add("تشغّل مهمة بحساب النظام ملفًا تنفيذيًا من مجلد قابل للكتابة");
            }

            if (score < 60) return;

            var f = new Finding
            {
                Kind = FindingKind.ScheduledTask,
                Target = taskName,
                Score = score,
                Reasons = reasons
            };

            ReportAndHandle(f);
        }

        // ====================================================================
        //                        IFEO
        // ====================================================================
        static void ScanIfeo()
        {
            const string ifeo = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            try
            {
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey(ifeo, false))
                {
                    if (root == null) return;

                    foreach (string sub in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey k = root.OpenSubKey(sub, false))
                            {
                                if (k == null) continue;

                                string dbg = k.GetValue("Debugger")?.ToString();
                                if (!string.IsNullOrEmpty(dbg))
                                {
                                    string dbgLower = dbg.ToLowerInvariant();
                                    string dbgName = "";
                                    try { dbgName = Path.GetFileName(ExpandEnv(ExtractExecutablePath(dbg))).ToLowerInvariant(); } catch { }

                                    // Штатные отладчики Windows, а также трюк "taskkill как Debugger"
                                    // (им отключают телеметрию DeviceCensus/CompatTelRunner) —
                                    // это не malware, в отчёт не попадает.
                                    bool benign = dbgName == "taskkill.exe" || dbgLower.Contains(@"\windows\system32\");
                                    if (!benign)
                                    {
                                        var f = new Finding
                                        {
                                            Kind = FindingKind.RegistryValue,
                                            Target = $"IFEO\\{sub} Debugger = {dbg}",
                                            Score = 100,
                                            Reasons = new List<string> { "إعادة توجيه IFEO: بدلًا من '" + sub + "' يجري تشغيل برنامج آخر" },
                                            Hive = RegistryHive.LocalMachine,
                                            RegPath = ifeo + "\\" + sub,
                                            RegValue = "Debugger"
                                        };
                                        ReportAndHandle(f);
                                    }
                                }

                                string verifier = k.GetValue("VerifierDlls")?.ToString();
                                if (!string.IsNullOrEmpty(verifier))
                                {
                                    var f = new Finding
                                    {
                                        Kind = FindingKind.RegistryValue,
                                        Target = $"IFEO\\{sub} VerifierDlls = {verifier}",
                                        Score = 90,
                                        Reasons = new List<string> { "تحميل DLL مع كل تشغيل لـ '" + sub + "' (IFEO VerifierDlls)" },
                                        Hive = RegistryHive.LocalMachine,
                                        RegPath = ifeo + "\\" + sub,
                                        RegValue = "VerifierDlls"
                                    };
                                    ReportAndHandle(f);
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }

            // SilentProcessExit — тихий запуск процесса при завершении другого.
            const string spePath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
            try
            {
                using (RegistryKey spe = Registry.LocalMachine.OpenSubKey(spePath, false))
                {
                    if (spe != null)
                    {
                        foreach (string sub in spe.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey k = spe.OpenSubKey(sub, false))
                                {
                                    string mon = k?.GetValue("MonitorProcess")?.ToString();
                                    if (string.IsNullOrEmpty(mon)) continue;
                                    var f = new Finding
                                    {
                                        Kind = FindingKind.RegistryValue,
                                        Target = $"SilentProcessExit\\{sub} MonitorProcess = {mon}",
                                        Score = 95,
                                        Reasons = new List<string> { "إعادة تشغيل خفية بعد انتهاء العملية (SilentProcessExit)" },
                                        Hive = RegistryHive.LocalMachine,
                                        RegPath = spePath + "\\" + sub,
                                        RegValue = "MonitorProcess"
                                    };
                                    ReportAndHandle(f);
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }
        }

        // ====================================================================
        //                        Процессы
        // ====================================================================
        static void ScanProcesses()
        {
            var meta = ThreatAnalyzer.SnapshotProcesses();

            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    if (IsSelfProcess(proc.Id, proc.ProcessName)) continue;
                    statProcessesScanned++;

                    ProcessMeta pm;
                    meta.TryGetValue(proc.Id, out pm);
                    var report = ThreatAnalyzer.AnalyzeProcess(proc, pm);
                    if (report.Score < 60) continue;

                    var f = new Finding
                    {
                        Kind = FindingKind.Process,
                        Target = $"{proc.ProcessName} (PID {proc.Id})",
                        Score = report.Score,
                        Reasons = report.Reasons,
                        Pid = proc.Id,
                        ImagePath = pm?.ExecutablePath ?? "",
                        ProcessName = proc.ProcessName
                    };

                    ReportAndHandle(f);
                }
                catch { }
                finally { try { proc.Dispose(); } catch { } }
            }
        }

        // ====================================================================
        //                        Сеть
        // ====================================================================
        static void ScanNetwork()
        {
            var conns = NetworkInspector.GetConnections();
            var meta = ThreatAnalyzer.SnapshotProcesses();
            var reportedPids = new HashSet<int>();

            foreach (var c in conns)
            {
                if (c.Protocol != "TCP") continue;
                if (c.Pid <= 0 || IsSelfProcessPid(c.Pid)) continue;

                bool established = c.State.Equals("ESTABLISHED", StringComparison.OrdinalIgnoreCase);
                bool listening = c.State.Equals("LISTENING", StringComparison.OrdinalIgnoreCase);
                bool ratListen = listening && NetworkInspector.IsRatPort(c.LocalPort);
                bool c2Link = established && NetworkInspector.IsRatPort(c.RemotePort)
                                          && NetworkInspector.IsRoutableRemote(c.RemoteAddress);
                bool outbound = established && NetworkInspector.IsRoutableRemote(c.RemoteAddress);

                if (!ratListen && !c2Link && !outbound) continue;

                statConnections++;

                Process proc;
                try { proc = Process.GetProcessById(c.Pid); } catch { continue; }

                try
                {
                    ProcessMeta pm;
                    meta.TryGetValue(c.Pid, out pm);

                    // Копия, чтобы не портить кэш анализа процесса.
                    ThreatReport report = ThreatAnalyzer.AnalyzeProcess(proc, pm).Copy();

                    if (!Detection.NetworkFinding(report.Score, c2Link || ratListen)) continue;
                    if (c2Link) report.Add(30, $"اتصال قائم مع {c.RemoteAddress}:{c.RemotePort} على منفذ خاضع للمراقبة");
                    if (ratListen) report.Add(40, $"تستمع العملية على المنفذ الخاضع للمراقبة {c.LocalPort}");

                    // Соединение с интернетом само по себе нейтрально,
                    // но у уже подозрительного процесса это признак C2.
                    if (!c2Link && !ratListen)
                    {
                        if (report.Score < 60) continue;
                        report.Add(30, $"اتصال صادر إلى {c.RemoteAddress}:{c.RemotePort}");
                    }

                    if (report.Score < 60) continue;
                    if (!reportedPids.Add(c.Pid)) continue;   // один отчёт на процесс

                    var f = new Finding
                    {
                        Kind = FindingKind.NetworkConnection,
                        ImagePath = pm?.ExecutablePath ?? "",
                        Peer = listening ? "listen:" + c.LocalPort : c.RemoteAddress + ":" + c.RemotePort,
                        Target = $"{proc.ProcessName} (PID {c.Pid}) {c.LocalAddress}:{c.LocalPort} -> {c.RemoteAddress}:{c.RemotePort}",
                        Score = report.Score,
                        Reasons = report.Reasons,
                        Pid = c.Pid,
                        ProcessName = proc.ProcessName
                    };

                    ReportAndHandle(f);
                }
                finally { try { proc.Dispose(); } catch { } }
            }
        }

        // ====================================================================
        //                        WMI persistence
        // ====================================================================
        static void ScanWmiPersistence()
        {
            try
            {
                var scope = new ManagementScope(@"\\.\root\subscription");
                scope.Connect();
                ScanConsumers(scope, "ActiveScriptEventConsumer", "ScriptText");
                ScanConsumers(scope, "CommandLineEventConsumer", "CommandLineTemplate");
            }
            catch { }
        }

        static void ScanConsumers(ManagementScope scope, string cls, string payloadProp)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher(scope, new ObjectQuery($"SELECT * FROM {cls}")))
                {
                    foreach (var o in searcher.Get())
                    {
                        try
                        {
                            string name = o["Name"]?.ToString() ?? "";
                            string payload = o[payloadProp]?.ToString() ?? "";
                            string lower = (name + " " + payload).ToLowerInvariant();

                            int hits = DeepProtection.ScriptMarkers.Count(mk => lower.Contains(mk));
                            bool bad = hits >= 2;
                            if (!bad) continue;

                            var f = new Finding
                            {
                                Kind = FindingKind.WmiConsumer,
                                Target = $"{cls}: {name}",
                                Score = 90 + hits * 5,
                                Reasons = new List<string>
                                {
                                    $"عدد المؤشرات المشبوهة: {hits}",
                                    payload.Length > 120 ? payload.Substring(0, 120) + "..." : payload
                                },
                                RegPath = cls,      // класс consumer'а
                                RegValue = name     // имя consumer'а
                            };

                            if (mode == ScanMode.Aggressive && f.Score >= 100)
                            {
                                try
                                {
                                    (o as ManagementObject)?.Delete();
                                    int bindings = CleanupWmiBindings(scope, name);
                                    f.Action = FindingAction.RegistryClean;
                                    f.ActionNote = bindings > 0
                                        ? $"consumer + {bindings} binding(s) deleted"
                                        : "consumer deleted";
                                }
                                catch (Exception ex) { f.Action = FindingAction.Failed; f.ActionNote = ex.Message; }
                            }
                            else f.Action = FindingAction.None;

                            ReportAndHandle(f);
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // Удаляет привязки "фильтр -> consumer", иначе фильтр остаётся
        // висеть в WMI и может быть перепривязан malware снова.
        static int CleanupWmiBindings(ManagementScope scope, string consumerName)
        {
            int removed = 0;
            try
            {
                string safe = consumerName.Replace("'", "''");
                using (var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(
                    $"SELECT * FROM __FilterToConsumerBinding WHERE Consumer LIKE '%{safe}%'")))
                {
                    foreach (var b in searcher.Get())
                    {
                        try { (b as ManagementObject)?.Delete(); removed++; }
                        catch { }
                    }
                }
            }
            catch { }
            return removed;
        }

        // Удаление consumer'а по имени — используется и автоматикой, и
        // ручным решением [r] в безопасном режиме.
        static bool DeleteWmiConsumer(string className, string consumerName, out string note)
        {
            note = "";
            if (string.IsNullOrEmpty(className) || string.IsNullOrEmpty(consumerName))
            {
                note = "no WMI target";
                return false;
            }
            try
            {
                var scope = new ManagementScope(@"\\.\root\subscription");
                scope.Connect();
                string safe = consumerName.Replace("'", "''");
                using (var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(
                    $"SELECT * FROM {className} WHERE Name = '{safe}'")))
                {
                    int deleted = 0;
                    foreach (var o in searcher.Get())
                    {
                        try { (o as ManagementObject)?.Delete(); deleted++; }
                        catch { }
                    }
                    if (deleted == 0) { note = "consumer not found or access denied"; return false; }

                    int bindings = CleanupWmiBindings(scope, consumerName);
                    note = bindings > 0
                        ? $"consumer deleted (+{bindings} bindings)"
                        : "consumer deleted";
                    return true;
                }
            }
            catch (Exception ex) { note = ex.Message; return false; }
        }

        // ====================================================================
        //                        Службы
        // ====================================================================
        static void ScanServices()
        {
            const string servicesKey = @"SYSTEM\CurrentControlSet\Services";
            try
            {
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey(servicesKey, false))
                {
                    if (root == null) return;
                    foreach (string svc in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey k = root.OpenSubKey(svc, false))
                            {
                                if (k == null) continue;
                                string image = k.GetValue("ImagePath")?.ToString();
                                if (string.IsNullOrWhiteSpace(image)) continue;

                                int type = 0;
                                try { type = Convert.ToInt32(k.GetValue("Type")); } catch { }

                                // 0x1/0x2/0x4/0x8 — драйверы: отдельная эвристика,
                                // потому что .sys не проверяется как обычный exe.
                                if ((type & 0x0F) != 0)
                                {
                                    EvaluateDriverService(svc, image, k);
                                    continue;
                                }

                                string exe = ExpandEnv(ExtractExecutablePath(image));
                                if (string.IsNullOrEmpty(exe)) continue;
                                if (exe.ToLowerInvariant().Contains(@"\svchost.exe")) continue;  // штатный хост служб
                                if (ThreatAnalyzer.IsWhitelistedPath(exe)) continue;
                                if (!File.Exists(exe)) continue;

                                statServices++;

                                var rep = ThreatAnalyzer.AnalyzeFile(exe);
                                int score = rep.Score;
                                var reasons = new List<string>(rep.Reasons);
                                reasons.Add("ImagePath = " + image);

                                if (ThreatAnalyzer.IsUserWritablePath(exe))
                                {
                                    score += 45;
                                    reasons.Add("الخدمة تشغّل ملفًا من مجلد مستخدم");
                                }

                                string svcLower = svc.ToLowerInvariant();
                                foreach (var bad in AutorunBadWords)
                                    if (svcLower.Contains(bad)) { score += 80; reasons.Add($"اسم الخدمة يتضمن '{bad}'"); break; }

                                string disp = k.GetValue("DisplayName")?.ToString() ?? "";
                                if (disp.IndexOf('\u202e') >= 0)
                                {
                                    score += 50;
                                    reasons.Add("رمز تغيير اتجاه النص في اسم العرض");
                                }

                                if (score < 60) continue;

                                var f = new Finding
                                {
                                    Kind = FindingKind.Service,
                                    Target = $"{svc} ({disp}) -> {exe}",
                                    Score = score,
                                    Reasons = reasons,
                                    ServiceName = svc
                                };
                                ReportAndHandle(f);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        static string ResolveServiceImagePath(string image)
        {
            string s = ExpandEnv(ExtractExecutablePath(image));
            if (string.IsNullOrEmpty(s)) return "";

            if (s.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase)) s = s.Substring(4);
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

            if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                s = Path.Combine(winDir, s.Substring(@"\SystemRoot\".Length));
            else if (s.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
                s = Path.Combine(winDir, s);
            else if (!Path.IsPathRooted(s))
                s = Path.Combine(winDir, s);

            return s;
        }

        // Драйверы: malware ставит их для скрытия/защиты, но и легальные
        // сторонние драйверы (античиты, VPN) выглядят похоже. Поэтому
        // засчитываем только совокупность признаков.
        static void EvaluateDriverService(string svc, string image, RegistryKey k)
        {
            string path;
            try { path = ResolveServiceImagePath(image); }
            catch { return; }
            if (string.IsNullOrEmpty(path)) return;

            statDrivers++;

            string lower = path.ToLowerInvariant();
            bool exists = File.Exists(path);
            bool inDrivers = lower.Contains(@"\system32\drivers\");
            bool userWritable = ThreatAnalyzer.IsUserWritablePath(path);
            bool trusted = exists && ThreatAnalyzer.HasTrustedSignature(path);
            bool signed = !trusted && exists && ThreatAnalyzer.IsSignatureChainValid(path);
            bool hotDir = ThreatAnalyzer.LooksHighlySuspicious(path);

            if (exists && inDrivers && !userWritable && trusted)
                return;   // подписанный системный драйвер

            int score = 0;
            var reasons = new List<string> { "ImagePath = " + image };

            if (!exists) { score += 55; reasons.Add("ملف برنامج التشغيل مفقود"); }

            if (userWritable)
            {
                // Сторонний подписанный драйвер (VPN, античит, WinDivert) часто
                // лежит рядом с программой на рабочем столе. Для неподписанного
                // и для temp/downloads штраф остаётся полным.
                if (signed && !hotDir)
                {
                    score += 20;
                    reasons.Add("تحميل برنامج تشغيل موقّع من مجلد مستخدم");
                }
                else
                {
                    score += 55;
                    reasons.Add("تحميل برنامج تشغيل من مجلد مستخدم");
                }
            }

            if (!inDrivers && exists)
            {
                score += signed && !hotDir ? 10 : 20;
                reasons.Add("برنامج تشغيل خارج system32\\drivers");
            }

            string svcLower = svc.ToLowerInvariant();
            foreach (var bad in AutorunBadWords)
                if (svcLower.Contains(bad)) { score += 80; reasons.Add($"اسم برنامج التشغيل يتضمن '{bad}'"); break; }

            if (exists && !trusted)
            {
                if (signed)
                {
                    score += 10;
                    reasons.Add("التوقيع صالح والناشر خارج قائمة الثقة");
                }
                else
                {
                    score += 35;
                    reasons.Add("برنامج التشغيل بلا توقيع من ناشر موثوق");
                }
            }

            if (exists && !ThreatAnalyzer.IsTrustedSystemPath(path))
            {
                var rep = ThreatAnalyzer.AnalyzeFile(path);
                score += rep.Score;
                reasons.AddRange(rep.Reasons);
            }

            if (score < 60) return;

            string disp = "";
            try { disp = k.GetValue("DisplayName")?.ToString() ?? ""; } catch { }

            var f = new Finding
            {
                Kind = FindingKind.Driver,
                Target = $"{svc} ({disp}) -> {path}",
                Score = score,
                Reasons = reasons,
                ServiceName = svc
            };
            ReportAndHandle(f);
        }

        // ====================================================================
        //       Глубокая персистентность: AppInit / LSA / Print / Netsh
        // ====================================================================
        static void ScanDeepPersistence()
        {
            ScanAppInitDlls(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows");
            ScanAppInitDlls(RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows");
            ScanLsaPackages();
            ScanPrintMonitors();
            ScanNetshHelpers(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\NetSh");
            ScanNetshHelpers(RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\NetSh");
        }

        static void ScanAppInitDlls(RegistryHive hive, string keyPath)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey k = baseKey.OpenSubKey(keyPath, false))
                {
                    if (k == null) return;
                    string val = k.GetValue("AppInit_DLLs") as string;
                    if (string.IsNullOrWhiteSpace(val)) return;

                    foreach (string part in val.Split(new[] { ' ', ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
                        EvaluateInjectedDll("AppInit_DLLs", part, hive, keyPath, "AppInit_DLLs", true,
                                            "تحميل DLL في عمليات الواجهة عبر AppInit_DLLs");
                }
            }
            catch { }
        }

        static void ScanLsaPackages()
        {
            const string path = @"SYSTEM\CurrentControlSet\Control\Lsa";
            string[] names = { "Security Packages", "Authentication Packages", "Notification Packages" };
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default))
                using (RegistryKey k = baseKey.OpenSubKey(path, false))
                {
                    if (k == null) return;
                    foreach (string name in names)
                    {
                        object data;
                        try { data = k.GetValue(name); } catch { continue; }
                        if (data == null) continue;

                        string[] items = data as string[];
                        if (items == null)
                        {
                            string single = data as string;
                            if (single == null) continue;
                            items = new[] { single };
                        }

                        foreach (string item in items)
                            EvaluateInjectedDll("LSA " + name, item, RegistryHive.LocalMachine, path, name, false,
                                                "تحميل حزمة في lsass.exe من إعدادات LSA");
                    }
                }
            }
            catch { }
        }

        static void ScanPrintMonitors()
        {
            const string path = @"SYSTEM\CurrentControlSet\Control\Print\Monitors";
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default))
                using (RegistryKey root = baseKey.OpenSubKey(path, false))
                {
                    if (root == null) return;
                    foreach (string sub in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey k = root.OpenSubKey(sub, false))
                            {
                                string drv = k?.GetValue("Driver") as string;
                                if (string.IsNullOrWhiteSpace(drv)) continue;
                                EvaluateInjectedDll("Print monitor " + sub, drv, RegistryHive.LocalMachine,
                                                    path + "\\" + sub, "Driver", false,
                                                    "تحميل DLL لمراقب الطباعة في spoolsv.exe");
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        static void ScanNetshHelpers(RegistryHive hive, string keyPath)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey k = baseKey.OpenSubKey(keyPath, false))
                {
                    if (k == null) return;
                    foreach (string name in k.GetValueNames())
                    {
                        try
                        {
                            string dll = k.GetValue(name) as string;
                            if (string.IsNullOrWhiteSpace(dll)) continue;
                            EvaluateInjectedDll("netsh helper " + name, dll, hive, keyPath, name, true,
                                                "تحميل مكتبة مساعدة في netsh.exe");
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // Общая оценка DLL из точки закрепления.
        static void EvaluateInjectedDll(string what, string rawValue, RegistryHive hive, string regPath,
                                        string regValue, bool allowRemove, string info)
        {
            try
            {
                string raw = (rawValue ?? "").Trim().Trim('"');
                if (raw.Length == 0) return;

                string path = ExpandEnv(raw);
                if (path.IndexOf('\\') < 0)
                {
                    // «kerberos», «schannel» и прочие имена пакетов — не файлы.
                    if (!path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) return;
                    path = Path.Combine(Environment.SystemDirectory, path);
                }

                int score = 0;
                var reasons = new List<string>();
                if (!string.IsNullOrEmpty(info)) reasons.Add(info);

                bool exists = File.Exists(path);
                if (!exists)
                {
                    score += 40;
                    reasons.Add("لم يُعثر على الملف في المسار المحدد");
                }

                if (ThreatAnalyzer.IsUserWritablePath(path))
                {
                    score += 70;
                    reasons.Add("مكتبة DLL في مجلد مستخدم");
                }

                if (exists)
                {
                    if (!ThreatAnalyzer.HasTrustedSignature(path))
                    {
                        score += 30;
                        reasons.Add("لا يوجد توقيع موثوق");
                    }

                    var rep = ThreatAnalyzer.AnalyzeFile(path);
                    if (rep.Score > 0)
                    {
                        score += Math.Min(rep.Score, 50);
                        reasons.AddRange(rep.Reasons.Take(4));
                    }
                }

                if (score < 60) return;

                var f = new Finding
                {
                    Kind = FindingKind.RegistryValue,
                    Target = what + ": " + raw,
                    Score = score,
                    Reasons = reasons,
                    Hive = hive,
                    RegPath = allowRemove ? regPath : "",
                    RegValue = regValue
                };

                if (!allowRemove)
                {
                    // LSA/print monitor удалять «вслепую» опасно для системы —
                    // показываем как предупреждение для ручной проверки.
                    f.Action = FindingAction.Ignored;
                    f.ActionNote = "تنبيه للمراجعة اليدوية";
                }

                ReportAndHandle(f);
            }
            catch { }
        }

        // ====================================================================
        //                        Исключения Defender
        // ====================================================================
        static void ScanDefenderExclusions()
        {
            ScanExclusionKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "path");
            ScanExclusionKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes", "process");
            ScanExclusionKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions", "extension");
            ScanExclusionKey(RegistryHive.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths", "policy path");
        }

        static void ScanExclusionKey(RegistryHive hive, string path, string label)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(path, false))
                {
                    if (key == null) return;
                    foreach (string name in key.GetValueNames())
                    {
                        if (string.IsNullOrWhiteSpace(name)) continue;
                        if (name.IndexOf(@"\windows defender\", StringComparison.OrdinalIgnoreCase) >= 0) continue;

                        var f = new Finding
                        {
                            Kind = FindingKind.DefenderExclusion,
                            Target = $"[{label}] {name}",
                            Score = 100,
                            Reasons = new List<string>
                            {
                                "استثناء في Windows Defender يستلزم المراجعة"
                            },
                            Hive = hive,
                            RegPath = path,
                            RegValue = name
                        };
                        ReportAndHandle(f);
                    }
                }
            }
            catch { }
        }

        // ====================================================================
        //                        Прокси и ассоциации файлов
        // ====================================================================
        static void ScanProxyAndAssociations()
        {

            const string inet = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(inet, false))
                {
                    if (k != null)
                    {
                        string pac = k.GetValue("AutoConfigURL")?.ToString() ?? "";
                        if (!string.IsNullOrEmpty(pac))
                        {
                            var f = new Finding
                            {
                                Kind = FindingKind.RegistryValue,
                                Target = "Internet Settings :: AutoConfigURL = " + pac,
                                Score = 75,
                                Reasons = new List<string> { "سكربت PAC يعيد توجيه حركة الشبكة" },
                                Hive = RegistryHive.CurrentUser,
                                RegPath = inet,
                                RegValue = "AutoConfigURL"
                            };
                            ReportAndHandle(f);
                        }

                        string proxy = k.GetValue("ProxyServer")?.ToString() ?? "";
                        bool localProxy = proxy.IndexOf("127.0.0.1", StringComparison.OrdinalIgnoreCase) >= 0
                                       || proxy.IndexOf("localhost", StringComparison.OrdinalIgnoreCase) >= 0
                                       || proxy.StartsWith("socks", StringComparison.OrdinalIgnoreCase);
                        if (localProxy)
                        {
                            var f = new Finding
                            {
                                Kind = FindingKind.RegistryValue,
                                Target = "Internet Settings :: ProxyServer = " + proxy,
                                Score = 75,
                                Reasons = new List<string> { "وكيل محلي أو SOCKS في إعدادات النظام" },
                                Hive = RegistryHive.CurrentUser,
                                RegPath = inet,
                                RegValue = "ProxyServer"
                            };
                            ReportAndHandle(f);
                        }
                    }
                }
            }
            catch { }

            CheckFileAssociation(RegistryHive.CurrentUser, "user");
            CheckFileAssociation(RegistryHive.LocalMachine, "machine");
        }

        static void CheckFileAssociation(RegistryHive hive, string scope)
        {
            // Ожидаемые значения Windows. scr-файлы штатно запускаются с "/S".
            var expected = new (string Id, string Command)[]
            {
                ("exefile", "\"%1\" %*"),
                ("batfile", "\"%1\" %*"),
                ("cmdfile", "\"%1\" %*"),
                ("scrfile", "\"%1\" /S"),
                ("comfile", "\"%1\" %*")
            };

            foreach (var item in expected)
            {
                try
                {
                    string path = @"Software\Classes\" + item.Id + @"\shell\open\command";
                    using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                    using (RegistryKey k = baseKey.OpenSubKey(path, false))
                    {
                        if (k == null) continue;
                        string v = Regex.Replace((k.GetValue("")?.ToString() ?? "").Trim(), @"\s+", " ");
                        if (string.IsNullOrEmpty(v)) continue;
                        if (v.Equals(item.Command, StringComparison.OrdinalIgnoreCase)) continue;

                        var f = new Finding
                        {
                            Kind = FindingKind.RegistryValue,
                            Target = $"[{scope}] {item.Id}\\shell\\open\\command = {v}",
                            Score = 100,
                            Reasons = new List<string>
                            {
                                "تغيير اقتران '" + item.Id + "': القيمة المتوقعة " + item.Command
                            },
                            Hive = hive,
                            RegPath = path,
                            RegValue = ""
                        };
                        ReportAndHandle(f);
                    }
                }
                catch { }
            }
        }

        // ====================================================================
        //                  Winlogon Notify / AppCertDlls / GINA
        // ====================================================================
        static void ScanWinlogonNotifyAndAppCert()
        {
            const string winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

            // Winlogon\Notify — устаревший, но рабочий способ подгрузить DLL
            // в процесс winlogon.exe при входе пользователя.
            string notifyPath = winlogon + @"\Notify";
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default))
                using (RegistryKey root = baseKey.OpenSubKey(notifyPath, false))
                {
                    if (root != null)
                    {
                        foreach (string sub in root.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey k = root.OpenSubKey(sub, false))
                                {
                                    string dll = k?.GetValue("DllName")?.ToString();
                                    if (string.IsNullOrWhiteSpace(dll)) continue;

                                    string path = ExpandEnv(dll);
                                    int score = 75;
                                    var reasons = new List<string>
                                    {
                                        "تحميل DLL في winlogon.exe عند الدخول (Winlogon Notify)"
                                    };
                                    if (ThreatAnalyzer.IsUserWritablePath(path))
                                    {
                                        score += 25;
                                        reasons.Add("مكتبة DLL في مجلد مستخدم");
                                    }
                                    if (!File.Exists(path))
                                    {
                                        score += 15;
                                        reasons.Add("ملف DLL مفقود");
                                    }
                                    else if (!ThreatAnalyzer.HasTrustedSignature(path))
                                    {
                                        score += 15;
                                        reasons.Add("مكتبة DLL بلا توقيع من ناشر موثوق");
                                    }

                                    var f = new Finding
                                    {
                                        Kind = FindingKind.RegistryValue,
                                        Target = $"Winlogon\\Notify\\{sub} DllName = {dll}",
                                        Score = score,
                                        Reasons = reasons,
                                        Hive = RegistryHive.LocalMachine,
                                        RegPath = notifyPath + "\\" + sub,
                                        RegValue = "DllName"
                                    };
                                    ReportAndHandle(f);
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }

            // GinaDLL — подмена графической подсистемы входа. В современной
            // Windows практически не используется, поэтому любое значение подозрительно.
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(winlogon, false))
                {
                    string gina = key?.GetValue("GinaDLL")?.ToString();
                    if (!string.IsNullOrWhiteSpace(gina))
                    {
                        var f = new Finding
                        {
                            Kind = FindingKind.RegistryValue,
                            Target = "Winlogon GinaDLL = " + gina,
                            Score = 100,
                            Reasons = new List<string> { "استبدال GINA قد يؤثر في إدخال كلمة المرور" },
                            Hive = RegistryHive.LocalMachine,
                            RegPath = winlogon,
                            RegValue = "GinaDLL"
                        };
                        ReportAndHandle(f);
                    }
                }
            }
            catch { }

            // AppCertDlls — DLL, внедряемая в каждый процесс, который вызывает
            // Win32 API проверки сертификатов.
            const string appCert = @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls";
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(appCert, false))
                {
                    if (key == null) return;
                    foreach (string name in key.GetValueNames())
                    {
                        string dll = key.GetValue(name)?.ToString();
                        if (string.IsNullOrWhiteSpace(dll)) continue;

                        string path = ExpandEnv(dll);
                        int score = 80;
                        var reasons = new List<string> { "تحميل DLL داخل عمليات أخرى عبر AppCertDlls" };
                        if (ThreatAnalyzer.IsUserWritablePath(path))
                        {
                            score += 25;
                            reasons.Add("مكتبة DLL في مجلد مستخدم");
                        }
                        if (!File.Exists(path))
                        {
                            score += 15;
                            reasons.Add("ملف DLL مفقود");
                        }
                        else if (!ThreatAnalyzer.HasTrustedSignature(path))
                        {
                            score += 15;
                            reasons.Add("مكتبة DLL بلا توقيع من ناشر موثوق");
                        }

                        var f = new Finding
                        {
                            Kind = FindingKind.RegistryValue,
                            Target = $"AppCertDlls\\{name} = {dll}",
                            Score = score,
                            Reasons = reasons,
                            Hive = RegistryHive.LocalMachine,
                            RegPath = appCert,
                            RegValue = name
                        };
                        ReportAndHandle(f);
                    }
                }
            }
            catch { }
        }

        // ====================================================================
        //                        COM-хайджеки
        // ====================================================================
        static void ScanComHijacks()
        {
            ScanComRoot(RegistryHive.CurrentUser, @"Software\Classes\CLSID", true);
            if (isElevated)
                ScanComRoot(RegistryHive.LocalMachine, @"Software\Classes\CLSID", false);
        }

        static void ScanComRoot(RegistryHive hive, string rootPath, bool checkOverrides)
        {
            RegistryKey root = null;
            RegistryKey machineRoot = null;
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                {
                    root = baseKey.OpenSubKey(rootPath, false);
                    if (root == null) return;

                    if (checkOverrides)
                    {
                        using (RegistryKey lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default))
                            machineRoot = lm.OpenSubKey(rootPath, false);
                    }

                    string[] clsidNames = root.GetSubKeyNames();
                    foreach (string clsid in clsidNames)
                    {
                        try
                        {
                            string inproc = rootPath + "\\" + clsid + @"\InprocServer32";
                            string local = rootPath + "\\" + clsid + @"\LocalServer32";

                            string dll = null, srv = null;
                            using (RegistryKey k = root.OpenSubKey(clsid + @"\InprocServer32", false))
                                dll = k?.GetValue("")?.ToString();
                            if (string.IsNullOrWhiteSpace(dll))
                            {
                                using (RegistryKey k = root.OpenSubKey(clsid + @"\LocalServer32", false))
                                    srv = k?.GetValue("")?.ToString();
                            }

                            bool isLocalServer = string.IsNullOrWhiteSpace(dll) && !string.IsNullOrWhiteSpace(srv);
                            string command = isLocalServer ? srv : dll;
                            if (string.IsNullOrWhiteSpace(command)) continue;

                            // Заглушки вроде "ole32.dll" и пустые пути не интересны.
                            if (command.Trim().Equals("ole32.dll", StringComparison.OrdinalIgnoreCase)) continue;

                            string path = ExpandEnv(ExtractExecutablePath(command));
                            string lowerPath = path.ToLowerInvariant();
                            bool exists = !string.IsNullOrEmpty(path) && File.Exists(path);
                            if (exists && ThreatAnalyzer.IsTrustedSystemPath(path)) continue;

                            int score = 0;
                            var reasons = new List<string>();

                            if (isLocalServer)
                            {
                                string head = "";
                                try { head = Path.GetFileName(path).ToLowerInvariant(); } catch { }
                                bool scriptHost = head == "powershell.exe" || head == "pwsh.exe" || head == "mshta.exe"
                                               || head == "wscript.exe" || head == "cscript.exe" || head == "cmd.exe";
                                if (!scriptHost) continue;
                                score += 75;
                                reasons.Add("يشغّل COM LocalServer32 مفسّرًا: " + command);
                            }
                            else
                            {
                                reasons.Add("InprocServer32 = " + dll);

                                if (exists)
                                {
                                    bool userWritable = ThreatAnalyzer.IsUserWritablePath(path);
                                    bool trusted = ThreatAnalyzer.HasTrustedSignature(path);
                                    bool tempLike = lowerPath.Contains(@"\temp\") || lowerPath.Contains(@"\downloads\")
                                                 || lowerPath.Contains(@"\users\public\");

                                    if (userWritable || tempLike)
                                    {
                                        if (!trusted)
                                        {
                                            score += 70;
                                            reasons.Add("مكتبة DLL غير موثوقة في مجلد مستخدم");
                                        }
                                    }
                                }
                                else
                                {
                                    score += 30;
                                    reasons.Add("ملف DLL مفقود");
                                }

                                // HKCU-запись, перекрывающая системную регистрацию,
                                // — классический COM hijack (даже если DLL подписана).
                                if (checkOverrides && machineRoot != null)
                                {
                                    try
                                    {
                                        using (RegistryKey hk = machineRoot.OpenSubKey(clsid + @"\InprocServer32", false))
                                        {
                                            string machineDll = hk?.GetValue("")?.ToString();
                                            if (!string.IsNullOrWhiteSpace(machineDll)
                                                && !machineDll.Equals(dll, StringComparison.OrdinalIgnoreCase))
                                            {
                                                score += 45;
                                                reasons.Add("يتجاوز تسجيل COM على مستوى النظام: " + machineDll);
                                            }
                                        }
                                    }
                                    catch { }
                                }
                            }

                            if (score < 60) continue;

                            var f = new Finding
                            {
                                Kind = FindingKind.ComHijack,
                                Target = $"{hive}\\{rootPath}\\{clsid} = {command}",
                                Score = score,
                                Reasons = reasons,
                                Hive = hive,
                                RegPath = isLocalServer ? local : inproc,
                                RegValue = ""
                            };
                            ReportAndHandle(f);
                        }
                        catch { }
                    }
                }
            }
            catch { }
            finally
            {
                try { root?.Dispose(); } catch { }
                try { machineRoot?.Dispose(); } catch { }
            }
        }

        // ====================================================================
        //                        Политики браузеров
        // ====================================================================
        static void ScanBrowserPolicies()
        {
            var browsers = new (string Name, string Path)[]
            {
                ("Chrome",   @"SOFTWARE\Policies\Google\Chrome"),
                ("Edge",     @"SOFTWARE\Policies\Microsoft\Edge"),
                ("Brave",    @"SOFTWARE\Policies\BraveSoftware\Brave"),
                ("Chromium", @"SOFTWARE\Policies\Chromium"),
                ("Yandex",   @"SOFTWARE\Policies\YandexBrowser"),
            };

            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            {
                foreach (var browser in browsers)
                {
                    ScanBrowserPolicyKey(hive, browser.Path, browser.Name);
                }
            }
        }

        static bool IsTrustedExtensionUrl(string url)
        {
            if (string.IsNullOrWhiteSpace(url)) return true;
            string lower = url.ToLowerInvariant();
            return lower.Contains("clients2.google.com/service/update2/crx")
                || lower.Contains("edge.microsoft.com/extensionwebstorebase")
                || lower.Contains("chrome.google.com/webstore")
                || lower.Contains("brave-core-ext.s3.brave.com")
                || lower.Contains("microsoftedge.microsoft.com/addons");
        }

        static void ScanBrowserPolicyKey(RegistryHive hive, string basePath, string browser)
        {
            // Принудительно установленные расширения: значение = id;URL_обновлений.
            string forcelist = basePath + @"\ExtensionInstallForcelist";
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(forcelist, false))
                {
                    if (key != null)
                    {
                        foreach (string name in key.GetValueNames())
                        {
                            string data = key.GetValue(name)?.ToString() ?? "";
                            if (string.IsNullOrWhiteSpace(data)) continue;

                            string[] parts = data.Split(';');
                            string id = parts[0].Trim();
                            string url = parts.Length > 1 ? parts[1].Trim() : "";

                            int score = 0;
                            var reasons = new List<string>
                            {
                                $"{browser}: تثبيت إجباري لإضافة (ExtensionInstallForcelist)"
                            };
                            if (id.Length != 32)
                            {
                                score += 30;
                                reasons.Add("معرّف الإضافة غير صالح");
                            }
                            if (string.IsNullOrEmpty(url))
                            {
                                score += 35;
                                reasons.Add("متجر التحديث غير محدد");
                            }
                            else if (!IsTrustedExtensionUrl(url))
                            {
                                score += 60;
                                reasons.Add("مصدر التحديث خارج المتجر الرسمي: " + url);
                            }
                            else
                            {
                                score += 25;
                                reasons.Add("مصدر التحديث: " + url);
                            }

                            if (score < 60) continue;

                            var f = new Finding
                            {
                                Kind = FindingKind.BrowserPolicy,
                                Target = $"{browser}\\ExtensionInstallForcelist\\{name} = {data}",
                                Score = score,
                                Reasons = reasons,
                                Hive = hive,
                                RegPath = forcelist,
                                RegValue = name
                            };
                            ReportAndHandle(f);
                        }
                    }
                }
            }
            catch { }

            // ExtensionSettings: JSON-политика, куда тоже можно прописать update_url.
            string settings = basePath + @"\ExtensionSettings";
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(settings, false))
                {
                    if (key == null) return;
                    foreach (string name in key.GetValueNames())
                    {
                        string data = key.GetValue(name)?.ToString() ?? "";
                        if (string.IsNullOrWhiteSpace(data)) continue;

                        int score = 0;
                        var reasons = new List<string> { $"{browser}: سياسة ExtensionSettings" };
                        bool externalUpdate = false;

                        foreach (Match m in Regex.Matches(data, @"""update_url""\s*:\s*""([^""]+)""", RegexOptions.IgnoreCase))
                        {
                            string url = m.Groups[1].Value;
                            if (!IsTrustedExtensionUrl(url)) { externalUpdate = true; reasons.Add("update_url = " + url); }
                        }
                        if (externalUpdate) score += 60;
                        if (data.Contains("http://")) { score += 20; reasons.Add("اتصال HTTP غير مشفّر"); }

                        if (score < 60) continue;

                        var f = new Finding
                        {
                            Kind = FindingKind.BrowserPolicy,
                            Target = $"{browser}\\ExtensionSettings\\{name}",
                            Score = score,
                            Reasons = reasons,
                            Hive = hive,
                            RegPath = settings,
                            RegValue = name
                        };
                        ReportAndHandle(f);
                    }
                }
            }
            catch { }
        }

        // ====================================================================
        //                        Hosts
        // ====================================================================
        static void ScanHostsFile()
        {
            try
            {
                string hosts = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
                                            @"drivers\etc\hosts");
                if (!File.Exists(hosts)) return;

                string[] lines = File.ReadAllLines(hosts);
                var suspicious = new List<string>();
                int entries = 0;

                string[] protectedDomains =
                {
                    "microsoft.com", "windowsupdate.com", "windows.com", "defender",
                    "kaspersky", "avast", "avg.com", "eset", "drweb", "bitdefender",
                    "norton", "mcafee", "virustotal", "malwarebytes", "sophos"
                };

                foreach (string raw in lines)
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith("#")) continue;
                    entries++;

                    string lower = line.ToLowerInvariant();
                    bool redirect = !lower.StartsWith("127.0.0.1") && !lower.StartsWith("::1")
                                 && !lower.StartsWith("0.0.0.0");
                    if (redirect)
                    {
                        foreach (var d in protectedDomains)
                            if (lower.Contains(d)) { suspicious.Add(line); break; }
                    }
                }

                if (suspicious.Count == 0 && entries < 30) return;

                var reasons = new List<string>();
                if (suspicious.Count > 0) reasons.Add("إعادة توجيه نطاقات مكافحة الفيروسات أو التحديث: " + suspicious.Count);
                if (entries >= 30) reasons.Add($"ملف hosts يتضمن {entries} سجلات نشطة");
                foreach (var s in suspicious.Take(5)) reasons.Add("  " + s);

                var f = new Finding
                {
                    Kind = FindingKind.HostsEntry,
                    Target = hosts,
                    Score = suspicious.Count > 0 ? 90 : 65,
                    Reasons = reasons,
                    FilePath = hosts
                };
                ReportAndHandle(f);
            }
            catch { }
        }

        // ====================================================================
        //                        Файлы
        // ====================================================================
        static void ScanSuspiciousFiles()
        {
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var roots = new List<(string Root, int Depth)>();
            void Add(string p, int depth)
            {
                if (!string.IsNullOrEmpty(p) && Directory.Exists(p)) roots.Add((p, depth));
            }
            Add(Path.GetTempPath(), 3);
            Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"), 3);
            Add(Path.Combine(profile, "Downloads"), 3);
            Add(Path.Combine(profile, "Desktop"), 2);
            Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), 3);
            Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), 2);
            Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), 2);
            Add(Path.Combine(profile, "Public"), 2);
            Add(@"C:\Users\Public", 2);

            var options = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount) };
            Parallel.ForEach(roots.Distinct(), options, entry =>
            {
                foreach (string file in EnumerateFilesSafe(entry.Root, entry.Depth))
                {
                    try
                    {
                        string ext = Path.GetExtension(file).ToLowerInvariant();
                        if (!DeepScan.IsScannable(ext)) continue;

                        InspectRules(file);
                        var rep = ThreatAnalyzer.AnalyzeFile(file);
                        if (!rep.WorthReporting) continue;

                        var f = new Finding
                        {
                            Kind = FindingKind.File,
                            Target = file,
                            Score = rep.Score,
                            Reasons = rep.Reasons,
                            FilePath = file,
                            Verdict = rep.Verdict,
                            HasVerdict = true
                        };

                        ReportAndHandle(f);
                    }
                    catch { }
                }
            });
        }

        // ------------------------------------------------------------------
        //        Проверка произвольного файла или папки (--scan-file)
        // ------------------------------------------------------------------
        static void RunPathScan(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                Ui.Write("  أدخل مسار ملف أو مجلد.", ConsoleColor.Yellow);
                return;
            }

            try { path = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'))); }
            catch { }

            var files = new List<string>();
            if (Directory.Exists(path))
            {
                foreach (string f in EnumerateFilesSafe(path, 8))
                {
                    string e = Path.GetExtension(f).ToLowerInvariant();
                    if (DeepScan.IsScannable(e)) files.Add(f);
                }
            }
            else if (File.Exists(path))
            {
                files.Add(path);
            }
            else
            {
                Ui.Write("  لم يُعثر على المسار: " + path, ConsoleColor.Yellow);
                return;
            }

            Ui.Write($"  عدد الملفات التي ستُفحص: {files.Count}", ConsoleColor.Gray);

            int viruses = 0, suspicious = 0, low = 0;
            foreach (string f in files)
            {
                try
                {
                    long len;
                    try { len = new FileInfo(f).Length; } catch { continue; }
                    if (len == 0 || len > 256L * 1024 * 1024) continue;

                    ThreatReport rep = ThreatAnalyzer.AnalyzeFile(f, true);

                    if (rep.Verdict == FileVerdict.Malware) viruses++;
                    else if (rep.Verdict == FileVerdict.Suspicious) suspicious++;
                    else if (rep.Score >= 40) low++;

                    // В папке показываем только подтверждённые находки, чтобы
                    // «низкий риск» не превращался в простыню на сотни строк.
                    bool show = rep.WorthReporting || files.Count == 1;
                    if (!show) continue;

                    string verdict = rep.Confirmation != null ? rep.Confirmation.Label : "";
                    Ui.Write($"  [{rep.Score,3}] {f}"
                        + (verdict.Length > 0 ? "  · " + verdict : ""),
                        rep.Verdict >= FileVerdict.Malware ? ConsoleColor.Red
                        : rep.Verdict >= FileVerdict.Suspicious ? ConsoleColor.Yellow
                        : ConsoleColor.DarkGray);
                    foreach (string r in rep.Reasons.Take(8))
                        Ui.Write("        - " + r, ConsoleColor.DarkGray);

                    if (rep.Confirmation != null
                        && rep.Confirmation.Verdict == FileVerdict.Low)
                    {
                        Ui.Write("        تفسير انخفاض الخطورة: المؤشرات القوية "
                            + rep.Confirmation.Strong + "، الضعيفة " + rep.Confirmation.Medium
                            + "، الفحوص المستقلة " + rep.Confirmation.Passes,
                            ConsoleColor.DarkGray);
                        foreach (string note in rep.Confirmation.Notes.Take(3))
                            Ui.Write("          · " + note, ConsoleColor.DarkGray);
                    }
                }
                catch { }
            }

            string tail = low > 0 && files.Count > 1
                ? $"  نتائج منخفضة الخطورة لم تُعرض: {low}."
                : "";

            if (viruses + suspicious == 0)
            {
                Ui.Write("  لم تُرصد ملفات مشتبه بها." + tail,
                    low > 0 ? ConsoleColor.Gray : ConsoleColor.Green);
            }
            else
            {
                Ui.Write($"  تهديدات محتملة: {viruses} · ملفات مشتبه بها: {suspicious}." + tail,
                    viruses > 0 ? ConsoleColor.Red : ConsoleColor.Yellow);
            }
        }

        internal static IEnumerable<string> EnumerateFilesSafe(string root, int maxDepth, Func<bool> stop = null)
        {
            var stack = new Stack<(string Dir, int Depth)>();
            stack.Push((root, 0));
            while (stack.Count > 0 && stop?.Invoke() != true)
            {
                var entry = stack.Pop();
                string dir = entry.Dir;
                int depth = entry.Depth;

                string[] files;
                try { files = Directory.GetFiles(dir); } catch { continue; }
                foreach (var f in files)
                {
                    if (stop?.Invoke() == true) yield break;
                    yield return f;
                }

                if (depth >= maxDepth) continue;

                string[] subs;
                try { subs = Directory.GetDirectories(dir); } catch { continue; }
                foreach (var s in subs)
                {
                    try
                    {
                        var attr = File.GetAttributes(s);
                        if ((attr & FileAttributes.ReparsePoint) != 0) continue;
                    }
                    catch { continue; }
                    stack.Push((s, depth + 1));
                }
            }
        }

        // ====================================================================
        //                        Ручное решение
        // ====================================================================
        static void PresentFindingsAndDecide()
        {
            List<Finding> pending;
            lock (findingsLock)
                pending = allFindings.Where(f => f.Action == FindingAction.None)
                                      .OrderByDescending(f => f.Score)
                                      .ThenBy(f => f.Target)
                                      .ToList();

            Ui.Section(pending.Count > 0 ? $"بانتظار القرار · {pending.Count}" : "النتائج");

            if (pending.Count == 0)
            {
                Ui.Write("  عولجت جميع النتائج تلقائيًا.", ConsoleColor.Green);
                return;
            }

            if (nonInteractive)
            {
                for (int i = 0; i < pending.Count; i++)
                    Ui.Finding(pending[i], i + 1, pending.Count);
                Console.WriteLine();
                Ui.Write("  حُفظت النتائج المعلّقة في التقرير.", ConsoleColor.Yellow);
                return;
            }

            Ui.Write("  k إنهاء · q حجر · d حذف · r إصلاح السجل", ConsoleColor.Gray);
            Ui.Write("  t إزالة مهمة أو خدمة · s تخطّي · a تخطّي الكل · ? مساعدة", ConsoleColor.Gray);

            for (int i = 0; i < pending.Count; i++)
            {
                Finding f = pending[i];
                Ui.Finding(f, i + 1, pending.Count);
                Ui.WriteIndented(6, "متاح: " + DescribeActions(f), ConsoleColor.DarkGray);

                while (true)
                {
                    string answer = Ui.Ask("اختر إجراءً [k/q/d/r/t/s/a/?]:").Trim().ToLowerInvariant();
                    if (answer.Length == 0) answer = "s";
                    char c = answer[0];

                    if (c == '?')
                    {
                        Ui.WriteIndented(6, "k لإنهاء العملية · q للحجر · d لحذف الملف", ConsoleColor.Gray);
                        Ui.WriteIndented(6, "r لإصلاح السجل · t لإزالة مهمة أو خدمة", ConsoleColor.Gray);
                        Ui.WriteIndented(6, "s للتخطّي · a لتخطّي بقية النتائج", ConsoleColor.Gray);
                        continue;
                    }

                    if (c == 'a')
                    {
                        for (int j = i; j < pending.Count; j++)
                        {
                            pending[j].Action = FindingAction.Ignored;
                            pending[j].ActionNote = "تخطّى المستخدم جميع النتائج";
                        }
                        Ui.WriteIndented(6, "تُركت بقية النتائج دون تغيير.", ConsoleColor.Gray);
                        return;
                    }

                    if (c != 'k' && c != 'q' && c != 'd' && c != 'r' && c != 't' && c != 's')
                    {
                        Ui.WriteIndented(6, "أمر غير معروف. أدخل ? للمساعدة.", ConsoleColor.Yellow);
                        continue;
                    }

                    PerformDecision(f, c);
                    break;
                }
            }
        }

        static string DescribeActions(Finding f)
        {
            var parts = new List<string>();
            if (f.Pid > 0) parts.Add("k (kill)");
            if (!string.IsNullOrEmpty(f.FilePath) && File.Exists(f.FilePath)) parts.Add("q/d (ملف)");
            if (f.Kind == FindingKind.WmiConsumer) parts.Add("r (إزالة مستهلك WMI)");
            else if (!string.IsNullOrEmpty(f.RegPath)) parts.Add("r (السجل)");
            if (f.Kind == FindingKind.ScheduledTask || f.Kind == FindingKind.Service
                || f.Kind == FindingKind.Driver) parts.Add("t (إزالة)");
            if (parts.Count == 0) parts.Add("التخطّي فقط");
            return string.Join(" · ", parts);
        }

        static void PerformDecision(Finding f, char answer)
        {
            switch (answer)
            {
                case 'k':
                    {
                        if (f.Pid <= 0)
                        {
                            f.Action = FindingAction.Ignored;
                            f.ActionNote = "ليس عملية";
                            Ui.WriteIndented(6, "لا يمكن الإنهاء. النتيجة غير مرتبطة بعملية.", ConsoleColor.Yellow);
                            break;
                        }
                        string name = string.IsNullOrEmpty(f.ProcessName) ? f.Target : f.ProcessName;
                        string note;
                        if (KillProcess(f.Pid, name, out note))
                        {
                            f.Action = FindingAction.Killed;
                            f.ActionNote = note;
                        }
                        else
                        {
                            f.Action = FindingAction.Failed;
                            f.ActionNote = note;
                        }
                        break;
                    }

                case 'q':
                    {
                        if (f.Kind == FindingKind.Process || f.Kind == FindingKind.NetworkConnection)
                        {
                            f.Action = FindingAction.Ignored;
                            f.ActionNote = "يتطلب الحجر ملفًا";
                            Ui.WriteIndented(6, "يتاح الحجر للملفات. استخدم k لإنهاء عملية.", ConsoleColor.Yellow);
                            break;
                        }
                        if (string.IsNullOrEmpty(f.FilePath) || !File.Exists(f.FilePath))
                        {
                            f.Action = FindingAction.Ignored;
                            if (!string.IsNullOrEmpty(f.RegPath) && f.Kind != FindingKind.WmiConsumer)
                            {
                                f.ActionNote = "للسجل استخدم r";
                                Ui.WriteIndented(6, "استخدم r لإصلاح السجل.", ConsoleColor.Yellow);
                            }
                            else
                            {
                                f.ActionNote = "الملف محذوف مسبقًا";
                                Ui.WriteIndented(6, "الملف لم يعد متاحًا.", ConsoleColor.Yellow);
                            }
                            break;
                        }
                        string qnote;
                        if (TryQuarantine(f.FilePath, out qnote, f))
                        {
                            f.Action = FindingAction.Quarantined;
                            f.ActionNote = qnote;
                        }
                        else
                        {
                            f.Action = FindingAction.Failed;
                            f.ActionNote = qnote;
                        }
                        break;
                    }

                case 'd':
                    {
                        if (f.Kind == FindingKind.Process || f.Kind == FindingKind.NetworkConnection)
                        {
                            f.Action = FindingAction.Ignored;
                            f.ActionNote = "لا يمكن حذف عملية بهذا الإجراء";
                            Ui.WriteIndented(6, "استخدم k لإنهاء عملية.", ConsoleColor.Yellow);
                            break;
                        }
                        if (string.IsNullOrEmpty(f.FilePath) || !File.Exists(f.FilePath))
                        {
                            f.Action = FindingAction.Ignored;
                            f.ActionNote = "الملف محذوف مسبقًا";
                            Ui.WriteIndented(6, "لا يوجد عنصر قابل للحذف.", ConsoleColor.Yellow);
                            break;
                        }
                        try
                        {
                            try { File.SetAttributes(f.FilePath, FileAttributes.Normal); } catch { }
                            File.Delete(f.FilePath);
                            f.Action = FindingAction.Deleted;
                            f.ActionNote = "حُذف نهائيًا";
                        }
                        catch (Exception ex)
                        {
                            f.Action = FindingAction.Failed;
                            f.ActionNote = ex.Message;
                        }
                        break;
                    }

                case 'r':
                    {
                        if (f.Kind == FindingKind.WmiConsumer)
                        {
                            string wnote;
                            if (DeleteWmiConsumer(f.RegPath, f.RegValue, out wnote))
                            {
                                f.Action = FindingAction.RegistryClean;
                                f.ActionNote = wnote;
                            }
                            else
                            {
                                f.Action = FindingAction.Failed;
                                f.ActionNote = wnote;
                            }
                            break;
                        }

                        if (string.IsNullOrEmpty(f.RegPath))
                        {
                            f.Action = FindingAction.Ignored;
                            f.ActionNote = "ليس سجلًا";
                            Ui.WriteIndented(6, "هذا العنصر ليس قيمة سجل.", ConsoleColor.Yellow);
                            break;
                        }
                        string note;
                        if (TryRemoveRegistry(f, out note))
                        {
                            f.Action = FindingAction.RegistryClean;
                            f.ActionNote = note;
                        }
                        else
                        {
                            f.Action = FindingAction.Failed;
                            f.ActionNote = note;
                        }
                        break;
                    }

                case 't':
                    {
                        if (f.Kind == FindingKind.ScheduledTask)
                        {
                            bool ok = DeleteScheduledTask(f.Target);
                            f.Action = ok ? FindingAction.TaskDeleted : FindingAction.Failed;
                            f.ActionNote = ok ? "حُذفت المهمة" : "خطأ في الحذف";
                        }
                        else if (f.Kind == FindingKind.Service || f.Kind == FindingKind.Driver)
                        {
                            string note;
                            if (DeleteService(f.ServiceName, out note))
                            {
                                f.Action = FindingAction.TaskDeleted;
                                f.ActionNote = note;
                            }
                            else
                            {
                                f.Action = FindingAction.Failed;
                                f.ActionNote = note;
                            }
                        }
                        else
                        {
                            f.Action = FindingAction.Ignored;
                            f.ActionNote = "الحذف غير متاح";
                            Ui.WriteIndented(6, "الأمر t غير متاح لهذا العنصر.", ConsoleColor.Yellow);
                        }
                        break;
                    }

                default:
                    f.Action = FindingAction.Ignored;
                    f.ActionNote = "تخطّى المستخدم العنصر";
                    break;
            }

            if (f.Action != FindingAction.None)
                Ui.ActionLine(f);
        }

        // ====================================================================
        //                        Отчёт
        // ====================================================================
        static void WriteReport()
        {
            try
            {
                Directory.CreateDirectory(logsDir);
                string stamp = DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss");
                string file = Path.Combine(logsDir, $"XwormKiller_{stamp}.txt");

                List<Finding> snapshot;
                lock (findingsLock) snapshot = allFindings.OrderByDescending(f => f.Score).ToList();
                TimeSpan elapsed = DateTime.Now - scanStarted;

                var sb = new StringBuilder();
                sb.AppendLine("================================================================");
                sb.AppendLine("XwormKiller v" + AppVersion + " — تقرير الفحص");
                sb.AppendLine("التاريخ: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("المدة: " + ((int)elapsed.TotalMinutes).ToString("00") + ":" + elapsed.Seconds.ToString("00"));
                sb.AppendLine("الوضع: " + (mode == ScanMode.Safe ? "فحص" : "معالجة تلقائية")
                              + (fastMode ? " · سريع" : " · كامل"));
                sb.AppendLine("الصلاحيات: " + (isElevated ? "مسؤول" : "مستخدم عادي — بعض الفحوص محدودة"));
                sb.AppendLine("الجهاز: " + Environment.MachineName);
                sb.AppendLine("المستخدم: " + Environment.UserName);
                sb.AppendLine("النظام: " + Environment.OSVersion.VersionString);
                sb.AppendLine("================================================================");
                sb.AppendLine();
                sb.AppendLine("شمل الفحص: عمليات " + statProcessesScanned
                              + "، ملفات " + statFilesAnalyzed
                              + "، مهام " + statTasks
                              + "، خدمات " + statServices
                              + "، برامج تشغيل " + statDrivers
                              + "، اتصالات " + statConnections);
                sb.AppendLine("إجمالي النتائج: " + snapshot.Count
                              + " | قيد المراجعة: " + snapshot.Count(f => f.Action == FindingAction.None));
                sb.AppendLine();

                if (snapshot.Count == 0)
                {
                    sb.AppendLine("لم تُرصد عناصر مشتبه بها.");
                }
                else
                {
                    int idx = 1;
                    foreach (var f in snapshot)
                    {
                        sb.AppendLine($"[{idx++}] {f.Kind} | score={f.Score}");
                        sb.AppendLine("    العنصر: " + f.Target);
                        foreach (var r in f.Reasons) sb.AppendLine("    - " + r);

                        if (!string.IsNullOrEmpty(f.FilePath) && File.Exists(f.FilePath))
                        {
                            string hash = Sha256OfFile(f.FilePath);
                            if (!string.IsNullOrEmpty(hash)) sb.AppendLine("    SHA256: " + hash);
                        }
                        else if (f.Action == FindingAction.Quarantined && File.Exists(f.ActionNote + ".info.txt"))
                        {
                            try
                            {
                                foreach (var line in File.ReadLines(f.ActionNote + ".info.txt"))
                                    if (line.StartsWith("sha256="))
                                    {
                                        sb.AppendLine("    SHA256: " + line.Substring(7));
                                        break;
                                    }
                            }
                            catch { }
                        }

                        sb.AppendLine("    الإجراء: " + f.Action + " (" + f.ActionNote + ")");
                        sb.AppendLine("    الوقت: " + f.Time.ToString("HH:mm:ss"));
                        sb.AppendLine();
                    }

                    sb.AppendLine("البحث عن بصمة ملف: https://www.virustotal.com/gui/search/<SHA256>");
                }

                // Отдельный блок: почему часть файлов не признана вирусом.
                int lowCount = LowVerdictCount;
                var lowTop = LowVerdicts(15);

                sb.AppendLine();
                sb.AppendLine("================================================================");
                sb.AppendLine("تفسير تقييم الخطورة المنخفض");
                sb.AppendLine("================================================================");

                if (lowCount == 0)
                {
                    sb.AppendLine("لا توجد ملفات توقفت عند تقييم منخفض.");
                }
                else
                {
                    sb.AppendLine("عناصر منخفضة الخطورة: " + lowCount + " ملف؛ المعروض "
                        + lowTop.Count + " من أعلى الدرجات.");
                    sb.AppendLine("لرفع التقييم إلى تهديد محتمل تشترط الأداة توافق");
                    sb.AppendLine("مؤشرين قويين على الأقل من فحوص مختلفة.");
                    sb.AppendLine();

                    foreach (var n in lowTop)
                    {
                        sb.AppendLine("score=" + n.Score + "  " + n.Path);
                        sb.AppendLine("    قوية: " + n.Strong + " · ضعيفة: " + n.Medium
                            + " · فحوص مستقلة: " + n.Passes);
                        sb.AppendLine("    السبب: " + (n.KnownGood
                            ? "بيئة تشغيل أو أداة إزالة تثبيت معروفة"
                            : "ظهرت مؤشرات ضعيفة فقط"));
                        if (!string.IsNullOrEmpty(n.Details))
                            sb.AppendLine("    التفاصيل: " + n.Details);
                    }
                }

                File.WriteAllText(file, sb.ToString(), Encoding.UTF8);
                Console.WriteLine();
                Ui.Write("  التقرير: " + file, ConsoleColor.Green);

                if (jsonReport)
                {
                    string jsonPath = Path.Combine(logsDir, $"XwormKiller_{stamp}.json");
                    if (WriteJsonReport(jsonPath, snapshot, elapsed))
                        Ui.Write("  JSON:  " + jsonPath, ConsoleColor.Green);
                }

                if (!isElevated)
                    Ui.Write("  يتطلب فحص الخدمات والمهام وHKLM صلاحيات المسؤول.", ConsoleColor.Yellow);
            }
            catch (Exception ex)
            {
                Ui.Write("  تعذّر حفظ التقرير: " + ex.Message, ConsoleColor.Yellow);
            }
        }

        static bool WriteJsonReport(string path, List<Finding> snapshot, TimeSpan elapsed)
        {
            try
            {
                var doc = new
                {
                    tool = "XwormKiller",
                    version = AppVersion,
                    started = scanStarted.ToString("O"),
                    finished = DateTime.Now.ToString("O"),
                    durationSeconds = (int)elapsed.TotalSeconds,
                    mode = mode == ScanMode.Safe ? "safe" : "aggressive",
                    fast = fastMode,
                    elevated = isElevated,
                    machine = Environment.MachineName,
                    user = Environment.UserName,
                    os = Environment.OSVersion.VersionString,
                    stats = new
                    {
                        processes = statProcessesScanned,
                        files = statFilesAnalyzed,
                        tasks = statTasks,
                        services = statServices,
                        drivers = statDrivers,
                        connections = statConnections
                    },
                    totalFindings = snapshot.Count,
                    pending = snapshot.Count(f => f.Action == FindingAction.None),
                    lowRisk = LowVerdicts(30).Select(n => new
                    {
                        path = n.Path,
                        score = n.Score,
                        strong = n.Strong,
                        medium = n.Medium,
                        passes = n.Passes,
                        knownGood = n.KnownGood,
                        why = n.KnownGood
                            ? "known runtime/installer"
                            : "only weak signals",
                        details = n.Details
                    }).ToList(),
                    findings = snapshot.Select(f => new
                    {
                        kind = f.Kind.ToString(),
                        target = f.Target,
                        score = f.Score,
                        verdict = f.HasVerdict ? Ui.VerdictLabel(f.Verdict) : null,
                        reasons = f.Reasons,
                        action = f.Action.ToString(),
                        actionNote = f.ActionNote,
                        time = f.Time.ToString("O"),
                        pid = f.Pid,
                        file = f.FilePath,
                        hive = f.Hive.ToString(),
                        regPath = f.RegPath,
                        regValue = f.RegValue,
                        service = f.ServiceName
                    }).ToList()
                };

                var options = new JsonSerializerOptions
                {
                    WriteIndented = true,
                    Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
                };
                File.WriteAllText(path, JsonSerializer.Serialize(doc, options), new UTF8Encoding(false));
                return true;
            }
            catch (Exception ex)
            {
                Ui.Write("  تعذّر حفظ JSON: " + ex.Message, ConsoleColor.Yellow);
                return false;
            }
        }

        // Точка восстановления перед агрессивной очисткой. На многих системах
        // защита системы выключена — тогда честно сообщаем об этом.
        static bool TryCreateRestorePoint(out string note)
        {
            note = "";
            try
            {
                using (var cls = new ManagementClass(@"\\.\root\default", "SystemRestore", null))
                using (ManagementBaseObject inParams = cls.GetMethodParameters("CreateRestorePoint"))
                {
                    inParams["Description"] = "XwormKiller " + AppVersion + " — قبل المعالجة";
                    inParams["RestorePointType"] = 0;    // APPLICATION_INSTALL
                    inParams["EventType"] = 100;        // BEGIN_SYSTEM_CHANGE

                    using (ManagementBaseObject outParams = cls.InvokeMethod("CreateRestorePoint", inParams, null))
                    {
                        uint rc = 0;
                        try { rc = Convert.ToUInt32(outParams?["ReturnValue"] ?? 0u); } catch { }
                        if (rc == 0) { note = "أُنشئت نقطة استعادة"; return true; }
                        note = "رمز استجابة WMI: " + rc + " — قد تكون حماية النظام معطلة";
                        return false;
                    }
                }
            }
            catch (Exception ex)
            {
                note = "تعذّر إنشاء نقطة استعادة: " + ex.Message;
                return false;
            }
        }

        static int CountFindings()
        {
            lock (findingsLock) return allFindings.Count;
        }

        // ------------------------------------------------------------------
        //                     Мост для оконного интерфейса
        // ------------------------------------------------------------------
        internal static List<Finding> SnapshotFindings()
        {
            lock (findingsLock)
                return allFindings.OrderByDescending(f => f.Score).ThenBy(f => f.Target).ToList();
        }

        internal static void ApplyDecision(Finding f, char answer)
        {
            PerformDecision(f, answer);
        }

        // ====================================================================
        //                        Выбор режима
        // ====================================================================
        static ScanMode PromptMode()
        {
            while (true)
            {
                Ui.Section("وضع التشغيل");
                Ui.Write("  [1] فحص", ConsoleColor.Green);
                Ui.WriteIndented(6, "فحص وإعداد تقرير، ثم مراجعة كل نتيجة.", ConsoleColor.Gray);
                Console.WriteLine();
                Ui.Write("  [2] معالجة تلقائية", ConsoleColor.Yellow);
                Ui.WriteIndented(6, "فحص ومعالجة تلقائية للنتائج عالية الخطورة، مع محاولة إنشاء نقطة استعادة.", ConsoleColor.Gray);

                string s = Ui.Ask("اختر الوضع [1/2] (Enter = 1):").Trim();
                if (s.Length == 0 || s == "1") return ScanMode.Safe;
                if (s == "2") return ScanMode.Aggressive;
                Ui.Write("  أدخل 1 أو 2.", ConsoleColor.Yellow);
            }
        }

        // ====================================================================
        //                        Main
        // ====================================================================
        // ------------------------------------------------------------------
        //                    Точка входа: GUI или консоль
        // ------------------------------------------------------------------
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool AttachConsole(uint dwProcessId);
        const uint AttachParentProcess = 0xFFFFFFFF;

        [STAThread]
        static void Main(string[] args)
        {
            InitEnvironment();

            // Уведомитель службы: живёт несколько секунд и выходит.
            // Должен работать до любых проверок единственного экземпляра.
            if (TryHandleNotify(args)) return;

            // Служба Windows: SCM запускает exe без аргументов.
            // Обычный запуск сюда тоже попадает, но dispatcher сразу
            // возвращает false — идём дальше в окно/консоль.
            bool serviceConsole = false;
            foreach (string a in args)
                if (string.Equals(a, "--service", StringComparison.OrdinalIgnoreCase))
                    serviceConsole = true;

            if (args.Length == 0 || serviceConsole)
            {
                bool ranAsService;
                try { ranAsService = ServiceHost.TryRunAsService(); }
                catch (Exception ex)
                {
                    ServiceMode.LogCrash(ex);
                    ranAsService = false;
                }

                if (ranAsService) return;

                if (serviceConsole)
                {
                    AttachParentConsole();
                    ServiceMode.RunInteractive();
                    return;
                }
            }

            // Без аргументов запускается окно. Консольные ключи остаются
            // для скриптов и старых привычек.
            bool guiRequested = args.Length == 0;
            bool trayRequested = false;
            foreach (string a in args)
            {
                if (string.Equals(a, "--gui", StringComparison.OrdinalIgnoreCase))
                    guiRequested = true;
                if (string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase))
                {
                    guiRequested = true;
                    trayRequested = true;
                }
            }

            if (guiRequested)
            {
                // Два экземпляра одновременно сканировали бы друг друга и
                // создавали двойные уведомления.
                if (!AcquireSingleInstance())
                {
                    // Первый экземпляр живёт в трее — просим его показать окно.
                    if (!trayRequested && !SendShowRequest())
                    {
                        MessageBox.Show("XwormKiller قيد التشغيل. ستجد أيقونته في منطقة الإعلام.",
                            "XwormKiller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    return;
                }
                RunGui(trayRequested);
                return;
            }

            AttachParentConsole();
            RunConsole(args);
        }

        // ------------------------------------------------------------------
        //            Уведомитель службы (XwormKiller.exe --notify)
        // ------------------------------------------------------------------
        // Служба в сессии 0 не может показать баллон сама, поэтому запускает
        // этот режим в сессии пользователя: короткий процесс, баллон и выход.
        static bool TryHandleNotify(string[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (!string.Equals(args[i], "--notify", StringComparison.OrdinalIgnoreCase))
                    continue;

                string payload = i + 1 < args.Length ? args[i + 1] : "";
                RunNotifier(payload);
                return true;
            }

            return false;
        }

        static void RunNotifier(string payload)
        {
            string title = "XwormKiller";
            string text = payload ?? "";

            int separator = text.IndexOf('|');
            if (separator >= 0)
            {
                title = text.Substring(0, separator);
                text = text.Substring(separator + 1);
            }

            if (title.Length == 0) title = "XwormKiller";

            try
            {
                using (var icon = new NotifyIcon())
                {
                    try { icon.Icon = LoadAppIcon(32); }
                    catch { icon.Icon = SystemIcons.Warning; }

                    icon.Text = "XwormKiller";
                    icon.Visible = true;
                    icon.BalloonTipTitle = title;
                    icon.BalloonTipText = text;
                    icon.BalloonTipIcon = ToolTipIcon.Warning;
                    icon.ShowBalloonTip(8000);

                    // Насос сообщений: без окна баллон не отрисуется.
                    DateTime end = DateTime.UtcNow.AddSeconds(9);
                    while (DateTime.UtcNow < end)
                    {
                        Application.DoEvents();
                        Thread.Sleep(50);
                    }

                    icon.Visible = false;
                }
            }
            catch { }
        }

        static Mutex guiMutex;
        static bool AcquireSingleInstance()
        {
            try
            {
                bool created;
                guiMutex = new Mutex(true, @"Local\XwormKiller.Gui", out created);
                return created;
            }
            catch { return true; }
        }

        // ------------------------------------------------------------------
        //          IPC: второй экземпляр поднимает окно первого
        // ------------------------------------------------------------------
        internal static event Action ShowRequested;

        static readonly string IpcPipeName =
            "XwormKiller.Ipc." + Process.GetCurrentProcess().SessionId;

        internal static event Action<string, string> NotifyRequested;

        static void StartIpcServer()
        {
            var thread = new Thread(IpcServerLoop)
            {
                IsBackground = true,
                Name = "XwormKiller IPC"
            };
            thread.Start();
        }

        static void IpcServerLoop()
        {
            while (true)
            {
                try
                {
                    using (var server = new NamedPipeServerStream(IpcPipeName, PipeDirection.In,
                               1, PipeTransmissionMode.Byte, PipeOptions.None))
                    {
                        server.WaitForConnection();
                        using (var reader = new StreamReader(server, Encoding.UTF8))
                        {
                            string command = reader.ReadLine();
                            if (string.Equals(command, "show", StringComparison.OrdinalIgnoreCase))
                            {
                                // Окно могло ещё не подписаться на событие.
                                for (int i = 0; i < 12; i++)
                                {
                                    var handler = ShowRequested;
                                    if (handler != null)
                                    {
                                        try { handler(); } catch { }
                                        break;
                                    }
                                    Thread.Sleep(200);
                                }
                            }
                            else if (command != null
                                     && command.StartsWith("notify\t", StringComparison.Ordinal))
                            {
                                string[] parts = command.Split('\t');
                                string title = parts.Length > 1 ? parts[1] : "XwormKiller";
                                string text = parts.Length > 2 ? parts[2] : "";

                                var handler = NotifyRequested;
                                if (handler != null)
                                {
                                    try { handler(title, text); } catch { }
                                }
                            }
                        }
                    }
                }
                catch
                {
                    Thread.Sleep(400);
                }
            }
        }

        static bool SendShowRequest()
        {
            // Первый экземпляр мог ещё не создать сервер — пробуем несколько раз.
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try
                {
                    using (var client = new NamedPipeClientStream(".", IpcPipeName, PipeDirection.Out))
                    {
                        client.Connect(600);
                        using (var writer = new StreamWriter(client, new UTF8Encoding(false))
                        { AutoFlush = true })
                            writer.WriteLine("show");
                        return true;
                    }
                }
                catch { Thread.Sleep(250); }
            }
            return false;
        }

        static void InitEnvironment()
        {
            scanStarted = DateTime.Now;
            currentPid = Process.GetCurrentProcess().Id;

            string exeDir = AppContext.BaseDirectory;
            logsDir = Path.Combine(exeDir, "logs");
            quarantineDir = Path.Combine(exeDir, "quarantine");

            try
            {
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    var principal = new System.Security.Principal.WindowsPrincipal(id);
                    isElevated = principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                }
            }
            catch { }
        }

        // Служба хранит логи и карантин в %ProgramData%\XwormKiller:
        // Program Files может быть только для чтения, а профиля SYSTEM нет.
        internal static void UseDataDirectory(string dir)
        {
            logsDir = Path.Combine(dir, "logs");
            quarantineDir = Path.Combine(dir, "quarantine");

            try
            {
                Directory.CreateDirectory(logsDir);
                Directory.CreateDirectory(quarantineDir);
            }
            catch { }
        }

        // Опубликованный exe — WinExe, поэтому при запуске с ключами из
        // cmd/PowerShell подключаемся к консоли родителя. Если не вышло
        // (типично для запуска через UAC), создаём свою консоль, иначе
        // вывод просто пропадёт.
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool AllocConsole();

        static void AttachParentConsole()
        {
            try
            {
                if (AttachConsole(AttachParentProcess)) { BindConsoleStreams(); return; }
                if (AllocConsole())
                {
                    BindConsoleStreams();
                    try { Console.Title = "XwormKiller " + AppVersion; } catch { }
                }
            }
            catch { }
        }

        static void BindConsoleStreams()
        {
            try
            {
                var stdout = Console.OpenStandardOutput();
                Console.SetOut(new StreamWriter(stdout, new UTF8Encoding(false)) { AutoFlush = true });
                var stderr = Console.OpenStandardError();
                Console.SetError(new StreamWriter(stderr, new UTF8Encoding(false)) { AutoFlush = true });
                var stdin = Console.OpenStandardInput();
                Console.SetIn(new StreamReader(stdin, Encoding.UTF8));
            }
            catch { }
        }

        static void ResetScanState()
        {
            lock (findingsLock)
            {
                allFindings.Clear();
                findingKeys.Clear();
            }
            statFilesAnalyzed = 0;
            statProcessesScanned = 0;
            statConnections = 0;
            statTasks = 0;
            statServices = 0;
            statDrivers = 0;
            lock (lowNotesLock) lowNotes.Clear();
            scanStarted = DateTime.Now;
        }

        // Запуск проверки из окна. Всегда работают в фоне; вывод идёт
        // в лог окна, интерактивные вопросы отключены.
        internal static bool StartGuiScan(ScanMode scanMode, bool fast, bool restorePoint, ProtectionMonitor monitor)
        {
            ResetScanState();
            ThreatAnalyzer.ClearScanCaches();
            scanIncomplete = false;
            scanRules = fast ? null : monitor.Rules;
            scanIntel = fast ? null : monitor.Intel;
            ruleErrors = ruleFiles = ruleSkipped = 0;
            mode = scanMode;
            fastMode = fast;
            makeRestorePoint = restorePoint;
            nonInteractive = true;
            try
            {
                ExecuteScan();
                if (!fast) WriteInfo($"YARA • فُحص {ruleFiles} • خارج الحدود {ruleSkipped} • تعذّر {ruleErrors}");
                // A locked file should not discard an otherwise completed scan.
                return !scanIncomplete && (ruleErrors == 0 || ruleFiles > 0);
            }
            finally { scanRules = null; scanIntel = null; }
        }

        static void RunGui(bool startHidden)
        {
            DarkMode.Apply();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            try
            {
                Application.ThreadException += (s, e) => LogGuiCrash("ThreadException", e.Exception);
                AppDomain.CurrentDomain.UnhandledException += (s, e) => LogGuiCrash("UnhandledException", e.ExceptionObject as Exception);
                Application.ApplicationExit += (s, e) => GuardLog("انتهت حلقة رسائل التطبيق");
                StartIpcServer();
                Application.Run(new KillerForm(startHidden));
            }
            catch (Exception ex)
            {
                LogGuiCrash("RunGui", ex);
                MessageBox.Show("تعذّر فتح النافذة: " + ex.Message + "\n\nالتفاصيل: " + GuiCrashLogPath(),
                    "XwormKiller", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // Окно — WinExe: консоли нет, поэтому падение пишем в файл.
        internal static string GuiCrashLogPath()
        {
            try
            {
                string dir = string.IsNullOrEmpty(logsDir)
                    ? Path.Combine(AppContext.BaseDirectory, "logs")
                    : logsDir;
                return Path.Combine(dir, "gui_error.log");
            }
            catch { return Path.Combine(Path.GetTempPath(), "XwormKiller_gui_error.log"); }
        }

        static void LogGuiCrash(string where, Exception ex)
        {
            try
            {
                string file = GuiCrashLogPath();
                Directory.CreateDirectory(Path.GetDirectoryName(file));
                var sb = new StringBuilder();
                sb.AppendLine("=== " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " · " + where + " ===");
                sb.AppendLine(ex == null ? "(no exception object)" : ex.ToString());
                sb.AppendLine();
                File.AppendAllText(file, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }

        // ------------------------------------------------------------------
        //                    Автозапуск (HKCU\...\Run)
        // ------------------------------------------------------------------
        internal const string AutoStartKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        internal const string AutoStartName = "XwormKiller";

        internal static bool AutoStartEnabled()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(AutoStartKey, false))
                    return key != null && key.GetValue(AutoStartName) != null;
            }
            catch { return false; }
        }

        internal static void AutoStartParts(out string file, out string arguments)
        {
            file = Environment.ProcessPath;
            if (string.IsNullOrEmpty(file)) file = Application.ExecutablePath;
            arguments = "--tray";

            if (string.Equals(Path.GetFileNameWithoutExtension(file), "XwormKiller",
                    StringComparison.OrdinalIgnoreCase))
                return;

            // Запуск через "dotnet XwormKiller.dll": сохраняем рабочий вариант.
            string[] cmd = Environment.GetCommandLineArgs();
            string dll = cmd.Length > 0 ? cmd[0] : null;
            if (!string.IsNullOrEmpty(dll)
                && dll.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                && File.Exists(dll))
                arguments = "\"" + dll + "\" --tray";
        }

        internal static string AutoStartCommand()
        {
            try
            {
                string file, arguments;
                AutoStartParts(out file, out arguments);
                if (string.IsNullOrEmpty(file)) return "";
                return "\"" + file + "\" " + arguments;
            }
            catch { return ""; }
        }

        internal static bool SetAutoStart(bool enabled)
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(AutoStartKey, true))
                {
                    if (key == null) return false;
                    if (enabled)
                    {
                        string cmd = AutoStartCommand();
                        if (string.IsNullOrEmpty(cmd)) return false;
                        key.SetValue(AutoStartName, cmd, RegistryValueKind.String);
                    }
                    else
                    {
                        key.DeleteValue(AutoStartName, false);
                    }
                }
                return true;
            }
            catch { return false; }
        }

        // ------------------------------------------------------------------
        //        Автозапуск через планировщик (highest privileges, без UAC)
        // ------------------------------------------------------------------
        internal const string ScheduledTaskName = "XwormKiller";

        internal static bool ScheduledTaskExists()
        {
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                    "/Query /TN \"" + ScheduledTaskName + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return false;
                    p.StandardOutput.ReadToEnd();
                    p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(5000))
                    {
                        try { p.Kill(); } catch { }
                        return false;
                    }
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        static bool RunSchtasks(string arguments, out string note)
        {
            note = "";
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), arguments)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) { note = "تعذّر تشغيل schtasks"; return false; }
                    string output = p.StandardOutput.ReadToEnd();
                    string error = p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(15000))
                    {
                        try { p.Kill(); } catch { }
                        note = "لم يستجب schtasks";
                        return false;
                    }
                    if (p.ExitCode == 0) return true;

                    note = (error + " " + output).Trim();
                    if (note.Length > 300) note = note.Substring(0, 300);
                    if (note.Length == 0) note = "الرمز " + p.ExitCode;
                    return false;
                }
            }
            catch (Exception ex)
            {
                note = ex.Message;
                return false;
            }
        }

        static string TaskXml(string file, string arguments)
        {
            string user = "";
            try
            {
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                    user = id == null ? "" : id.Name;
            }
            catch { }
            if (string.IsNullOrEmpty(user))
                user = Environment.UserDomainName + "\\" + Environment.UserName;

            Func<string, string> esc = s => (s ?? "")
                .Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;")
                .Replace("\"", "&quot;");

            return
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo>\r\n" +
                "    <Description>XwormKiller — الحماية الفورية في منطقة الإعلام</Description>\r\n" +
                "  </RegistrationInfo>\r\n" +
                "  <Triggers>\r\n" +
                "    <LogonTrigger>\r\n" +
                "      <Enabled>true</Enabled>\r\n" +
                "      <UserId>" + esc(user) + "</UserId>\r\n" +
                "    </LogonTrigger>\r\n" +
                "  </Triggers>\r\n" +
                "  <Principals>\r\n" +
                "    <Principal id=\"Author\">\r\n" +
                "      <UserId>" + esc(user) + "</UserId>\r\n" +
                "      <LogonType>InteractiveToken</LogonType>\r\n" +
                "      <RunLevel>HighestAvailable</RunLevel>\r\n" +
                "    </Principal>\r\n" +
                "  </Principals>\r\n" +
                "  <Settings>\r\n" +
                "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
                "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
                "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
                "    <AllowHardTerminate>true</AllowHardTerminate>\r\n" +
                "    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
                "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
                "    <IdleSettings>\r\n" +
                "      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n" +
                "      <RestartOnIdle>false</RestartOnIdle>\r\n" +
                "    </IdleSettings>\r\n" +
                "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
                "    <Enabled>true</Enabled>\r\n" +
                "    <Hidden>false</Hidden>\r\n" +
                "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n" +
                "    <WakeToRun>false</WakeToRun>\r\n" +
                "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
                "    <Priority>7</Priority>\r\n" +
                "  </Settings>\r\n" +
                "  <Actions Context=\"Author\">\r\n" +
                "    <Exec>\r\n" +
                "      <Command>" + esc(file) + "</Command>\r\n" +
                "      <Arguments>" + esc(arguments) + "</Arguments>\r\n" +
                "    </Exec>\r\n" +
                "  </Actions>\r\n" +
                "</Task>\r\n";
        }

        // Задача запускает программу при входе с highest privileges: UAC не
        // показывается, потому что задача уже зарегистрирована администратором.
        internal static bool CanRegisterElevatedLaunch(out string note, string installedPath = null)
        {
            note = "لتفعيل الخدمة أو مهمة الدخول، ضع البرنامج داخل مجلد خاص به في Program Files وشغّله من هناك.";
            try
            {
                string path = installedPath ?? Environment.ProcessPath;
                var root = new DirectoryInfo(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
                if (string.IsNullOrEmpty(path) || !File.Exists(path) ||
                    Path.GetFileName(path).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase) ||
                    (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
                var image = new FileInfo(path);
                var dir = image.Directory;
                if (dir == null || Continuous.SharedWriteAccess(image) || !dir.FullName.StartsWith(root.FullName + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase)) return false;
                while (dir != null)
                {
                    if ((dir.Attributes & FileAttributes.ReparsePoint) != 0 || Continuous.SharedWriteAccess(dir)) return false;
                    if (dir.FullName.Equals(root.FullName, StringComparison.OrdinalIgnoreCase))
                    { note = ""; return true; }
                    dir = dir.Parent;
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return false;
        }

        internal static bool SetScheduledTask(bool enabled, out string note, string installedPath = null)
        {
            note = "";

            if (!enabled)
            {
                string delNote;
                if (RunSchtasks("/Delete /TN \"" + ScheduledTaskName + "\" /F", out delNote))
                    return true;
                if (!ScheduledTaskExists()) return true;   // уже удалена
                note = delNote;
                return false;
            }

            string file, arguments;
            AutoStartParts(out file, out arguments);
            if (string.IsNullOrEmpty(file))
            {
                note = "تعذّر تحديد مسار البرنامج";
                return false;
            }

            if (installedPath != null) { file = installedPath; arguments = "--tray"; }
            if (!CanRegisterElevatedLaunch(out note, file)) return false;
            string temp = Path.Combine(Path.GetDirectoryName(file), Path.GetRandomFileName());
            try
            {
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream, Encoding.Unicode))
                    writer.Write(TaskXml(file, arguments));
                string createNote;
                bool ok = RunSchtasks("/Create /TN \"" + ScheduledTaskName +
                    "\" /XML \"" + temp + "\" /F", out createNote);
                if (!ok) note = createNote;
                return ok;
            }
            catch (Exception ex)
            {
                note = ex.Message;
                return false;
            }
            finally { try { File.Delete(temp); } catch { } }
        }

        // ------------------------------------------------------------------
        //        Windows Defender: исключение для самой программы
        // ------------------------------------------------------------------
        // Defender ругается на неподписанный exe, который к тому же завершает
        // процессы и правит автозапуск: для эвристики это поведение malware.
        // Исключение убирает ложное срабатывание; правильное решение — подпись.
        // Иконка приложения из встроенного app.ico. Ресурс, а не exe-иконка:
        // при запуске через "dotnet XwormKiller.dll" у процесса иконка dotnet.
        internal static Icon LoadAppIcon(int size)
        {
            try
            {
                var asm = typeof(Program).Assembly;
                using (var stream = asm.GetManifestResourceStream("XwormKiller.app.ico"))
                {
                    if (stream == null) return null;
                    return new Icon(stream, new Size(size, size));
                }
            }
            catch { return null; }
        }

        static readonly object guardLogLock = new object();

        // Единый журнал резидентной защиты: logs\guard.log.
        internal static void GuardLog(string message)
        {
            if (message == null) return;
            try
            {
                string dir = string.IsNullOrEmpty(logsDir)
                    ? Path.Combine(AppContext.BaseDirectory, "logs")
                    : logsDir;
                Directory.CreateDirectory(dir);

                string file = Path.Combine(dir, "guard.log");
                lock (guardLogLock)
                {
                    try
                    {
                        var fi = new FileInfo(file);
                        if (fi.Exists && fi.Length > 1024 * 1024) File.Delete(file);
                    }
                    catch { }

                    File.AppendAllText(file,
                        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message
                        + Environment.NewLine, new UTF8Encoding(true));
                }
            }
            catch { }
        }

        static void RunConsole(string[] args)
        {
            bool modeSet = false, showHelp = false, showVersion = false;
            bool showAutoStart = false;
            int autoStartChange = -1;
            bool showTask = false;
            int taskChange = -1;
            bool dumpTaskXml = false;
            string scanPath = null;
            bool showService = false;
            int serviceAction = 0;   // 1 install, 2 uninstall, 3 start, 4 stop
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                switch (a)
                {
                    case "-s": case "--safe":       mode = ScanMode.Safe; modeSet = true; break;
                    case "-a": case "--aggressive": mode = ScanMode.Aggressive; modeSet = true; break;
                    case "-n": case "--no-pause": case "--yes": nonInteractive = true; break;
                    case "--fast":                  fastMode = true; break;
                    case "--json":                  jsonReport = true; break;
                    case "--ascii":                 asciiOnly = true; break;
                    case "--no-restore-point":      makeRestorePoint = false; break;
                    case "--autostart":             showAutoStart = true; break;
                    case "--autostart-on":          autoStartChange = 1; break;
                    case "--autostart-off":         autoStartChange = 0; break;
                    case "--task-status":           showTask = true; break;
                    case "--task-on":               taskChange = 1; break;
                    case "--task-off":              taskChange = 0; break;
                    case "--task-xml":              dumpTaskXml = true; break;
                    case "--scan-file": case "--scan-folder":
                        if (i + 1 >= args.Length || args[i + 1].StartsWith("-"))
                        { Console.Error.WriteLine("أدخل مسار الملف أو المجلد."); Environment.ExitCode = 2; return; }
                        scanPath = args[++i];
                        break;
                    case "--service-status":        showService = true; break;
                    case "--service-install":       serviceAction = 1; break;
                    case "--service-uninstall":     serviceAction = 2; break;
                    case "--service-start":         serviceAction = 3; break;
                    case "--service-stop":          serviceAction = 4; break;
                    case "--quarantine": case "--list-quarantine": case "--list":
                        listQuarantineOnly = true; break;
                    case "--restore":
                        restoreSelector = (i + 1 < args.Length && !args[i + 1].StartsWith("-"))
                            ? args[++i] : "all";
                        break;
                    case "-h": case "--help": case "/?": showHelp = true; break;
                    case "-v": case "--version": showVersion = true; break;
                    default: Console.Error.WriteLine("خيار غير معروف: " + args[i]); Environment.ExitCode = 2; return;
                }
            }

            Ui.Init(asciiOnly);
            try { Console.Title = "XwormKiller " + AppVersion; } catch { }
            Ui.Banner();

            if (showVersion)
            {
                Ui.Write("  XwormKiller " + AppVersion + " · net8.0-windows · x64", ConsoleColor.Green);
                return;
            }

            if (showHelp)
            {
                Ui.Help();
                if (!nonInteractive) Ui.Pause();
                return;
            }

            if (scanPath != null)
            {
                RunPathScan(scanPath);
                if (!nonInteractive) Ui.Pause();
                return;
            }

            if (showAutoStart || autoStartChange >= 0)
            {
                if (autoStartChange >= 0)
                {
                    bool ok = SetAutoStart(autoStartChange == 1);
                    bool state = AutoStartEnabled();
                    bool applied = ok && state == (autoStartChange == 1);
                    Ui.Write(applied
                        ? "  التشغيل التلقائي " + (state ? "مفعّل" : "معطّل") + "."
                        : "  تعذّر تغيير إعداد التشغيل التلقائي في السجل.",
                        applied ? ConsoleColor.Green : ConsoleColor.Yellow);
                    if (state) Ui.Write("  الأمر: " + AutoStartCommand(), ConsoleColor.DarkGray);
                }
                else
                {
                    bool state = AutoStartEnabled();
                    Ui.Write("  التشغيل التلقائي: " + (state ? "مفعّل" : "معطّل"),
                        state ? ConsoleColor.Green : ConsoleColor.Gray);
                    if (state) Ui.Write("  الأمر: " + AutoStartCommand(), ConsoleColor.DarkGray);
                }
                if (!nonInteractive) Ui.Pause();
                return;
            }

            if (showTask || taskChange >= 0)
            {
                if (taskChange >= 0)
                {
                    string note;
                    bool ok = SetScheduledTask(taskChange == 1, out note);
                    bool state = ScheduledTaskExists();
                    bool applied = ok && state == (taskChange == 1);
                    Ui.Write(applied
                        ? "  المهمة المجدولة " + (state ? "مفعّلة" : "معطّلة") + "."
                        : "  تعذّر تعديل المهمة المجدولة: " + note,
                        applied ? ConsoleColor.Green : ConsoleColor.Yellow);
                    if (state) Ui.Write("  المهمة: " + ScheduledTaskName + " (عند تسجيل الدخول بصلاحيات مرتفعة)",
                        ConsoleColor.DarkGray);
                }
                else
                {
                    bool state = ScheduledTaskExists();
                    Ui.Write("  المهمة المجدولة: " + (state ? "مفعّلة" : "معطّلة"),
                        state ? ConsoleColor.Green : ConsoleColor.Gray);
                    if (state) Ui.Write("  المهمة: " + ScheduledTaskName + " (عند تسجيل الدخول بصلاحيات مرتفعة)",
                        ConsoleColor.DarkGray);
                }
                if (!nonInteractive) Ui.Pause();
                return;
            }

            if (showService || serviceAction != 0)
            {
                if (serviceAction != 0)
                {
                    string note;
                    bool ok;

                    switch (serviceAction)
                    {
                        case 1: ok = ServiceHost.Install(out note); break;
                        case 2: ok = ServiceHost.Uninstall(out note); break;
                        case 3: ok = ServiceHost.StartService(out note); break;
                        default: ok = ServiceHost.StopService(out note); break;
                    }

                    if (!ok && !isElevated
                        && note.IndexOf("مسؤول", StringComparison.OrdinalIgnoreCase) < 0)
                        note = note + " (تلزم صلاحيات المسؤول)";

                    Ui.Write((ok ? "  " : "  تعذّر التنفيذ: ") + note,
                        ok ? ConsoleColor.Green : ConsoleColor.Yellow);

                    if (ok)
                        Ui.Write("  الحالة: " + ServiceHost.StatusText() + ".",
                            ConsoleColor.DarkGray);
                }
                else
                {
                    bool installed = ServiceHost.IsInstalled();
                    string state = ServiceHost.StatusText();

                    Ui.Write("  الخدمة " + ServiceHost.ServiceName + ": " + state,
                        state == "قيد التشغيل" ? ConsoleColor.Green : ConsoleColor.Gray);

                    if (installed)
                        Ui.Write("  بيانات الخدمة: %ProgramData%\\XwormKiller (السجلات والحجر)",
                            ConsoleColor.DarkGray);
                    else
                        Ui.Write("  التثبيت: --service-install (يتطلب مسؤولًا)",
                            ConsoleColor.DarkGray);
                }

                if (!nonInteractive) Ui.Pause();
                return;
            }

            if (dumpTaskXml)
            {
                string file, arguments;
                AutoStartParts(out file, out arguments);
                Ui.Write(TaskXml(file, arguments), ConsoleColor.Gray);
                return;
            }

            if (listQuarantineOnly)
            {
                ListQuarantine();
                if (!nonInteractive) Ui.Pause();
                return;
            }

            if (restoreSelector != null)
            {
                RestoreQuarantine(restoreSelector);
                if (!nonInteractive) Ui.Pause();
                return;
            }

            if (!modeSet)
            {
                if (nonInteractive) mode = ScanMode.Safe;   // без вопросов — ничего не трогаем
                else mode = PromptMode();
            }

            ExecuteScan();

            if (!nonInteractive) Ui.Pause();
        }

        // Общий конвейер проверки: используется и консолью, и окном.
        static void ExecuteScan()
        {
            Ui.Section("إعدادات الفحص");
            Ui.KeyValue("الوضع",
                mode == ScanMode.Safe ? "فحص وكشف" : "معالجة تلقائية للنتائج مرتفعة الخطورة",
                mode == ScanMode.Safe ? ConsoleColor.Green : ConsoleColor.Yellow);
            Ui.KeyValue("مستوى الفحص", fastMode ? "سريع" : "كامل", ConsoleColor.Gray);
            Ui.KeyValue("الصلاحيات", isElevated ? "مسؤول" : "مستخدم عادي، بعض الفحوص محدودة",
                isElevated ? ConsoleColor.Gray : ConsoleColor.Yellow);
            Ui.KeyValue("الحجر", quarantineDir, ConsoleColor.DarkGray);
            Ui.KeyValue("التقارير", logsDir, ConsoleColor.DarkGray);

            if (nonInteractive)
                Ui.Write("  تشغيل غير تفاعلي. تُحفظ النتائج في التقرير.", ConsoleColor.Yellow);
            if (!isElevated)
                Ui.Write("  يتطلب فحص HKLM والخدمات والمهام صلاحيات المسؤول.", ConsoleColor.Yellow);

            // Точка восстановления — только перед реальными изменениями.
            if (mode == ScanMode.Aggressive && makeRestorePoint)
            {
                if (!isElevated)
                {
                    Ui.StageSkip("نقطة الاستعادة", "تلزم صلاحيات المسؤول");
                }
                else
                {
                    Ui.Write("  جارٍ إنشاء نقطة استعادة…", ConsoleColor.DarkGray);
                    bool ok = TryCreateRestorePoint(out string note);
                    Ui.Write("  " + (ok ? "+ " : "! ") + note, ok ? ConsoleColor.Green : ConsoleColor.Yellow);
                }
            }

            var stages = BuildStages();
            if (!fastMode) stages.Add(("الملفات المؤقتة وبيانات التطبيقات", ScanSuspiciousFiles));
            else Ui.StageSkip("الملفات", "الفحص السريع يتخطى التحليل العميق للملفات");

            if (!fastMode) stages.Add(("البحث الإضافي في مجلدات المستخدم", ScanFallback));
            Ui.Section("الفحص");
            int total = stages.Count;
            for (int i = 0; i < total; i++)
            {
                var stage = stages[i];
                if (stage.Body == null) continue;

                Stopwatch sw = Stopwatch.StartNew();
                int before = CountFindings();
                try
                {
                    stage.Body();
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    scanIncomplete = true;
                    Ui.StageFail(i + 1, total, stage.Name, ex.Message);
                    Ui.RaiseStage(i + 1, total, stage.Name, -1);
                    continue;
                }
                sw.Stop();
                Ui.StageDone(i + 1, total, stage.Name, CountFindings() - before, sw.ElapsedMilliseconds);
                Ui.RaiseStage(i + 1, total, stage.Name, CountFindings());
            }

            PresentFindingsAndDecide();

            List<Finding> final;
            lock (findingsLock) final = allFindings.ToList();

            Ui.Summary(final, DateTime.Now - scanStarted);
            WriteReport();
        }

        static List<(string Name, Action Body)> BuildStages()
        {
            return new List<(string Name, Action Body)>
            {
                ("التشغيل التلقائي (السجل)", ScanAutorun),
                ("Active Setup", ScanActiveSetup),
                ("مجلدات التشغيل التلقائي", ScanStartupFolders),
                ("Winlogon / AppCertDlls", ScanWinlogonNotifyAndAppCert),
                ("IFEO / SilentProcessExit", ScanIfeo),
                ("الخدمات وبرامج التشغيل", ScanServices),
                ("المهام المجدولة", ScanScheduledTasks),
                ("اشتراكات WMI", ScanWmiPersistence),
                ("اختطاف تسجيل COM", ScanComHijacks),
                ("سياسات المتصفح", ScanBrowserPolicies),
                ("LSA / AppInit / Print", ScanDeepPersistence),
                ("استثناءات Defender", ScanDefenderExclusions),
                ("الوكيل واقترانات الملفات", ScanProxyAndAssociations),
                ("hosts", ScanHostsFile),
                ("العمليات", ScanProcesses),
                ("الشبكة", ScanNetwork),
            };
        }

        static void PrintHelp()
        {
            Ui.Help();
        }
    }

    // ========================================================================
    //                       NetworkInspector
    // ========================================================================
    static class NetworkInspector
    {
        // RAT-порты: убраны 8080, 3306, 3389, 5900 (легитимные).
        public static readonly int[] RatPorts =
        {
            1337, 4444, 5555, 6666, 7777, 8888, 9999,
            1604, 31337, 54321, 50000, 50001
        };

        public static List<NetConnection> GetConnections() => TcpTable.Read();

        public static bool IsRoutableRemote(string address) => Detection.PublicAddress(address);

        public static bool IsRatPort(int port)
        {
            for (int i = 0; i < RatPorts.Length; i++) if (RatPorts[i] == port) return true;
            return false;
        }
    }

    // ========================================================================
    //                       ThreatAnalyzer (умный)
    // ========================================================================
    enum ThreatLevel { Clean, Low, Suspicious, Malicious }

    class ThreatReport
    {
        public string Target = "";
        public int Score;
        public bool IsSigned;
        public string Publisher = "";
        public readonly List<string> Reasons = new List<string>();

        // Результат подтверждающих проверок (Confirm.cs). null — файл не
        // проходил их (низкий балл или быстрый режим).
        public Confirmation Confirmation;

        public FileVerdict Verdict
        {
            get
            {
                if (Confirmation != null) return Confirmation.Verdict;
                return Score >= 170 ? FileVerdict.Suspicious : FileVerdict.Clean;
            }
        }

        public bool WorthReporting
        {
            get
            {
                if (Confirmation != null) return Confirmation.WorthReporting;
                return Score >= 170;
            }
        }

        // Пороги подняты: реальный вирус >= 100, легитимный софт < 40.
        public ThreatLevel Level =>
            Score >= 100 ? ThreatLevel.Malicious :
            Score >= 60  ? ThreatLevel.Suspicious :
            Score >= 30  ? ThreatLevel.Low :
                           ThreatLevel.Clean;

        public void Add(int weight, string reason)
        {
            if (weight <= 0) return;
            Score += weight;
            Reasons.Add($"(+{weight}) {reason}");
        }

        // Копия: сетевой сканер дописывает свои баллы и не должен
        // портить закэшированный результат анализа процесса.
        public ThreatReport Copy()
        {
            var r = new ThreatReport { Target = Target, Score = Score, IsSigned = IsSigned, Publisher = Publisher };
            r.Reasons.AddRange(Reasons);
            r.Confirmation = Confirmation;
            return r;
        }
    }

    class ProcessMeta
    {
        public int Pid;
        public int ParentPid;
        public long Created;
        public string Name = "";
        public string ExecutablePath = "";
        public string CommandLine = "";
    }

    static class ThreatAnalyzer
    {
        // Всё, что мы считаем "высокоподозрительным" — реальные папки
        // пользователя, где обычно прячутся RAT. ProgramData/AppData/Temp
        // больше НЕ считаются подозрительными сами по себе — только в
        // сочетании с другими признаками.
        static readonly string[] HighlySuspiciousDirs =
        {
            "\\appdata\\local\\temp\\",
            "\\windows\\temp\\",
            "\\downloads\\",
            "\\public\\",
            "\\.cache\\"
        };

        // Подписи лежат в base64 (Sigs.cs): в exe нет открытых строк вида
        // "XWorm", из-за которых антивирусы принимали сканер за malware.
        static readonly string[] HighConfidenceSignatures = Sigs.HighConfidence;

        static readonly string[] LoaderIndicators =
        {
            "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
            "SetThreadContext", "ZwUnmapViewOfSection", "NtUnmapViewOfSection",
            "NtCreateThreadEx", "QueueUserAPC", "SetWindowsHookEx",
            "GetAsyncKeyState", "GetKeyState", "keybd_event",
            "AmsiScanBuffer", "EtwEventWrite", "BlockInput",
            "FromBase64String", "Assembly.Load", "GetProcAddress"
        };

        // Белый список папок: файлы отсюда не анализируются вообще.
        // Раньше здесь были слишком широкие подстроки (\dotnet\, \nvidia\,
        // \intel\, \microsoft\edge\), из-за которых malware мог спрятаться
        // в папке с таким именем. Теперь только конкретные каталоги.
        static readonly string[] WhitelistPathFragments =
        {
            @"\windows defender\",
            @"\windows\systemapps\",
            @"\windows\servicing\",
            @"\windows\winsxs\",
            @"\windows\assembly\",
            @"\windows\microsoft.net\",
            @"\windows\installer\",
            @"\windows\system32\driverstore\",
            @"\windowsapps\",
            @"\packages\microsoft.windows",
            @"\program files\windowsapps\",
            @"\programdata\microsoft\windows\apprepository\",
            @"\programdata\microsoft\windows defender\",
            @"\appdata\local\microsoft\onedrive\",
            @"\appdata\local\microsoft\edge\",
            @"\appdata\local\microsoft\edgeupdate\",
            @"\appdata\local\microsoft\teams\",
            @"\appdata\local\microsoft\vscode\",
            @"\appdata\local\programs\microsoft vs code\",
            @"\appdata\local\programs\python\",
            @"\appdata\local\programs\common\",
            @"\appdata\local\google\chrome\application\",
            @"\appdata\local\bravesoftware\",
            @"\appdata\local\programs\opera\",
            @"\appdata\local\mozilla firefox\",
            @"\appdata\local\discord\",
            @"\appdata\roaming\discord\",
            @"\appdata\roaming\telegram desktop\",
            @"\appdata\local\programs\steam\",
            @"\appdata\local\steam\",
            @"\temp\vbcscompiler\",
            @"\temp\devenv\",
            @"\temp\roslyn\",
            @"\temp\.net\",
            @"\appdata\local\temp\vs",
            @"\appdata\local\temp\nuget",
            @"\appdata\local\temp\microsoft",
            @"\appdata\local\temp\.net",
        };

        // Белый список подписчиков: файлы с подписью этих вендоров не считаем.
        static readonly string[] WhitelistedPublishers =
        {
            "microsoft",
            "google",
            "valve",
            "discord",
            "telegram",
            "adobe",
            "mozilla",
            "nvidia",
            "advanced micro devices",
            "realtek",
            "spotify",
            "slack",
            "apple",
            "amazon",
        };

        static readonly ConcurrentDictionary<string, KeyValuePair<DateTime, ThreatReport>> _fileCache
            = new ConcurrentDictionary<string, KeyValuePair<DateTime, ThreatReport>>(StringComparer.OrdinalIgnoreCase);
        static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(2);

        static readonly ConcurrentDictionary<string, KeyValuePair<DateTime, ThreatReport>> _procCache
            = new ConcurrentDictionary<string, KeyValuePair<DateTime, ThreatReport>>(StringComparer.Ordinal);
        static readonly TimeSpan ProcCacheTtl = TimeSpan.FromSeconds(20);

        // Путь процесса без исключений — нужен наблюдателю в реальном времени.
        internal static void ClearScanCaches()
        {
            _fileCache.Clear();
            _procCache.Clear();
            _sigCache.Clear();
        }

        public static string ProcessPath(Process proc)
        {
            return SafeMainModulePath(proc);
        }

        public static ThreatReport AnalyzeProcess(Process proc, ProcessMeta meta)
        {
            string key;
            try { key = proc.Id + ":" + proc.StartTime.Ticks; }
            catch { key = proc.Id + ":?"; }

            KeyValuePair<DateTime, ThreatReport> cached;
            if (_procCache.TryGetValue(key, out cached) && DateTime.UtcNow - cached.Key < ProcCacheTtl)
                return cached.Value;

            var report = new ThreatReport { Target = $"{proc.ProcessName} (PID {proc.Id})" };
            string lowerName = proc.ProcessName.ToLowerInvariant();

            // Одиночные "суспициозные" места НЕ считаем — только реальные признаки.
            string path = SafeMainModulePath(proc);
            if (!string.IsNullOrEmpty(path))
            {
                if (IsWhitelistedPath(path))
                {
                    // Файл в белом списке — не считаем вообще.
                    _procCache[key] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
                    return report;
                }

                var fr = AnalyzeFile(path);
                report.Score += fr.Score;
                report.Reasons.AddRange(fr.Reasons);
                report.IsSigned = fr.IsSigned;
                report.Publisher = fr.Publisher;

                // Маскировка: имя известной программы, но файл не подписан
                // и лежит в папке, куда может писать пользователь.
                if (!fr.IsSigned && IsUserWritablePath(path) && !IsTrustedSystemPath(path)
                    && IsMasqueradeName(lowerName))
                {
                    report.Add(70, $"الاسم '{lowerName}' يحاكي برنامجًا معروفًا والملف غير موقع: {path}");
                }
            }

            // Подмена системного процесса — серьёзный признак.
            if (IsCriticalName(lowerName) && !string.IsNullOrEmpty(path)
                && !IsTrustedSystemPath(path) && !IsWhitelistedPath(path))
            {
                report.Add(80, $"تعمل عملية تحمل اسم النظام '{lowerName}' من مسار غير معتاد: {path}");
            }

            // Загруженные модули: только если это НЕ доверенный путь
            // и НЕ сам Defender (он инжектится во всё — это норма).
            try
            {
                foreach (ProcessModule module in proc.Modules)
                {
                    string modPath = module.FileName ?? "";
                    if (string.IsNullOrEmpty(modPath)) continue;

                    // Пропускаем defender-движок и вообще системные dll.
                    if (modPath.ToLowerInvariant().Contains(@"\windows defender\")) continue;
                    if (IsWhitelistedPath(modPath)) continue;
                    if (IsTrustedSystemPath(modPath)) continue;

                    // Считаем только если это .dll из Temp/Downloads/Public.
                    string lower = modPath.ToLowerInvariant();
                    bool inHighlySuspicious =
                        lower.Contains(@"\windows\temp\") ||
                        lower.Contains(@"\downloads\") ||
                        lower.Contains(@"\public\");

                    if (inHighlySuspicious && lower.EndsWith(".dll"))
                    {
                        report.Add(40, $"حُمّلت وحدة من مسار يُستخدم كثيرًا لإخفاء الملفات: {module.FileName}");
                        break;
                    }
                }
            }
            catch { }

            if (meta != null && !string.IsNullOrEmpty(meta.CommandLine))
                AnalyzeCommandLine(lowerName, meta.CommandLine, report);

            if (meta != null && meta.ParentPid > 0)
                AnalyzeParent(lowerName, meta.ParentPid, report);

            if (_procCache.Count > 512)
                foreach (var k in _procCache.Keys.Take(128))
                {
                    KeyValuePair<DateTime, ThreatReport> tmp;
                    _procCache.TryRemove(k, out tmp);
                }

            _procCache[key] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
            return report;
        }

        // deep = null → глубина по текущему режиму сканера (fastMode).
        // Go и Rust дают большие статически слинкованные бинарники с высокой
        // энтропией и огромным оверлеем. Для них штрафы за «упаковку» не
        // применяем, иначе обычные утилиты выглядят как malware.
        internal static bool IsStaticallyLinked(string path)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete, 64 * 1024,
                           FileOptions.SequentialScan))
                {
                    int size = (int)Math.Min(fs.Length, 2 * 1024 * 1024);
                    if (size <= 0) return false;

                    var buffer = new byte[size];
                    int read = 0;
                    while (read < size)
                    {
                        int n = fs.Read(buffer, read, size - read);
                        if (n <= 0) break;
                        read += n;
                    }

                    string text = Encoding.Latin1.GetString(buffer, 0, read);
                    return text.IndexOf("go build id:", StringComparison.OrdinalIgnoreCase) >= 0
                        || text.IndexOf("runtime.goexit", StringComparison.OrdinalIgnoreCase) >= 0
                        || text.IndexOf("go1.", StringComparison.OrdinalIgnoreCase) >= 0
                        || text.IndexOf("rustc", StringComparison.OrdinalIgnoreCase) >= 0
                        || text.IndexOf("core::panicking", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            catch { return false; }
        }

        public static ThreatReport AnalyzeFile(string path, bool? deep = null)
        {
            bool deepScan = deep ?? !Program.fastMode;
            bool forceFresh = deep == true;   // наблюдатель: файл могли подменить
            KeyValuePair<DateTime, ThreatReport> entry;
            if (!forceFresh && _fileCache.TryGetValue(path, out entry)
                && DateTime.UtcNow - entry.Key < CacheTtl)
                return entry.Value;

            var report = new ThreatReport { Target = path };

            try
            {
                if (!File.Exists(path))
                {
                    _fileCache[path] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
                    return report;
                }

                // Белый список: файл в известной папке — не считаем.
                if (IsWhitelistedPath(path))
                {
                    _fileCache[path] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
                    return report;
                }

                // Файлы из Program Files / Windows — доверенные.
                if (IsTrustedSystemPath(path))
                {
                    _fileCache[path] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
                    return report;
                }

                Program.statFilesAnalyzed++;

                var info = new FileInfo(path);
                string lower = path.ToLowerInvariant();

                bool inHighlySuspicious =
                    lower.Contains(@"\appdata\local\temp\") ||
                    lower.Contains(@"\windows\temp\") ||
                    lower.Contains(@"\downloads\") ||
                    lower.Contains(@"\public\");

                // Локализационные dll не считаем (RoundedTB дал 170 записей).
                if (lower.EndsWith(".resources.dll") && info.Length < 200_000)
                {
                    _fileCache[path] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
                    return report;
                }

                // Проверяем подпись. Если подписано доверенным вендором и
                // цепочка подтверждена — выходим.
                string publisher = GetAuthenticodePublisher(path);
                report.Publisher = publisher;
                report.IsSigned = !string.IsNullOrEmpty(publisher);

                bool chainValid = report.IsSigned && IsSignatureChainValid(path);
                if (report.IsSigned && IsWhitelistedPublisher(publisher) && chainValid)
                {
                    _fileCache[path] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
                    return report;
                }

                // Имя издателя есть, а подпись не сходится — типичный признак
                // подделки или просроченного сертификата.
                if (report.IsSigned && !chainValid)
                    report.Add(45, "تعذّر التحقق من سلسلة التوقيع أو مدة صلاحيته");

                // С этого момента файл неподписанный ИЛИ подписан малоизвестным.
                bool isSigned = report.IsSigned && chainValid;
                bool isDotNet = IsDotNetAssembly(path);

                // Скрипты разбираем по тексту: у них нет PE-структуры и сигнатур.
                string ext = "";
                try { ext = Path.GetExtension(path).ToLowerInvariant(); } catch { }
                if (Array.IndexOf(ScriptExtensions, ext) >= 0)
                    AnalyzeScriptText(path, report);

                // Высокая энтропия — только если файл НЕ подписан.
                bool isPe = ext == ".exe" || ext == ".dll" || ext == ".scr" || ext == ".com" || ext == ".sys";
                bool staticLinked = isPe && IsStaticallyLinked(path);
                if (deepScan)
                {
                    double entropy = FileEntropy(path);
                    if (!isSigned && !staticLinked && entropy > 7.5)
                        report.Add(25, $"عشوائية البيانات مرتفعة جدًا ({entropy:F2})؛ قد تكون البيانات مضغوطة أو مشفّرة");
                    else if (!isSigned && entropy > 7.0 && isDotNet)
                        report.Add(15, $"عشوائية بيانات مرتفعة ({entropy:F2}) في ملف ‎.NET غير موقّع");

                    // Структура PE: упаковщики, W+X-секции, битый entry point.
                    if (isPe)
                        AnalyzePeSections(path, report);
                }

                // Сигнатуры XWorm: одна строка — слабое доказательство,
                // две и больше — уже серьёзно.
                // Название семейства берём из Sigs (base64): в exe не должно
                // быть открытых строк malware, иначе антивирус ругается на сканер.
                string family = Sigs.HighConfidence.Length > 0 ? Sigs.HighConfidence[0] : "RAT";
                List<string> xwormSigs = FindSignatures(path, HighConfidenceSignatures);
                if (xwormSigs.Count >= 2)
                    report.Add(75, $"عدد تطابقات توقيعات {family}: {xwormSigs.Count} ({string.Join(", ", xwormSigs.Take(4))})");
                else if (xwormSigs.Count == 1)
                    report.Add(25, $"تطابق توقيع واحد '{xwormSigs[0]}' ويحتاج إلى دليل آخر");

                // Loader-индикаторы: считаем только если файл не подписан
                // и лежит в "горячей" папке. Иначе это шум (VS Code, dotnet и т.д.).
                int loaderHits = FindSignatures(path, LoaderIndicators).Count;
                if (!isSigned && inHighlySuspicious && loaderHits >= 4)
                    report.Add(40, $"عدد مؤشرات برامج التحميل في ملف داخل مسار قابل للكتابة: {loaderHits}");
                else if (!isSigned && inHighlySuspicious && loaderHits >= 2)
                    report.Add(15, $"عدد مؤشرات برامج التحميل: {loaderHits}");

                // Свежий exe в Temp без подписи.
                if (!isSigned && inHighlySuspicious && isPe && info.Length < 2_000_000
                    && (DateTime.UtcNow - info.CreationTimeUtc) < TimeSpan.FromDays(2))
                {
                    report.Add(15, "ملف تنفيذي صغير أُنشئ حديثًا في مجلد مؤقت أو مجلد للمستخدم");
                }

                // Глубокая эвристика: импорты, строки, упаковщики, архивы,
                // документы Office, ярлыки, подмена расширения.
                DeepScan.Analyze(path, info, report, isPe, isDotNet, isSigned,
                    inHighlySuspicious, deepScan, staticLinked);

                // Подтверждение: структура файла, поведенческие комбинации,
                // контекст подписи. Только после трёх проверок ставится
                // "برمجية خبيثة محتملة", а не по одной сумме баллов.
                if (report.Score >= Confirm.ScoreToCheck)
                    report.Confirmation = Confirm.Judge(path, info, report, isPe, isDotNet,
                        isSigned, chainValid, inHighlySuspicious, staticLinked, deepScan);
                else
                    report.Confirmation = new Confirmation();

                if (report.Confirmation.WorthReporting)
                {
                    report.Reasons.Add("التقييم: " + report.Confirmation.Label
                        + " · مؤشرات قوية " + report.Confirmation.Strong
                        + "، الفحوص المستقلة " + report.Confirmation.Passes);
                    foreach (string note in report.Confirmation.Notes.Take(3))
                        report.Reasons.Add("الفحص: " + note);
                }
                else
                {
                    // Пригодится для блока «Почему вердикт низкий».
                    Program.NoteLowVerdict(report);
                }
            }
            catch { }

            if (_fileCache.Count > 2048)
                foreach (var k in _fileCache.Keys.Take(256))
                {
                    KeyValuePair<DateTime, ThreatReport> tmp;
                    _fileCache.TryRemove(k, out tmp);
                }

            _fileCache[path] = new KeyValuePair<DateTime, ThreatReport>(DateTime.UtcNow, report);
            return report;
        }

        public static bool IsWhitelistedPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string lower = path.ToLowerInvariant();
            foreach (var w in WhitelistPathFragments)
                if (lower.Contains(w)) return true;
            return false;
        }

        // Папки, куда обычный пользователь (и malware от его имени) может писать.
        public static bool IsUserWritablePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string lower = path.ToLowerInvariant();
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).ToLowerInvariant();
            if (!string.IsNullOrEmpty(profile) && lower.StartsWith(profile)) return true;
            return lower.Contains(@"\appdata\")
                || lower.Contains(@"\programdata\")
                || lower.Contains(@"\windows\temp\")
                || lower.Contains(@"\users\public\")
                || lower.Contains(@"\downloads\")
                || lower.Contains(@"\temp\")
                || lower.Contains(@"\desktop\");
        }

        static bool IsMasqueradeName(string lowerName)
        {
            switch (lowerName)
            {
                case "chrome":
                case "msedge":
                case "firefox":
                case "opera":
                case "brave":
                case "vivaldi":
                case "teams":
                case "discord":
                case "telegram":
                case "whatsapp":
                case "steam":
                case "onedrive":
                case "dropbox":
                case "skype":
                case "zoom":
                case "svchost":
                case "lsass":
                case "explorer":
                case "winlogon":
                case "services":
                case "csrss":
                case "smss":
                case "wininit":
                case "spoolsv":
                case "taskhostw":
                    return true;
                default: return false;
            }
        }

        static readonly string[] ScriptExtensions =
            { ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd" };

        internal static readonly string[] ScriptBadStrings =
        {
            "frombase64string", "downloadstring", "downloadfile", "invoke-expression", "iex(",
            "wscript.shell", "shell.application", "virtualalloc", "createremotethread",
            "reflection.assembly", "webclient", "start-process", "-windowstyle hidden",
            "-w hidden", "-encodedcommand", "mshta", "regsvr32", "bitsadmin", "certutil",
            "schtasks", "net user", "vssadmin"
        };

        static void AnalyzeScriptText(string path, ThreatReport report)
        {
            try
            {
                var info = new FileInfo(path);
                if (info.Length == 0 || info.Length > 2 * 1024 * 1024) return;

                string text = File.ReadAllText(path);
                string lower = text.ToLowerInvariant();

                int hits = 0;
                var found = new List<string>();
                foreach (var s in ScriptBadStrings)
                {
                    if (lower.Contains(s))
                    {
                        hits++;
                        if (found.Count < 6) found.Add(s);
                    }
                }

                if (hits >= 4)
                    report.Add(60, $"عدد مؤشرات التحميل في السكربت {hits}: {string.Join(", ", found)}");
                else if (hits == 3)
                    report.Add(45, $"ثلاثة تراكيب مشتبه بها في السكربت: {string.Join(", ", found)}");
                else if (hits == 2)
                    report.Add(25, $"تركيبان مشتبه بهما في السكربت: {string.Join(", ", found)}");
                else if (hits == 1)
                    report.Add(10, $"مؤشر في السكربت: {found[0]}");

                // Длинный base64-блок — типичный закодированный пейлоад.
                if (Regex.IsMatch(text, @"[A-Za-z0-9+/]{200,}={0,2}"))
                    report.Add(35, "كتلة Base64 طويلة في السكربت");

                if (Regex.IsMatch(lower, @"https?://\d{1,3}(\.\d{1,3}){3}"))
                    report.Add(25, "السكربت يتصل بعنوان IP عبر HTTP");
            }
            catch { }
        }

        static bool IsWhitelistedPublisher(string publisher)
        {
            if (string.IsNullOrEmpty(publisher)) return false;
            string lower = publisher.ToLowerInvariant();
            foreach (var p in WhitelistedPublishers)
                if (lower.Contains(p)) return true;
            return false;
        }

        // Публичная обёртка: нужна проверке драйверов.
        public static bool HasTrustedSignature(string path)
        {
            return IsWhitelistedPublisher(GetAuthenticodePublisher(path)) && IsSignatureChainValid(path);
        }

        // ------------------------------------------------------------------
        //          Проверка цепочки подписи (WinVerifyTrust, offline)
        //          Структуры и P/Invoke объявлены ниже (общие для модуля).
        // ------------------------------------------------------------------
        static readonly ConcurrentDictionary<string, bool> _sigCache =
            new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        public static bool IsSignatureChainValid(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            FileInfo fi;
            try { fi = new FileInfo(path); if (!fi.Exists) return false; }
            catch { return false; }

            string key = fi.FullName + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
            bool cached;
            if (_sigCache.TryGetValue(key, out cached)) return cached;

            bool ok = VerifyTrust(path);
            _sigCache[key] = ok;
            return ok;
        }

        static bool VerifyTrust(string path)
        {
            IntPtr filePtr = IntPtr.Zero, dataPtr = IntPtr.Zero;
            try
            {
                var fileInfo = new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                    pcwszFilePath = path
                };
                filePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, filePtr, false);

                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = 2,            // WTD_UI_NONE
                    fdwRevocationChecks = 0,   // WTD_REVOKE_NONE
                    dwUnionChoice = 1,         // WTD_CHOICE_FILE
                    pFile = filePtr,
                    dwStateAction = 1,         // WTD_STATEACTION_VERIFY
                    dwProvFlags = 0x1010       // offline: cache-only + no revocation
                };
                dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
                Marshal.StructureToPtr(data, dataPtr, false);

                Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                uint result = WinVerifyTrust(IntPtr.Zero, action, dataPtr);

                data.dwStateAction = WTD_STATEACTION_CLOSE;
                Marshal.StructureToPtr(data, dataPtr, false);
                try { WinVerifyTrust(IntPtr.Zero, action, dataPtr); } catch { }

                return result == 0;
            }
            catch { return false; }
            finally
            {
                if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
                if (filePtr != IntPtr.Zero) Marshal.FreeHGlobal(filePtr);
            }
        }

        static void AnalyzeCommandLine(string procName, string cmd, ThreatReport report)
        {
            string lower = cmd.ToLowerInvariant();
            if (procName == "powershell" || procName == "pwsh")
            {
                if (lower.Contains("-enc") || lower.Contains("-encodedcommand") || lower.Contains(" -e "))
                    report.Add(50, "شُغّل PowerShell بأمر مرمّز");
                if (lower.Contains("frombase64string") || lower.Contains("downloadstring") ||
                    lower.Contains("invoke-expression") || lower.Contains("iex(") || lower.Contains("iex "))
                    report.Add(40, "يتضمن أمر PowerShell تنزيل محتوى وتشغيله");
                if (lower.Contains("-w hidden") || lower.Contains("-windowstyle hidden") || lower.Contains("-nop"))
                    report.Add(20, "شُغّل PowerShell في الخلفية أو دون ملف تعريف");
            }
            if (procName == "msbuild" && (lower.Contains(".csproj") || lower.Contains(".xml") || lower.Contains("temp")))
                report.Add(45, "شُغّل MSBuild باستخدام مشروع خارجي");

            if (procName == "mshta" || procName == "wscript" || procName == "cscript" ||
                procName == "regsvr32" || procName == "rundll32")
            {
                if (lower.Contains("http") || lower.Contains("javascript:") || lower.Contains("vbscript:") ||
                    lower.Contains("scrobj") || lower.Contains("appdata") || lower.Contains("temp"))
                    report.Add(45, $"{procName} executing remote/temporary content (LOLBin abuse)");
            }
        }

        static void AnalyzeParent(string childName, int parentPid, ThreatReport report)
        {
            string parentName;
            try { parentName = Process.GetProcessById(parentPid).ProcessName.ToLowerInvariant(); }
            catch { return; }

            string[] docApps = { "winword", "excel", "powerpnt", "outlook", "onenote", "acrord32", "acrobat", "wordpad" };
            string[] scriptHosts = { "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "regsvr32", "rundll32", "msbuild", "installutil", "certutil" };

            bool parentIsDoc = Array.IndexOf(docApps, parentName) >= 0;
            bool childIsScriptHost = Array.IndexOf(scriptHosts, childName) >= 0;

            if (parentIsDoc && childIsScriptHost)
                report.Add(60, $"شغّل تطبيق المستندات '{parentName}' مفسّر البرامج النصية '{childName}'");
        }

        // Эвристика по структуре PE. Не заменяет антивирус, но ловит
        // упакованные/самомодифицирующиеся сборки, которые не дают
        // сигнатур и выглядят «чистыми» для энтропии.
        static void AnalyzePeSections(string path, ThreatReport report)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var br = new BinaryReader(fs))
                {
                    if (fs.Length < 0x200) return;
                    if (br.ReadUInt16() != 0x5A4D) return;   // MZ

                    fs.Position = 0x3C;
                    int pe = br.ReadInt32();
                    if (pe <= 0 || pe + 24 > fs.Length) return;

                    fs.Position = pe;
                    if (br.ReadUInt32() != 0x00004550) return;   // PE\0\0

                    br.ReadUInt16();                 // machine
                    int sectionCount = br.ReadUInt16();
                    br.ReadUInt32(); br.ReadUInt32(); br.ReadUInt32();
                    int optSize = br.ReadUInt16();
                    br.ReadUInt16();

                    int optStart = pe + 24;
                    if (optSize <= 0 || optStart + optSize > fs.Length) return;

                    fs.Position = optStart;
                    ushort magic = br.ReadUInt16();
                    if (magic != 0x10B && magic != 0x20B) return;

                    fs.Position = optStart + 16;
                    uint entryPoint = br.ReadUInt32();

                    int secStart = optStart + optSize;
                    if (sectionCount <= 0 || sectionCount > 96 || secStart + sectionCount * 40 > fs.Length) return;

                    bool writableExec = false, upx = false, emptyExec = false, hasExec = false;
                    bool entryInsideSection = false;
                    var names = new List<string>();

                    for (int i = 0; i < sectionCount; i++)
                    {
                        fs.Position = secStart + i * 40;

                        string name = Encoding.ASCII.GetString(br.ReadBytes(8)).TrimEnd('\0');
                        uint virtualSize = br.ReadUInt32();
                        uint virtualAddress = br.ReadUInt32();
                        uint rawSize = br.ReadUInt32();
                        br.ReadUInt32();                     // PointerToRawData
                        br.ReadUInt32(); br.ReadUInt32();     // relocations / line numbers
                        br.ReadUInt16(); br.ReadUInt16();     // counts
                        uint characteristics = br.ReadUInt32();

                        if (names.Count < 10) names.Add(string.IsNullOrEmpty(name) ? "?" : name);

                        bool isExec = (characteristics & 0x20000000) != 0;
                        bool isWrite = (characteristics & 0x80000000) != 0;
                        uint span = Math.Max(virtualSize, rawSize);

                        if (isExec)
                        {
                            hasExec = true;
                            if (isWrite) writableExec = true;
                            if (rawSize == 0) emptyExec = true;
                        }
                        if (entryPoint != 0 && entryPoint >= virtualAddress && entryPoint < virtualAddress + Math.Max(span, 1u))
                            entryInsideSection = true;

                        if (name.StartsWith("UPX", StringComparison.OrdinalIgnoreCase)) upx = true;
                    }

                    if (upx)
                        report.Add(35, "ملف PE مضغوط باستخدام UPX (الأقسام: " + string.Join(", ", names) + ")");
                    if (writableExec)
                        report.Add(35, "قسم PE قابل للكتابة والتنفيذ معًا");
                    if (hasExec && entryPoint != 0 && !entryInsideSection)
                        report.Add(30, "نقطة دخول ملف PE خارج الأقسام التنفيذية");
                    if (emptyExec)
                        report.Add(20, "قسم PE تنفيذي فارغ");
                }
            }
            catch { }
        }

        static double FileEntropy(string path)
        {
            try
            {
                const int cap = 4 * 1024 * 1024;
                var counts = new long[256];
                long total = 0;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    var buf = new byte[64 * 1024];
                    int read;
                    while (total < cap && (read = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        for (int i = 0; i < read; i++) counts[buf[i]]++;
                        total += read;
                    }
                }
                if (total == 0) return 0;
                double e = 0;
                for (int i = 0; i < 256; i++)
                {
                    if (counts[i] == 0) continue;
                    double p = (double)counts[i] / total;
                    e -= p * Math.Log(p, 2);
                }
                return e;
            }
            catch { return 0; }
        }

        static bool IsDotNetAssembly(string path)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var br = new BinaryReader(fs))
                {
                    if (fs.Length < 0x40) return false;
                    fs.Position = 0x3C;
                    int peOffset = br.ReadInt32();
                    if (peOffset <= 0 || peOffset > fs.Length - 4) return false;
                    fs.Position = peOffset;
                    if (br.ReadUInt32() != 0x00004550) return false;
                    fs.Position = peOffset + 4;
                    br.ReadUInt16();
                    fs.Position += 2 + 12 + 2 + 2;
                    ushort magic = br.ReadUInt16();
                    bool isPE32Plus = magic == 0x20B;
                    int ddo = peOffset + 24 + (isPE32Plus ? 112 : 96);
                    fs.Position = ddo + 14 * 8;
                    if (fs.Position + 8 > fs.Length) return false;
                    uint comRva = br.ReadUInt32();
                    uint comSize = br.ReadUInt32();
                    return comRva != 0 && comSize != 0;
                }
            }
            catch { return false; }
        }

        // Возвращает имя подписчика или "".
        internal static string GetAuthenticodePublisher(string path)
        {
            try
            {
                var fi = new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                    pcwszFilePath = path,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };

                IntPtr pFileInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                IntPtr pData = IntPtr.Zero;
                try
                {
                    Marshal.StructureToPtr(fi, pFileInfo, false);

                    var data = new WINTRUST_DATA
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                        dwUIChoice = WTD_UI_NONE,
                        fdwRevocationChecks = WTD_REVOKE_NONE,
                        dwUnionChoice = WTD_CHOICE_FILE,
                        pFile = pFileInfo,
                        dwStateAction = WTD_STATEACTION_VERIFY,
                        dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL
                    };
                    pData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
                    Marshal.StructureToPtr(data, pData, false);

                    uint result = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);

                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    Marshal.StructureToPtr(data, pData, true);
                    WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);

                    if (result != 0) return "";

                    // Пытаемся вытащить издателя через WinVerifyTrust subject.
                    // Для простоты: используем стандартный API через X509Certificate.
                    try
                    {
                        var cert = System.Security.Cryptography.X509Certificates
                            .X509Certificate.CreateFromSignedFile(path);
                        string subject = cert.Subject;
                        // Subject: "CN=Microsoft Corporation, O=Microsoft Corporation, ..."
                        int cnIdx = subject.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
                        if (cnIdx >= 0)
                        {
                            string sub = subject.Substring(cnIdx + 3);
                            int comma = sub.IndexOf(',');
                            if (comma > 0) sub = sub.Substring(0, comma);
                            return sub.Trim();
                        }
                        return subject;
                    }
                    catch { return ""; }
                }
                finally
                {
                    if (pData != IntPtr.Zero) Marshal.FreeHGlobal(pData);
                    Marshal.FreeHGlobal(pFileInfo);
                }
            }
            catch { return ""; }
        }

        static List<string> FindSignatures(string path, string[] signatures)
        {
            var hits = new List<string>();
            try
            {
                var info = new FileInfo(path);
                if (info.Length <= 0) return hits;

                // 16 МБ хватает для строк .NET-метаданных и экономит память
                // при параллельном сканировании.
                int bufSize = (int)Math.Min(info.Length, 16 * 1024 * 1024);
                byte[] buffer = new byte[bufSize];
                int read = 0;

                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, FileOptions.SequentialScan))
                {
                    while (read < buffer.Length)
                    {
                        int n = fs.Read(buffer, read, buffer.Length - read);
                        if (n <= 0) break;
                        read += n;
                    }
                }

                string ascii = Encoding.ASCII.GetString(buffer, 0, read);
                string unicode = Encoding.Unicode.GetString(buffer, 0, read);
                foreach (var sig in signatures)
                {
                    if (ascii.IndexOf(sig, StringComparison.Ordinal) >= 0 ||
                        unicode.IndexOf(sig, StringComparison.Ordinal) >= 0)
                        hits.Add(sig);
                }
            }
            catch { }
            return hits;
        }

        static string SafeMainModulePath(Process proc)
        {
            try { return proc.MainModule?.FileName ?? ""; }
            catch { return ""; }
        }

        public static bool LooksHighlySuspicious(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string lower = path.ToLowerInvariant();
            foreach (var d in HighlySuspiciousDirs) if (lower.Contains(d)) return true;
            return false;
        }

        public static bool IsTrustedSystemPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string lower = path.ToLowerInvariant();
            return lower.StartsWith(@"c:\windows\system32\")
                || lower.StartsWith(@"c:\windows\syswow64\")
                || lower == @"c:\windows\explorer.exe"
                || lower.StartsWith(@"c:\program files\")
                || lower.StartsWith(@"c:\program files (x86)\");
        }

        static bool IsCriticalName(string n)
        {
            switch (n)
            {
                case "svchost":
                case "explorer":
                case "msbuild":
                case "lsass":
                case "csrss":
                case "winlogon":
                case "services":
                case "smss":
                case "wininit":
                    return true;
                default: return false;
            }
        }

        public static Dictionary<int, ProcessMeta> SnapshotProcesses(bool includeCommandLine = true)
        {
            var map = new Dictionary<int, ProcessMeta>();
            try
            {
                string columns = "ProcessId, ParentProcessId, Name, ExecutablePath, CreationDate";
                if (includeCommandLine) columns += ", CommandLine";
                using (var searcher = new ManagementObjectSearcher($"SELECT {columns} FROM Win32_Process"))
                using (var instances = searcher.Get())
                {
                    foreach (var o in instances)
                    {
                        using var instance = o;
                        try
                        {
                            var meta = new ProcessMeta
                            {
                                Pid = ToInt(o["ProcessId"]),
                                ParentPid = ToInt(o["ParentProcessId"]),
                                Name = o["Name"]?.ToString() ?? "",
                                ExecutablePath = o["ExecutablePath"]?.ToString() ?? "",
                                CommandLine = includeCommandLine ? o["CommandLine"]?.ToString() ?? "" : ""
                            };
                            try { meta.Created = ManagementDateTimeConverter.ToDateTime(o["CreationDate"].ToString()).Ticks; }
                            catch { }
                            if (meta.Pid > 0) map[meta.Pid] = meta;
                        }
                        catch { }
                    }
                }
            }
            catch { }
            foreach (var m in map.Values)
                if (map.TryGetValue(m.ParentPid, out var parent))
                    m.ParentPid = Detection.Parent(m.Pid, m.ParentPid, m.Created, parent.Created);
            return map;
        }

        static int ToInt(object o)
        {
            try { return o == null ? 0 : Convert.ToInt32(o); }
            catch { return 0; }
        }

        static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        const uint WTD_UI_NONE = 2;
        const uint WTD_REVOKE_NONE = 0;
        const uint WTD_CHOICE_FILE = 1;
        const uint WTD_STATEACTION_VERIFY = 1;
        const uint WTD_STATEACTION_CLOSE = 2;
        const uint WTD_SAFER_FLAG = 0x100;
        const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
        static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            [MarshalAs(UnmanagedType.LPWStr)] public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }
    }

    // ========================================================================
    //                       DeepProtection (маркеры)
    // ========================================================================
    static class DeepProtection
    {
        public static readonly string[] ScriptMarkers =
        {
            "xworm", "frombase64string", "downloadstring", "downloadfile",
            "invoke-expression", "iex(", "iex ", "-enc", "-encodedcommand",
            "shellcode", "virtualalloc", "createthread", "reflection.assembly",
            "webclient", "wscript.shell", "powershell -", "mshta", "regsvr32 /i"
        };
    }

    // ========================================================================
    //                 Ui — адаптивный консольный интерфейс
    // ------------------------------------------------------------------------
    // Все строки подгоняются под текущую ширину окна. Ширина читается при
    // каждой записи, поэтому окно можно растягивать/сжимать во время работы.
    // ========================================================================
    static class Ui
    {
        static bool ascii;
        static bool colorEnabled = true;

        // Окно задаёт свою ширину (в символах) — переносы совпадают с логом.
        internal static int ForceWidth = 0;

        // Куда сообщать о прогрессе этапов (GUI).
        internal static Action<int, int, string, int> StageSink;

        internal static void RaiseStage(int index, int total, string name, int found)
        {
            try { StageSink?.Invoke(index, total, name, found); } catch { }
        }

        internal static void Init(bool useAscii)
        {
            ascii = useAscii;
            try
            {
                // UTF-8 нужен всегда: без него кириллица, рамки и «•» в
                // перенаправленном выводе превращаются в управляющие байты.
                Console.OutputEncoding = new UTF8Encoding(false);
                if (!Console.IsOutputRedirected)
                    Console.CursorVisible = true;
            }
            catch { }
            try { colorEnabled = !Console.IsOutputRedirected; } catch { }
        }

        // Ширина, в которую гарантированно влезает строка. Не даём уйти
        // в бесконечность на 4K-мониторе и не разваливаемся в узком окне.
        internal static int Width
        {
            get
            {
                if (ForceWidth > 0) return ForceWidth;

                int w = 100;
                try
                {
                    string forced = Environment.GetEnvironmentVariable("XK_WIDTH");
                    if (int.TryParse(forced, out int fw) && fw > 0)
                        w = fw;
                    else if (!Console.IsOutputRedirected)
                    {
                        int cw = Console.WindowWidth;
                        if (cw > 0) w = cw;
                    }
                }
                catch { }
                return Math.Max(30, Math.Min(w - 2, 100));
            }
        }

        static void SetColor(ConsoleColor c) { if (colorEnabled) Console.ForegroundColor = c; }
        static void ResetColor() { if (colorEnabled) Console.ResetColor(); }

        // ------------------------------------------------------------------
        //                          Перенос текста
        // ------------------------------------------------------------------
        internal static List<string> Wrap(string text, int width)
        {
            var result = new List<string>();
            if (width < 8) width = 8;
            if (text == null) { result.Add(""); return result; }

            // В ASCII-режиме типографика не должна просачиваться ни через
            // KeyValue, ни через Section, ни через Wrap.
            text = ToAscii(text);
            text = text.Replace("\t", "    ").Replace("\r", "");
            foreach (string para in text.Split('\n'))
            {
                if (para.Length == 0) { result.Add(""); continue; }

                int start = 0;
                while (start < para.Length)
                {
                    int len = Math.Min(width, para.Length - start);

                    // Если слово заканчивается ровно на границе — включаем его
                    // целиком, иначе получается «записываютс / я».
                    if (start + len < para.Length && para[start + len] == ' ' && len < width)
                        len++;

                    if (start + len < para.Length)
                    {
                        int cut = para.LastIndexOf(' ', start + len - 1, len);
                        if (cut > start + Math.Max(4, width / 3))
                            len = cut - start;
                        else
                        {
                            // Длинный токен без пробелов (путь, URL, base64).
                            // Рвём по разделителю, а не посреди слова.
                            // Приоритет: \ и / (путь), потом - _ = , :, потом .
                            int from = start + Math.Max(6, width / 2);
                            int to = start + len - 1;
                            int at = -1;

                            for (int p = to; p >= from && at < 0; p--)
                                if (para[p] == '\\' || para[p] == '/') at = p;

                            for (int p = to; p >= from && at < 0; p--)
                            {
                                char ch = para[p];
                                if (ch == '_' || ch == '-' || ch == '=' || ch == ',' || ch == ':')
                                    at = p;
                            }

                            for (int p = to; p >= from && at < 0; p--)
                            {
                                if (para[p] != '.') continue;
                                // Не рвём «1.10.2» и «v4.2» между цифрами.
                                bool betweenDigits = p > 0 && p + 1 < para.Length
                                    && char.IsDigit(para[p - 1]) && char.IsDigit(para[p + 1]);
                                if (!betweenDigits) at = p;
                            }

                            if (at >= start) len = at + 1 - start;
                        }
                    }
                    string chunk = para.Substring(start, len).TrimEnd();
                    if (chunk.Length > 0) result.Add(chunk);
                    start += len;
                    while (start < para.Length && para[start] == ' ') start++;
                }
            }
            if (result.Count == 0) result.Add("");
            return result;
        }

        // ASCII-режим для старых консолей: типографику меняем на безопасные
        // символы, а не выкидываем текст.
        internal static string ToAscii(string s)
        {
            if (string.IsNullOrEmpty(s) || !ascii) return s ?? "";
            var sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                switch (c)
                {
                    case '·': sb.Append('-'); break;
                    case '•': sb.Append('*'); break;
                    case '→': sb.Append('>'); break;
                    case '←': sb.Append('<'); break;
                    case '—':
                    case '–': sb.Append('-'); break;
                    case '«':
                    case '»': sb.Append('"'); break;
                    case '…': sb.Append("..."); break;
                    case '№': sb.Append('N'); break;
                    case '░': break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        static string Cut(string s, int max)
        {
            if (string.IsNullOrEmpty(s) || max <= 0) return "";
            if (s.Length <= max) return s;
            if (max <= 3) return s.Substring(0, max);
            return s.Substring(0, max - 3) + "...";
        }

        static string Plural(int n, string one, string few, string many)
        {
            int mod100 = n % 100, mod10 = n % 10;
            if (mod100 >= 11 && mod100 <= 14) return many;
            if (mod10 == 1) return one;
            if (mod10 >= 2 && mod10 <= 4) return few;
            return many;
        }

        // ------------------------------------------------------------------
        //                          Базовый вывод
        // ------------------------------------------------------------------
        internal static void Write(string text, ConsoleColor color)
        {
            // Сохраняем отступ: иначе вторая строка переноса «съезжает» к
            // левому краю и абзац выглядит рваным.
            if (text == null) text = "";
            int indent = 0;
            while (indent < text.Length && text[indent] == ' ') indent++;
            if (indent > 0) text = text.Substring(indent);
            WriteIndented(indent, ToAscii(text), color);
        }

        internal static void WriteIndented(int indent, string text, ConsoleColor color)
        {
            int w = Width;
            indent = Math.Max(0, Math.Min(indent, w - 12));
            string pad = new string(' ', indent);
            var lines = Wrap(ToAscii(text), w - indent);

            lock (Program.consoleLock)
            {
                SetColor(color);
                foreach (var line in lines)
                    Console.WriteLine(line.Length == 0 ? "" : pad + line);
                ResetColor();
            }
        }

        internal static void Rule()
        {
            string line = new string(ascii ? '-' : '─', Width);
            lock (Program.consoleLock)
            {
                SetColor(ConsoleColor.DarkGray);
                Console.WriteLine(line);
                ResetColor();
            }
        }

        internal static void Section(string title)
        {
            int w = Width;
            string lead = ascii ? "-- " : "── ";
            string t = Cut(ToAscii(title), Math.Max(4, w - lead.Length - 6));
            string rest = new string(ascii ? '-' : '─', Math.Max(2, w - lead.Length - t.Length - 2));

            lock (Program.consoleLock)
            {
                Console.WriteLine();
                SetColor(ConsoleColor.Cyan);
                Console.WriteLine(lead + t + " " + rest);
                ResetColor();
            }
        }

        // Заголовок записи вида «[3] длинное имя файла»: продолжение
        // выравнивается по тексту, а не уезжает к левому краю.
        internal static void EntryTitle(int number, string title)
        {
            string head = "[" + number + "] ";
            var lines = Wrap(title, Math.Max(8, Width - head.Length));
            lock (Program.consoleLock)
            {
                SetColor(ConsoleColor.Cyan);
                Console.WriteLine(head + lines[0]);
                if (lines.Count > 1)
                {
                    SetColor(ConsoleColor.Gray);
                    string pad = new string(' ', head.Length);
                    for (int i = 1; i < lines.Count; i++)
                        Console.WriteLine(pad + lines[i]);
                }
                ResetColor();
            }
        }

        internal static void KeyValue(string key, string value, ConsoleColor valueColor = ConsoleColor.Gray)
        {
            int w = Width;
            const int kw = 20;   // фиксированная колонка — описания выровнены
            string prefix = "  " + key.PadRight(kw) + "  ";

            if (w - prefix.Length < 24)
            {
                Write("  " + key, ConsoleColor.DarkGray);
                WriteIndented(4, value, valueColor);
                return;
            }

            var lines = Wrap(value, w - prefix.Length);
            lock (Program.consoleLock)
            {
                SetColor(ConsoleColor.DarkGray);
                Console.Write(prefix);
                SetColor(valueColor);
                Console.WriteLine(lines[0]);
                ResetColor();
                for (int i = 1; i < lines.Count; i++)
                    Console.WriteLine(new string(' ', prefix.Length) + lines[i]);
            }
        }

        internal static string Ask(string prompt)
        {
            lock (Program.consoleLock)
            {
                Console.WriteLine();
                SetColor(ConsoleColor.Cyan);
                Console.Write("  " + Cut(prompt, Math.Max(10, Width - 4)) + " ");
                ResetColor();
            }
            try { return Console.ReadLine() ?? ""; } catch { return ""; }
        }

        internal static void Pause()
        {
            // В скриптах/перенаправленном вводе пауза только мешает.
            try { if (Console.IsInputRedirected) return; } catch { return; }

            Console.WriteLine();
            Write("  اضغط أي مفتاح للخروج…", ConsoleColor.DarkGray);
            try { Console.ReadKey(true); } catch { }
        }

        // ------------------------------------------------------------------
        //                          Оценка и баннер
        // ------------------------------------------------------------------
        internal static ConsoleColor ScoreColor(int score)
        {
            if (score >= 100) return ConsoleColor.Red;
            if (score >= 80) return ConsoleColor.Yellow;
            return ConsoleColor.DarkYellow;
        }

        internal static string ScoreBar(int score, int cells)
        {
            if (cells <= 0) return "";
            score = Math.Max(0, Math.Min(100, score));
            int filled = (int)Math.Round(score / 100.0 * cells);
            char on = ascii ? '#' : '█';
            char off = ascii ? '-' : '░';
            return new string(on, filled) + new string(off, cells - filled);
        }

        internal static string VerdictLabel(FileVerdict verdict)
        {
            switch (verdict)
            {
                case FileVerdict.Malware:    return "برمجية خبيثة محتملة";
                case FileVerdict.Suspicious: return "مشتبه به";
                case FileVerdict.Low:        return "خطورة منخفضة";
                default:                     return "سليم";
            }
        }

        internal static string KindName(FindingKind kind)
        {
            switch (kind)
            {
                case FindingKind.RuleMatch:         return "YARA";
                case FindingKind.Process:           return "عملية";
                case FindingKind.File:              return "الملف";
                case FindingKind.RegistryValue:     return "السجل";
                case FindingKind.ScheduledTask:     return "مهمة";
                case FindingKind.StartupEntry:      return "التشغيل التلقائي";
                case FindingKind.WmiConsumer:       return "WMI";
                case FindingKind.NetworkConnection: return "الشبكة";
                case FindingKind.Service:           return "خدمة";
                case FindingKind.Driver:            return "برنامج تشغيل";
                case FindingKind.DefenderExclusion: return "Defender";
                case FindingKind.HostsEntry:        return "hosts";
                case FindingKind.ComHijack:         return "COM";
                case FindingKind.BrowserPolicy:     return "المتصفح";
                default:                            return kind.ToString();
            }
        }

        internal static void Banner()
        {
            int w = Math.Min(Width, 76);
            string[] msg =
            {
                "XwormKiller  " + Program.AppVersion,
                "كشف وسائل التشغيل التلقائي وأحصنة طروادة واختطاف إعدادات النظام"
            };

            if (w < 34)
            {
                Write("XwormKiller " + Program.AppVersion, ConsoleColor.Cyan);
                return;
            }

            int inner = w - 4;
            var body = new List<string>();
            foreach (var m in msg) body.AddRange(Wrap(m, inner - 2));

            string tl = ascii ? "+" : "┌";
            string tr = ascii ? "+" : "┐";
            string bl = ascii ? "+" : "└";
            string br = ascii ? "+" : "┘";
            string hz = new string(ascii ? '-' : '─', inner);
            string vt = ascii ? "|" : "│";

            lock (Program.consoleLock)
            {
                Console.WriteLine();
                SetColor(ConsoleColor.DarkCyan);
                Console.WriteLine("  " + tl + hz + tr);
                for (int i = 0; i < body.Count; i++)
                {
                    Console.Write("  " + vt + " ");
                    SetColor(i == 0 ? ConsoleColor.Cyan : ConsoleColor.Gray);
                    Console.Write(body[i].PadRight(inner - 2));
                    SetColor(ConsoleColor.DarkCyan);
                    Console.WriteLine(" " + vt);
                }
                Console.WriteLine("  " + bl + hz + br);
                ResetColor();
            }
        }

        // ------------------------------------------------------------------
        //                          Этапы сканирования
        // ------------------------------------------------------------------
        internal static void StageDone(int index, int total, string name, int found, long ms)
        {
            int w = Width;
            string num = $"[{index,2}/{total}]";
            string count = found > 0
                ? found + " " + Plural(found, "نتيجة", "نتائج", "نتائج")
                : "سليم";

            // В узком окне время убираем: название этапа важнее.
            bool withTime = w >= 52;
            string tail = withTime ? $"{count}  {ms / 1000.0:0.0} ث" : count;

            int prefixLen = 2 + num.Length + 1;
            string pad = new string(' ', prefixLen);
            int spaceForName = w - prefixLen - 1 - tail.Length;

            lock (Program.consoleLock)
            {
                // Не влезает — печатаем название отдельной строкой, статус
                // ниже. Лучше две честные строки, чем «Задачи пла...».
                if (spaceForName < name.Length)
                {
                    var nameLines = Wrap(name, Math.Max(8, w - prefixLen));
                    SetColor(ConsoleColor.DarkGray);
                    Console.Write("  " + num + " ");
                    SetColor(ConsoleColor.Gray);
                    Console.WriteLine(nameLines[0]);
                    SetColor(ConsoleColor.DarkGray);
                    for (int i = 1; i < nameLines.Count; i++)
                        Console.WriteLine(pad + nameLines[i]);
                    SetColor(found > 0 ? ConsoleColor.Yellow : ConsoleColor.Green);
                    Console.WriteLine(pad + tail);
                    ResetColor();
                    return;
                }

                string dots = spaceForName - name.Length >= 4
                    ? " " + new string(ascii ? '.' : '·', spaceForName - name.Length - 1)
                    : "";

                SetColor(ConsoleColor.DarkGray);
                Console.Write("  " + num + " ");
                SetColor(ConsoleColor.Gray);
                Console.Write(name);
                SetColor(ConsoleColor.DarkGray);
                Console.Write(dots);
                SetColor(found > 0 ? ConsoleColor.Yellow : ConsoleColor.Green);
                Console.Write(" " + count);
                if (withTime)
                {
                    SetColor(ConsoleColor.DarkGray);
                    Console.Write($"  {ms / 1000.0:0.0} ث");
                }
                Console.WriteLine();
                ResetColor();
            }
        }

        internal static void StageFail(int index, int total, string name, string error)
        {
            string head = $"  [{index,2}/{total}] {name} — خطأ: ";
            WriteIndented(0, head + error, ConsoleColor.Yellow);
        }

        internal static void StageSkip(string name, string reason)
        {
            Write($"   · {name}: {reason}", ConsoleColor.DarkGray);
        }

        // ------------------------------------------------------------------
        //                          Находки
        // ------------------------------------------------------------------
        internal static void Finding(Finding f, int index, int total)
        {
            int w = Width;
            int barCells = w >= 66 ? 10 : (w >= 50 ? 6 : 0);
            string head = (total > 0 ? $"[{index}/{total}] " : "") + KindName(f.Kind);

            lock (Program.consoleLock)
            {
                Console.WriteLine();
                SetColor(ConsoleColor.DarkGray);
                Console.Write("  " + head);
                if (barCells > 0)
                {
                    SetColor(ScoreColor(f.Score));
                    Console.Write("  " + ScoreBar(f.Score, barCells));
                }
                SetColor(ScoreColor(f.Score));
                Console.WriteLine("  " + f.Score);
                ResetColor();
            }

            WriteIndented(6, f.Target, ConsoleColor.White);
            foreach (var r in f.Reasons)
                WriteIndented(8, (ascii ? "* " : "• ") + r, ConsoleColor.Gray);

            if (f.Action != FindingAction.None)
                WriteIndented(6, "→ " + ActionLabel(f.Action) + ActionDetail(f), ActionColor(f.Action));
        }

        internal static void ActionLine(Finding f)
        {
            if (f.Action == FindingAction.None) return;

            string target = f.Target;
            try { if (!string.IsNullOrEmpty(f.FilePath)) target = Path.GetFileName(f.FilePath); } catch { }
            string text = "→ " + ActionLabel(f.Action) + ": " + Cut(target, Math.Max(10, Width - 24));

            lock (Program.consoleLock)
            {
                SetColor(ConsoleColor.DarkGray);
                Console.Write("      ");
                SetColor(ActionColor(f.Action));
                Console.WriteLine(Cut(text, Width - 6));
                ResetColor();
            }
        }

        internal static string ActionLabel(FindingAction action)
        {
            switch (action)
            {
                case FindingAction.Killed:        return "تم إنهاء العملية";
                case FindingAction.Quarantined:   return "في الحجر";
                case FindingAction.Deleted:       return "تم الحذف";
                case FindingAction.RegistryClean: return "تم الإصلاح";
                case FindingAction.TaskDeleted:   return "تم الحذف";
                case FindingAction.Failed:        return "تعذّر";
                case FindingAction.Ignored:       return "تم التخطّي";
                default:                          return "لم يُعدّل";
            }
        }

        static string ActionDetail(Finding f)
        {
            if (f.Action == FindingAction.Failed && !string.IsNullOrEmpty(f.ActionNote))
                return " (" + f.ActionNote + ")";
            return "";
        }

        internal static ConsoleColor ActionColor(FindingAction action)
        {
            switch (action)
            {
                case FindingAction.Killed:
                case FindingAction.Quarantined:
                case FindingAction.Deleted:
                case FindingAction.RegistryClean:
                case FindingAction.TaskDeleted:
                    return ConsoleColor.Green;
                case FindingAction.Failed:
                    return ConsoleColor.Yellow;
                default:
                    return ConsoleColor.DarkGray;
            }
        }

        // ------------------------------------------------------------------
        //                          Справка
        // ------------------------------------------------------------------
        internal static void Help()
        {
            Section("الاستخدام");
            Write("  XwormKiller.exe                  — فتح الواجهة", ConsoleColor.White);
            Write("  XwormKiller.exe [mode] [options] — تشغيل سطر الأوامر", ConsoleColor.White);

            Section("الأوضاع");
            Option("-s, --safe", "فحص وتقرير ثم مراجعة النتائج.");
            Option("-a, --aggressive", "فحص ومعالجة تلقائية للنتائج عالية الخطورة.");

            Section("الخيارات");
            Option("--gui", "فتح النافذة مع خيارات سطر الأوامر.");
            Option("-n, --no-pause", "تشغيل من دون أسئلة أو انتظار إدخال.");
            Option("--fast", "فحص سريع للتشغيل التلقائي والخدمات والعمليات والشبكة.");
            Option("--json", "حفظ نسخة JSON من التقرير.");
            Option("--ascii", "استخدام رموز ASCII للعناصر الرسومية في الطرفية.");
            Option("--no-restore-point", "تخطّي إنشاء نقطة الاستعادة قبل المعالجة.");
            Option("--quarantine", "عرض محتويات الحجر ثم الخروج.");
            Option("--restore <N|all>", "استعادة الملف رقم N أو جميع الملفات إلى مساراتها الأصلية.");
            Option("--autostart", "عرض حالة التشغيل عند تسجيل الدخول.");
            Option("--autostart-on", "تمكين التشغيل عند الدخول من سجل المستخدم.");
            Option("--autostart-off", "تعطيل التشغيل التلقائي.");
            Option("--task-status", "عرض حالة مهمة التشغيل عند الدخول.");
            Option("--task-on", "إنشاء مهمة التشغيل عند الدخول (يتطلب مسؤولًا).");
            Option("--task-off", "إزالة المهمة المجدولة.");
            Option("--task-xml", "عرض XML للمهمة لأغراض التشخيص.");
            Option("--scan-file <path>", "تحليل ملف أو مجلد بعمق.");
            Option("--service-status", "عرض حالة خدمة النظام المحلي.");
            Option("--service-install", "تثبيت الخدمة (يتطلب مسؤولًا).");
            Option("--service-uninstall", "إزالة الخدمة.");
            Option("--service-start", "تشغيل الخدمة.");
            Option("--service-stop", "إيقاف الخدمة.");
            Option("-h, --help", "عرض المساعدة.");
            Option("-v, --version", "عرض الإصدار.");

            Section("الحجر والتقارير");
            Write("  quarantine — الملفات المعزولة وبياناتها الأصلية وبصمة SHA256.", ConsoleColor.Gray);
            Write("  logs — تقارير TXT وJSON عند اختيار --json.", ConsoleColor.Gray);
            Write("  quarantine\\index.tsv — سجل العزل والاستعادة.", ConsoleColor.Gray);

            Section("أمثلة");
            Option("XwormKiller.exe", "فتح النافذة الرسومية.");
            Option("XwormKiller.exe -s", "فحص من سطر الأوامر.");
            Option("XwormKiller.exe -a", "فحص ومعالجة تلقائية.");
            Option("XwormKiller.exe -s --no-pause", "فحص صامت للسكربتات.");
            Option("XwormKiller.exe --tray", "بدء التشغيل في منطقة الإعلام.");
            Option("XwormKiller.exe --autostart-on", "تفعيل التشغيل عند الدخول.");
            Option("XwormKiller.exe --task-on", "تشغيل تلقائي باستخدام مجدول المهام.");
            Option("XwormKiller.exe --scan-file \"C:\\Users\\...\\Downloads\\file.exe\"",
                "فحص ملف أو مجلد محدد.");
            Option("XwormKiller.exe --restore all", "استعادة جميع الملفات المحجورة.");
        }

        static void Option(string key, string description)
        {
            int w = Width;
            const int kw = 20;
            string prefix = "    " + key.PadRight(kw) + "  ";

            if (w - prefix.Length < 26)
            {
                Write("    " + key, ConsoleColor.Cyan);
                WriteIndented(6, description, ConsoleColor.Gray);
                return;
            }

            var lines = Wrap(description, w - prefix.Length);
            lock (Program.consoleLock)
            {
                SetColor(ConsoleColor.Cyan);
                Console.Write(prefix);
                SetColor(ConsoleColor.Gray);
                Console.WriteLine(lines[0]);
                ResetColor();
                for (int i = 1; i < lines.Count; i++)
                    Console.WriteLine(new string(' ', prefix.Length) + lines[i]);
            }
        }

        // ------------------------------------------------------------------
        //                          Итоги
        // ------------------------------------------------------------------
        internal static void Summary(List<Finding> findings, TimeSpan elapsed)
        {
            Section("الملخص");
            KeyValue("إجمالي النتائج", findings.Count.ToString(), findings.Count == 0 ? ConsoleColor.Green : ConsoleColor.Yellow);
            KeyValue("تتطلب قرارًا", findings.Count(f => f.Action == FindingAction.None).ToString(), ConsoleColor.Yellow);
            KeyValue("العمليات المنتهية", findings.Count(f => f.Action == FindingAction.Killed).ToString(), ConsoleColor.Green);
            KeyValue("في الحجر", findings.Count(f => f.Action == FindingAction.Quarantined).ToString(), ConsoleColor.Green);
            KeyValue("الملفات المحذوفة نهائيًا", findings.Count(f => f.Action == FindingAction.Deleted).ToString(), ConsoleColor.Green);
            KeyValue("عناصر السجل التي أُصلحت", findings.Count(f => f.Action == FindingAction.RegistryClean).ToString(), ConsoleColor.Green);
            KeyValue("المهام والخدمات المحذوفة", findings.Count(f => f.Action == FindingAction.TaskDeleted).ToString(), ConsoleColor.Green);
            KeyValue("أخطاء التنفيذ", findings.Count(f => f.Action == FindingAction.Failed).ToString(), ConsoleColor.Yellow);
            KeyValue("العناصر المتخطّاة", findings.Count(f => f.Action == FindingAction.Ignored).ToString(), ConsoleColor.Gray);
            KeyValue("نطاق الفحص",
                $"العمليات: {Program.statProcessesScanned} · الملفات: {Program.statFilesAnalyzed} · المهام: {Program.statTasks} · الخدمات: {Program.statServices} · برامج التشغيل: {Program.statDrivers}",
                ConsoleColor.DarkGray);
            KeyValue("المدة", $"{(int)elapsed.TotalMinutes:00}:{elapsed.Seconds:00}", ConsoleColor.Gray);
        }
    }

    // ========================================================================
    //                    Оконный интерфейс (WinForms)
    // ========================================================================
    internal static class Theme
    {
        public static readonly Color Bg      = Color.FromArgb(11, 18, 32);
        public static readonly Color Header  = Color.FromArgb(8, 14, 24);
        public static readonly Color Panel   = Color.FromArgb(16, 25, 40);
        public static readonly Color Card    = Color.FromArgb(23, 35, 56);
        public static readonly Color CardHot = Color.FromArgb(32, 49, 78);
        public static readonly Color Text    = Color.FromArgb(229, 231, 235);
        public static readonly Color Muted   = Color.FromArgb(148, 163, 184);
        public static readonly Color Accent  = Color.FromArgb(34, 211, 238);
        public static readonly Color Blue    = Color.FromArgb(59, 130, 246);
        public static readonly Color Danger  = Color.FromArgb(239, 96, 96);
        public static readonly Color Warn    = Color.FromArgb(251, 191, 36);
        public static readonly Color Ok      = Color.FromArgb(52, 211, 153);
        public static readonly Color Border  = Color.FromArgb(34, 48, 71);
        public static readonly Color Ink     = Color.FromArgb(6, 15, 26);

        public static Font Ui(float size, bool bold = false)
        {
            return new Font("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point);
        }

        public static Font Mono(float size, bool bold = false)
        {
            return new Font("Consolas", size, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point);
        }

        public static GraphicsPath Round(Rectangle r, int radius)
        {
            int d = Math.Max(2, Math.Min(radius * 2, Math.Min(r.Width, r.Height)));
            var path = new GraphicsPath();
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    // Кнопка с закруглёнными углами и собственным hover/press.
    sealed class RoundButton : Button
    {
        bool hover, press;

        public int Radius = 13;
        public Color NormalColor = Theme.Card;
        public Color HoverColor = Theme.CardHot;
        public Color PressColor = Theme.Border;
        public Color TextColor = Theme.Text;
        public Color BorderColor = Color.Empty;

        public RoundButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                     | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw
                     | ControlStyles.SupportsTransparentBackColor, true);
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            BackColor = Color.Transparent;
            Cursor = Cursors.Hand;
            Font = Theme.Ui(9.5f);
            Height = 40;
            UseVisualStyleBackColor = false;
        }

        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; press = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { if (e.Button == MouseButtons.Left) { press = true; Invalidate(); } base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { press = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            Color fill = !Enabled ? Color.FromArgb(28, 39, 58)
                       : press ? PressColor
                       : hover ? HoverColor
                       : NormalColor;

            var rect = new Rectangle(0, 0, Width - 1, Height - 1);
            using (var path = Theme.Round(rect, Radius))
            {
                using (var b = new SolidBrush(fill))
                    e.Graphics.FillPath(b, path);
                if (BorderColor != Color.Empty)
                    using (var p = new Pen(BorderColor))
                        e.Graphics.DrawPath(p, path);
            }

            TextRenderer.DrawText(e.Graphics, Text, Font, rect,
                Enabled ? TextColor : Theme.Muted,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }
    }

    // Тонкий закруглённый прогресс-бар.
    sealed class SlimBar : Control
    {
        int _value, _max = 100;

        public int Value
        {
            get { return _value; }
            set { _value = Math.Max(0, Math.Min(_max, value)); Invalidate(); }
        }

        public int Max
        {
            get { return _max; }
            set { _max = Math.Max(1, value); Invalidate(); }
        }

        public SlimBar()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint
                     | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw
                     | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            Height = 10;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            var rect = new Rectangle(0, 0, Width - 1, Height - 1);
            using (var path = Theme.Round(rect, Height / 2))
            using (var b = new SolidBrush(Color.FromArgb(23, 34, 52)))
                e.Graphics.FillPath(b, path);

            int w = (int)Math.Round((double)Width * _value / Math.Max(1, _max));
            if (w > 2)
            {
                var fill = new Rectangle(0, 0, w - 1, Height - 1);
                using (var path = Theme.Round(fill, Height / 2))
                using (var brush = new LinearGradientBrush(
                    new Rectangle(0, 0, Math.Max(2, w), Height),
                    Theme.Blue, Theme.Accent, LinearGradientMode.Horizontal))
                    e.Graphics.FillPath(brush, path);
            }
        }
    }

    // Тёмные скроллбары и заголовок окна: без этого нативные полосы
    // прокрутки в списке и журнале остаются белыми.
    static class DarkMode
    {
        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        static extern int SetWindowTheme(IntPtr hWnd, string pszSubAppName, string pszSubIdList);

        [DllImport("uxtheme.dll", EntryPoint = "#135")]
        static extern int SetPreferredAppMode(int mode);

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        static bool _appModeApplied;

        // ForceDark = 2. Вызывать до создания первых окон.
        public static void Apply()
        {
            if (_appModeApplied) return;
            _appModeApplied = true;
            try { SetPreferredAppMode(2); } catch { }
        }

        public static void Theme(Control c)
        {
            if (c == null) return;
            try
            {
                if (c.IsHandleCreated) SetWindowTheme(c.Handle, "DarkMode_Explorer", null);
                else c.HandleCreated += (s, e) =>
                {
                    try { SetWindowTheme(c.Handle, "DarkMode_Explorer", null); } catch { }
                };
            }
            catch { }
        }

        // Только полосы прокрутки: если применить тему ко всему списку,
        // проводник рисует светлые разделители колонок.
        public static void ThemeScrollbars(Control c)
        {
            if (c == null) return;
            try
            {
                if (c.IsHandleCreated) SetWindowTheme(c.Handle, "DarkMode_Explorer", "ScrollBar");
                else c.HandleCreated += (s, e) =>
                {
                    try { SetWindowTheme(c.Handle, "DarkMode_Explorer", "ScrollBar"); } catch { }
                };
            }
            catch { }
        }

        public static void DarkTitleBar(Form f)
        {
            if (f == null) return;
            try
            {
                int on = 1;
                if (DwmSetWindowAttribute(f.Handle, 20, ref on, sizeof(int)) != 0)
                    DwmSetWindowAttribute(f.Handle, 19, ref on, sizeof(int));
            }
            catch { }
        }
    }

    sealed class DarkListView : ListView
    {
        public DarkListView()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
            DoubleBuffered = true;
            DarkMode.ThemeScrollbars(this);
        }
    }

    // Перенаправляет Console.Write в лог окна.
    sealed class GuiWriter : TextWriter
    {
        readonly KillerForm form;
        readonly StringBuilder line = new StringBuilder();

        public GuiWriter(KillerForm form) { this.form = form; }
        public override Encoding Encoding { get { return Encoding.UTF8; } }

        public override void Write(char value)
        {
            if (value == '\n')
            {
                string s = line.ToString();
                if (s.EndsWith("\r")) s = s.Substring(0, s.Length - 1);
                line.Length = 0;
                form.AppendLog(s);
            }
            else
            {
                line.Append(value);
            }
        }

        public override void Write(string value)
        {
            if (value == null) return;
            foreach (char c in value) Write(c);
        }

        public override void Write(char[] buffer, int index, int count)
        {
            if (buffer == null) return;
            int end = index + count;
            for (int i = index; i < end; i++) Write(buffer[i]);
        }
    }

    sealed class KillerForm : Form
    {
        readonly ListView list = new DarkListView();
        readonly RichTextBox log = new RichTextBox();
        readonly SlimBar bar = new SlimBar();
        readonly Label stageLabel = new Label();
        readonly Label summaryLabel = new Label();
        readonly Label statLabel = new Label();
        readonly Label guardLabel = new Label();
        readonly Label logoLabel = new Label();
        readonly Label byLabel = new Label();
        readonly Label versionLabel = new Label();
        readonly Label adminLabel = new Label();
        readonly Panel header = new Panel();
        readonly Panel progressPanel = new Panel();
        readonly SplitContainer split = new SplitContainer();
        readonly FlowLayoutPanel actions = new FlowLayoutPanel();
        readonly List<RoundButton> scanButtons = new List<RoundButton>();
        readonly List<string> pendingLog = new List<string>();
        readonly object pendingLock = new object();

        RoundButton btnQuarantine, btnDelete, btnKill, btnRepair, btnSkip;
        bool scanning;
        bool fittingSplit;

        // Резидентная защита: иконка в трее, наблюдатели, расписание.
        readonly GuardSettings settings;
        readonly ProtectionMonitor protection;
        readonly System.Windows.Forms.Timer scheduleTimer = new System.Windows.Forms.Timer();
        readonly bool startHidden;
        NotifyIcon tray;
        Icon trayIcon;
        RealtimeGuard guard;
        ContextMenuStrip trayMenu;
        ToolStripMenuItem miTrayRealtime, miTrayAutoQuarantine, miTrayScanOnStart,
                          miTrayAutoStart, miTrayTask, miTraySchedule;
        bool exiting;

        public KillerForm(bool startHidden)
        {
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            this.startHidden = startHidden;
            settings = GuardSettings.Load();
            protection = new ProtectionMonitor(GuardSettings.DataOverride ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XwormKiller"));
            protection.History.Alert += item =>
            {
                if (!IsHandleCreated || IsDisposed) return;
                try
                {
                    BeginInvoke(new Action(() =>
                    {
                        AppendLog(item.Category + " • " + item.Target + " • " + item.Detail);
                        Notify(item.Category, item.Target + "\n" + item.Detail, ToolTipIcon.Warning);
                    }));
                }
                catch (InvalidOperationException) { }
            };
            Disposed += (_, _) => protection.Dispose();
            settings.AutoStart = Program.AutoStartEnabled();
            settings.AutoStartTask = Program.ScheduledTaskExists();

            Text = "XwormKiller " + Program.AppVersion + " — النسخة العربية";
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;
            Font = Theme.Ui(9f);
            ClientSize = new Size(1060, 730);
            MinimumSize = new Size(920, 650);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Dpi;
            DoubleBuffered = true;
            KeyPreview = true;

            try { Icon = Program.LoadAppIcon(32); } catch { }

            if (startHidden)
            {
                ShowInTaskbar = false;
                WindowState = FormWindowState.Minimized;
            }

            BuildUi();

            DarkMode.ThemeScrollbars(log);
            ThemeDialog(this);

            BuildTray();
            Program.ShowRequested += RestoreWindow;

            // Служба (LocalSystem) присылает уведомления по IPC:
            // показываем их тем же баллоном, что и свои находки.
            Program.NotifyRequested += (title, text) =>
            {
                try
                {
                    if (!IsHandleCreated) return;
                    BeginInvoke(new Action(() =>
                    {
                        AppendLog("الخدمة: " + title);
                        Notify(title, text, ToolTipIcon.Warning);
                    }));
                }
                catch { }
            };

            Ui.ForceWidth = 94;
            Ui.Init(false);
            Console.SetOut(new GuiWriter(this));
            Console.SetError(new GuiWriter(this));
            Ui.StageSink = OnStage;

            AppendLog("XwormKiller " + Program.AppVersion + " — النسخة العربية");
            AppendLog(Program.isElevated
                ? "تعمل الأداة بصلاحيات المسؤول."
                : "بعض فحوص السجل والخدمات والمهام تحتاج إلى صلاحيات المسؤول.");
            AppendLog("اختر نوع الفحص من أعلى النافذة.");

            scheduleTimer.Interval = 60000;
            scheduleTimer.Tick += (s, e) => ScheduleTick();

            ApplyGuardSettings();
        }

        // ------------------------------------------------------------------
        //                          Построение окна
        // ------------------------------------------------------------------
        void BuildUi()
        {
            SuspendLayout();

            var root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 5,
                BackColor = Theme.Bg,
                Margin = Padding.Empty,
                Padding = Padding.Empty
            };
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 158));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 62));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 30));

            BuildHeader(root);
            BuildToolbar(root);
            BuildProgress(root);
            BuildStatus(root);
            BuildSplit(root);

            Controls.Add(root);

            ResumeLayout();
            Resize += (s, e) => LayoutHeader();
        }

        void BuildHeader(TableLayoutPanel root)
        {
            header.Dock = DockStyle.Fill;
            header.Height = 158;
            header.BackColor = Theme.Header;

            logoLabel.RightToLeft = RightToLeft.No;
            logoLabel.AutoSize = true;
            logoLabel.Font = new Font("Segoe UI Semibold", 29f, FontStyle.Bold);
            logoLabel.ForeColor = Theme.Accent;
            logoLabel.BackColor = Color.Transparent;
            logoLabel.Text = "XwormKiller";
            logoLabel.Location = new Point(26, 23);
            header.Controls.Add(logoLabel);

            var subtitle = new Label
            {
                AutoSize = true,
                Text = "كشف وسائل التشغيل التلقائي وأحصنة طروادة واختطاف إعدادات النظام",
                Font = Theme.Ui(9f),
                ForeColor = Theme.Muted,
                BackColor = Color.Transparent
            };
            subtitle.Location = new Point(28, 88);
            header.Controls.Add(subtitle);

            byLabel.AutoSize = true;
            byLabel.Text = "النسخة العربية · " + Program.EditionPublisher;
            byLabel.Font = new Font("Segoe UI", 13f, FontStyle.Bold);
            byLabel.ForeColor = Color.FromArgb(125, 211, 252);
            byLabel.BackColor = Color.Transparent;
            header.Controls.Add(byLabel);

            versionLabel.AutoSize = true;
            versionLabel.Text = "v" + Program.AppVersion + " · x64 · Windows";
            versionLabel.Font = Theme.Ui(8.5f);
            versionLabel.ForeColor = Theme.Muted;
            versionLabel.BackColor = Color.Transparent;
            header.Controls.Add(versionLabel);

            adminLabel.AutoSize = true;
            adminLabel.Text = Program.isElevated ? "مسؤول" : "مستخدم عادي";
            adminLabel.Font = Theme.Ui(8.5f, true);
            adminLabel.ForeColor = Program.isElevated ? Theme.Ok : Theme.Warn;
            adminLabel.BackColor = Color.Transparent;
            header.Controls.Add(adminLabel);

            header.Resize += (s, e) => LayoutHeader();
            root.Controls.Add(header, 0, 0);
        }

        void LayoutHeader()
        {
            if (logoLabel == null) return;
            byLabel.Location = new Point(logoLabel.Right + 26,
                Math.Max(12, logoLabel.Bottom - byLabel.Height + 2));
            versionLabel.Location = new Point(Math.Max(10, header.Width - versionLabel.Width - 24), 16);
            adminLabel.Location = new Point(Math.Max(10, header.Width - adminLabel.Width - 24), 40);
        }

        void BuildToolbar(TableLayoutPanel root)
        {
            var tool = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Height = 62,
                BackColor = Theme.Bg,
                Padding = new Padding(18, 11, 18, 11),
                ColumnCount = 9,
                RowCount = 1,
                Margin = Padding.Empty
            };
            for (int i = 0; i < 9; i++)
                tool.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / 9f));

            var quick = MakeButton("فحص سريع", Theme.Blue, Theme.Ink);
            var full = MakeButton("فحص كامل", Theme.Accent, Theme.Ink);
            var clean = MakeButton("معالجة", Theme.Danger, Color.White);
            var quarantine = MakeButton("الحجر", Theme.Card, Theme.Text);
            var reports = MakeButton("التقارير", Theme.Card, Theme.Text);
            var help = MakeButton("المساعدة", Theme.Card, Theme.Text);

            var ultra = MakeButton("فحص عميق", Theme.Card, Theme.Accent);
            ultra.Click += (_, _) =>
            {
                if (scanning) return;
                scanning = true;
                try
                {
                    using var dialog = new UltraForm(protection);
                    dialog.ShowDialog(this);
                }
                catch (Exception error) { MessageBox.Show(this, error.Message, "الفحص العميق"); }
                finally
                {
                    scanning = false;
                    RefreshFindings();
                    stageLabel.Text = "جاهز للفحص";
                    bar.Value = 0;
                }
            };
            var center = MakeButton("الحماية", Theme.Card, Theme.Accent);
            center.Click += (_, _) =>
            {
                using var dialog = new ProtectionForm(protection, settings);
                var choice = dialog.ShowDialog(this);
                ApplyGuardSettings();
                if (choice == DialogResult.Retry) StartScan(ScanMode.Safe, false);
            };
            var maintenance = MakeButton("الصيانة", Theme.Card, Theme.Text);
            maintenance.Click += (s, e) => { using var dialog = new MaintenanceForm(); dialog.ShowDialog(this); };
            quick.Click += (s, e) => StartScan(ScanMode.Safe, true);
            full.Click += (s, e) => StartScan(ScanMode.Safe, false);
            clean.Click += (s, e) => StartScan(ScanMode.Aggressive, false);
            quarantine.Click += (s, e) => ShowQuarantine();
            reports.Click += (s, e) => OpenReports();
            help.Click += (s, e) => ShowHelp();

            var tips = new ToolTip();
            tips.SetToolTip(quick, "فحص السجل والخدمات والعمليات والشبكة.");
            tips.SetToolTip(full, "يشمل الفحص الكامل بنية الملفات والسكربتات ومجلدات المستخدم.");
            tips.SetToolTip(clean, "معالجة تلقائية للنتائج مرتفعة الخطورة. راجع التأكيد قبل البدء.");
            tips.SetToolTip(quarantine, "عرض الملفات المحجورة واستعادتها.");
            tips.SetToolTip(ultra, "فحص الأقراص والأرشيفات وقواعد البيانات مع حفظ التقدم.");
            tips.SetToolTip(center, "الشبكة والحظر وحماية USB والسجل ومقارنة الفحص وقواعد YARA.");
            tips.SetToolTip(reports, "فتح مجلد تقارير TXT وJSON.");

            foreach (var b in new[] { quick, full, ultra, clean, quarantine, center, reports, maintenance, help })
            {
                b.Dock = DockStyle.Fill;
                b.Margin = new Padding(3, 0, 3, 0);
                tool.Controls.Add(b);
                scanButtons.Add(b);
            }

            root.Controls.Add(tool, 0, 1);
        }

        RoundButton MakeButton(string text, Color fill, Color ink)
        {
            return new RoundButton
            {
                Text = text,
                NormalColor = fill,
                HoverColor = Lighten(fill, 18),
                PressColor = Lighten(fill, -12),
                TextColor = ink,
                Radius = 14,
                Font = Theme.Ui(9.5f, true)
            };
        }

        void BuildProgress(TableLayoutPanel root)
        {
            progressPanel.Dock = DockStyle.Fill;
            progressPanel.Height = 54;
            progressPanel.BackColor = Theme.Bg;
            progressPanel.Margin = Padding.Empty;

            stageLabel.AutoSize = false;
            stageLabel.Text = "جاهز للفحص";
            stageLabel.ForeColor = Theme.Muted;
            stageLabel.BackColor = Color.Transparent;
            stageLabel.Font = Theme.Ui(9f);
            stageLabel.Location = new Point(24, 4);
            stageLabel.Height = 20;
            progressPanel.Controls.Add(stageLabel);

            bar.Location = new Point(24, 28);
            bar.Height = 10;
            bar.Width = 400;
            progressPanel.Controls.Add(bar);

            progressPanel.Resize += (s, e) =>
            {
                stageLabel.Width = Math.Max(100, progressPanel.Width - 48);
                bar.Width = Math.Max(100, progressPanel.Width - 48);
            };

            root.Controls.Add(progressPanel, 0, 2);
        }

        void BuildStatus(TableLayoutPanel root)
        {
            var status = new Panel { Dock = DockStyle.Fill, Height = 30, BackColor = Theme.Header, Margin = Padding.Empty };
            statLabel.AutoSize = true;
            statLabel.Text = "جاهز";
            statLabel.ForeColor = Theme.Muted;
            statLabel.BackColor = Color.Transparent;
            statLabel.Location = new Point(22, 7);
            status.Controls.Add(statLabel);

            var by = new Label
            {
                AutoSize = true,
                Text = "حقوق النسخة العربية © " + Program.EditionPublisher,
                ForeColor = Color.FromArgb(100, 130, 160),
                BackColor = Color.Transparent,
                Font = Theme.Ui(8.5f)
            };
            status.Controls.Add(by);

            guardLabel.AutoSize = true;
            guardLabel.Text = "الحماية مفعّلة";
            guardLabel.Font = Theme.Ui(8.5f);
            guardLabel.ForeColor = Theme.Ok;
            guardLabel.BackColor = Color.Transparent;
            status.Controls.Add(guardLabel);

            status.Resize += (s, e) =>
            {
                by.Location = new Point(status.Width - by.Width - 20, 7);
                guardLabel.Location = new Point(
                    Math.Max(140, by.Left - guardLabel.Width - 22), 7);
            };

            root.Controls.Add(status, 0, 4);
        }

        void BuildSplit(TableLayoutPanel root)
        {
            split.Dock = DockStyle.Fill;
            split.Orientation = Orientation.Horizontal;
            split.SplitterWidth = 6;
            split.BackColor = Theme.Bg;
            split.Margin = Padding.Empty;
            split.Panel1.BackColor = Theme.Bg;
            split.Panel2.BackColor = Theme.Bg;
            split.Panel1MinSize = 120;
            split.Panel2MinSize = 90;
            split.Resize += (s, e) => FitSplit();

            // ----- находки -----
            var head = new Panel { Dock = DockStyle.Top, Height = 46, BackColor = Theme.Bg };
            var title = new Label
            {
                AutoSize = true,
                Text = "النتائج",
                Font = Theme.Ui(10.5f, true),
                ForeColor = Theme.Text,
                BackColor = Color.Transparent,
                Location = new Point(24, 12)
            };
            head.Controls.Add(title);

            summaryLabel.AutoSize = false;
            summaryLabel.Text = "لم يبدأ الفحص بعد";
            summaryLabel.ForeColor = Theme.Muted;
            summaryLabel.BackColor = Color.Transparent;
            summaryLabel.Font = Theme.Ui(9f);
            summaryLabel.Location = new Point(112, 14);
            summaryLabel.Height = 20;
            head.Controls.Add(summaryLabel);

            actions.Dock = DockStyle.Right;
            actions.Width = 540;
            actions.FlowDirection = FlowDirection.LeftToRight;
            actions.WrapContents = false;
            actions.BackColor = Theme.Bg;
            actions.Padding = new Padding(0, 8, 8, 8);
            head.Controls.Add(actions);

            btnQuarantine = SmallButton("عزل", Theme.Card, Theme.Text);
            btnDelete = SmallButton("حذف", Theme.Card, Theme.Danger);
            btnKill = SmallButton("إيقاف", Theme.Card, Theme.Text);
            btnRepair = SmallButton("إصلاح", Theme.Card, Theme.Text);
            btnSkip = SmallButton("تخطّي", Theme.Card, Theme.Muted);

            btnQuarantine.Click += (s, e) => Apply('q', null);
            btnDelete.Click += (s, e) => ApplyDelete();
            btnKill.Click += (s, e) => Apply('k', null);
            btnRepair.Click += (s, e) => Apply('r', null);
            btnSkip.Click += (s, e) => Apply('s', null);

            foreach (var b in new[] { btnQuarantine, btnDelete, btnKill, btnRepair, btnSkip })
                actions.Controls.Add(b);

            head.Resize += (s, e) =>
            {
                summaryLabel.Width = Math.Max(40, head.Width - actions.Width - 130);
            };

            list.Dock = DockStyle.Fill;
            list.View = View.Details;
            list.FullRowSelect = true;
            list.HideSelection = false;
            list.MultiSelect = true;
            list.OwnerDraw = true;
            list.HeaderStyle = ColumnHeaderStyle.Nonclickable;
            list.BorderStyle = BorderStyle.None;
            list.BackColor = Theme.Panel;
            list.ForeColor = Theme.Text;
            list.Font = Theme.Ui(9f);
            list.Columns.Add("№", 44);
            list.Columns.Add("النوع", 104);
            list.Columns.Add("العنصر", 440);
            list.Columns.Add("التقييم", 118);
            list.Columns.Add("الدرجة", 58);
            list.Columns.Add("الحالة", 150);

            // Высота строки задаётся высотой картинки в SmallImageList.
            list.SmallImageList = new ImageList { ImageSize = new Size(1, 26) };

            list.DrawColumnHeader += (s, e) =>
            {
                using (var b = new SolidBrush(Color.FromArgb(13, 21, 35)))
                    e.Graphics.FillRectangle(b, e.Bounds);
                using (var p = new Pen(Theme.Border))
                    e.Graphics.DrawLine(p, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
                TextRenderer.DrawText(e.Graphics, e.Header.Text, Theme.Ui(9f, true),
                    new Rectangle(e.Bounds.X + 8, e.Bounds.Y, e.Bounds.Width - 12, e.Bounds.Height),
                    Theme.Muted, TextFormatFlags.Right | TextFormatFlags.RightToLeft | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            };

            list.DrawItem += (s, e) =>
            {
                Color bg = e.Item.Selected ? Color.FromArgb(27, 52, 82)
                          : (e.ItemIndex % 2 == 0 ? Theme.Panel : Color.FromArgb(13, 21, 35));
                using (var b = new SolidBrush(bg))
                    e.Graphics.FillRectangle(b, e.Bounds);
            };

            list.DrawSubItem += (s, e) =>
            {
                Color bg = e.Item.Selected ? Color.FromArgb(27, 52, 82)
                          : (e.ItemIndex % 2 == 0 ? Theme.Panel : Color.FromArgb(13, 21, 35));
                using (var b = new SolidBrush(bg))
                    e.Graphics.FillRectangle(b, e.Bounds);

                Color fg = Theme.Text;
                if (e.ColumnIndex == 3)
                {
                    string t = e.SubItem.Text ?? "";
                    fg = t == "برمجية خبيثة محتملة" ? Theme.Danger
                       : t == "مشتبه به" ? Theme.Warn
                       : Theme.Muted;
                }
                else if (e.ColumnIndex == 4)
                {
                    int sc;
                    int.TryParse(e.SubItem.Text, out sc);
                    fg = sc >= 100 ? Theme.Danger : sc >= 80 ? Theme.Warn : Theme.Muted;
                }
                else if (e.ColumnIndex == 5)
                {
                    string t = e.SubItem.Text ?? "";
                    fg = t.StartsWith("يتطلب") || t.StartsWith("ينتظر") ? Theme.Warn
                       : t.Contains("خطأ") ? Theme.Danger
                       : Theme.Ok;
                }

                TextRenderer.DrawText(e.Graphics, e.SubItem.Text, list.Font,
                    new Rectangle(e.Bounds.X + 7, e.Bounds.Y, e.Bounds.Width - 12, e.Bounds.Height),
                    fg, TextFormatFlags.Right | TextFormatFlags.RightToLeft | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            };

            list.Resize += (s, e) => FitListColumns();
            list.DoubleClick += (s, e) => ShowDetails();
            list.SelectedIndexChanged += (s, e) => UpdateActionButtons();
            list.ContextMenuStrip = BuildFindingMenu();

            split.Panel1.Controls.Add(list);
            split.Panel1.Controls.Add(head);

            // ----- журнал -----
            var logHead = new Panel { Dock = DockStyle.Top, Height = 36, BackColor = Theme.Bg };
            var logTitle = new Label
            {
                AutoSize = true,
                Text = "السجل",
                Font = Theme.Ui(9.5f, true),
                ForeColor = Theme.Text,
                BackColor = Color.Transparent,
                Location = new Point(24, 8)
            };
            logHead.Controls.Add(logTitle);

            var clear = SmallButton("مسح السجل", Theme.Card, Theme.Muted);
            clear.Width = 92;
            clear.Height = 26;
            clear.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            clear.Location = new Point(logHead.Width - 112, 5);
            clear.Click += (s, e) => log.Clear();
            logHead.Resize += (s, e) => clear.Left = logHead.Width - 112;
            logHead.Controls.Add(clear);

            var logPad = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg, Padding = new Padding(18, 0, 18, 12) };
            log.Dock = DockStyle.Fill;
            log.BorderStyle = BorderStyle.None;
            log.BackColor = Color.FromArgb(7, 13, 22);
            log.ForeColor = Theme.Muted;
            log.Font = Theme.Mono(9f);
            log.ReadOnly = true;
            log.WordWrap = true;
            log.ScrollBars = RichTextBoxScrollBars.Vertical;
            log.DetectUrls = false;
            logPad.Controls.Add(log);

            split.Panel2.Controls.Add(logPad);
            split.Panel2.Controls.Add(logHead);

            root.Controls.Add(split, 0, 3);
        }

        RoundButton SmallButton(string text, Color fill, Color ink)
        {
            return new RoundButton
            {
                Text = text,
                NormalColor = fill,
                HoverColor = Lighten(fill, 18),
                PressColor = Lighten(fill, -12),
                TextColor = ink,
                Radius = 10,
                Height = 30,
                Width = 100,
                Font = Theme.Ui(8.5f),
                Margin = new Padding(3, 0, 3, 0)
            };
        }

        static Color Lighten(Color c, int delta)
        {
            return Color.FromArgb(
                Math.Max(0, Math.Min(255, c.R + delta)),
                Math.Max(0, Math.Min(255, c.G + delta)),
                Math.Max(0, Math.Min(255, c.B + delta)));
        }

        internal static void ThemeDialog(Form f)
        {
            if (f == null) return;
            DarkMode.Theme(f);
            if (f.IsHandleCreated) DarkMode.DarkTitleBar(f);
            else f.HandleCreated += (s, e) => DarkMode.DarkTitleBar(f);
        }

        // ------------------------------------------------------------------
        //                        Журнал
        // ------------------------------------------------------------------
        internal void AppendLog(string text)
        {
            if (text == null) text = "";
            if (!IsHandleCreated)
            {
                lock (pendingLock) pendingLog.Add(text);
                return;
            }
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action<string>(AppendLog), text); } catch { }
                return;
            }

            if (log.TextLength > 300000) log.Clear();

            Color color = Theme.Muted;
            string low = text.ToLowerInvariant();
            if (text.IndexOf("──", StringComparison.Ordinal) >= 0) color = Color.FromArgb(56, 189, 248);
            else if (low.Contains("خطأ") || low.Contains("تعذّر") || text.StartsWith("!")) color = Theme.Danger;
            else if (low.Contains("نتائج") || low.Contains("تتطلب قرارًا") || low.Contains("تنبيه")) color = Theme.Warn;
            else if (low.Contains("سليم") || low.Contains("تمت الاستعادة") || low.Contains("تم الحذف") || low.Contains("تم الحذف")) color = Theme.Ok;
            else if (text.TrimStart().StartsWith("→")) color = Color.FromArgb(125, 211, 252);

            log.SelectionStart = log.TextLength;
            log.SelectionLength = 0;
            log.SelectionColor = color;
            log.AppendText(text + Environment.NewLine);
            log.SelectionStart = log.TextLength;
            log.ScrollToCaret();
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            protection.Start();
            LayoutHeader();
            FitSplit();

            lock (pendingLock)
            {
                foreach (string s in pendingLog) AppendLog(s);
                pendingLog.Clear();
            }

            RefreshFindings();

            if (startHidden)
            {
                Hide();
            }
            else if (!settings.TrayHintShown)
            {
                settings.TrayHintShown = true;
                settings.Save();

                var hint = new System.Windows.Forms.Timer { Interval = 1600 };
                hint.Tick += (s, e) =>
                {
                    hint.Stop();
                    hint.Dispose();
                    Notify("XwormKiller في منطقة الإعلام",
                        "ستُصغّر النافذة إلى منطقة الإعلام وتستمر الحماية.", ToolTipIcon.Info);
                };
                hint.Start();
            }

            PlanStartupScan();
        }

        // ------------------------------------------------------------------
        //                        Проверка
        // ------------------------------------------------------------------
        void StartScan(ScanMode scanMode, bool fast)
        {
            if (scanning) return;

            if (scanMode == ScanMode.Aggressive)
            {
                string warning =
                    "معالجة تلقائية:\n\n" +
                    "• قد تُعالج النتائج عالية الخطورة تلقائيًا.\n" +
                    "• قد تُحجر الملفات أو تُحذف بحسب درجة الخطورة.\n" +
                    "• قد تُنهى عمليات وتُحذف مهام وخدمات.\n" +
                    "• تحاول الأداة إنشاء نقطة استعادة قبل إجراء التعديلات.\n\n" +
                    "هل تريد المتابعة؟";
                if (MessageBox.Show(this, warning, "XwormKiller — المعالجة التلقائية",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
            }

            scanning = true;
            bar.Value = 0;
            stageLabel.Text = "جارٍ التحضير…";
            statLabel.Text = "الفحص جارٍ…";
            summaryLabel.Text = "جارٍ الفحص…";
            SetScanButtons(false);
            log.Clear();

            string title = (fast ? "فحص سريع" : "فحص كامل") + (scanMode == ScanMode.Aggressive ? " مع معالجة تلقائية" : "")
                         + " للنظام";
            AppendLog("=== " + title + " · " + DateTime.Now.ToString("HH:mm:ss") + " ===");

            bool success = false;
            Task.Run(() =>
            {
                try
                {
                    bool complete = Program.StartGuiScan(scanMode, fast, scanMode == ScanMode.Aggressive, protection);
                    protection.History.Finish(Program.SnapshotFindings(), fast, complete, Program.RuleCoverage);
                    if (!complete) AppendLog("الفحص غير مكتمل. لم تُحدّث المقارنة.");
                    else AppendLog(protection.History.Summary);
                    success = complete;
                }
                catch (Exception ex)
                {
                    AppendLog("! توقف الفحص: " + ex.Message);
                }
                finally
                {
                    try { BeginInvoke(new Action(() => ScanFinished(success))); } catch { }
                }
            });
        }

        void OnStage(int index, int total, string name, int found)
        {
            if (!IsHandleCreated) return;
            try
            {
                BeginInvoke(new Action(() =>
                {
                    bar.Max = Math.Max(1, total);
                    bar.Value = index;
                    stageLabel.Text = $"[{index}/{total}] {name}" + (found < 0 ? " — خطأ" : "");
                    if (found >= 0) RefreshFindings();
                }));
            }
            catch { }
        }

        void ScanFinished(bool complete)
        {
            scanning = false;
            SetScanButtons(true);
            bar.Max = 100;
            bar.Value = 100;
            stageLabel.Text = "اكتمل الفحص";

            var all = Program.SnapshotFindings();
            int pending = all.Count(f => f.Action == FindingAction.None);
            statLabel.Text = pending > 0
                ? $"اكتمل الفحص · النتائج: {all.Count} · بانتظار المراجعة: {pending}"
                : $"اكتمل الفحص · النتائج: {all.Count}";
            summaryLabel.Text = all.Count == 0
                ? "لم تُرصد عناصر مشتبه بها"
                : $"الإجمالي {all.Count}، بانتظار المراجعة {pending}";

            RefreshFindings();

            if (!complete)
            {
                stageLabel.Text = "الفحص غير مكتمل";
                statLabel.Text = "راجع مراحل الفحص في السجل";
                summaryLabel.Text = $"نتائج جزئية: {all.Count}";
                return;
            }
            settings.LastScan = DateTime.Now;
            settings.Save();
        }

        void SetScanButtons(bool enabled)
        {
            foreach (var b in scanButtons) b.Enabled = enabled;
            if (enabled) UpdateActionButtons();
            else
            {
                foreach (var b in new[] { btnQuarantine, btnDelete, btnKill, btnRepair, btnSkip })
                    b.Enabled = false;
            }
        }

        // ------------------------------------------------------------------
        //                        Таблица находок
        // ------------------------------------------------------------------
        // Высота панелей при любом размере окна: не даём SplitContainer
        // «застрять», когда SplitterDistance и PanelMinSize не помещаются.
        void FitSplit()
        {
            if (fittingSplit) return;
            fittingSplit = true;
            try
            {
                int total = split.Height - split.SplitterWidth;
                if (total <= 0) return;

                int minTop = split.Panel1MinSize;
                int minBottom = split.Panel2MinSize;
                int max = Math.Max(minTop, total - minBottom);
                int desired = (int)(split.Height * 0.44);
                if (desired > max) desired = max;
                if (desired < minTop) desired = minTop;

                if (split.SplitterDistance != desired)
                    split.SplitterDistance = desired;

                // Панели могли пересчитаться после смены дистанции.
                FitListColumns();
            }
            catch { }
            finally { fittingSplit = false; }
        }

        void RefreshFindings()
        {
            if (!IsHandleCreated) return;
            if (InvokeRequired) { try { BeginInvoke(new Action(RefreshFindings)); } catch { } return; }

            var items = Program.SnapshotFindings();
            var selectedKeys = new HashSet<string>(
                list.SelectedItems.Cast<ListViewItem>()
                    .Select(i => ((Finding)i.Tag).Kind + "|" + ((Finding)i.Tag).Target));

            list.BeginUpdate();
            list.Items.Clear();
            int n = 1;
            foreach (var f in items)
            {
                var it = new ListViewItem(n++.ToString());
                it.SubItems.Add(Ui.KindName(f.Kind));
                it.SubItems.Add(f.Target);
                it.SubItems.Add(f.HasVerdict ? Ui.VerdictLabel(f.Verdict) : "—");
                it.SubItems.Add(f.Score.ToString());
                it.SubItems.Add(f.Action == FindingAction.None
                    ? (string.IsNullOrEmpty(f.ActionNote) ? "يتطلب قرارًا" : f.ActionNote)
                    : Ui.ActionLabel(f.Action));
                it.Tag = f;
                if (selectedKeys.Contains(f.Kind + "|" + f.Target)) it.Selected = true;
                list.Items.Add(it);
            }
            list.EndUpdate();

            int pending = items.Count(f => f.Action == FindingAction.None);
            int viruses = items.Count(f => f.HasVerdict && f.Verdict == FileVerdict.Malware);
            summaryLabel.Text = items.Count == 0
                ? "لم تُرصد نتائج"
                : (viruses > 0
                    ? $"الإجمالي {items.Count} · تهديد محتمل {viruses} · بانتظار المراجعة {pending}"
                    : $"الإجمالي {items.Count} · بانتظار المراجعة {pending}");

            FitListColumns();
            UpdateActionButtons();
        }

        // Колонки ровно по ширине списка: убирает белую полосу справа
        // от заголовка и лишнюю горизонтальную прокрутку.
        void FitListColumns()
        {
            if (list.Columns.Count != 6) return;
            int fixedW = 44 + 104 + 118 + 58 + 150;
            bool vscroll = list.Items.Count * 26 > list.ClientSize.Height - 26;
            int avail = list.ClientSize.Width
                        - (vscroll ? SystemInformation.VerticalScrollBarWidth : 0) - 1;
            list.Columns[2].Width = Math.Max(120, avail - fixedW);
        }

        void UpdateActionButtons()
        {
            if (scanning)
                return;

            var sel = SelectedFindings();
            btnQuarantine.Enabled = sel.Any(f => !string.IsNullOrEmpty(f.FilePath));
            btnDelete.Enabled = sel.Count > 0;
            btnKill.Enabled = sel.Any(f => f.Pid > 0);
            btnRepair.Enabled = sel.Any(f => !string.IsNullOrEmpty(f.RegPath) || f.Kind == FindingKind.WmiConsumer);
            btnSkip.Enabled = sel.Count > 0;
        }

        List<Finding> SelectedFindings()
        {
            return list.SelectedItems.Cast<ListViewItem>().Select(i => (Finding)i.Tag).Where(f => f != null).ToList();
        }

        // Контекстное меню таблицы находок: подробности, папка, исключение.
        ContextMenuStrip BuildFindingMenu()
        {
            var menu = new ContextMenuStrip
            {
                Renderer = new TrayMenuRenderer(),
                BackColor = Theme.Panel,
                ForeColor = Theme.Text,
                Font = Theme.Ui(9f),
                ShowImageMargin = false,
                ShowCheckMargin = false
            };

            var details = TrayItem("التفاصيل");
            details.Click += (s, e) => ShowDetails();

            var folder = TrayItem("فتح موقع الملف");
            folder.Click += (s, e) => OpenFindingFolder();

            var trust = TrayItem("إضافة الملف إلى قائمة الثقة");
            trust.Click += (s, e) => TrustSelectedFindings();

            var vt = TrayItem("فتح تقرير VirusTotal");
            vt.Click += (s, e) => OpenVirusTotal();

            menu.Items.AddRange(new ToolStripItem[] { details, folder, trust, vt });
            menu.Opening += (s, e) =>
            {
                var sel = SelectedFindings();
                bool hasFile = sel.Any(f => !string.IsNullOrEmpty(f.FilePath));
                details.Enabled = sel.Count > 0;
                folder.Enabled = hasFile;
                trust.Enabled = hasFile;
                vt.Enabled = hasFile;
            };

            return menu;
        }

        void OpenFindingFolder()
        {
            var f = SelectedFindings().FirstOrDefault(x => !string.IsNullOrEmpty(x.FilePath));
            if (f == null) return;
            try
            {
                Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + f.FilePath + "\"")
                { UseShellExecute = true });
            }
            catch (Exception ex) { AppendLog("! تعذّر فتح المجلد: " + ex.Message); }
        }

        void ShowDetails()
        {
            if (list.SelectedItems.Count == 0) return;
            var f = (Finding)list.SelectedItems[0].Tag;
            var sb = new StringBuilder();
            sb.AppendLine(Ui.KindName(f.Kind) + "   الدرجة: " + f.Score
                + (f.HasVerdict ? "   التقييم: " + Ui.VerdictLabel(f.Verdict) : ""));
            sb.AppendLine(f.Target);
            sb.AppendLine();
            foreach (string r in f.Reasons) sb.AppendLine("• " + r);
            sb.AppendLine();
            if (f.Action == FindingAction.None)
            {
                sb.AppendLine("الإجراءات: " + AvailableActions(f));
                if (!string.IsNullOrEmpty(f.ActionNote)) sb.AppendLine("ملاحظة: " + f.ActionNote);
            }
            else
            {
                sb.AppendLine("الإجراء: " + Ui.ActionLabel(f.Action) + " " + f.ActionNote);
            }

            MessageBox.Show(this, sb.ToString(), "نتيجة الفحص", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        string AvailableActions(Finding f)
        {
            var parts = new List<string>();
            if (!string.IsNullOrEmpty(f.FilePath)) parts.Add("الحجر أو الحذف");
            if (f.Pid > 0) parts.Add("إنهاء العملية");
            if (!string.IsNullOrEmpty(f.RegPath)) parts.Add("إصلاح السجل");
            if (f.Kind == FindingKind.ScheduledTask || f.Kind == FindingKind.Service || f.Kind == FindingKind.Driver)
                parts.Add("حذف المهمة أو الخدمة");
            if (parts.Count == 0) parts.Add("التخطّي فقط");
            return string.Join(" · ", parts);
        }

        void Apply(char code, string confirm)
        {
            var sel = SelectedFindings();
            if (sel.Count == 0) return;

            // Действие применяем только к тем находкам, где оно осмысленно:
            // иначе получаются «карантин неприменим» на полсписка.
            var target = sel.Where(f => ActionFits(f, code)).ToList();
            if (target.Count == 0)
            {
                AppendLog("  لا ينطبق الإجراء «" + ActionName(code) + "» على العناصر المحددة.");
                MessageBox.Show(this, "لا ينطبق الإجراء «" + ActionName(code) + "» على العناصر المحددة.",
                    "XwormKiller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (target.Count < sel.Count)
                AppendLog($"  طُبّق الإجراء «{ActionName(code)}» على {target.Count} من أصل {sel.Count}.");

            if (!string.IsNullOrEmpty(confirm) &&
                MessageBox.Show(this, confirm, "XwormKiller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning)
                != DialogResult.Yes)
                return;

            foreach (var f in target)
            {
                try
                {
                    Program.ApplyDecision(f, code);
                    protection.History.RecordAction(f);
                    ForgetRealtime(f, code);
                }
                catch (Exception ex) { AppendLog("! " + ex.Message); }
            }
            protection.History.Save();

            RefreshFindings();
        }

        // После лечения разрешаем повторное обнаружение того же объекта:
        // иначе повторно сброшенный файл/ключ останется без уведомления.
        void ForgetRealtime(Finding f, char code)
        {
            if (f == null || code == 's') return;
            try
            {
                Program.ClearRealtimeKey(f);
                guard?.Forget(f);
            }
            catch { }
        }

        static bool ActionFits(Finding f, char code)
        {
            switch (code)
            {
                case 'q': return !string.IsNullOrEmpty(f.FilePath);
                case 'd': return !string.IsNullOrEmpty(f.FilePath);
                case 'k': return f.Pid > 0;
                case 'r': return !string.IsNullOrEmpty(f.RegPath) || f.Kind == FindingKind.WmiConsumer;
                default: return true;
            }
        }

        static string ActionName(char code)
        {
            switch (code)
            {
                case 'q': return "عزل";
                case 'd': return "حذف";
                case 'k': return "إيقاف";
                case 'r': return "إصلاح";
                case 't': return "حذف المهمة أو الخدمة";
                default: return "تخطّي";
            }
        }

        void ApplyDelete()
        {
            var sel = SelectedFindings();
            if (sel.Count == 0) return;

            if (MessageBox.Show(this,
                    $"هل تريد معالجة العناصر المحددة ({sel.Count})؟\n\nسيؤدي الحذف إلى فقدان الملفات نهائيًا وإزالة المهام والخدمات وقيم السجل المحددة.",
                    "XwormKiller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;

            foreach (var f in sel)
            {
                // Для реестра «d» бессмысленна — нужен «r».
                char code;
                if (f.Kind == FindingKind.ScheduledTask
                    || f.Kind == FindingKind.Service
                    || f.Kind == FindingKind.Driver) code = 't';
                else if (f.Kind == FindingKind.Process) code = 'k';
                else if (!string.IsNullOrEmpty(f.RegPath) || f.Kind == FindingKind.WmiConsumer) code = 'r';
                else code = 'd';

                try
                {
                    Program.ApplyDecision(f, code);
                    protection.History.RecordAction(f);
                    ForgetRealtime(f, code);
                }
                catch (Exception ex) { AppendLog("! " + ex.Message); }
            }
            protection.History.Save();
            RefreshFindings();
        }

        // ------------------------------------------------------------------
        //                        Карантин / отчёты / справка
        // ------------------------------------------------------------------
        void ShowQuarantine()
        {
            using (var dlg = new QuarantineDialog())
                dlg.ShowDialog(this);
            RefreshFindings();
        }

        void OpenReports()
        {
            try
            {
                Directory.CreateDirectory(Program.logsDir);
                Process.Start(new ProcessStartInfo("explorer.exe", "\"" + Program.logsDir + "\"")
                { UseShellExecute = true });
            }
            catch (Exception ex) { AppendLog("! تعذّر فتح التقارير: " + ex.Message); }
        }

        void ShowHelp()
        {
            using (var dlg = new HelpDialog())
                dlg.ShowDialog(this);
        }

        // ==================================================================
        //                    Резидентная защита и трей
        // ==================================================================
        [DllImport("user32.dll", SetLastError = true)]
        static extern bool DestroyIcon(IntPtr hIcon);

        void BuildTray()
        {
            trayIcon = CreateTrayIcon();

            trayMenu = new ContextMenuStrip
            {
                Renderer = new TrayMenuRenderer(),
                BackColor = Theme.Panel,
                ForeColor = Theme.Text,
                Font = Theme.Ui(9f),
                ShowImageMargin = false,
                ShowCheckMargin = true,
                ShowItemToolTips = true
            };

            var open = TrayItem("فتح XwormKiller");
            open.Font = Theme.Ui(9f, true);
            open.Click += (s, e) => RestoreWindow();

            var scan = TrayItem("فحص سريع");
            scan.Click += (s, e) => { RestoreWindow(); StartScan(ScanMode.Safe, true); };

            var scanFile = TrayItem("فحص ملف…");
            scanFile.Click += (s, e) => ScanPathInteractive(false);

            var scanFolder = TrayItem("فحص مجلد…");
            scanFolder.Click += (s, e) => ScanPathInteractive(true);

            miTrayRealtime = TrayItem("الحماية الفورية");
            miTrayRealtime.Click += (s, e) => ToggleRealtime();

            miTrayAutoQuarantine = TrayItem("المعالجة التلقائية للنتائج مرتفعة الخطورة");
            miTrayAutoQuarantine.Click += (s, e) => ToggleAutoQuarantine();

            miTrayScanOnStart = TrayItem("الفحص عند بدء التشغيل");
            miTrayScanOnStart.Click += (s, e) => ToggleScanOnStart();

            miTraySchedule = TrayItem("جدولة الفحص");
            var schedule = new ContextMenuStrip
            {
                Renderer = new TrayMenuRenderer(),
                BackColor = Theme.Panel,
                ForeColor = Theme.Text,
                Font = Theme.Ui(9f),
                ShowImageMargin = false,
                ShowCheckMargin = true
            };
            var options = new (int Hours, string Text)[]
            {
                (0, "معطّل"),
                (1, "كل ساعة"),
                (6, "كل 6 ساعات"),
                (12, "كل 12 ساعة"),
                (24, "يوميًا"),
                (72, "كل 3 أيام")
            };
            foreach (var option in options)
            {
                int hours = option.Hours;
                var item = new ToolStripMenuItem(option.Text)
                {
                    ForeColor = Theme.Text,
                    Font = Theme.Ui(9f),
                    Tag = hours
                };
                item.Click += (s, e) => SetSchedule(hours);
                schedule.Items.Add(item);
            }
            miTraySchedule.DropDown = schedule;

            var quarantine = TrayItem("الحجر…");
            quarantine.Click += (s, e) => { RestoreWindow(); ShowQuarantine(); };

            var reports = TrayItem("فتح التقارير");
            reports.Click += (s, e) => OpenReports();

            miTrayAutoStart = TrayItem("التشغيل عند تسجيل الدخول (السجل)");
            miTrayAutoStart.Click += (s, e) => ToggleAutoStart();

            miTrayTask = TrayItem("التشغيل عند تسجيل الدخول (المجدول)");
            miTrayTask.Click += (s, e) => ToggleScheduledTask();

            var trusted = TrayItem("الملفات الموثوقة…");
            trusted.Click += (s, e) => { RestoreWindow(); ShowTrusted(); };

            var defenderMenu = new ContextMenuStrip
            {
                Renderer = new TrayMenuRenderer(),
                BackColor = Theme.Panel,
                ForeColor = Theme.Text,
                Font = Theme.Ui(9f),
                ShowImageMargin = false,
                ShowCheckMargin = false
            };

            var defSubmit = TrayItem("الإبلاغ عن إنذار كاذب");
            defSubmit.Click += (s, e) => ReportDefenderFalsePositive();
            defSubmit.ToolTipText = "فتح صفحة Microsoft ونسخ بصمة الملف SHA256.";

            defenderMenu.Items.AddRange(new ToolStripItem[] { defSubmit });
            var defenderRoot = TrayItem("Windows Defender");
            defenderRoot.DropDown = defenderMenu;
            defenderRoot.ToolTipText = "الإبلاغ عن تصنيف خاطئ للملف التنفيذي.";

            var serviceMenu = new ContextMenuStrip
            {
                Renderer = new TrayMenuRenderer(),
                BackColor = Theme.Panel,
                ForeColor = Theme.Text,
                Font = Theme.Ui(9f),
                ShowImageMargin = false,
                ShowCheckMargin = false
            };

            var svcState = TrayItem("الحالة: —");
            svcState.Enabled = false;

            var svcInstall = TrayItem("تثبيت الخدمة (LocalSystem)");
            svcInstall.Click += (s, e) => ServiceMenuAction(1);
            svcInstall.ToolTipText = "تشغيل الحماية عند إقلاع النظام وقبل تسجيل الدخول.";

            var svcStart = TrayItem("تشغيل الخدمة");
            svcStart.Click += (s, e) => ServiceMenuAction(3);

            var svcStop = TrayItem("إيقاف الخدمة");
            svcStop.Click += (s, e) => ServiceMenuAction(4);

            var svcRemove = TrayItem("إزالة الخدمة");
            svcRemove.Click += (s, e) => ServiceMenuAction(2);

            serviceMenu.Items.AddRange(new ToolStripItem[]
            {
                svcState, new ToolStripSeparator(),
                svcInstall, svcStart, svcStop, new ToolStripSeparator(), svcRemove
            });
            serviceMenu.Opening += (s, e) =>
            {
                bool installed = ServiceHost.IsInstalled();
                string state = ServiceHost.StatusText();
                svcState.Text = "الخدمة: " + state;

                svcInstall.Enabled = !installed;
                svcRemove.Enabled = installed;
                svcStart.Enabled = installed && state != "قيد التشغيل";
                svcStop.Enabled = installed && state == "قيد التشغيل";
            };

            var serviceRoot = TrayItem("خدمة Windows");
            serviceRoot.DropDown = serviceMenu;
            serviceRoot.ToolTipText = "حماية مستمرة عبر حساب النظام المحلي.";

            var exit = TrayItem("خروج");
            exit.Click += (s, e) => ExitApplication();

            trayMenu.Items.AddRange(new ToolStripItem[]
            {
                open, scan, scanFile, scanFolder, new ToolStripSeparator(),
                miTrayRealtime, miTrayAutoQuarantine, miTrayScanOnStart, miTraySchedule,
                new ToolStripSeparator(),
                quarantine, reports, trusted, new ToolStripSeparator(),
                miTrayAutoStart, miTrayTask, serviceRoot, defenderRoot, exit
            });

            tray = new NotifyIcon
            {
                Icon = trayIcon,
                ContextMenuStrip = trayMenu,
                Text = "XwormKiller",
                Visible = true
            };
            tray.DoubleClick += (s, e) => RestoreWindow();
            tray.BalloonTipClicked += (s, e) => RestoreWindow();
        }

        ToolStripMenuItem TrayItem(string text)
        {
            return new ToolStripMenuItem(text)
            {
                ForeColor = Theme.Text,
                BackColor = Theme.Panel,
                Font = Theme.Ui(9f)
            };
        }

        static Icon CreateTrayIcon()
        {
            // Основной вариант — общая иконка приложения (тот же .ico, что у exe).
            Icon shared = Program.LoadAppIcon(SystemInformation.SmallIconSize.Width);
            if (shared != null) return shared;

            return CreateDrawnTrayIcon();
        }

        // Резервный вариант, если встроенный ресурс недоступен.
        static Icon CreateDrawnTrayIcon()
        {
            using (var bmp = new Bitmap(32, 32))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.Clear(Color.Transparent);

                    var rect = new Rectangle(1, 1, 30, 30);
                    using (var path = Theme.Round(rect, 9))
                    using (var fill = new SolidBrush(Color.FromArgb(8, 14, 24)))
                    using (var pen = new Pen(Theme.Accent, 1.6f))
                    {
                        g.FillPath(fill, path);
                        g.DrawPath(pen, path);
                    }

                    using (var pen = new Pen(Theme.Accent, 3.4f))
                    {
                        pen.StartCap = LineCap.Round;
                        pen.EndCap = LineCap.Round;
                        g.DrawLine(pen, 10, 10, 22, 22);
                        g.DrawLine(pen, 22, 10, 10, 22);
                    }

                    using (var dot = new SolidBrush(Theme.Ok))
                        g.FillEllipse(dot, 20, 20, 9, 9);
                }

                IntPtr handle = bmp.GetHicon();
                try
                {
                    using (var tmp = Icon.FromHandle(handle))
                        return (Icon)tmp.Clone();
                }
                finally { DestroyIcon(handle); }
            }
        }

        void ApplyGuardSettings()
        {
            if (miTrayRealtime != null) miTrayRealtime.Checked = settings.Realtime;
            if (miTrayAutoQuarantine != null) miTrayAutoQuarantine.Checked = settings.AutoQuarantine;
            if (miTrayScanOnStart != null) miTrayScanOnStart.Checked = settings.ScanOnStart;
            if (miTrayAutoStart != null) miTrayAutoStart.Checked = settings.AutoStart;
            if (miTrayTask != null)
            {
                miTrayTask.Checked = settings.AutoStartTask;
                miTrayTask.Enabled = Program.isElevated;
                miTrayTask.ToolTipText = Program.isElevated
                    ? "تشغيل الحماية من خلال مهمة مجدولة عند تسجيل الدخول."
                    : "متاح عند التشغيل بصلاحيات المسؤول.";
            }
            UpdateScheduleChecks();
            UpdateTrayText();

            protection.Configure(settings.Realtime, settings.ScanUsb);
            if (settings.Realtime && ServiceHost.StatusText() != "قيد التشغيل") StartGuard();
            else StopGuard();

            scheduleTimer.Interval = 60000;
            scheduleTimer.Start();
        }

        void UpdateScheduleChecks()
        {
            if (miTraySchedule == null) return;
            if (miTraySchedule.DropDown != null)
            {
                foreach (ToolStripItem item in miTraySchedule.DropDownItems)
                {
                    if (!(item.Tag is int)) continue;
                    ((ToolStripMenuItem)item).Checked = (int)item.Tag == settings.ScanIntervalHours;
                }
            }
            miTraySchedule.Text = settings.ScanIntervalHours <= 0
                ? "جدولة الفحص: معطّلة"
                : "الفحص الدوري: كل " + HoursText(settings.ScanIntervalHours);
        }

        static string HoursText(int hours)
        {
            if (hours == 1) return "ساعة";
            if (hours == 24) return "يوم";
            if (hours == 72) return "3 أيام";
            return hours + " ساعات";
        }

        void UpdateTrayText()
        {
            if (tray == null) return;
            string text = "XwormKiller " + Program.AppVersion + " — "
                        + (settings.Realtime ? "الحماية مفعّلة" : "الحماية معطّلة");
            if (text.Length > 63) text = text.Substring(0, 63);
            tray.Text = text;

            if (guardLabel != null)
            {
                string state = settings.Realtime ? "الحماية مفعّلة" : "الحماية معطّلة";

                // Служба работает отдельно и без окна — показываем это рядом,
                // чтобы не казалось, что защиты нет вовсе.
                try
                {
                    if (ServiceHost.IsInstalled() && ServiceHost.StatusText() == "قيد التشغيل")
                        state += " · الخدمة";
                }
                catch { }

                guardLabel.Text = state;
                guardLabel.ForeColor = settings.Realtime ? Theme.Ok : Theme.Muted;
            }
        }

        void StartGuard()
        {
            if (guard != null) return;

            // Служба уже защищает компьютер: второй наблюдатель только
            // дублировал бы проверки и уведомления.
            try
            {
                if (ServiceHost.IsInstalled() && ServiceHost.StatusText() == "قيد التشغيل")
                {
                    AppendLog("توفّر خدمة XwormKiller الحماية بحساب النظام المحلي.");
                    UpdateTrayText();
                    return;
                }
            }
            catch { }

            try
            {
                guard = new RealtimeGuard(settings);
                guard.ThreatDetected += OnGuardThreat;
                guard.Log += OnGuardLog;
                guard.Start();
                AppendLog("الحماية الفورية تراقب المجلدات المؤقتة وAppData والتنزيلات والتشغيل التلقائي.");
            }
            catch (Exception ex)
            {
                AppendLog("! تعذّر تشغيل الحماية: " + ex.Message);
                try { guard?.Dispose(); } catch { }
                guard = null;
            }
            UpdateTrayText();
        }

        void StopGuard()
        {
            if (guard == null) return;
            try
            {
                guard.ThreatDetected -= OnGuardThreat;
                guard.Log -= OnGuardLog;
                guard.Dispose();
            }
            catch { }
            guard = null;
            UpdateTrayText();
        }

        void OnGuardLog(string message)
        {
            if (!IsHandleCreated) return;
            try { BeginInvoke(new Action(() => AppendLog("· " + message))); } catch { }
        }

        void OnGuardThreat(Finding finding)
        {
            if (finding == null) return;

            // Таблица находок общая и потокобезопасная: добавляем сразу,
            // даже если окно ещё не создано (тихий запуск в трей).
            if (!Program.AddRealtimeFinding(finding)) return;
            protection.History.Log("حماية فورية", finding.Target, string.Join(" • ", finding.Reasons.Take(3)));

            bool actionable = finding.HasVerdict
                ? finding.Verdict >= FileVerdict.Suspicious
                : finding.Score > Program.AutoQuarantineScore;

            if (settings.AutoQuarantine && actionable
                && !string.IsNullOrEmpty(finding.FilePath))
            {
                bool done = finding.Score > Program.AutoDeleteScore
                    ? Program.GuardDelete(finding)
                    : Program.GuardQuarantine(finding);

                if (done)
                {
                    protection.History.RecordAction(finding);
                    Program.ClearRealtimeKey(finding);
                    guard?.Forget(finding);
                    Program.GuardLog("المعالجة التلقائية: " + finding.FilePath
                        + (finding.Action == FindingAction.Deleted ? " ← تم الحذف" : " ← نُقل إلى الحجر"));
                }
            }

            if (!IsHandleCreated)
            {
                Program.GuardLog("نتيجة ظهرت قبل فتح النافذة: " + finding.Target);
                return;
            }

            try
            {
                BeginInvoke(new Action(() =>
                {
                    string name = ShortName(finding);
                    AppendLog($"! حماية فورية: {name} · الدرجة {finding.Score}"
                        + (finding.HasVerdict ? " · " + Ui.VerdictLabel(finding.Verdict) : ""));
                    Notify((finding.HasVerdict && finding.Verdict == FileVerdict.Malware
                            ? "تهديد محتمل · الدرجة " : "رُصد تهديد · الدرجة ") + finding.Score,
                        name + "\n" + (finding.Action == FindingAction.Deleted
                            ? "حُذف تلقائيًا"
                            : finding.Action == FindingAction.Quarantined
                                ? "نُقل إلى الحجر"
                                : "افتح النافذة لمراجعة النتيجة"),
                        ToolTipIcon.Warning);
                    RefreshFindings();
                }));
            }
            catch { }
        }

        static string ShortName(Finding f)
        {
            if (f == null) return "";
            string name = f.Target ?? "";
            if (!string.IsNullOrEmpty(f.FilePath))
            {
                try { name = Path.GetFileName(f.FilePath); } catch { }
            }
            else if (name.Length > 80)
            {
                name = name.Substring(0, 80) + "…";
            }
            return name;
        }

        void Notify(string title, string text, ToolTipIcon icon = ToolTipIcon.Warning)
        {
            try
            {
                if (tray == null) return;
                tray.BalloonTipTitle = title;
                tray.BalloonTipText = text;
                tray.BalloonTipIcon = icon;
                tray.ShowBalloonTip(6000);
            }
            catch { }
        }

        void ToggleRealtime()
        {
            settings.Realtime = !settings.Realtime;
            settings.Save();
            ApplyGuardSettings();
            AppendLog(settings.Realtime
                ? "فُعّلت الحماية الفورية."
                : "أوقفت الحماية الفورية.");
            Notify(settings.Realtime ? "الحماية مفعّلة" : "الحماية معطّلة",
                settings.Realtime
                    ? "تراقب الأداة المجلدات المؤقتة وAppData والتنزيلات والتشغيل التلقائي."
                    : "توقّفت المراقبة الفورية.",
                settings.Realtime ? ToolTipIcon.Info : ToolTipIcon.Warning);
        }

        void ToggleAutoQuarantine()
        {
            settings.AutoQuarantine = !settings.AutoQuarantine;
            settings.Save();
            miTrayAutoQuarantine.Checked = settings.AutoQuarantine;
            AppendLog(settings.AutoQuarantine
                ? "فُعّلت المعالجة التلقائية للنتائج مرتفعة الخطورة."
                : "عُطلت المعالجة التلقائية. ستُعرض النتائج للمراجعة.");
        }

        void ToggleScanOnStart()
        {
            settings.ScanOnStart = !settings.ScanOnStart;
            settings.Save();
            miTrayScanOnStart.Checked = settings.ScanOnStart;
            AppendLog(settings.ScanOnStart
                ? "فُعّل الفحص عند بدء التشغيل."
                : "عُطّل الفحص عند بدء التشغيل.");
        }

        void SetSchedule(int hours)
        {
            settings.ScanIntervalHours = hours;
            settings.Save();
            UpdateScheduleChecks();
            AppendLog(hours <= 0
                ? "عُطّل الفحص المجدول."
                : "الفحص الدوري: كل " + HoursText(hours) + ".");
        }

        void ToggleAutoStart()
        {
            bool want = !settings.AutoStart;
            bool ok = Program.SetAutoStart(want);
            settings.AutoStart = Program.AutoStartEnabled();
            settings.Save();
            miTrayAutoStart.Checked = settings.AutoStart;

            if (!ok || settings.AutoStart != want)
            {
                AppendLog("! تعذّر تغيير إعداد التشغيل التلقائي.");
                Notify("التشغيل التلقائي", "تعذّر تغيير قيمة التشغيل التلقائي.",
                    ToolTipIcon.Error);
            }
            else
            {
                AppendLog(settings.AutoStart
                    ? "فُعّل التشغيل عند تسجيل الدخول."
                    : "عُطّل التشغيل عند تسجيل الدخول.");
            }
        }

        void ToggleScheduledTask()
        {
            if (!Program.isElevated)
            {
                Notify("تلزم صلاحيات المسؤول",
                    "يتطلب إنشاء المهمة المجدولة صلاحيات المسؤول.",
                    ToolTipIcon.Warning);
                return;
            }

            bool want = !settings.AutoStartTask;
            string note;
            bool ok = Program.SetScheduledTask(want, out note);
            settings.AutoStartTask = Program.ScheduledTaskExists();
            settings.Save();

            miTrayTask.Checked = settings.AutoStartTask;

            if (!ok && settings.AutoStartTask != want)
            {
                AppendLog("! المهمة المجدولة: " + note);
                Notify("مجدول المهام", "تعذّر تعديل المهمة: " + note, ToolTipIcon.Error);
                return;
            }

            if (settings.AutoStartTask)
            {
                // Две записи автозапуска дали бы два процесса: задача главнее.
                if (Program.SetAutoStart(false))
                {
                    settings.AutoStart = Program.AutoStartEnabled();
                    if (miTrayAutoStart != null) miTrayAutoStart.Checked = settings.AutoStart;
                }
                AppendLog("فُعّل التشغيل بواسطة المجدول.");
                Notify("التشغيل بواسطة المجدول",
                    "ستبدأ الأداة في منطقة الإعلام عند تسجيل الدخول.",
                    ToolTipIcon.Info);
            }
            else
            {
                AppendLog("عُطّل التشغيل بواسطة المجدول.");
            }
        }

        // ------------------------------------------------------------------
        //                        Доверенные исключения
        // ------------------------------------------------------------------
        void ShowTrusted()
        {
            using (var dlg = new TrustedDialog(settings))
                dlg.ShowDialog(this);
            RefreshFindings();
        }

        void TrustSelectedFindings()
        {
            var sel = SelectedFindings();
            int added = 0;
            foreach (var f in sel)
            {
                if (string.IsNullOrEmpty(f.FilePath)) continue;
                try
                {
                    if (settings.AddTrusted(f.FilePath)) added++;
                    Program.ClearRealtimeKey(f);
                    guard?.Forget(f);
                    Program.RemoveFinding(f);
                }
                catch (Exception ex) { AppendLog("! " + ex.Message); }
            }

            if (added == 0)
            {
                AppendLog("العناصر المحددة لا تتضمن ملفات.");
            }
            else
            {
                AppendLog($"أُضيف إلى قائمة الثقة: {added}. سيستثني المراقب هذه الملفات.");
                Notify("الملفات الموثوقة", "عدد العناصر المضافة: " + added, ToolTipIcon.Info);
            }
            RefreshFindings();
        }

        // ------------------------------------------------------------------
        //        Проверка произвольного файла/папки
        // ------------------------------------------------------------------
        void ScanPathInteractive(bool folder)
        {
            string target;

            if (folder)
            {
                using (var dlg = new FolderBrowserDialog
                {
                    Description = "اختر مجلدًا لفحصه",
                    ShowNewFolderButton = false
                })
                {
                    if (dlg.ShowDialog(this) != DialogResult.OK) return;
                    target = dlg.SelectedPath;
                }
            }
            else
            {
                using (var dlg = new OpenFileDialog
                {
                    Title = "فحص ملف",
                    CheckFileExists = true
                })
                {
                    if (dlg.ShowDialog(this) != DialogResult.OK) return;
                    target = dlg.FileName;
                }
            }

            AppendLog("الفحص: " + target);
            Notify("بدأ الفحص", Path.GetFileName(target), ToolTipIcon.Info);

            Task.Run(() =>
            {
                var found = new List<Finding>();
                int total = 0;

                try
                {
                    var files = new List<string>();
                    if (Directory.Exists(target))
                    {
                        foreach (string f in Program.EnumerateFilesSafe(target, 8))
                            if (DeepScan.IsScannable(Path.GetExtension(f).ToLowerInvariant()))
                                files.Add(f);
                    }
                    else if (File.Exists(target))
                    {
                        files.Add(target);
                    }

                    foreach (string f in files)
                    {
                        total++;
                        try
                        {
                            long len = new FileInfo(f).Length;
                            if (len == 0 || len > 256L * 1024 * 1024) continue;

                            var rep = ThreatAnalyzer.AnalyzeFile(f, true);
                            if (!rep.WorthReporting) continue;

                            found.Add(new Finding
                            {
                                Kind = FindingKind.File,
                                Target = f,
                                Score = rep.Score,
                                Reasons = rep.Reasons,
                                FilePath = f,
                                ActionNote = "نتيجة فحص يدوي",
                                Verdict = rep.Verdict,
                                HasVerdict = true
                            });
                        }
                        catch { }
                    }
                }
                catch { }

                try
                {
                    BeginInvoke((Action)(() =>
                    {
                        int added = 0;
                        foreach (var f in found)
                        {
                            // Ручная проверка файла/папки тоже подчиняется
                            // порогам: > 110 карантин, > 120 удаление.
                            if (settings.AutoQuarantine
                                && Program.AutoActionAllowed(f)
                                && f.Score > Program.AutoQuarantineScore)
                            {
                                if (f.Score > Program.AutoDeleteScore) Program.GuardDelete(f);
                                else Program.GuardQuarantine(f);
                            }

                            protection.History.RecordAction(f);
                            if (Program.AddRealtimeFinding(f)) added++;
                        }

                        AppendLog($"فحص '{Path.GetFileName(target)}': الملفات {total}، النتائج {added}.");
                        if (added > 0)
                        {
                            int viruses = found.Count(x => x.HasVerdict && x.Verdict == FileVerdict.Malware);
                            Notify(viruses > 0 ? "تهديد محتمل" : "توجد ملفات مشتبه بها",
                                added + " عناصر. راجع جدول النتائج.", ToolTipIcon.Warning);
                            RestoreWindow();
                            RefreshFindings();
                        }
                        else
                        {
                            Notify("اكتمل الفحص",
                                "لم تُرصد ملفات مشتبه بها.", ToolTipIcon.Info);
                        }
                    }));
                }
                catch { }
            });
        }

        // ------------------------------------------------------------------
        //        Windows Defender: исключение и ложное срабатывание
        // ------------------------------------------------------------------
        void ReportDefenderFalsePositive()
        {
            try
            {
                string exe = Environment.ProcessPath;
                if (string.IsNullOrEmpty(exe)) exe = Application.ExecutablePath;

                string hash = Program.Sha256OfFile(exe);
                Directory.CreateDirectory(Program.logsDir);

                string report = Path.Combine(Program.logsDir, "defender_false_positive.txt");
                File.WriteAllText(report,
                    "XwormKiller " + Program.AppVersion + Environment.NewLine +
                    "الملف: " + exe + Environment.NewLine +
                    "SHA256: " + hash + Environment.NewLine +
                    "نظام التشغيل: " + Environment.OSVersion + Environment.NewLine +
                    "الوقت: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + Environment.NewLine,
                    new UTF8Encoding(true));

                if (!string.IsNullOrEmpty(hash))
                {
                    try { Clipboard.SetText(hash); } catch { }
                }

                Process.Start(new ProcessStartInfo(
                    "https://www.microsoft.com/en-us/wdsi/filesubmission")
                { UseShellExecute = true });

                AppendLog("حُفظت بيانات البلاغ في " + report);
                AppendLog("نُسخت بصمة SHA256: " + hash);
                Notify("إرسال بلاغ إلى Microsoft",
                    "نُسخت بصمة SHA256. ألصقها في صفحة الإبلاغ.",
                    ToolTipIcon.Info);
            }
            catch (Exception ex) { AppendLog("! " + ex.Message); }
        }

        void OpenVirusTotal()
        {
            var f = SelectedFindings().FirstOrDefault(x => !string.IsNullOrEmpty(x.FilePath));
            if (f == null) return;

            try
            {
                if (!protection.Intel.Enabled("VirusTotal")) throw new InvalidOperationException("VirusTotal معطّل في المصادر.");
                string hash = Program.Sha256OfFile(f.FilePath);
                if (string.IsNullOrEmpty(hash))
                {
                    AppendLog("! تعذّر حساب بصمة SHA256.");
                    return;
                }

                if (MessageBox.Show(this, "فتح تقرير VirusTotal في المتصفح وإرسال بصمة SHA256 فقط؟",
                    "VirusTotal", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                Process.Start(new ProcessStartInfo(
                    "https://www.virustotal.com/gui/file/" + hash)
                { UseShellExecute = true });

                AppendLog("فُتح تقرير VirusTotal للبصمة " + hash);
            }
            catch (Exception ex) { AppendLog("! " + ex.Message); }
        }

        // ------------------------------------------------------------------
        //        Служба LocalSystem: установка и управление
        // ------------------------------------------------------------------
        void ServiceMenuAction(int action)
        {
            if (!Program.isElevated)
            {
                Notify("تلزم صلاحيات المسؤول",
                    "يتطلب تثبيت الخدمة وإدارتها صلاحيات المسؤول.",
                    ToolTipIcon.Warning);
                return;
            }

            if (action == 2)
            {
                if (MessageBox.Show(this,
                        "هل تريد إزالة خدمة XwormKiller؟\n\n" +
                        "ستتوقف الحماية التي تعمل قبل تسجيل الدخول. " +
                        "ستبقى الإعدادات والملفات المحجورة في مجلد بيانات البرنامج " +
                        "على القرص.",
                        "خدمة XwormKiller", MessageBoxButtons.YesNo,
                        MessageBoxIcon.Question) != DialogResult.Yes)
                    return;
            }

            string note;
            bool ok;

            switch (action)
            {
                case 1: ok = ServiceHost.Install(out note); break;
                case 2: ok = ServiceHost.Uninstall(out note); break;
                case 3: ok = ServiceHost.StartService(out note); break;
                default: ok = ServiceHost.StopService(out note); break;
            }

            AppendLog((ok ? "الخدمة: " : "! الخدمة: ") + note);
            Notify(ok ? "خدمة XwormKiller" : "خطأ في خدمة XwormKiller",
                ok ? note + " · " + ServiceHost.StatusText() : note,
                ok ? ToolTipIcon.Info : ToolTipIcon.Error);
        }

        void PlanStartupScan()
        {
            if (!settings.ScanOnStart) return;
            if (settings.ScanIntervalHours != 1 && DateTime.Now - settings.LastScan < TimeSpan.FromHours(6)) return;

            var timer = new System.Windows.Forms.Timer { Interval = 7000 };
            timer.Tick += (s, e) =>
            {
                timer.Stop();
                timer.Dispose();
                if (!scanning) StartScan(ScanMode.Safe, true);
            };
            timer.Start();
        }

        DateTime nextRetry;
        void ScheduleTick()
        {
            if (settings.Realtime && guard == null && ServiceHost.StatusText() != "قيد التشغيل") StartGuard();
            if (DateTime.UtcNow < nextRetry) return;
            if (settings.ScanIntervalHours <= 0 || scanning) return;
            if (!ScheduleClock.Due(settings.LastScan.ToUniversalTime(), DateTime.UtcNow, settings.ScanIntervalHours)) return;
            nextRetry = DateTime.UtcNow.AddMinutes(10);
            AppendLog("=== بدء الفحص المجدول ===");
            StartScan(ScanMode.Safe, true);
        }

        void RestoreWindow()
        {
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action(RestoreWindow)); } catch { }
                return;
            }

            ShowInTaskbar = true;
            Show();
            if (WindowState == FormWindowState.Minimized)
                WindowState = FormWindowState.Normal;
            Activate();
            BringToFront();
        }

        void HideToTray()
        {
            ShowInTaskbar = false;
            Hide();
            Program.GuardLog("صُغّرت النافذة إلى منطقة الإعلام");
        }

        void ExitApplication()
        {
            exiting = true;
            Program.GuardLog("خروج من قائمة منطقة الإعلام");
            try { settings.Save(); } catch { }
            ScheduleTickStop();

            StopGuard();
            try { tray.Visible = false; } catch { }
            try { tray.Dispose(); } catch { }
            try { trayIcon.Dispose(); } catch { }
            try { trayMenu.Dispose(); } catch { }

            Close();
            Application.Exit();
        }

        void ScheduleTickStop()
        {
            try { scheduleTimer.Stop(); } catch { }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            Program.GuardLog($"إغلاق النافذة ({e.CloseReason})، خروج={exiting}");

            // Закрытие крестиком — это сворачивание в трей, а не выход.
            // При завершении работы Windows и Application.Exit выпускаем окно.
            if (!exiting
                && e.CloseReason != CloseReason.WindowsShutDown
                && e.CloseReason != CloseReason.ApplicationExitCall)
            {
                e.Cancel = true;
                HideToTray();
                Notify("يواصل XwormKiller العمل",
                    "الأيقونة في منطقة الإعلام. انقر بزر الفأرة الأيمن واختر خروج.",
                    ToolTipIcon.Info);
                return;
            }
            base.OnFormClosing(e);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            Program.ShowRequested -= RestoreWindow;
            base.OnFormClosed(e);
        }
    }

    // Тёмное оформление контекстного меню трея.
    sealed class TrayMenuColors : ProfessionalColorTable
    {
        public override Color MenuItemSelected { get { return Theme.CardHot; } }
        public override Color MenuItemBorder { get { return Theme.Border; } }
        public override Color MenuItemSelectedGradientBegin { get { return Theme.CardHot; } }
        public override Color MenuItemSelectedGradientEnd { get { return Theme.CardHot; } }
        public override Color MenuBorder { get { return Theme.Border; } }
        public override Color ToolStripDropDownBackground { get { return Theme.Panel; } }
        public override Color ImageMarginGradientBegin { get { return Theme.Panel; } }
        public override Color ImageMarginGradientMiddle { get { return Theme.Panel; } }
        public override Color ImageMarginGradientEnd { get { return Theme.Panel; } }
        public override Color SeparatorDark { get { return Theme.Border; } }
        public override Color SeparatorLight { get { return Theme.Panel; } }
    }

    sealed class TrayMenuRenderer : ToolStripProfessionalRenderer
    {
        public TrayMenuRenderer() : base(new TrayMenuColors()) { }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = e.Item.Enabled ? Theme.Text : Theme.Muted;
            base.OnRenderItemText(e);
        }

        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = Theme.Muted;
            base.OnRenderArrow(e);
        }
    }

    // ------------------------------------------------------------------------
    //                          Карантин
    // ------------------------------------------------------------------------
    sealed class QuarantineDialog : Form
    {
        readonly ListView list = new DarkListView();
        readonly Label info = new Label();
        List<QuarantineEntry> items = new List<QuarantineEntry>();

        public QuarantineDialog()
        {
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            Text = "الحجر — XwormKiller";
            ClientSize = new Size(860, 480);
            MinimumSize = new Size(620, 360);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;
            Font = Theme.Ui(9f);
            AutoScaleMode = AutoScaleMode.Dpi;

            var title = new Label
            {
                AutoSize = true,
                Text = "الحجر",
                Font = Theme.Ui(14f, true),
                ForeColor = Theme.Text,
                BackColor = Color.Transparent,
                Location = new Point(22, 16)
            };
            Controls.Add(title);

            info.AutoSize = true;
            info.ForeColor = Theme.Muted;
            info.BackColor = Color.Transparent;
            info.Location = new Point(24, 52);
            Controls.Add(info);

            list.Dock = DockStyle.Fill;
            list.View = View.Details;
            list.FullRowSelect = true;
            list.MultiSelect = true;
            list.HeaderStyle = ColumnHeaderStyle.Nonclickable;
            list.BorderStyle = BorderStyle.None;
            list.BackColor = Theme.Panel;
            list.ForeColor = Theme.Text;
            list.Font = Theme.Ui(9f);
            list.OwnerDraw = true;
            list.Columns.Add("№", 42);
            list.Columns.Add("الملف", 300);
            list.Columns.Add("الموقع الأصلي", 300);
            list.Columns.Add("الدرجة", 60);
            list.Columns.Add("التاريخ", 120);
            list.SmallImageList = new ImageList { ImageSize = new Size(1, 24) };

            // Заголовок и строки в цветах темы — иначе нативные белые.
            list.DrawColumnHeader += (s, e) =>
            {
                using (var b = new SolidBrush(Color.FromArgb(13, 21, 35)))
                    e.Graphics.FillRectangle(b, e.Bounds);
                using (var p = new Pen(Theme.Border))
                    e.Graphics.DrawLine(p, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
                TextRenderer.DrawText(e.Graphics, e.Header.Text, Theme.Ui(9f, true),
                    new Rectangle(e.Bounds.X + 8, e.Bounds.Y, e.Bounds.Width - 12, e.Bounds.Height),
                    Theme.Muted, TextFormatFlags.Right | TextFormatFlags.RightToLeft | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            };
            list.DrawItem += (s, e) =>
            {
                Color bg = e.Item.Selected ? Color.FromArgb(27, 52, 82)
                          : (e.ItemIndex % 2 == 0 ? Theme.Panel : Color.FromArgb(13, 21, 35));
                using (var b = new SolidBrush(bg))
                    e.Graphics.FillRectangle(b, e.Bounds);
            };
            list.DrawSubItem += (s, e) =>
            {
                Color bg = e.Item.Selected ? Color.FromArgb(27, 52, 82)
                          : (e.ItemIndex % 2 == 0 ? Theme.Panel : Color.FromArgb(13, 21, 35));
                using (var b = new SolidBrush(bg))
                    e.Graphics.FillRectangle(b, e.Bounds);

                Color fg = e.ColumnIndex == 3 ? Theme.Warn
                          : e.ColumnIndex == 0 ? Theme.Muted
                          : Theme.Text;
                TextRenderer.DrawText(e.Graphics, e.SubItem.Text, list.Font,
                    new Rectangle(e.Bounds.X + 7, e.Bounds.Y, e.Bounds.Width - 12, e.Bounds.Height),
                    fg, TextFormatFlags.Right | TextFormatFlags.RightToLeft | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            };
            list.Resize += (s, e) => FitQuarantineColumns();

            var pad = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20, 78, 20, 12), BackColor = Theme.Bg };
            pad.Controls.Add(list);
            Controls.Add(pad);

            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 62, BackColor = Theme.Bg };
            var restore = new RoundButton
            {
                Text = "استعادة المحدد",
                NormalColor = Theme.Blue,
                HoverColor = Color.FromArgb(77, 148, 250),
                PressColor = Color.FromArgb(45, 108, 210),
                TextColor = Color.White,
                Radius = 12,
                Height = 38,
                Width = 210,
                Location = new Point(20, 12)
            };
            var restoreAll = new RoundButton
            {
                Text = "استعادة الكل",
                NormalColor = Theme.Card,
                HoverColor = Theme.CardHot,
                PressColor = Theme.Border,
                TextColor = Theme.Text,
                Radius = 12,
                Height = 38,
                Width = 180,
                Location = new Point(240, 12)
            };
            var folder = new RoundButton
            {
                Text = "فتح المجلد",
                NormalColor = Theme.Card,
                HoverColor = Theme.CardHot,
                PressColor = Theme.Border,
                TextColor = Theme.Text,
                Radius = 12,
                Height = 38,
                Width = 150,
                Location = new Point(430, 12)
            };
            var close = new RoundButton
            {
                Text = "إغلاق",
                NormalColor = Theme.Card,
                HoverColor = Theme.CardHot,
                PressColor = Theme.Border,
                TextColor = Theme.Muted,
                Radius = 12,
                Height = 38,
                Width = 110
            };
            close.Location = new Point(Math.Max(20, bottom.Width - 130), 12);
            bottom.Resize += (s, e) => close.Left = Math.Max(20, bottom.Width - 130);

            restore.Click += (s, e) => RestoreSelected();
            restoreAll.Click += (s, e) =>
            {
                if (items.Count == 0) return;
                if (MessageBox.Show(this, "هل تريد استعادة جميع الملفات من الحجر؟", "XwormKiller",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    Program.RestoreQuarantine("all");
                    Reload();
                }
            };
            folder.Click += (s, e) =>
            {
                try
                {
                    Directory.CreateDirectory(Program.quarantineDir);
                    Process.Start(new ProcessStartInfo("explorer.exe", "\"" + Program.quarantineDir + "\"")
                    { UseShellExecute = true });
                }
                catch { }
            };
            close.Click += (s, e) => Close();

            bottom.Controls.AddRange(new Control[] { restore, restoreAll, folder, close });
            Controls.Add(bottom);

            KillerForm.ThemeDialog(this);
            Load += (s, e) => Reload();
        }

        void Reload()
        {
            items = Program.GetQuarantineEntries();
            list.BeginUpdate();
            list.Items.Clear();
            int n = 1;
            foreach (var q in items)
            {
                var it = new ListViewItem(n++.ToString());
                it.SubItems.Add(Path.GetFileName(q.File));
                it.SubItems.Add(q.Original);
                it.SubItems.Add(q.Score.ToString());
                it.SubItems.Add(q.At.ToString("yyyy-MM-dd HH:mm"));
                it.Tag = q;
                list.Items.Add(it);
            }
            list.EndUpdate();
            FitQuarantineColumns();
            info.Text = items.Count == 0
                ? "الحجر فارغ."
                : $"عدد الملفات: {items.Count}. تعيد الاستعادة الملف إلى مساره الأصلي.";
        }

        // Колонки по ширине окна: без горизонтальной прокрутки.
        void FitQuarantineColumns()
        {
            if (list.Columns.Count != 5) return;
            int fixedW = 42 + 60 + 120;
            bool vscroll = list.Items.Count * 24 > list.ClientSize.Height - 26;
            int avail = Math.Max(320, list.ClientSize.Width
                                      - (vscroll ? SystemInformation.VerticalScrollBarWidth : 0)
                                      - fixedW - 1);
            list.Columns[1].Width = Math.Max(150, avail / 2);
            list.Columns[2].Width = Math.Max(170, avail - list.Columns[1].Width);
        }

        void RestoreSelected()
        {
            var sel = list.SelectedItems.Cast<ListViewItem>().Select(i => (QuarantineEntry)i.Tag)
                .Where(q => q != null).ToList();
            if (sel.Count == 0)
            {
                MessageBox.Show(this, "اختر ملفًا من القائمة.", "XwormKiller",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            foreach (var q in sel)
            {
                int number = items.IndexOf(q) + 1;
                if (number <= 0) continue;
                Program.RestoreQuarantine(number.ToString());
            }
            Reload();
        }
    }

    // ------------------------------------------------------------------------
    //                       Доверенные исключения
    // ------------------------------------------------------------------------
    sealed class TrustedDialog : Form
    {
        readonly GuardSettings settings;
        readonly ListView list = new DarkListView();
        readonly Label info = new Label();

        public TrustedDialog(GuardSettings settings)
        {
            this.settings = settings;

            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            Text = "الملفات الموثوقة — XwormKiller";
            ClientSize = new Size(820, 460);
            MinimumSize = new Size(640, 360);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;
            Font = Theme.Ui(9f);
            AutoScaleMode = AutoScaleMode.Dpi;

            var title = new Label
            {
                AutoSize = true,
                Text = "الملفات الموثوقة",
                Font = Theme.Ui(14f, true),
                ForeColor = Theme.Text,
                BackColor = Color.Transparent,
                Location = new Point(22, 16)
            };
            Controls.Add(title);

            info.AutoSize = true;
            info.ForeColor = Theme.Muted;
            info.BackColor = Color.Transparent;
            info.Location = new Point(24, 52);
            Controls.Add(info);

            list.Dock = DockStyle.Fill;
            list.View = View.Details;
            list.FullRowSelect = true;
            list.MultiSelect = true;
            list.HeaderStyle = ColumnHeaderStyle.Nonclickable;
            list.BorderStyle = BorderStyle.None;
            list.BackColor = Theme.Panel;
            list.ForeColor = Theme.Text;
            list.Font = Theme.Ui(9f);
            list.Columns.Add("المسار", 700);
            list.Resize += (s, e) => FitColumns();

            var pad = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20, 78, 20, 12), BackColor = Theme.Bg };
            pad.Controls.Add(list);
            Controls.Add(pad);

            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 62, BackColor = Theme.Bg };

            var addFile = new RoundButton
            {
                Text = "إضافة ملف…",
                NormalColor = Theme.Blue,
                HoverColor = Color.FromArgb(77, 148, 250),
                PressColor = Color.FromArgb(45, 108, 210),
                TextColor = Color.White,
                Radius = 12,
                Height = 38,
                Width = 170,
                Location = new Point(20, 12)
            };
            var addFolder = new RoundButton
            {
                Text = "إضافة مجلد…",
                NormalColor = Theme.Card,
                HoverColor = Theme.CardHot,
                PressColor = Theme.Border,
                TextColor = Theme.Text,
                Radius = 12,
                Height = 38,
                Width = 170,
                Location = new Point(200, 12)
            };
            var remove = new RoundButton
            {
                Text = "إزالة من القائمة",
                NormalColor = Theme.Card,
                HoverColor = Theme.CardHot,
                PressColor = Theme.Border,
                TextColor = Theme.Text,
                Radius = 12,
                Height = 38,
                Width = 180,
                Location = new Point(380, 12)
            };
            var close = new RoundButton
            {
                Text = "إغلاق",
                NormalColor = Theme.Card,
                HoverColor = Theme.CardHot,
                PressColor = Theme.Border,
                TextColor = Theme.Muted,
                Radius = 12,
                Height = 38,
                Width = 110
            };
            close.Location = new Point(Math.Max(20, bottom.Width - 130), 12);
            bottom.Resize += (s, e) => close.Left = Math.Max(20, bottom.Width - 130);

            addFile.Click += (s, e) => { AddFiles(); Reload(); };
            addFolder.Click += (s, e) => { AddFolder(); Reload(); };
            remove.Click += (s, e) => { RemoveSelected(); Reload(); };
            close.Click += (s, e) => Close();

            bottom.Controls.AddRange(new Control[] { addFile, addFolder, remove, close });
            Controls.Add(bottom);

            KillerForm.ThemeDialog(this);
            Load += (s, e) => Reload();
        }

        void Reload()
        {
            list.BeginUpdate();
            list.Items.Clear();
            foreach (string p in settings.TrustedPaths)
            {
                var it = new ListViewItem(p);
                it.Tag = p;
                list.Items.Add(it);
            }
            list.EndUpdate();
            FitColumns();

            info.Text = settings.TrustedPaths.Count == 0
                ? "القائمة فارغة. يراقب البرنامج جميع الملفات المشمولة بالفحص."
                : "المسارات الموثوقة: " + settings.TrustedPaths.Count
                  + ". يستثني المراقب الملفات المحددة ومحتويات هذه المجلدات.";
        }

        void FitColumns()
        {
            if (list.Columns.Count == 0) return;
            int scroll = list.Items.Count * 22 > list.ClientSize.Height - 26
                ? SystemInformation.VerticalScrollBarWidth : 0;
            list.Columns[0].Width = Math.Max(260, list.ClientSize.Width - scroll - 4);
        }

        void AddFiles()
        {
            using (var dlg = new OpenFileDialog
            {
                Title = "الملفات الموثوقة",
                Multiselect = true,
                CheckFileExists = true
            })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                foreach (string f in dlg.FileNames) settings.AddTrusted(f);
            }
        }

        void AddFolder()
        {
            using (var dlg = new FolderBrowserDialog
            {
                Description = "اختر المجلد الذي تريد استثناء محتوياته من المراقبة",
                ShowNewFolderButton = false
            })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                if (settings.AddTrusted(dlg.SelectedPath))
                    info.Text = "أُضيف المجلد.";
            }
        }

        void RemoveSelected()
        {
            var sel = list.SelectedItems.Cast<ListViewItem>().ToList();
            if (sel.Count == 0)
            {
                MessageBox.Show(this, "اختر صفًا من القائمة.", "XwormKiller",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            foreach (var it in sel)
            {
                string path = it.Tag as string;
                if (!string.IsNullOrEmpty(path)) settings.RemoveTrusted(path);
            }
        }
    }

    // ------------------------------------------------------------------------
    //                          Справка
    // ------------------------------------------------------------------------
    sealed class HelpDialog : Form
    {
        public HelpDialog()
        {
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            Text = "حول XwormKiller والمساعدة";
            ClientSize = new Size(760, 560);
            MinimumSize = new Size(560, 420);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;
            Font = Theme.Ui(9.5f);
            AutoScaleMode = AutoScaleMode.Dpi;

            var text = new RichTextBox
            {
                Dock = DockStyle.Fill,
                BorderStyle = BorderStyle.None,
                BackColor = Theme.Panel,
                ForeColor = Theme.Text,
                Font = Theme.Ui(9.5f),
                ReadOnly = true,
                WordWrap = true,
                DetectUrls = false,
                ScrollBars = RichTextBoxScrollBars.Vertical
            };

            text.Text = "XwormKiller " + Program.AppVersion + Environment.NewLine + Environment.NewLine +
                "يفحص الفحص السريع السجل والخدمات والمهام والعمليات والاتصالات المحلية. يضيف الفحص الكامل تحليل الملفات، ثم بحثًا إضافيًا عند غياب النتائج." + Environment.NewLine + Environment.NewLine +
                "راجع تفاصيل النتيجة وأسبابها قبل اتخاذ إجراء. يتيح الحجر استعادة الملف من نافذة الحجر. قد تؤدي المعالجة التلقائية إلى حذف ملفات أو إيقاف خدمات." + Environment.NewLine + Environment.NewLine +
                "من أيقونة منطقة الإعلام يمكنك ضبط الحماية الفورية والفحص الدوري وقائمة الملفات الموثوقة. افتح التقارير لقراءة النتائج التفصيلية." + Environment.NewLine + Environment.NewLine +
                "من الحماية راجع السيرفرات وحظر العناوين والمنافذ والمصادر والتشغيل المستمر. يتيح الفحص العميق اختيار الأقراص وحفظ التقدم. التنظيف مستقل عن الفحص." + Environment.NewLine + Environment.NewLine +
                "حقوق تعديلات النسخة العربية © 2026 " + Program.EditionPublisher;
            
            var pad = new Panel { Dock = DockStyle.Fill, Padding = new Padding(20, 20, 20, 12), BackColor = Theme.Bg };
            pad.Controls.Add(text);
            Controls.Add(pad);
            DarkMode.ThemeScrollbars(text);

            var bottom = new Panel { Dock = DockStyle.Bottom, Height = 58, BackColor = Theme.Bg };
            var ok = new RoundButton
            {
                Text = "إغلاق",
                NormalColor = Theme.Blue,
                HoverColor = Color.FromArgb(77, 148, 250),
                PressColor = Color.FromArgb(45, 108, 210),
                TextColor = Color.White,
                Radius = 12,
                Height = 38,
                Width = 130,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            var notices = new Button
            {
                Text = "التراخيص", AutoSize = true, FlatStyle = FlatStyle.Flat,
                BackColor = Theme.Panel, ForeColor = Theme.Text, Location = new Point(20, 12)
            };
            notices.Click += (_, _) =>
            {
                using var dialog = new Form { Text = "تراخيص البرنامج", StartPosition = FormStartPosition.CenterParent,
                    ClientSize = new Size(650, 440), RightToLeft = RightToLeft.Yes };
                var terms = new RichTextBox { ReadOnly = true, Dock = DockStyle.Fill, DetectUrls = false,
                    BackColor = Theme.Panel, ForeColor = Theme.Text, RightToLeft = RightToLeft.No };
                var sections = new List<string>();
                foreach (string resource in new[] { "Notices.Edition", "Notices.Base", "Notices.Additions", "Notices.YaraX", "Notices.YaraXSharp", "Notices.ScanComponents" })
                {
                    using var reader = new StreamReader(typeof(Program).Assembly.GetManifestResourceStream(resource));
                    sections.Add(reader.ReadToEnd().TrimEnd());
                }
                terms.Text = string.Join(Environment.NewLine + Environment.NewLine, sections);
                dialog.Controls.Add(terms);
                dialog.ShowDialog(this);
            };
            bottom.Controls.Add(notices);
            ok.Location = new Point(bottom.Width - 150, 10);
            ok.Click += (s, e) => Close();
            bottom.Resize += (s, e) => ok.Left = bottom.Width - 150;
            bottom.Controls.Add(ok);
            Controls.Add(bottom);

            KillerForm.ThemeDialog(this);
        }
    }
}