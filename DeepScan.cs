using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace WormKiller
{
    // Дополнительная (глубокая) эвристика по файлам: импорты, строки,
    // упаковщики, оверлеи, архивы, документы Office, ярлыки и образы дисков.
    // Вызывается из ThreatAnalyzer.AnalyzeFile после базовых проверок.
    static class DeepScan
    {
        internal static readonly Regex DoubleExtension = new Regex(
            @"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|bmp|txt|rtf|zip|rar|7z|mp3|mp4|avi|mkv|csv|xml|html?|iso|img)\." +
            @"(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|msi|jar|reg)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static readonly Regex TrailingSpace = new Regex(
            @"\s+\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|msi)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static readonly HashSet<string> PeExtensions = new HashSet<string>(
            new[] { ".exe", ".dll", ".scr", ".com", ".sys", ".cpl", ".ocx", ".pif", ".efi" },
            StringComparer.OrdinalIgnoreCase);

        // Форматы, которые имеет смысл открывать как контейнер/документ.
        internal static readonly HashSet<string> ContainerExtensions = new HashSet<string>(
            new[]
            {
                ".zip", ".rar", ".7z", ".jar", ".iso", ".img", ".vhd", ".vhdx",
                ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
                ".doc", ".xls", ".ppt", ".msi",
                ".lnk", ".url", ".scf", ".msc", ".chm", ".settingcontent-ms",
                ".application", ".gadget", ".diagcab", ".theme", ".themepack",
                ".reg", ".hta", ".wsf", ".vbs", ".vbe", ".js", ".jse",
                ".ps1", ".psm1", ".bat", ".cmd", ".py"
            },
            StringComparer.OrdinalIgnoreCase);

        internal static readonly HashSet<string> DangerousInside = new HashSet<string>(
            new[]
            {
                ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1",
                ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi",
                ".jar", ".reg", ".cpl", ".msc"
            },
            StringComparer.OrdinalIgnoreCase);

        internal static readonly Dictionary<string, string> PackerSections =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { ".aspack", "ASPack" },
            { ".adata", "ASPack" },
            { ".themida", "Themida" },
            { ".winlice", "Themida" },
            { ".vmp0", "VMProtect" },
            { ".vmp1", "VMProtect" },
            { ".vmp2", "VMProtect" },
            { "mpress1", "MPRESS" },
            { "mpress2", "MPRESS" },
            { ".petite", "Petite" },
            { ".nsp0", "NsPack" },
            { ".nsp1", "NsPack" },
            { ".nsp2", "NsPack" },
            { ".enigma1", "Enigma" },
            { ".enigma2", "Enigma" },
            { ".spack", "Simple Pack" },
            { ".packed", "packed" },
            { ".boom", "packed" },
            { ".pecompact", "PECompact" },
        };

        // ---- группы поведенческих строк (имена импортов и маркеры) ----

        internal static readonly string[] InjectionTokens = new string[] { "virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "zwunmapviewofsection", "queueuserapc", "setthreadcontext", "ntcreatethreadex", "rtlcreateuserthread", "ntmapviewofsection", "mapviewofsection", "virtualprotectex" };

        internal static readonly string[] KeylogTokens = new string[] { "setwindowshookex", "getasynckeystate", "getkeystate", "getkeyboardstate", "tounicodeex", "mapvirtualkey" };

        internal static readonly string[] EvasionTokens = new string[] { "amsiscanbuffer", "amsiopensession", "etweventwrite", "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess" };

        internal static readonly string[] ExfilTokens = new string[] { "discord.com/api/webhooks", "api.telegram.org/bot", "pastebin.com/raw", "anonfiles", "gofile.io", "transfer.sh", "ngrok.io" };

        internal static readonly string[] StealTokens = new string[] { "login data", "local state", "web data", "wallet.dat", "metamask", "exodus", "electrum", "tdata", "leveldb" };

        internal static readonly string[] DefenseTokens = new string[] { "disableantispyware", "disablerealtimemonitoring", "add-mppreference", "set-mppreference", "vssadmin delete", "wbadmin delete", "bcdedit /set", "wevtutil cl", "netsh advfirewall set", "windefend" };

        internal static readonly string[] PersistenceTokens = new string[] { "schtasks /create", "currentversion\\run", "currentversion\\runonce", "winlogon", "userinit", "appinit_dlls", "image file execution options", "startup\\" };

        internal static readonly string[] AntiVmTokens = new string[] { "vboxservice", "vboxtray", "vmtoolsd", "sbiedll", "sandboxie", "wine_get_unix_file_name", "qemu" };

        internal static readonly string[] CaptureTokens = new string[] { "bitblt", "capcreatecapturewindow", "waveinopen", "avicap32" };

        internal static readonly string[] RansomTokens = new string[] { "cryptencrypt", "cryptgenkey", "bcryptencrypt", "cryptacquirecontext" };

        internal static readonly string[] DownloaderTokens = new string[] { "urldownloadtofile", "internetopenurl", "httpopenrequest", "winhttpopen", "internetreadfile" };

        internal static readonly string[] ObfuscatorTokens = new string[] { "confusedbyattribute", "smartassembly", "netreactor", "eazfuscator", "agiledotnet", "obfuscar", "dotfuscator", "babelattribute" };

        internal static readonly string[] MacroTokens = new string[] { "autoopen", "auto_open", "document_open", "workbook_open", "auto_close", "createobject", "powershell", "mshta", "urldownloadtofile", "wscript.shell" };

        // Блокировщики экрана (winlocker): блокируют ввод и требуют код/выкуп.
        internal static readonly string[] LockerTokens = new string[] { "blockinput", "swapmousebutton", "disabletaskmgr", "winlogon", "keybd_event", "mouse_event", "lockworkstation", "systemparametersinfo", "setwindowshookex", "registerhotkey", "setwindowpos", "createwindowex" };

        internal static readonly string[] LockerStrongTokens = new string[] { "blockinput", "swapmousebutton", "disabletaskmgr", "lockworkstation" };

        internal static readonly string[] UnlockTokens = new string[] { "unlock code", "unlock password", "bitcoin", "qiwi", "yoomoney", "выкуп", "код разблокировки", "пополнит", "разблокиров", "blocked by", "your computer is blocked" };

        public static bool IsScannable(string ext)
        {
            return PeExtensions.Contains(ext) || ContainerExtensions.Contains(ext);
        }

        public static bool IsPeExtension(string ext)
        {
            return PeExtensions.Contains(ext);
        }

        public static void Analyze(string path, FileInfo info, ThreatReport report,
            bool isPe, bool isDotNet, bool isSigned, bool suspiciousDir, bool deep,
            bool staticLinked)
        {
            try
            {
                string ext = Path.GetExtension(path).ToLowerInvariant();
                NameChecks(path, report);
                TypeChecks(path, ext, info, report);

                bool motw = HasMarkOfTheWeb(path);
                if (motw)
                {
                    if (isPe && !isSigned)
                        report.Add(12, "الملف يحمل علامة تنزيل من الإنترنت (Zone.Identifier)");
                    else if (ContainerExtensions.Contains(ext))
                        report.Add(20, "الحاوية تحمل علامة تنزيل من الإنترنت (Zone.Identifier)");
                }

                if (!deep) return;
                if (isPe) PeChecks(path, info, report, staticLinked);
                ContainerChecks(path, ext, info, report, suspiciousDir, motw);
                TextChecks(path, ext, info, report, isPe, isSigned, suspiciousDir);
            }
            catch { }
        }

        // Файл, скачанный браузером, получает NTFS-поток Zone.Identifier.
        static bool HasMarkOfTheWeb(string path)
        {
            try
            {
                using (var fs = new FileStream(path + ":Zone.Identifier", FileMode.Open,
                           FileAccess.Read, FileShare.ReadWrite))
                using (var sr = new StreamReader(fs))
                    return sr.ReadToEnd().IndexOf("ZoneId=3", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch { return false; }
        }

        // ------------------------------------------------------------------
        //                        Имя и реальный тип файла
        // ------------------------------------------------------------------
        static void NameChecks(string path, ThreatReport report)
        {
            string name = Path.GetFileName(path);

            if (name.IndexOf('\u202E') >= 0 || name.IndexOf('\u202D') >= 0)
                report.Add(50, "اسم الملف يحتوي رمز تحكم في اتجاه النص قد يحجب الامتداد");

            if (DoubleExtension.IsMatch(name))
                report.Add(40, "امتداد مزدوج في الاسم: " + name);

            if (TrailingSpace.IsMatch(name))
                report.Add(25, "مسافة قبل امتداد الملف");
        }

        static void TypeChecks(string path, string ext, FileInfo info, ThreatReport report)
        {
            if (info.Length < 2) return;

            byte[] head = new byte[4];
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete))
                {
                    int n = fs.Read(head, 0, head.Length);
                    if (n < 2) return;
                }
            }
            catch { return; }

            bool mz = head[0] == 'M' && head[1] == 'Z';
            bool zip = head[0] == 'P' && head[1] == 'K';
            bool ole = head[0] == 0xD0 && head[1] == 0xCF;

            // Исполняемый файл под видом картинки/документа/архива.
            if (mz && !PeExtensions.Contains(ext) && !zip && !ole
                && ext != ".msi" && ext != ".iso" && ext != ".img")
                report.Add(45, "ملف بامتداد " + ext + " يحتوي ملف PE تنفيذيًا");

            if (ext == ".exe" && !mz && !zip && info.Length > 4096)
                report.Add(15, "امتداد exe لملف لا يطابق بنية برنامج تنفيذي");
        }

        // ------------------------------------------------------------------
        //                        Структура PE
        // ------------------------------------------------------------------
        static void PeChecks(string path, FileInfo info, ThreatReport report, bool staticLinked)
        {
            try
            {
                if (info.Length < 0x200) return;

                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var br = new BinaryReader(fs))
                {
                    if (br.ReadUInt16() != 0x5A4D) return;

                    fs.Position = 0x3C;
                    int pe = br.ReadInt32();
                    if (pe <= 0 || pe + 24 > fs.Length) return;

                    fs.Position = pe;
                    if (br.ReadUInt32() != 0x00004550) return;

                    br.ReadUInt16();                       // machine
                    int sectionCount = br.ReadUInt16();
                    br.ReadUInt32(); br.ReadUInt32(); br.ReadUInt32();
                    int optSize = br.ReadUInt16();
                    br.ReadUInt16();

                    int optStart = pe + 24;
                    if (optSize <= 0) return;

                    int secStart = optStart + optSize;
                    if (sectionCount <= 0 || sectionCount > 96) return;
                    if (secStart + sectionCount * 40 > fs.Length) return;

                    var packers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    long lastRawEnd = 0;
                    bool strangeName = false;

                    for (int i = 0; i < sectionCount; i++)
                    {
                        fs.Position = secStart + i * 40;

                        byte[] rawName = br.ReadBytes(8);
                        string name = Encoding.ASCII.GetString(rawName).TrimEnd('\0');
                        br.ReadUInt32();                   // virtual size
                        br.ReadUInt32();                   // virtual address
                        uint rawSize = br.ReadUInt32();
                        uint rawPtr = br.ReadUInt32();
                        br.ReadUInt32(); br.ReadUInt32();
                        br.ReadUInt16(); br.ReadUInt16();
                        br.ReadUInt32();                   // characteristics

                        if (!string.IsNullOrEmpty(name))
                        {
                            foreach (var ch in name)
                                if (ch < 0x20 || ch > 0x7E) strangeName = true;

                            string packed;
                            if (PackerSections.TryGetValue(name, out packed)) packers.Add(packed);
                        }

                        if (rawPtr > 0 && rawSize > 0)
                            lastRawEnd = Math.Max(lastRawEnd, (long)rawPtr + rawSize);
                    }

                    if (packers.Count > 0)
                        report.Add(30, "ملف PE مضغوط: " + string.Join(", ", packers));

                    if (sectionCount < 2 || sectionCount > 12)
                        report.Add(8, "عدد غير معتاد لأقسام PE: " + sectionCount);

                    if (strangeName)
                        report.Add(10, "أسماء غير قابلة للطباعة في أقسام PE");

                    // Оверлей после последней секции: там прячут полезную нагрузку.
                    // Огромные оверлеи (свыше 5 МБ) — обычно .NET-бандлы и
                    // самораспаковывающиеся утилиты, их не штрафуем.
                    long overlay = info.Length - lastRawEnd;
                    if (!staticLinked && lastRawEnd > 0
                        && overlay > 512 * 1024 && overlay < 5L * 1024 * 1024)
                    {
                        double e = RegionEntropy(path, lastRawEnd,
                            (int)Math.Min(4L * 1024 * 1024, overlay));
                        if (e > 7.3)
                            report.Add(20, $"بيانات إضافية مشفرة بعد الأقسام بحجم {overlay / (1024 * 1024.0):F1} م.ب.");
                    }
                }
            }
            catch { }
        }

        static double RegionEntropy(string path, long offset, int count)
        {
            try
            {
                if (count <= 0) return 0;
                var buf = new byte[Math.Min(count, 4 * 1024 * 1024)];
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    fs.Position = offset;
                    int read = 0;
                    while (read < buf.Length)
                    {
                        int n = fs.Read(buf, read, buf.Length - read);
                        if (n <= 0) break;
                        read += n;
                    }
                    if (read == 0) return 0;

                    var counts = new long[256];
                    for (int i = 0; i < read; i++) counts[buf[i]]++;

                    double e = 0;
                    for (int i = 0; i < 256; i++)
                    {
                        if (counts[i] == 0) continue;
                        double p = (double)counts[i] / read;
                        e -= p * Math.Log(p, 2);
                    }
                    return e;
                }
            }
            catch { return 0; }
        }

        // ------------------------------------------------------------------
        //                        Контейнеры и документы
        // ------------------------------------------------------------------
        static void ContainerChecks(string path, string ext, FileInfo info,
            ThreatReport report, bool suspiciousDir, bool motw)
        {
            if (ext == ".lnk")
            {
                ShortcutChecks(path, report);
                return;
            }

            if (ext == ".iso" || ext == ".img" || ext == ".vhd" || ext == ".vhdx")
            {
                if (suspiciousDir)
                    report.Add(30, "صورة قرص في مجلد المستخدم");
                return;
            }

            if (ext == ".url" || ext == ".scf" || ext == ".settingcontent-ms"
                || ext == ".application" || ext == ".gadget" || ext == ".diagcab"
                || ext == ".msc" || ext == ".chm" || ext == ".theme" || ext == ".themepack")
            {
                report.Add(30, "تنسيق " + ext + " يسمح بتشغيل الأوامر أو السكربتات");
                return;
            }

            if (ext == ".reg")
            {
                RegChecks(path, report);
                return;
            }

            if (ext == ".doc" || ext == ".xls" || ext == ".ppt" || ext == ".msi")
            {
                LegacyOleChecks(path, ext, info, report, motw);
                return;
            }

            if (ext == ".rar" || ext == ".7z")
            {
                if (motw)
                    report.Add(25, "أرشيف من الإنترنت لم تُفحص محتوياته");
                return;
            }

            if (IsZipContainer(path, info))
                ZipChecks(path, ext, info, report);
        }

        static bool IsZipContainer(string path, FileInfo info)
        {
            try
            {
                if (info.Length < 4) return false;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    int a = fs.ReadByte(), b = fs.ReadByte();
                    return a == 'P' && b == 'K';
                }
            }
            catch { return false; }
        }

        static void ZipChecks(string path, string ext, FileInfo info, ThreatReport report)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete))
                using (var zip = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    bool macroProject = false;
                    bool remoteRelation = false;
                    int dangerous = 0, doubled = 0;
                    var samples = new List<string>();
                    int inspected = 0;

                    foreach (var entry in zip.Entries)
                    {
                        if (++inspected > 1500) break;

                        string name = entry.FullName;
                        if (string.IsNullOrEmpty(name)) continue;

                        string innerExt = Path.GetExtension(name).ToLowerInvariant();

                        if (innerExt == ".rels" && !remoteRelation)
                        {
                            string rels = ReadEntryText(entry, 256 * 1024);
                            if (!string.IsNullOrEmpty(rels)
                                && rels.IndexOf("targetmode=\"external\"", StringComparison.OrdinalIgnoreCase) >= 0
                                && (rels.IndexOf("http://", StringComparison.OrdinalIgnoreCase) >= 0
                                    || rels.IndexOf("https://", StringComparison.OrdinalIgnoreCase) >= 0))
                                remoteRelation = true;
                        }

                        if (innerExt == ".bin" && name.EndsWith("vbaProject.bin",
                                StringComparison.OrdinalIgnoreCase))
                        {
                            macroProject = true;
                            ScanMacroStream(entry, report);
                            continue;
                        }

                        if (name.IndexOf("embeddings/oleObject", StringComparison.OrdinalIgnoreCase) >= 0)
                            report.Add(20, "يحتوي المستند كائن OLE مضمّنًا");

                        if (DangerousInside.Contains(innerExt))
                        {
                            dangerous++;
                            if (samples.Count < 3) samples.Add(Path.GetFileName(name));
                        }

                        if (DoubleExtension.IsMatch(Path.GetFileName(name))) doubled++;
                    }

                    if (remoteRelation)
                        report.Add(40, "مستند Office يستدعي قالبًا أو رابطًا خارجيًا");

                    if (macroProject)
                        report.Add(55, "مستند Office يحتوي ماكرو (vbaProject.bin)");

                    if (dangerous > 0)
                        report.Add(Math.Min(15 * dangerous, 36),
                            $"يحتوي الأرشيف على {dangerous} ملفات تنفيذية: {string.Join(", ", samples)}");

                    if (doubled > 0)
                        report.Add(45, "داخل الأرشيف ملفات بامتداد مزدوج تشبه المستندات");
                }
            }
            catch { }
        }

        static string ReadEntryText(ZipArchiveEntry entry, int max)
        {
            try
            {
                if (entry.Length <= 0 || entry.Length > max) return "";
                using (var s = entry.Open())
                using (var r = new StreamReader(s, Encoding.UTF8, true))
                    return r.ReadToEnd();
            }
            catch { return ""; }
        }

        static void ScanMacroStream(ZipArchiveEntry entry, ThreatReport report)
        {
            try
            {
                if (entry.Length <= 0 || entry.Length > 8 * 1024 * 1024) return;

                byte[] data;
                using (var stream = entry.Open())
                using (var ms = new MemoryStream())
                {
                    stream.CopyTo(ms);
                    data = ms.ToArray();
                }

                string text = Encoding.Latin1.GetString(data).ToLowerInvariant();
                var hits = new List<string>();
                foreach (var token in MacroTokens)
                    if (text.Contains(token, StringComparison.Ordinal)) hits.Add(token);

                if (hits.Count > 0)
                    report.Add(Math.Min(hits.Count * 8, 30),
                        "استدعاءات مشتبه بها في الماكرو: " + string.Join(", ", hits.Take(5)));
            }
            catch { }
        }

        static void LegacyOleChecks(string path, string ext, FileInfo info,
            ThreatReport report, bool motw)
        {
            try
            {
                if (info.Length < 512 || info.Length > 64L * 1024 * 1024) return;

                var idx = new StringIndex(path, 6 * 1024 * 1024);
                if (idx.Has("_vba_project") || idx.Has("vba_project"))
                {
                    report.Add(45, "المستند " + ext + " يحتوي مشروع VBA");
                    int hits = MacroTokens.Count(t => idx.Has(t));
                    if (hits > 0)
                        report.Add(Math.Min(hits * 8, 30), "ماكرو مع تشغيل تلقائي أو أوامر");
                }

                if (motw && ext == ".msi"
                    && idx.Has("customaction")
                    && (idx.Has("powershell") || idx.Has("cmd.exe") || idx.Has("http://")))
                    report.Add(25, "حزمة MSI من الإنترنت تضم إجراءات مخصصة");
            }
            catch { }
        }

        static void ShortcutChecks(string path, ThreatReport report)
        {
            try
            {
                var idx = new StringIndex(path, 2 * 1024 * 1024);

                var tokens = new[]
                {
                    "powershell", "pwsh", "-enc", "-encodedcommand", "mshta",
                    "wscript", "cscript", "rundll32", "regsvr32", "cmd.exe",
                    "http://", "https://", @"\temp\", @"\appdata\", "base64",
                    "-windowstyle hidden", "-w hidden"
                };

                var hits = tokens.Where(idx.Has).ToList();
                if (hits.Count == 0) return;

                report.Add(Math.Min(hits.Count * 15, 60),
                    "الاختصار يشغّل أمرًا مشتبهًا به: " + string.Join(", ", hits.Take(5)));

                if (hits.Count >= 2)
                    report.Add(25, "الاختصار ينفّذ أمرًا عند فتحه");
            }
            catch { }
        }

        static void RegChecks(string path, ThreatReport report)
        {
            try
            {
                var idx = new StringIndex(path, 2 * 1024 * 1024);

                bool runKey = idx.Has(@"currentversion\run") || idx.Has(@"currentversion\runonce");
                bool remote = idx.Has("http://") || idx.Has("https://")
                              || idx.Has("powershell") || idx.Has("mshta") || idx.Has("cmd /c");

                if (runKey && remote)
                    report.Add(45, "ملف REG يضيف تشغيلًا تلقائيًا مع تنزيل أو سكربت");
                else if (runKey)
                    report.Add(15, "ملف REG يغيّر مفاتيح بدء التشغيل");
            }
            catch { }
        }

        // ------------------------------------------------------------------
        //                        Строки и импорты
        // ------------------------------------------------------------------
        static void TextChecks(string path, string ext, FileInfo info, ThreatReport report,
            bool isPe, bool isSigned, bool suspiciousDir)
        {
            bool worthy = isPe
                || ext == ".lnk" || ext == ".reg"
                || ext == ".doc" || ext == ".xls" || ext == ".ppt"
                || ext == ".iso" || ext == ".img" || ext == ".vhd" || ext == ".vhdx";

            if (!worthy) return;
            if (info.Length <= 0 || info.Length > 64L * 1024 * 1024) return;
            if (ext == ".lnk" || ext == ".reg") return;   // уже проверены целиком

            var idx = new StringIndex(path, 4 * 1024 * 1024);
            if (idx.Length == 0) return;

            int risky = 0;
            risky += AddGroup(idx, InjectionTokens, 8, 32, report, "دوال مستوردة لحقن العمليات");
            risky += AddGroup(idx, KeylogTokens, 7, 21, report, "التقاط إدخال لوحة المفاتيح");
            risky += AddGroup(idx, EvasionTokens, 12, 30, report, "تفادي الحماية أو التصحيح");
            int exfil = AddGroup(idx, ExfilTokens, 35, 70, report, "قناة لإرسال البيانات");
            risky += AddGroup(idx, StealTokens, 8, 40, report, "مسارات بيانات المتصفحات");
            risky += AddGroup(idx, DefenseTokens, 20, 40, report, "تعطيل حماية Windows");
            risky += AddGroup(idx, PersistenceTokens, 8, 24, report, "مؤشرات تشغيل دائم");
            risky += AddGroup(idx, AntiVmTokens, 8, 16, report, "كشف البيئات الافتراضية");
            risky += AddGroup(idx, CaptureTokens, 10, 20, report, "التقاط الشاشة أو الميكروفون");
            risky += AddGroup(idx, RansomTokens, 10, 20, report, "تشفير الملفات");
            risky += AddGroup(idx, DownloaderTokens, 8, 24, report, "تنزيل من الشبكة");
            int locker = AddGroup(idx, LockerStrongTokens, 10, 20, report, "قفل الإدخال أو الشاشة");
            int lockerStrong = idx.Count(LockerStrongTokens);

            // «unlock code», «bitcoin» и т.п. сами по себе встречаются в обычных
            // программах, поэтому учитываем их только вместе с блокировкой ввода.
            int unlock = lockerStrong >= 1
                ? AddGroup(idx, UnlockTokens, 15, 45, report, "طلب رمز فتح أو فدية")
                : 0;

            risky += exfil + locker + unlock;

            if (!isSigned && isPe && lockerStrong >= 1 && unlock >= 1)
                report.Add(40, "قفل الإدخال مع طلب فتح الشاشة");

            int family = idx.Count(Sigs.Families);
            if (family >= 2)
                report.Add(70, "أسماء عائلات خبيثة في الملف: " + family);
            else if (family == 1)
                report.Add(35, "اسم عائلة خبيثة في الملف");

            if (!isSigned)
            {
                int obf = idx.Count(ObfuscatorTokens);
                if (obf > 0)
                    report.Add(12, "مؤشرات تغليف برنامج .NET: " + obf);
            }

            // Комбинация признаков, а не одиночная строка.
            if (!isSigned && isPe && suspiciousDir && risky >= 25)
                report.Add(risky >= 55 ? 30 : 15,
                    "سلوك مشتبه به يجمع الحقن أو سرقة البيانات أو تفادي الحماية");

            if (!isSigned && isPe && suspiciousDir && info.Length > 20_000
                && (DateTime.UtcNow - info.CreationTimeUtc) < TimeSpan.FromDays(14))
                report.Add(12, "ملف تنفيذي حديث غير موقّع في مجلد مستخدم");
        }

        static int AddGroup(StringIndex idx, string[] tokens, int each, int cap,
            ThreatReport report, string label)
        {
            var hits = tokens.Where(idx.Has).ToList();
            if (hits.Count == 0) return 0;

            int score = Math.Min(hits.Count * each, cap);
            report.Add(score, label + ": " + hits.Count
                + " (" + string.Join(", ", hits.Take(4)) + ")");
            return score;
        }

        // ------------------------------------------------------------------
        //                        Индекс строк файла
        // ------------------------------------------------------------------
        sealed class StringIndex
        {
            readonly string ascii;
            readonly string unicode;

            public int Length { get; private set; }

            public StringIndex(string path, int cap)
            {
                try
                {
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                               FileShare.ReadWrite | FileShare.Delete, 64 * 1024,
                               FileOptions.SequentialScan))
                    {
                        int size = (int)Math.Min(fs.Length, cap);
                        if (size <= 0) return;

                        var buffer = new byte[size];
                        int read = 0;
                        while (read < size)
                        {
                            int n = fs.Read(buffer, read, size - read);
                            if (n <= 0) break;
                            read += n;
                        }

                        Length = read;
                        ascii = Encoding.Latin1.GetString(buffer, 0, read).ToLowerInvariant();
                        unicode = Encoding.Unicode.GetString(buffer, 0, read & ~1).ToLowerInvariant();
                    }
                }
                catch { }
            }

            public bool Has(string token)
            {
                if (string.IsNullOrEmpty(token)) return false;
                if (ascii != null && ascii.Contains(token, StringComparison.Ordinal)) return true;
                return unicode != null && unicode.Contains(token, StringComparison.Ordinal);
            }

            public int Count(string[] tokens)
            {
                int n = 0;
                foreach (var t in tokens) if (Has(t)) n++;
                return n;
            }
        }
    }
}
