using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace WormKiller
{
    // Итоговый вердикт по файлу. Ставится не по сумме баллов, а по числу
    // независимых проверок, которые сошлись на одном выводе:
    //   1) первичная эвристика (ThreatAnalyzer + DeepScan);
    //   2) структура файла (PE-заголовки, импорт, секции, контейнеры);
    //   3) поведенческие комбинации (кража + выгрузка, инжекция + обход и т.д.);
    //   4) контекст (подпись, доверие, расположение).
    // "Возможно вирус" пишется только когда сильных признаков несколько и
    // они пришли из разных проверок.
    internal enum FileVerdict { Clean = 0, Low = 1, Suspicious = 2, Malware = 3 }

    internal sealed class Confirmation
    {
        public FileVerdict Verdict = FileVerdict.Clean;
        public int Strong;          // сильные независимые признаки
        public int Medium;          // слабые: сами по себе ничего не решают
        public int Passes;          // сколько разных проверок дали сигнал
        public bool SelfContained;  // скрипт/ярлык/документ: смысл уже в структуре
        public bool KnownGood;      // известный рантайм или штатный деинсталлятор
        public bool Locker;         // блокировщик экрана (winlocker)
        public bool LockerApi;      // в импорте есть BlockInput/SwapMouseButtons/LockWorkStation
        public int Families;        // сколько названий семейств malware найдено
        public readonly List<string> Notes = new List<string>();

        public bool WorthReporting { get { return Verdict >= FileVerdict.Suspicious; } }
        public bool IsVirus { get { return Verdict == FileVerdict.Malware; } }

        public string Label
        {
            get
            {
                switch (Verdict)
                {
                    case FileVerdict.Malware: return "برمجية خبيثة محتملة";
                    case FileVerdict.Suspicious: return "مشتبه به";
                    case FileVerdict.Low: return "خطورة منخفضة";
                    default: return "سليم";
                }
            }
        }
    }

    internal static class Confirm
    {
        // Ниже этого балла подтверждающие проверки не запускаем: экономия
        // чтения файлов при полной проверке.
        internal const int ScoreToCheck = 50;

        // ------------------------------------------------------------------
        //                            Арбитраж
        // ------------------------------------------------------------------
        internal static Confirmation Judge(string path, FileInfo info, ThreatReport report,
            bool isPe, bool isDotNet, bool isSigned, bool chainValid, bool suspiciousDir,
            bool staticLinked, bool deep)
        {
            var c = new Confirmation();

            if (!deep)
            {
                // Быстрый режим: одна проверка, поэтому вердикт осторожный.
                if (report.Score >= 140 && !isSigned) c.Verdict = FileVerdict.Suspicious;
                else if (report.Score >= ScoreToCheck) c.Verdict = FileVerdict.Low;
                return c;
            }

            string ext = "";
            try { ext = Path.GetExtension(path).ToLowerInvariant(); } catch { }

            DetectKnownGood(path, info, c);

            Step(c, () => StructurePass(path, info, ext, isSigned, staticLinked, suspiciousDir, c));
            Step(c, () => BehaviorPass(path, info, ext, isSigned, suspiciousDir, c));
            Step(c, () => ContextPass(path, info, isSigned, chainValid, c));

            // Очень высокий суммарный балл сам по себе — сильный признак,
            // но только у неподписанного файла.
            if (report.Score >= 170 && !isSigned)
            {
                c.Strong++;
                c.Notes.Add("مجموع النقاط " + report.Score + " غير موقّع");
            }

            if (c.Strong < 0) c.Strong = 0;

            if (c.Strong >= 2 && (c.Passes >= 2 || c.SelfContained || report.Score >= 140))
                c.Verdict = FileVerdict.Malware;
            else if (c.Strong >= 3)
                c.Verdict = FileVerdict.Malware;
            else if (c.Strong >= 1)
                c.Verdict = FileVerdict.Suspicious;
            else if (report.Score >= 170)
                c.Verdict = FileVerdict.Suspicious;
            else if (report.Score >= ScoreToCheck)
                c.Verdict = FileVerdict.Low;
            else
                c.Verdict = FileVerdict.Clean;

            // Известный рантайм (Cygwin/MSYS) и штатные деинсталляторы
            // используют те же API, что и malware: инжекцию, хуки, Run-ключи.
            // Пока нет названий семейств, выше Low вердикт не поднимаем.
            if (c.KnownGood && c.Families < 2 && c.Verdict > FileVerdict.Low)
                c.Verdict = FileVerdict.Low;

            // Блокировщик экрана не лечится «низким риском»: если он блокирует
            // ввод и требует код/выкуп — это malware независимо от суммы.
            if (c.Locker && !isSigned)
                c.Verdict = FileVerdict.Malware;

            return c;
        }

        static void Step(Confirmation c, Action work)
        {
            int s = c.Strong, m = c.Medium;
            try { work(); } catch { }
            if (c.Strong > s || c.Medium > m) c.Passes++;
        }

        // ------------------------------------------------------------------
        //           Проверка 2: структура файла (независимо от эвристик)
        // ------------------------------------------------------------------
        static void StructurePass(string path, FileInfo info, string ext,
            bool isSigned, bool staticLinked, bool suspiciousDir, Confirmation c)
        {
            var pe = PeImage.TryRead(path, info.Length);
            if (pe != null)
            {
                PeStructure(pe, info, isSigned, staticLinked, c);
                return;
            }

            ContainerStructure(path, info, ext, suspiciousDir, c);
        }

        static void PeStructure(PeImage pe, FileInfo info, bool isSigned,
            bool staticLinked, Confirmation c)
        {
            int inject = CountApis(pe, DeepScan.InjectionTokens);
            bool writesMemory = HasApi(pe, "writeprocessmemory") || HasApi(pe, "ntwritevirtualmemory");
            bool remoteThread = HasApi(pe, "createremotethread") || HasApi(pe, "ntcreatethreadex")
                || HasApi(pe, "rtlcreateuserthread") || HasApi(pe, "queueuserapc")
                || HasApi(pe, "setthreadcontext") || HasApi(pe, "ntunmapviewofsection")
                || HasApi(pe, "zwunmapviewofsection");

            // Блокировка ввода: BlockInput / SwapMouseButtons / LockWorkStation.
            c.LockerApi = HasApi(pe, "blockinput") || HasApi(pe, "swapmousebutton")
                || HasApi(pe, "lockworkstation");

            // Настоящий инжектор: запись в чужой процесс + запуск потока.
            // VirtualAllocEx сам по себе бывает у отладчиков и AutoHotkey.
            bool injector = writesMemory && remoteThread;

            if (!isSigned)
            {
                if (injector)
                {
                    c.Strong++;
                    c.Notes.Add("استيراد دوال لكتابة بيانات في عملية أخرى وبدء خيط تنفيذ");
                }
                else if (inject >= 2)
                {
                    c.Medium++;
                    c.Notes.Add("دوال مستوردة للتعامل مع عمليات أخرى: " + inject);
                }

                int bypass = HasApi(pe, "amsiscanbuffer") ? 1 : 0;
                bypass += HasApi(pe, "amsiopensession") ? 1 : 0;
                bypass += HasApi(pe, "etweventwrite") ? 1 : 0;

                if (bypass > 0 && (injector || writesMemory))
                {
                    c.Strong++;
                    c.Notes.Add("مؤشرات تفادي AMSI/ETW مع كتابة في عملية أخرى");
                }
                else if (bypass > 0)
                {
                    c.Medium++;
                    c.Notes.Add("دوال مرتبطة بتفادي AMSI/ETW");
                }
            }

            if (pe.Packers.Count > 0)
            {
                c.Medium++;
                c.Notes.Add("أقسام تعبئة الملف: " + string.Join(", ", pe.Packers.Take(3)));
            }

            if (!staticLinked && pe.Overlay > 512 * 1024 && pe.Overlay < 64L * 1024 * 1024
                && pe.OverlayEntropy > 7.3)
            {
                c.Medium++;
                c.Notes.Add("بيانات إضافية مشفرة بحجم " + (pe.Overlay / (1024 * 1024.0)).ToString("F1") + " م.ب.");
            }

            if (pe.WxSections > 0 && !pe.Managed)
            {
                // W+X встречается у упаковщиков и JIT-решений, поэтому
                // сильным признаком считается только вместе с инжектором.
                if (injector)
                {
                    c.Strong++;
                    c.Notes.Add("أقسام قابلة للكتابة والتنفيذ مع مؤشرات حقن");
                }
                else
                {
                    c.Medium++;
                    c.Notes.Add("أقسام قابلة للكتابة والتنفيذ: " + pe.WxSections);
                }
            }

            if (!pe.Managed && !pe.EntryInCode)
            {
                c.Medium++;
                c.Notes.Add("نقطة الدخول خارج قسم قابل للتنفيذ");
            }

            if (!pe.HasImports && info.Length > 200_000 && !isSigned)
            {
                c.Medium++;
                c.Notes.Add("جدول الاستيراد مفقود؛ حجم الملف " + (info.Length / 1024) + " ك.ب.");
            }
        }

        static bool HasApi(PeImage pe, string api)
        {
            for (int i = 0; i < pe.Imports.Count; i++)
                if (pe.Imports[i].EndsWith("!" + api, StringComparison.Ordinal)) return true;
            return false;
        }

        static int CountApis(PeImage pe, string[] tokens)
        {
            int n = 0;
            foreach (string t in tokens)
            {
                for (int i = 0; i < pe.Imports.Count; i++)
                {
                    if (pe.Imports[i].EndsWith("!" + t, StringComparison.Ordinal))
                    {
                        n++;
                        break;
                    }
                }
            }
            return n;
        }

        static void ContainerStructure(string path, FileInfo info, string ext,
            bool suspiciousDir, Confirmation c)
        {
            c.SelfContained = true;

            if (IsScriptExt(ext))
            {
                ScriptStructure(path, info, c);
                return;
            }

            if (ext == ".lnk")
            {
                var b = new TextBlob(path, 2 * 1024 * 1024);
                int scripty = b.Count(DeepScan.MacroTokens);
                int inject = b.Count(DeepScan.InjectionTokens);

                if (scripty >= 2 || (scripty >= 1 && inject >= 1))
                {
                    c.Strong++;
                    c.Notes.Add("الاختصار يشغّل مفسّرًا أو أمرًا");
                }
                else if (scripty == 1)
                {
                    c.Medium++;
                    c.Notes.Add("الاختصار يشير إلى سطر أوامر");
                }
                return;
            }

            if (ext == ".reg")
            {
                var b = new TextBlob(path, 2 * 1024 * 1024);
                int persist = b.Count(DeepScan.PersistenceTokens);
                bool remote = b.Has("http://") || b.Has("https://")
                              || b.Has("powershell") || b.Has("mshta") || b.Has("cmd /c");

                if (persist > 0 && remote)
                {
                    c.Strong++;
                    c.Notes.Add("ملف REG يجمع بين التشغيل التلقائي والتنزيل أو السكربتات");
                }
                else if (persist > 0)
                {
                    c.Medium++;
                    c.Notes.Add("ملف REG يغيّر التشغيل التلقائي");
                }
                return;
            }

            if (ext == ".iso" || ext == ".img" || ext == ".vhd" || ext == ".vhdx")
            {
                if (suspiciousDir)
                {
                    c.Medium++;
                    c.Notes.Add("صورة قرص في مجلد مستخدم");
                }
                return;
            }

            if (ext == ".doc" || ext == ".xls" || ext == ".ppt" || ext == ".msi")
            {
                LegacyStructure(path, info, ext, c);
                return;
            }

            if (DeepScan.ContainerExtensions.Contains(ext))
                ZipStructure(path, info, c);
        }

        static void ScriptStructure(string path, FileInfo info, Confirmation c)
        {
            if (info.Length <= 0 || info.Length > 4 * 1024 * 1024) return;

            string text;
            try { text = File.ReadAllText(path); } catch { return; }
            if (text.Length == 0) return;

            string lower = text.ToLowerInvariant();

            int hits = 0;
            foreach (string s in ThreatAnalyzer.ScriptBadStrings)
                if (lower.Contains(s)) hits++;

            bool encoded = lower.Contains("-enc") || lower.Contains("-encodedcommand")
                           || lower.Contains("-e ");
            bool b64 = Regex.IsMatch(text, @"[A-Za-z0-9+/]{200,}={0,2}");
            bool iex = lower.Contains("invoke-expression") || lower.Contains("iex(")
                       || lower.Contains("iex ");
            bool download = lower.Contains("downloadstring") || lower.Contains("downloadfile")
                            || lower.Contains("invoke-webrequest") || lower.Contains("webclient")
                            || lower.Contains("start-bitstransfer") || lower.Contains("urlcache");
            bool hidden = lower.Contains("-windowstyle hidden") || lower.Contains("-w hidden");

            if (download && (iex || hidden))
            {
                c.Strong++;
                c.Notes.Add("السكربت ينزّل تعليمات ويشغّلها");
            }

            if (encoded && b64)
            {
                c.Strong++;
                c.Notes.Add("أمر مرمّز بصيغة Base64");
            }

            if (b64 && iex)
            {
                c.Strong++;
                c.Notes.Add("كتلة Base64 تُشغّل عبر Invoke-Expression");
            }

            if (hits >= 5)
            {
                c.Strong++;
                c.Notes.Add("عدد المؤشرات في السكربت: " + hits + " من تراكيب التحميل");
            }
            else if (hits >= 3)
            {
                c.Medium++;
                c.Notes.Add("عدد المؤشرات في السكربت: " + hits + " تراكيب مشتبه بها");
            }
        }

        static void LegacyStructure(string path, FileInfo info, string ext, Confirmation c)
        {
            if (info.Length < 512 || info.Length > 64L * 1024 * 1024) return;

            var b = new TextBlob(path, 6 * 1024 * 1024);

            bool vba = b.Has("_vba_project") || b.Has("vba_project");
            int macro = b.Count(DeepScan.MacroTokens);

            if (vba && macro >= 2)
            {
                c.Strong++;
                c.Notes.Add("مشروع VBA يتضمن تشغيلًا تلقائيًا أو أوامر");
            }
            else if (vba)
            {
                c.Medium++;
                c.Notes.Add("يتضمن المستند مشروع VBA");
            }

            if (ext == ".msi" && b.Has("customaction")
                && (b.Has("powershell") || b.Has("cmd.exe") || b.Has("http://")))
            {
                c.Strong++;
                c.Notes.Add("حزمة MSI تتضمن إجراءً مخصصًا");
            }
        }

        static void ZipStructure(string path, FileInfo info, Confirmation c)
        {
            try
            {
                if (info.Length < 4) return;

                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete))
                {
                    int a = fs.ReadByte(), b = fs.ReadByte();
                    if (a != 'P' || b != 'K') return;
                    fs.Position = 0;

                    using (var zip = new ZipArchive(fs, ZipArchiveMode.Read))
                    {
                        int dangerous = 0, doubled = 0, inspected = 0;
                        bool macro = false, remote = false;
                        string macroText = "";

                        foreach (var entry in zip.Entries)
                        {
                            if (++inspected > 1500) break;

                            string name = entry.FullName;
                            if (string.IsNullOrEmpty(name)) continue;

                            string innerExt = "";
                            try { innerExt = Path.GetExtension(name).ToLowerInvariant(); } catch { }

                            if (DeepScan.DangerousInside.Contains(innerExt)) dangerous++;

                            string file = "";
                            try { file = Path.GetFileName(name); } catch { }
                            if (!string.IsNullOrEmpty(file) && DeepScan.DoubleExtension.IsMatch(file)) doubled++;

                            if (name.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase))
                            {
                                macro = true;
                                macroText = ReadEntry(entry, 8 * 1024 * 1024).ToLowerInvariant();
                            }

                            if (innerExt == ".rels" && !remote)
                            {
                                string rels = ReadEntry(entry, 256 * 1024);
                                if (!string.IsNullOrEmpty(rels)
                                    && rels.IndexOf("targetmode=\"external\"", StringComparison.OrdinalIgnoreCase) >= 0
                                    && (rels.IndexOf("http://", StringComparison.OrdinalIgnoreCase) >= 0
                                        || rels.IndexOf("https://", StringComparison.OrdinalIgnoreCase) >= 0))
                                    remote = true;
                            }
                        }

                        if (doubled > 0 && dangerous > 0)
                        {
                            c.Strong++;
                            c.Notes.Add("عدد العناصر في الأرشيف: " + doubled + " ملف بامتداد مزدوج");
                        }
                        else if (doubled > 0)
                        {
                            c.Medium++;
                            c.Notes.Add("امتداد مزدوج داخل الأرشيف");
                        }

                        if (macro)
                        {
                            bool autoexec = HasAny(macroText, "autoopen", "auto_open",
                                "document_open", "workbook_open", "auto_close");
                            bool commands = HasAny(macroText, "shell", "powershell", "createobject",
                                "wscript.shell", "mshta", "urldownloadtofile", "http://", "https://");

                            if (autoexec && commands)
                            {
                                // Автозапуск + запуск команд: это уже готовый
                                // загрузчик, а не просто документ с макросом.
                                c.Strong += 2;
                                c.Notes.Add("ماكرو يجمع التشغيل التلقائي وتشغيل الأوامر");
                            }
                            else if (autoexec || commands)
                            {
                                c.Medium++;
                                c.Notes.Add(autoexec ? "ماكرو يعمل تلقائيًا" : "ماكرو يتضمن أوامر");
                            }
                            else
                            {
                                c.Medium++;
                                c.Notes.Add("يتضمن المستند ماكرو");
                            }
                        }

                        if (remote)
                        {
                            c.Strong++;
                            c.Notes.Add("المستند يستدعي قالبًا أو رابطًا خارجيًا");
                        }

                        if (dangerous >= 3)
                        {
                            c.Medium++;
                            c.Notes.Add("عدد العناصر في الأرشيف: " + dangerous + " ملفات تنفيذية");
                        }
                    }
                }
            }
            catch { }
        }

        static bool HasAny(string text, params string[] tokens)
        {
            if (string.IsNullOrEmpty(text)) return false;
            foreach (string t in tokens)
                if (text.IndexOf(t, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        static string ReadEntry(ZipArchiveEntry entry, int max)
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

        // ------------------------------------------------------------------
        //        Проверка 3: поведенческие комбинации (второе мнение)
        // ------------------------------------------------------------------
        static void BehaviorPass(string path, FileInfo info, string ext,
            bool isSigned, bool suspiciousDir, Confirmation c)
        {
            if (info.Length <= 0 || info.Length > 96L * 1024 * 1024) return;

            bool worthy = DeepScan.PeExtensions.Contains(ext)
                || DeepScan.ContainerExtensions.Contains(ext)
                || IsScriptExt(ext);
            if (!worthy) return;

            // Для архивов текст внутри сжатых данных бесполезен.
            if ((ext == ".zip" || ext == ".rar" || ext == ".7z" || ext == ".jar")
                && !IsPlainTextContainer(path)) return;

            var b = new TextBlob(path, 8 * 1024 * 1024);
            if (b.Length == 0) return;

            int fam = b.Count(Sigs.Families);
            c.Families = fam;
            int inj = b.Count(DeepScan.InjectionTokens);
            int eva = b.Count(DeepScan.EvasionTokens);
            int exf = b.Count(DeepScan.ExfilTokens);
            int steal = b.Count(DeepScan.StealTokens);
            int defense = b.Count(DeepScan.DefenseTokens);
            int persist = b.Count(DeepScan.PersistenceTokens);
            int ransom = b.Count(DeepScan.RansomTokens);
            int download = b.Count(DeepScan.DownloaderTokens);
            int keylog = b.Count(DeepScan.KeylogTokens);
            int locker = b.Count(DeepScan.LockerTokens);
            int lockerStrong = b.Count(DeepScan.LockerStrongTokens);
            int unlock = b.Count(DeepScan.UnlockTokens);

            if (fam >= 2)
            {
                // Два и более названия семейств в одном файле — практически
                // всегда готовый стилер/RAT, а не совпадение.
                c.Strong += 2;
                c.Notes.Add("عدد المؤشرات في الملف: " + fam + " أسماء لعائلات برمجيات خبيثة");
            }
            else if (fam == 1)
            {
                c.Medium++;
                c.Notes.Add("اسم واحد لعائلة برمجيات خبيثة");
            }

            if (!isSigned)
            {
                // Блокировщик экрана: API блокировки ввода (или минимум два
                // «локерных» импорта) + текст с требованием разблокировки.
                if ((c.LockerApi || lockerStrong >= 1) && unlock >= 1)
                {
                    c.Locker = true;
                    c.Strong += 2;
                    c.Notes.Add("حجب الإدخال مع طلب فدية أو رمز فتح");
                }
                else if (c.LockerApi)
                {
                    c.Medium++;
                    c.Notes.Add("دوال مستوردة لحجب الإدخال");
                }

                if (exf >= 1 && steal >= 2 && suspiciousDir)
                {
                    c.Strong++;
                    c.Notes.Add("قناة إخراج بيانات مع مسارات بيانات المتصفح");
                }
                else if (exf >= 2)
                {
                    c.Strong++;
                    c.Notes.Add("قنوات متعددة لإرسال البيانات");
                }

                if (defense >= 2)
                {
                    c.Strong++;
                    c.Notes.Add("أوامر لتعطيل حماية Windows");
                }

                if (ransom >= 2)
                {
                    c.Strong++;
                    c.Notes.Add("دوال نظام لتشفير الملفات");
                }

                // Перехват клавиатуры сам по себе бывает у игровых утилит
                // и AutoHotkey, поэтому нужен ещё канал вывода данных.
                if (keylog >= 2 && (exf >= 1 || steal >= 2))
                {
                    c.Strong++;
                    c.Notes.Add("مراقبة لوحة المفاتيح مع إرسال البيانات");
                }

                if (inj >= 3 && eva >= 2)
                {
                    c.Strong++;
                    c.Notes.Add("حقن عملية مع تفادي AMSI/ETW");
                }

                if (persist >= 2 && download >= 1)
                {
                    c.Strong++;
                    c.Notes.Add("تشغيل دائم في النظام مع تنزيل من الشبكة");
                }
            }

            if (c.Strong == 0 && c.Medium == 0 && fam == 0)
            {
                int weak = inj + eva + exf + steal + defense + persist + ransom + download + keylog;
                if (weak >= 6)
                {
                    c.Medium++;
                    c.Notes.Add("مجموعة سلاسل مشتبه بها دون أدلة مترابطة");
                }
            }
        }

        static bool IsPlainTextContainer(string path)
        {
            try
            {
                if (Path.GetExtension(path).Equals(".jar", StringComparison.OrdinalIgnoreCase))
                    return false;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete))
                {
                    int a = fs.ReadByte(), b = fs.ReadByte();
                    return !(a == 'P' && b == 'K');
                }
            }
            catch { return false; }
        }

        // ------------------------------------------------------------------
        //        Проверка 4: контекст (подпись, целостность подписи)
        // ------------------------------------------------------------------
        static void ContextPass(string path, FileInfo info, bool isSigned,
            bool chainValid, Confirmation c)
        {
            if (isSigned && chainValid)
            {
                // Действительная подпись — сильный довод против malware,
                // но не приговор: подписанные зловреды бывают.
                c.Strong--;
                c.Notes.Add("التوقيع صالح");
            }
            else if (isSigned && !chainValid)
            {
                c.Strong++;
                c.Notes.Add("يتضمن توقيعًا لم يمكن التحقق منه");
            }
        }

        // ------------------------------------------------------------------
        //        Распознавание известных рантаймов и штатных утилит
        // ------------------------------------------------------------------
        static void DetectKnownGood(string path, FileInfo info, Confirmation c)
        {
            try
            {
                if (info.Length < 16 * 1024) return;

                string name = "";
                try { name = Path.GetFileName(path).ToLowerInvariant(); } catch { }

                var b = new TextBlob(path, 4 * 1024 * 1024);

                // Cygwin/MSYS: собственная реализация fork/exec честно
                // использует WriteProcessMemory и CreateRemoteThread.
                if (b.Occurrences("cygwin") >= 20 || b.Has("msys-2.0.dll"))
                {
                    c.KnownGood = true;
                    c.Notes.Add("بيئة POSIX معروفة (Cygwin/MSYS)");
                    return;
                }

                // AutoHotkey: штатный интерпретатор скриптов, импортирует
                // BlockInput/хуки, но это не блокировщик и не стилер.
                if (!name.StartsWith("unins") && !name.StartsWith("uninst")
                    && b.Occurrences("autohotkey") >= 3)
                {
                    c.KnownGood = true;
                    c.Notes.Add("مفسّر AutoHotkey معروف");
                    return;
                }

                // Штатный деинсталлятор Inno Setup/NSIS: строки про Run-ключи
                // и загрузку — часть установщика, а не поведение malware.
                if ((name.StartsWith("unins") || name.StartsWith("uninst"))
                    && (b.Occurrences("inno setup") >= 2
                        || b.Has("nullsoft install system")))
                {
                    c.KnownGood = true;
                    c.Notes.Add("برنامج إزالة تثبيت معروف (Inno Setup/NSIS)");
                }
            }
            catch { }
        }

        // ------------------------------------------------------------------
        //                            Утилиты
        // ------------------------------------------------------------------
        static bool IsScriptExt(string ext)
        {
            switch (ext)
            {
                case ".ps1": case ".psm1": case ".vbs": case ".vbe": case ".js":
                case ".jse": case ".wsf": case ".hta": case ".bat": case ".cmd":
                    return true;
                default: return false;
            }
        }

        // ------------------------------------------------------------------
        //                        Чтение строк файла
        // ------------------------------------------------------------------
        sealed class TextBlob
        {
            readonly string ascii;
            readonly string unicode;

            public int Length { get; private set; }

            public TextBlob(string path, int cap)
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
                foreach (string t in tokens) if (Has(t)) n++;
                return n;
            }

            public int Occurrences(string token)
            {
                if (string.IsNullOrEmpty(token)) return 0;

                int n = 0;
                if (ascii != null)
                {
                    int i = 0;
                    while ((i = ascii.IndexOf(token, i, StringComparison.Ordinal)) >= 0)
                    {
                        n++;
                        i += token.Length;
                        if (n >= 1000) break;
                    }
                }
                if (n == 0 && unicode != null)
                {
                    int i = 0;
                    while ((i = unicode.IndexOf(token, i, StringComparison.Ordinal)) >= 0)
                    {
                        n++;
                        i += token.Length;
                        if (n >= 1000) break;
                    }
                }
                return n;
            }
        }

        // ------------------------------------------------------------------
        //                    Минимальный разбор PE-файла
        // ------------------------------------------------------------------
        sealed class PeImage
        {
            struct Section
            {
                public string Name;
                public uint VirtualAddress;
                public uint VirtualSize;
                public uint RawSize;
                public uint RawPtr;
                public uint Chars;
            }

            public bool Managed;
            public int WxSections;
            public bool EntryInCode = true;
            public bool HasImports;
            public long Overlay;
            public double OverlayEntropy;
            public readonly List<string> Imports = new List<string>();
            public readonly List<string> Packers = new List<string>();

            public static PeImage TryRead(string path, long length)
            {
                try
                {
                    if (length < 0x200) return null;

                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                               FileShare.ReadWrite | FileShare.Delete))
                    using (var br = new BinaryReader(fs))
                    {
                        if (fs.Length < 0x40) return null;

                        fs.Position = 0;
                        if (br.ReadUInt16() != 0x5A4D) return null;

                        fs.Position = 0x3C;
                        int peOff = br.ReadInt32();
                        if (peOff <= 0 || peOff + 24 > fs.Length) return null;

                        fs.Position = peOff;
                        if (br.ReadUInt32() != 0x00004550) return null;

                        br.ReadUInt16();                        // machine
                        int sectionCount = br.ReadUInt16();
                        br.ReadUInt32(); br.ReadUInt32(); br.ReadUInt32();
                        int optSize = br.ReadUInt16();
                        br.ReadUInt16();

                        long optStart = peOff + 24;
                        if (optSize < 2 || optStart + optSize > fs.Length) return null;
                        if (sectionCount <= 0 || sectionCount > 96) return null;

                        fs.Position = optStart;
                        ushort magic = br.ReadUInt16();
                        bool plus = magic == 0x20B;
                        if (magic != 0x10B && !plus) return null;

                        fs.Position = optStart + 16;
                        uint entry = br.ReadUInt32();

                        int dirOff = plus ? 112 : 96;
                        uint importRva = 0, clrRva = 0;

                        if (dirOff + 16 <= optSize)
                        {
                            fs.Position = optStart + dirOff + 8;
                            importRva = br.ReadUInt32();
                            br.ReadUInt32();
                        }

                        if (dirOff + 15 * 8 <= optSize)
                        {
                            fs.Position = optStart + dirOff + 14 * 8;
                            clrRva = br.ReadUInt32();
                        }

                        long secStart = optStart + optSize;
                        if (secStart + (long)sectionCount * 40 > fs.Length) return null;

                        var sections = new List<Section>(sectionCount);
                        long lastRawEnd = 0;

                        for (int i = 0; i < sectionCount; i++)
                        {
                            fs.Position = secStart + i * 40;

                            byte[] rawName = br.ReadBytes(8);
                            string name = Encoding.ASCII.GetString(rawName).TrimEnd('\0');

                            var s = new Section { Name = name };
                            s.VirtualSize = br.ReadUInt32();
                            s.VirtualAddress = br.ReadUInt32();
                            s.RawSize = br.ReadUInt32();
                            s.RawPtr = br.ReadUInt32();
                            br.ReadUInt32(); br.ReadUInt32();
                            br.ReadUInt16(); br.ReadUInt16();
                            s.Chars = br.ReadUInt32();

                            sections.Add(s);

                            if (s.RawPtr > 0 && s.RawSize > 0)
                                lastRawEnd = Math.Max(lastRawEnd, (long)s.RawPtr + s.RawSize);
                        }

                        var result = new PeImage();
                        result.Managed = clrRva != 0;

                        foreach (var s in sections)
                        {
                            if ((s.Chars & 0x20000000) != 0 && (s.Chars & 0x80000000) != 0)
                                result.WxSections++;

                            string packed;
                            if (DeepScan.PackerSections.TryGetValue(s.Name, out packed)
                                && !result.Packers.Contains(packed))
                                result.Packers.Add(packed);
                        }

                        result.EntryInCode = IsEntryInCode(sections, entry);

                        if (importRva != 0)
                            result.ReadImports(fs, br, sections, importRva, plus);

                        result.Overlay = length - lastRawEnd;
                        if (result.Overlay > 0)
                            result.OverlayEntropy = Entropy(fs, lastRawEnd,
                                (int)Math.Min(4L * 1024 * 1024, result.Overlay));

                        return result;
                    }
                }
                catch { return null; }
            }

            static bool IsEntryInCode(List<Section> sections, uint entry)
            {
                if (entry == 0) return true;

                foreach (var s in sections)
                {
                    uint size = Math.Max(s.VirtualSize, s.RawSize);
                    if (entry >= s.VirtualAddress && entry < s.VirtualAddress + size)
                        return (s.Chars & 0x20000000) != 0;
                }
                return false;
            }

            static long RvaToOffset(List<Section> sections, uint rva)
            {
                foreach (var s in sections)
                {
                    uint size = Math.Max(s.VirtualSize, s.RawSize);
                    if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
                        return s.RawPtr + (rva - s.VirtualAddress);
                }
                return -1;
            }

            void ReadImports(FileStream fs, BinaryReader br, List<Section> sections,
                uint importRva, bool plus)
            {
                long desc = RvaToOffset(sections, importRva);
                if (desc < 0) return;

                for (int i = 0; i < 512; i++)
                {
                    long pos = desc + i * 20;
                    if (pos + 20 > fs.Length) break;

                    fs.Position = pos;
                    uint originalThunk = br.ReadUInt32();
                    br.ReadUInt32(); br.ReadUInt32();
                    uint nameRva = br.ReadUInt32();
                    uint firstThunk = br.ReadUInt32();

                    if (originalThunk == 0 && nameRva == 0 && firstThunk == 0) break;

                    string module = ReadString(fs, br, sections, nameRva, 128);
                    if (module.Length == 0) continue;

                    HasImports = true;

                    long thunk = RvaToOffset(sections, originalThunk != 0 ? originalThunk : firstThunk);
                    if (thunk < 0) continue;

                    int width = plus ? 8 : 4;
                    for (int k = 0; k < 1500; k++)
                    {
                        long tp = thunk + (long)k * width;
                        if (tp + width > fs.Length) break;

                        fs.Position = tp;
                        ulong value = plus ? br.ReadUInt64() : br.ReadUInt32();
                        if (value == 0) break;

                        uint byName = (uint)(value & 0x7FFFFFFF);
                        long np = RvaToOffset(sections, byName);
                        if (np < 0 || np + 2 > fs.Length) continue;

                        fs.Position = np + 2;
                        string func = ReadString(fs, br, sections, byName + 2, 128);
                        if (func.Length > 0)
                            Imports.Add(module.ToLowerInvariant() + "!" + func.ToLowerInvariant());
                    }
                }
            }

            static string ReadString(FileStream fs, BinaryReader br, List<Section> sections,
                uint rva, int max)
            {
                long off = RvaToOffset(sections, rva);
                if (off < 0 || off >= fs.Length) return "";

                fs.Position = off;
                var bytes = new List<byte>(32);

                for (int i = 0; i < max; i++)
                {
                    if (fs.Position >= fs.Length) break;
                    byte b = br.ReadByte();
                    if (b == 0) break;
                    bytes.Add(b);
                }

                return Encoding.ASCII.GetString(bytes.ToArray());
            }

            static double Entropy(FileStream fs, long offset, int count)
            {
                try
                {
                    if (count <= 0 || offset < 0 || offset >= fs.Length) return 0;

                    var buf = new byte[Math.Min(count, 4 * 1024 * 1024)];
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
                catch { return 0; }
            }
        }
    }
}
