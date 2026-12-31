using System;
using System.IO;
using System.Text;
using System.Threading;

namespace WormKiller
{
    // Рабочая часть службы: тот же RealtimeGuard, что и в трее, но без
    // окон и уведомлений и с данными в %ProgramData%\XwormKiller.
    // Служба работает под LocalSystem, поэтому может читать чужие профили,
    // HKLM и карантинить файлы без запроса UAC.
    internal static class ServiceMode
    {
        internal static string DataDir { get; private set; }

        internal static void Run(ManualResetEvent stopRequested, ManualResetEvent ready = null)
        {
            DataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "XwormKiller");

            try { Directory.CreateDirectory(DataDir); }
            catch (Exception ex) { LogCrash(ex); return; }

            GuardSettings.DataOverride = DataDir;
            Program.UseDataDirectory(DataDir);

            Program.GuardLog("بدء خدمة النظام المحلي · " + DataDir);

            GuardSettings settings = GuardSettings.Load();

            // Смысл службы — постоянная защита. Автозапуск и интервал
            // расписания остаются на совести интерактивного окна.
            settings.Realtime = true;
            settings.AutoStart = false;
            settings.AutoStartTask = false;

            var guard = new RealtimeGuard(settings);
            guard.ThreatDetected += finding => HandleThreat(finding, settings, guard);

            try
            {
                guard.Start();
            }
            catch (Exception ex)
            {
                LogCrash(ex);
                return;
            }

            // Раз в час отметка в логе: видно, что служба жива.
            Timer heartbeat = null;
            try
            {
                heartbeat = new Timer(_ => Program.GuardLog("الخدمة تعمل"),
                    null, 3600 * 1000, 3600 * 1000);
            }
            catch { }

            // Плановая проверка файлов: при старте и далее по расписанию.
            var scanner = new Thread(() => ServiceScanner.Loop(stopRequested, settings))
            {
                IsBackground = true,
                Name = "XwormKiller service scan"
            };
            scanner.Start();

            using var expiry = new Timer(_ =>
            {
                try { Firewall.Expire(); }
                catch (Exception e) { LogCrash(e); }
            }, null, TimeSpan.Zero, TimeSpan.FromMinutes(1));
            ready?.Set();
            stopRequested.WaitOne();

            try { if (heartbeat != null) heartbeat.Dispose(); } catch { }
            try { guard.Stop(); } catch { }
            try { guard.Dispose(); } catch { }

            Program.GuardLog("الخدمة متوقفة");
        }

        static void HandleThreat(Finding finding, GuardSettings settings, RealtimeGuard guard)
        {
            if (finding == null) return;

            bool quarantined = false;
            bool deleted = false;

            bool actionable = finding.HasVerdict
                ? finding.Verdict >= FileVerdict.Suspicious
                : finding.Score > Program.AutoQuarantineScore;

            try
            {
                if (settings.AutoQuarantine && actionable
                    && !string.IsNullOrEmpty(finding.FilePath))
                {
                    if (finding.Score > Program.AutoDeleteScore)
                        deleted = Program.GuardDelete(finding);
                    else
                        quarantined = Program.GuardQuarantine(finding);

                    if (deleted || quarantined)
                    {
                        try { guard.Forget(finding); } catch { }
                    }
                }
            }
            catch { }

            try
            {
                string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\t"
                    + finding.Score + "\t"
                    + (finding.HasVerdict ? Ui.VerdictLabel(finding.Verdict) : "") + "\t"
                    + finding.Kind + "\t"
                    + finding.Target + "\t"
                    + (deleted ? "تم الحذف" : quarantined ? "في الحجر" : "يتطلب قرارًا");

                Directory.CreateDirectory(Program.logsDir);
                File.AppendAllText(Path.Combine(Program.logsDir, "findings.log"),
                    line + Environment.NewLine, new UTF8Encoding(false));
            }
            catch { }

            Program.GuardLog("نتيجة رصدتها الخدمة، الدرجة " + finding.Score + " · " + finding.Target
                + (deleted ? " ← تم الحذف" : quarantined ? " ← نُقل إلى الحجر" : ""));

            if (finding.Score >= settings.NotifyScore)
                ServiceNotify.Threat(finding.Score, finding.Target);
        }

        internal static void LogCrash(Exception ex)
        {
            try
            {
                string dir = string.IsNullOrEmpty(Program.logsDir)
                    ? Path.Combine(AppContext.BaseDirectory, "logs")
                    : Program.logsDir;

                Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, "guard.log"),
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  خطأ في الخدمة "
                    + ex.GetType().Name + ": " + ex.Message + Environment.NewLine,
                    new UTF8Encoding(true));
            }
            catch { }
        }

        // --service из обычной консоли: тот же цикл, Ctrl+C = остановка.
        internal static void RunInteractive()
        {
            var stop = new ManualResetEvent(false);

            Console.CancelKeyPress += (s, e) =>
            {
                e.Cancel = true;
                try { stop.Set(); } catch { }
            };

            Console.WriteLine("  الخدمة في الوضع التفاعلي. اضغط Ctrl+C لإيقافها.");
            Run(stop);

            Console.WriteLine("  توقّفت الخدمة. مسار السجلات: " + Program.logsDir);
        }
    }
}
