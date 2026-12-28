using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WormKiller
{
    internal static class ServiceNotify
    {
        static readonly object gate = new object();
        static DateTime lastThreat = DateTime.MinValue;

        internal static string NotificationsLog
        {
            get { return Path.Combine(Program.logsDir, "notifications.log"); }
        }

        // Не спамим: не чаще одного уведомления об угрозе в 15 секунд.
        internal static void Threat(int score, string target)
        {
            lock (gate)
            {
                if ((DateTime.UtcNow - lastThreat).TotalSeconds < 15) return;
                lastThreat = DateTime.UtcNow;
            }

            string name = target ?? "";
            try
            {
                if (name.Length > 0) name = Path.GetFileName(name);
                if (string.IsNullOrEmpty(name)) name = target ?? "";
            }
            catch { }

            Send("XwormKiller · تهديد، الدرجة " + score,
                name + " — افتح سجل الخدمة لمراجعة النتيجة");
        }

        internal static void Send(string title, string text)
        {
            if (string.IsNullOrEmpty(title)) title = "XwormKiller";
            if (text == null) text = "";

            uint session = WTSGetActiveConsoleSessionId();

            try
            {
                AppendLog(title, text, session);
            }
            catch { }

            if (session == 0xFFFFFFFF) return;      // нет активной сессии

            if (SendToGui(session, title, text)) return;
            // Deliver plain text through Windows when the tray is closed.
            // No access token or child process is needed for this fallback.
            try
            {
                WTSSendMessage(IntPtr.Zero, session, title, title.Length * 2, text,
                    text.Length * 2, 0x40, 15, out _, false);
            }
            catch (System.Runtime.InteropServices.ExternalException) { }
        }

        static void AppendLog(string title, string text, uint session)
        {
            Directory.CreateDirectory(Program.logsDir);
            File.AppendAllText(NotificationsLog,
                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\tsession " + session + "\t"
                + title + "\t" + text + Environment.NewLine, new UTF8Encoding(false));
        }

        // ------------------------------------------------------------------
        //                   1) IPC к уже открытому окну
        // ------------------------------------------------------------------
        static bool SendToGui(uint session, string title, string text)
        {
            string pipe = "XwormKiller.Ipc." + session;

            try
            {
                using (var client = new System.IO.Pipes.NamedPipeClientStream(".", pipe,
                           System.IO.Pipes.PipeDirection.Out))
                {
                    client.Connect(600);
                    using (var writer = new StreamWriter(client, new UTF8Encoding(false)))
                    {
                        writer.WriteLine("notify\t" + Clean(title) + "\t" + Clean(text));
                        writer.Flush();
                    }
                }
                return true;
            }
            catch { return false; }
        }

        static string Clean(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
        }

        // ------------------------------------------------------------------
        //                   2) процесс-уведомитель в сессии пользователя
        // ------------------------------------------------------------------
        [DllImport("kernel32.dll")]
        static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSSendMessage(IntPtr server, uint session, string title,
            int titleBytes, string message, int messageBytes, uint style, uint timeout,
            out uint response, bool wait);
    }
}
