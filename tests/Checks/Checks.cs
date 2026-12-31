using System;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using WormKiller;

internal static class Checks
{
    static void Check(bool passed, string message)
    {
        if (!passed) throw new InvalidOperationException(message);
        Console.WriteLine("PASS " + message);
    }

    [STAThread]
    static void Main(string[] args)
    {
        string root = Directory.CreateTempSubdirectory("xwk-checks-").FullName;
        try
        {
            GuardSettings.DataOverride = root;
            Check(!GuardSettings.Load().AutoQuarantine, "Automatic quarantine requires opt-in on first launch");
            string candidate = Path.Combine(root, "client-example.tmp");
            string other = Path.Combine(root, "ordinary-example.tmp");
            File.WriteAllText(candidate, "harmless fixture");
            File.WriteAllText(other, "unselected fixture");
            var preview = CleanupPreview.FromRoots(new[] {root, root});
            Check(preview.Count == 1 && File.Exists(candidate), "Preview filters, deduplicates and preserves files");
            File.AppendAllText(candidate, " changed");
            Check(!preview.Single().DeleteIfUnchanged(), "A stale preview cannot delete a changed file");
            var finding = new Finding { Kind = FindingKind.File, Target = candidate, FilePath = candidate,
                Score = 150, HasVerdict = true, Verdict = FileVerdict.Malware };
            Program.ReportAndHandle(finding);
            Check(File.Exists(candidate) && finding.Action == FindingAction.None, "Safe scan leaves even a high-score fixture intact");
            Check(CleanupPreview.FromRoots(new[] {root}).Single().DeleteIfUnchanged() &&
                  !File.Exists(candidate) && File.Exists(other), "Only the newly previewed fixture is deleted");
            Check(!Program.IsOwnAppFile(Path.Combine(root, "XwormKiller.exe")), "A matching filename alone grants no exemption");
            Check(!Program.EnumerateFilesSafe(root, 8, () => true).Any(), "An expired sweep stops before enumeration");
            Check(Program.EditionPublisher == "Po7", "The Arabic edition displays its compiled publisher");
            foreach (string resource in new[] { "Notices.Edition", "Notices.Base", "Notices.Additions", "Notices.YaraX", "Notices.YaraXSharp", "Notices.ScanComponents" })
            {
                using var notice = typeof(Program).Assembly.GetManifestResourceStream(resource);
                Check(notice != null && notice.Length > 0, "Bundled licensing notice: " + resource);
            }
            using var monitor = new ProtectionMonitor(root);
            using var center = new ProtectionForm(monitor, new GuardSettings { Realtime = false });
            Check(center.RightToLeftLayout && center.Text.Contains("الحماية"), "Protection center initializes without enabling monitoring");
            using var deep = new UltraForm(monitor);
            Check(deep.RightToLeftLayout && deep.Text.Contains("العميق"), "Deep scan dialog initializes");
            var samples = Directory.CreateDirectory(Path.Combine(root, "samples")).FullName;
            var item = Path.Combine(samples, "example.fixture");
            File.WriteAllText(item, "fixture");
            File.SetAttributes(item, FileAttributes.Hidden);
            var fingerprint = IntelStore.Parse(Program.Sha256OfFile(item));
            monitor.Intel.Replace("Po7", new[] { fingerprint });
            using (var scan = new UltraScan(monitor, 100, false))
            {
                scan.Run(new[] { samples }, false, false);
                Check(scan.Visited == 1 && scan.Hits == 1 && scan.Partial == 0 && File.Exists(item) &&
                    scan.Rows.Single().Providers.Contains("Po7") && File.Exists(scan.ReportPath), "Review a hidden fixture, report and leave it untouched");
            }
            using (var scan = new UltraScan(monitor, 100, false))
            {
                scan.Pause(true);
                var run = System.Threading.Tasks.Task.Run(() => scan.Run(new[] { samples }, false, false));
                try
                {
                    Check(System.Threading.SpinWait.SpinUntil(() => scan.ReportPath != null, 10000) && scan.Paused && scan.Visited == 0,
                        "Pause before enumeration");
                }
                finally { scan.Stop(); run.GetAwaiter().GetResult(); }
                using var journal = new ScanJournal(monitor.Intel);
                Check(journal.Pending == samples, "Cancellation retains the scan scope");
            }
            using (var scan = new UltraScan(monitor, 100, false))
            {
                scan.Run(new[] { samples }, true, false);
                using var journal = new ScanJournal(monitor.Intel);
                Check(scan.Hits == 1 && journal.Pending == null, "Resume saved scan through completion");
            }
            var ports = TcpTable.Read();
            Check(ports.All(c => c.Protocol == "TCP" && c.LocalPort is >= 0 and <= 65535), "Read native TCP table without changing network settings");
            var first = new Finding { Kind = FindingKind.Process, ImagePath = other, Pid = 10, Target = "app (10)" };
            monitor.History.Finish(new[] { first }, false, true);
            first.Pid = 25;
            first.Target = "app (25)";
            monitor.History.Finish(new[] { first }, false, true);
            Check(monitor.History.Changes.Single().State == "متكرر", "Process comparison ignores changing IDs");
            using var help = new HelpDialog();
            using var maintenance = new MaintenanceForm();
            Check(help.RightToLeftLayout && maintenance.RightToLeftLayout &&
                help.Text.Contains("المساعدة") && maintenance.Text.Contains("الصيانة"), "Arabic right-to-left dialogs initialize");
            if (args.Length == 1)
            {
                new GuardSettings { Realtime = false, AutoQuarantine = false, ScanOnStart = false, TrayHintShown = true }.Save();
                var output = Console.Out;
                var errors = Console.Error;
                try
                {
                    using var window = new KillerForm(false);
                    window.Show();
                    Application.DoEvents();
                    using var screenshot = new System.Drawing.Bitmap(window.ClientSize.Width, window.ClientSize.Height);
                    var surface = window.Controls[0];
                    surface.DrawToBitmap(screenshot, new System.Drawing.Rectangle(System.Drawing.Point.Empty, surface.Size));
                    screenshot.Save(args[0], System.Drawing.Imaging.ImageFormat.Png);
                }
                finally { Console.SetOut(output); Console.SetError(errors); }
            }
        }
        finally { GuardSettings.DataOverride = null; Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools(); Directory.Delete(root, true); }
    }
}
