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
    static void Main()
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
            using var help = new HelpDialog();
            using var maintenance = new MaintenanceForm();
            Check(help.RightToLeftLayout && maintenance.RightToLeftLayout &&
                help.Text.Contains("المساعدة") && maintenance.Text.Contains("الصيانة"), "Arabic right-to-left dialogs initialize");
        }
        finally { GuardSettings.DataOverride = null; Directory.Delete(root, true); }
    }
}
