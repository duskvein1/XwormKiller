using System;
using System.IO;
using System.Linq;
using System.Threading;

namespace WormKiller;

partial class Program
{
    static bool scanIncomplete;
    static RuleEngine scanRules;
    static int ruleFiles, ruleErrors, ruleSkipped;

    internal static string RuleCoverage => ruleSkipped + ruleErrors == 0 ? "" :
        $"تغطية YARA جزئية • تعذّر {ruleErrors} • خارج الحدود {ruleSkipped}";

    internal static void InspectRules(string file)
    {
        var engine = scanRules;
        if (engine == null || IsOwnAppFile(file)) return;
        try
        {
            var info = new FileInfo(file);
            if (!info.Exists || info.Length > RuleEngine.FileLimit ||
                (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                Interlocked.Increment(ref ruleSkipped);
                return;
            }

            var matches = engine.Scan(file);
            Interlocked.Increment(ref ruleFiles);
            if (matches.Length == 0) return;
            // Never pass these matches into automatic remediation.
            AddFinding(new Finding
            {
                Kind = FindingKind.RuleMatch, Target = file, FilePath = file,
                Score = 60, ActionNote = "للمراجعة فقط",
                Reasons = matches.Take(12).Select(x => "طابقت محتويات الملف قاعدة YARA • " + x).ToList()
            });
        }
        catch (Exception e)
        {
            if (Interlocked.Increment(ref ruleErrors) == 1) WriteInfo("تعذّر فحص YARA لبعض الملفات. " + e.Message);
        }
    }
}
