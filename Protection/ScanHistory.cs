using System;
using System.Collections.Generic;
using System.Linq;

namespace WormKiller;

internal sealed partial class ProtectionHistory
{
    // Process IDs and local ephemeral ports change across restarts.
    static Entry Describe(Finding f)
    {
        string key = f.Kind switch
        {
            FindingKind.Process or FindingKind.NetworkConnection =>
                (string.IsNullOrEmpty(f.ImagePath) ? f.ProcessName : f.ImagePath) + "|" + f.Peer,
            _ when !string.IsNullOrEmpty(f.RegPath) => $"{f.Hive}|{f.RegPath}|{f.RegValue}",
            _ when !string.IsNullOrEmpty(f.ServiceName) => f.ServiceName,
            _ => f.Target
        };
        return new Entry(f.Kind + "|" + key, f.Target, string.Join(" • ", f.Reasons.Take(3)));
    }

    internal void RecordAction(Finding f)
    {
        if (f.Action == FindingAction.None) return;
        Log("المعالجة", f.Target, Ui.ActionLabel(f.Action));
        if (f.Action is FindingAction.Failed or FindingAction.Ignored) return;
        string path = f.Action is FindingAction.Deleted or FindingAction.Quarantined ? f.FilePath : "";
        Track(Describe(f), path);
    }

    internal void Finish(IEnumerable<Finding> findings, bool fast, bool complete, string coverage = "")
    {
        var list = findings.Where(f => !f.FromMonitor).ToList();
        var entries = list.Select(Describe).ToArray();
        foreach (var finding in list)
            Log(Ui.KindName(finding.Kind), finding.Target, Describe(finding).Reason, false, finding.Time);
        FinishSnapshot(entries, fast, complete, coverage);
        foreach (var finding in list.Where(x => x.Action != FindingAction.None)) RecordAction(finding);
        Save();
    }
}
