using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WormKiller;

internal static class ClamEngine
{
    static string Binary(string name)
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClamAV");
        var path = Path.Combine(folder, name);
        if (!File.Exists(path) || File.GetAttributes(folder).HasFlag(FileAttributes.ReparsePoint) ||
            File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint) ||
            Continuous.SharedWriteAccess(new DirectoryInfo(folder)) || Continuous.SharedWriteAccess(new FileInfo(path)))
            throw new FileNotFoundException("ثبّت ClamAV الرسمي في Program Files وأعدّ freshclam أولًا.");
        return path;
    }

    internal static bool Available
    {
        get { try { Binary("clamscan.exe"); return true; } catch { return false; } }
    }

    internal static async Task<string> Invoke(string file, CancellationToken token, bool update = false)
    {
        string binary = Binary(update ? "freshclam.exe" : "clamscan.exe");
        var start = new ProcessStartInfo(binary) { WorkingDirectory = Path.GetDirectoryName(binary),
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        if (!update)
        {
            start.ArgumentList.Add("--no-summary");
            start.ArgumentList.Add("--stdout");
            start.ArgumentList.Add("--infected");
            start.ArgumentList.Add(Path.GetFullPath(file));
        }
        using var process = Process.Start(start);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMinutes(update ? 5 : 2));
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        try { await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false); }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill(true);
            token.ThrowIfCancellationRequested();
            throw new TimeoutException("تجاوز ClamAV مهلة المعالجة.");
        }
        string text = (await output).Trim();
        if (process.ExitCode == 0) return "";
        if (!update && process.ExitCode == 1) return "ClamAV • " + text[..Math.Min(text.Length, 500)];
        string reason = (await errors).Trim();
        throw new IOException("تعذّر تشغيل ClamAV أو تحديث توقيعاته. " + reason[..Math.Min(reason.Length, 200)]);
    }
}

internal sealed class EngineUpdates
{
    readonly IntelStore store;
    readonly ProtectionHistory history;
    readonly SemaphoreSlim gate = new(1);
    string KeyFile => Path.Combine(store.Folder, "feeds.dpapi");
    internal bool Daily => File.Exists(KeyFile);

    internal EngineUpdates(IntelStore store, ProtectionHistory history)
    {
        this.store = store;
        this.history = history;
    }

    internal void Configure(string key, bool daily)
    {
        if (!daily) { File.Delete(KeyFile); return; }
        if (string.IsNullOrWhiteSpace(key) && !store.Enabled("ClamAV"))
            throw new ArgumentException("أدخل مفتاح abuse.ch أو فعّل ClamAV للتحديث اليومي.");
        byte[] protectedKey = ProtectedData.Protect(Encoding.UTF8.GetBytes(key), null, DataProtectionScope.CurrentUser);
        var temp = KeyFile + Guid.NewGuid().ToString("N");
        using (var f = new FileStream(temp, FileMode.CreateNew, FileAccess.Write)) f.Write(protectedKey);
        File.Move(temp, KeyFile, true);
    }

    internal async Task<string> Update(string key, bool force, CancellationToken token)
    {
        if (!await gate.WaitAsync(0, token)) return "هناك تحديث قيد التنفيذ.";
        try
        {
            if (!force && !Daily) return "";
            if (string.IsNullOrEmpty(key) && Daily)
                key = Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(KeyFile), null, DataProtectionScope.CurrentUser));
            var result = new StringBuilder();
            foreach (var source in store.Sources().Where(s => s.Enabled))
            {
                if (!IntelStore.Feeds.Contains(source.Name) && source.Name != "ClamAV") continue;
                if (!force && DateTimeOffset.UtcNow.ToUnixTimeSeconds() - source.Updated < 86400) continue;
                string note;
                try
                {
                    if (source.Name == "ClamAV")
                    {
                        await ClamEngine.Invoke(null, token, true);
                        store.Stamp("ClamAV");
                    }
                    else await FeedClient.Download(store, source.Name, key, token);
                    note = "اكتمل التحديث";
                }
                catch (Exception e) when (!token.IsCancellationRequested) { note = "لم يكتمل التحديث. " + e.Message; }
                result.AppendLine(source.Name + " • " + note);
                history.Log("تحديث المصادر", source.Name, note);
            }
            history.Save();
            return result.ToString();
        }
        finally { gate.Release(); }
    }
}
