using SharpCompress.Archives;
using SharpCompress.Readers;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

namespace WormKiller;

internal sealed class ContentReview
{
    const int MaxEntries = 1500, MaxDepth = 4, MaxExpanded = 128 * 1024 * 1024;
    readonly IntelStore intel;
    readonly RuleEngine rules;
    readonly CancellationToken token;
    readonly Action checkpoint;
    internal readonly List<string> Evidence = new();
    internal readonly List<string> Limits = new();
    internal readonly HashSet<string> Providers = new();
    int entries;
    long expanded;
    internal int Entries => entries;
    static readonly Regex Url = new(@"https?://[^\s<>""'\x00-\x1f]+", RegexOptions.IgnoreCase |
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, TimeSpan.FromSeconds(1));
    internal ContentReview(IntelStore intel, RuleEngine rules, CancellationToken token, Action checkpoint)
    {
        this.intel = intel;
        this.rules = rules;
        this.token = token;
        this.checkpoint = checkpoint;
    }

    void Warn(string subject, string reason)
    {
        if (Evidence.Count < 60) Evidence.Add($"{subject} • {reason}");
    }
    internal void Limit(string reason)
    {
        if (Limits.Count < 24) Limits.Add(reason);
    }
    internal void CheckHash(string subject, string hash)
    {
        foreach (var source in intel.Match(new Indicator("hash", hash)))
        {
            Providers.Add(source);
            if (source != "NSRL") Warn(subject, "مطابقة SHA256 • " + source);
        }
    }

    internal static bool Archive(ReadOnlySpan<byte> bytes) =>
        bytes.StartsWith("PK\u0003\u0004"u8) || bytes.StartsWith("Rar!\u001a\u0007"u8) ||
        bytes.StartsWith(new byte[] { 0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c });

    internal void Inspect(string name, byte[] bytes, int depth = 0)
    {
        token.ThrowIfCancellationRequested();
        checkpoint?.Invoke();
        if (depth > 0) CheckHash(name, Convert.ToHexString(SHA256.HashData(bytes)));
        if (rules != null)
        {
            try
            {
                foreach (var id in rules.Scan(bytes).Take(10))
                {
                    Providers.Add("YARA-X");
                    Warn(name, "قاعدة YARA • " + RuleEngine.Explain(id));
                }
            }
            catch (Exception e) { Limit("YARA • " + e.Message); }
        }
        string ext = Path.GetExtension(name).ToLowerInvariant();
        if (Archive(bytes))
        {
            if (depth >= MaxDepth) { Limit("حد الأرشفة المتداخلة • " + name); return; }
            using var input = new MemoryStream(bytes, false);
            Unpack(name, input, depth);
            return;
        }
        if (bytes.AsSpan().StartsWith("MZ"u8))
        {
            try
            {
                using var reader = new PEReader(new MemoryStream(bytes, false));
                var headers = reader.PEHeaders;
                if (headers.PEHeader != null && headers.SectionHeaders.Any(s =>
                    s.SectionCharacteristics.HasFlag(SectionCharacteristics.MemWrite | SectionCharacteristics.MemExecute)) &&
                    ext is ".pdf" or ".jpg" or ".png" or ".doc" or ".txt")
                    Warn(name, "ملف تنفيذي بامتداد مضلل وقسم قابل للكتابة والتنفيذ");
                if (headers.PEHeader != null && reader.HasMetadata) _ = reader.GetMetadata().Length;
            }
            catch (BadImageFormatException) { Limit("تعذّر تحليل بنية PE • " + name); }
        }
        if (name.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase))
            Warn(name, "يحتوي المستند على مشروع ماكرو، راجع مصدره قبل التشغيل");
        if (ext is ".ps1" or ".psm1" or ".vbs" or ".js" or ".wsf" or ".cmd" or ".bat" or ".hta" or
            ".html" or ".url" or ".pdf" or ".doc" or ".xls" or ".ppt" or ".rels" or ".json" ||
            bytes.AsSpan().StartsWith("%PDF"u8))
        {
            try { Text(name, bytes); }
            catch (Exception e) when (e is RegexMatchTimeoutException or JsonException)
            { Limit(name + " • تعذرت قراءة بعض المحتويات"); }
        }
    }

    void Text(string name, byte[] bytes)
    {
        int length = Math.Min(bytes.Length, 2 * 1024 * 1024);
        if (length < bytes.Length) Limit("تحليل نصي لأول 2 MiB • " + name);
        var encoding = bytes.AsSpan().StartsWith(new byte[] { 0xff, 0xfe }) ? Encoding.Unicode : Encoding.UTF8;
        string text = encoding.GetString(bytes, 0, length);
        var lower = text.ToLowerInvariant();
        if (lower.Contains("%pdf-") && (lower.Contains("/openaction") || lower.Contains("/aa ")) &&
            (lower.Contains("/javascript") || lower.Contains("/launch")))
            Warn(name, "مستند PDF يجمع إجراءً تلقائيًا وسكربتًا أو طلب تشغيل");
        if ((lower.Contains("autoopen") || lower.Contains("document_open")) && lower.Contains("shell"))
            Warn(name, "مؤشرات ماكرو تلقائي وتشغيل أوامر");
        if (lower.Contains("downloadstring") && lower.Contains("invoke-expression") ||
            lower.Contains("wscript.shell") && lower.Contains("xmlhttp"))
            Warn(name, "يجمع السكربت بين تنزيل محتوى وتمريره للتنفيذ");
        if (name.EndsWith("manifest.json", StringComparison.OrdinalIgnoreCase) && lower.Contains("manifest_version"))
        {
            using var manifest = JsonDocument.Parse(text.TrimStart('\uFEFF'));
            var root = manifest.RootElement;
            var permissions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string prop in new[] { "permissions", "host_permissions" })
                if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty(prop, out var array) && array.ValueKind == JsonValueKind.Array)
                    foreach (var entry in array.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String)) permissions.Add(entry.GetString());
            if (permissions.Overlaps(new[] { "<all_urls>", "*://*/*" }) &&
                permissions.Overlaps(new[] { "cookies", "debugger", "nativeMessaging", "clipboardRead" }))
                Warn(name, "إضافة متصفح تجمع الوصول الشامل للمواقع وصلاحيات حساسة، راجع حاجتها لها");
        }
        int n = 0;
        foreach (Match m in Url.Matches(text))
        {
            if (++n > 100) { Limit("تجاوز حد الروابط • " + name); break; }
            var value = IntelStore.Parse(m.Value);
            if (value?.Kind != "url") continue;
            string domain = new Uri(value.Value).IdnHost;
            foreach (string source in intel.Match(value).Concat(intel.Match(IntelStore.Parse(domain))).Distinct())
            {
                Providers.Add(source);
                Warn(name, $"تطابق رابط أو مضيف • {source} • {domain}");
            }
        }
    }

    internal void Unpack(string name, Stream input, int depth)
    {
        try
        {
            using var archive = ArchiveFactory.OpenArchive(input, new ReaderOptions { LeaveStreamOpen = true });
            foreach (var entry in archive.Entries)
            {
                token.ThrowIfCancellationRequested();
                checkpoint?.Invoke();
                if (++entries > MaxEntries || expanded >= MaxExpanded)
                { Limit("تجاوز حد عدد العناصر أو حجم فك الضغط"); return; }
                if (entry.IsDirectory) continue;
                string key = entry.Key ?? "?";
                string child = name + " › " + key[..Math.Min(220, key.Length)];
                if (entry.IsEncrypted || entry.LinkTarget != null || entry.Size < 0 ||
                    entry.Size > RuleEngine.FileLimit || entry.Size > MaxExpanded - expanded ||
                    entry.CompressedSize > 0 && entry.Size / entry.CompressedSize > 250)
                { Limit("عنصر مشفر أو مرتبط أو خارج حدود فك الضغط • " + child); continue; }

                // Entries are never extracted to the filesystem. Bound actual bytes independently of headers.
                using var stream = entry.OpenEntryStream();
                using var buffer = new MemoryStream();
                var chunk = new byte[65536];
                int read;
                while ((read = stream.Read(chunk, 0, chunk.Length)) != 0)
                {
                    token.ThrowIfCancellationRequested();
                    checkpoint?.Invoke();
                    expanded += read;
                    if (expanded > MaxExpanded || buffer.Length + read > RuleEngine.FileLimit)
                    { Limit("تجاوز الحد الفعلي لفك الضغط • " + child); return; }
                    buffer.Write(chunk, 0, read);
                }
                if (buffer.Length != entry.Size) { Limit("حجم عنصر غير مطابق • " + child); continue; }
                Inspect(child, buffer.ToArray(), depth + 1);
            }
        }
        catch (Exception e) when (e is not OperationCanceledException and not OutOfMemoryException)
        { Limit("أرشيف غير مكتمل أو غير مدعوم • " + name + " • " + e.Message); }
    }
}
