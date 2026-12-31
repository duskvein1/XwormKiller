using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using YaraXSharp;

namespace WormKiller;

internal sealed class RuleEngine : IDisposable
{
    const int Limit = 1024 * 1024;
    internal const int FileLimit = 32 * 1024 * 1024;
    // Require multiple independent markers. A match is for review only.
    const int BuiltinCount = 3;
    const string Builtin = """
        rule XWK_RemoteControl_Indicators {
            strings:
                $family = "XWorm" ascii wide nocase
                $a = "offline Keylogger" ascii wide nocase
                $b = "AsyncMouse" ascii wide
                $c = "RunPlugin" ascii wide
                $d = "SendPlugin" ascii wide
            condition:
                uint16(0) == 0x5a4d and $family and 2 of ($a,$b,$c,$d)
        }
        rule XWK_Keystroke_Collection_Indicators {
            strings:
                $hook = "SetWindowsHookEx" ascii wide
                $key = "GetAsyncKeyState" ascii wide
                $context = "GetForegroundWindow" ascii wide
                $log = "keylogs" ascii wide nocase
                $logger = "keylogger" ascii wide nocase
            condition:
                uint16(0) == 0x5a4d and ($hook or $key) and $context and ($log or $logger)
        }
        rule XWK_Credential_Collection_Indicators {
            strings:
                $db = "Login Data" ascii wide
                $cookies = "Network\\Cookies" ascii wide
                $token = "Local State" ascii wide
                $passwords = "logins.json" ascii wide
                $send = "UploadData" ascii wide
                $webhook = "/api/webhooks/" ascii wide
            condition:
                uint16(0) == 0x5a4d and 3 of ($db,$cookies,$token,$passwords) and ($send or $webhook)
        }
        """;
    readonly string path;
    readonly object gate = new();
    // The wrapper ties the lifetime of the compiled rules to the compiler.
    Compiler owner;
    Rules active;
    bool disposed;
    internal int Count { get; private set; }
    internal bool HasBackup => File.Exists(path + ".previous");
    internal void Revert()
    {
        lock (gate)
        {
            byte[] prior = ReadSource(path + ".previous");
            Update(prior);
        }
    }
    internal string Status { get; private set; } = "لم يُشغّل محرك القواعد بعد";

    internal RuleEngine(string folder) => path = Path.Combine(folder, "custom.yar");

    internal static byte[] ReadSource(string file)
    {
        using var stream = File.OpenRead(file);
        if (stream.Length is <= 0 or > Limit) throw new InvalidDataException("حجم القواعد المسموح من بايت إلى 1 ميغابايت.");
        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }

    internal static string Digest(byte[] source) => Convert.ToHexString(SHA256.HashData(source));

    internal void Load()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (active != null) return;
            if (File.Exists(path))
            {
                try { Install(ReadSource(path), false); return; }
                catch (Exception e)
                {
                    Install(null, false);
                    Status += " • تعذّر تحميل الإضافات: " + e.Message;
                    return;
                }
            }
            Install(null, false);
        }
    }

    internal void Update(byte[] source)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Install(source, true);
        }
    }

    void Install(byte[] source, bool save)
    {
        if (source is { Length: 0 or > Limit }) throw new InvalidDataException("حجم القواعد غير صالح");
        string custom = source == null ? "" : new UTF8Encoding(false, true).GetString(source).TrimStart('\uFEFF');
        if (custom.Contains('\0')) throw new InvalidDataException("يلزم ملف قواعد نصي UTF-8");
        Directory.CreateDirectory(Path.GetDirectoryName(path));
        var stage = path + "." + Guid.NewGuid().ToString("N");
        Compiler compiler = null;
        try
        {
            compiler = new Compiler(YRX_COMPILE_FLAGS.YRX_DISABLE_INCLUDES,
                YRX_COMPILE_FLAGS.YRX_ERROR_ON_SLOW_PATTERN, YRX_COMPILE_FLAGS.YRX_ERROR_ON_SLOW_LOOP);
            WriteNew(stage, Encoding.UTF8.GetBytes(Builtin));
            compiler.AddRuleFile(stage);
            if (source != null)
            {
                WriteNew(stage + ".yar", Encoding.UTF8.GetBytes(custom));
                compiler.NewNamespace("custom");
                compiler.AddRuleFile(stage + ".yar");
            }
            var built = compiler.Build();
            var next = built.Item1;
            if (built.Item2?.Length > 0) throw new InvalidDataException(built.Item2[0].text);
            int count = next.Count();
            if (source != null && count <= BuiltinCount) throw new InvalidDataException("لم تُكتشف قاعدة إضافية صالحة.");
            if (save)
            {
                if (File.Exists(path))
                {
                    string backup = stage + ".bak";
                    try
                    {
                        WriteNew(backup, ReadSource(path));
                        File.Move(backup, path + ".previous", true);
                    }
                    finally { File.Delete(backup); }
                }
                if (source == null) File.Delete(path);
                else File.Move(stage + ".yar", path, true);
            }
            owner?.Dispose();
            active = next;
            Count = count;
            owner = compiler;
            compiler = null;
            Status = $"قواعد YARA النشطة: {count}" +
                (source == null ? " • مدمجة" : " • SHA256 " + Digest(Encoding.UTF8.GetBytes(custom))[..12]);
        }
        finally
        {
            compiler?.Dispose();
            File.Delete(stage);
            File.Delete(stage + ".yar");
        }
    }

    static void WriteNew(string file, byte[] bytes)
    {
        using var output = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        output.Write(bytes);
    }

    internal static string Explain(string rule) => rule switch
    {
        "XWK_RemoteControl_Indicators" => "مؤشرات مشتركة لعائلة XWorm وملحقات التحكم عن بُعد",
        "XWK_Keystroke_Collection_Indicators" => "مؤشرات تسجيل ضغطات المفاتيح وربطها بالنافذة النشطة",
        "XWK_Credential_Collection_Indicators" => "مؤشرات جمع بيانات عدة متصفحات مع آلية إرسال",
        _ => "قاعدة محلية مخصصة"
    } + " • " + rule;

    internal string[] Scan(string file)
    {
        lock (gate)
        {
            Load();
            if ((File.GetAttributes(file) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new InvalidDataException("لا يُفحص رابط أو مجلد.");
            using var input = File.OpenRead(file);
            if (input.Length > FileLimit) throw new InvalidDataException("حد فحص YARA للملف 32 ميغابايت.");
            if (input.Length == 0) return Array.Empty<string>();
            var bytes = new byte[(int)input.Length];
            input.ReadExactly(bytes);
            return Scan(bytes);
        }
    }

    internal string[] Scan(byte[] bytes)
    {
        if (bytes.Length == 0) return Array.Empty<string>();
        if (bytes.Length > FileLimit) throw new InvalidDataException("تجاوز حد YARA.");
        lock (gate)
        {
            Load();
            using var scanner = new Scanner(active, YRX_SCANNER_FLAGS.LOAD_IDENTIFIER);
            scanner.SetTimeout(3);
            scanner.Scan(bytes);
            return scanner.Results().Select(x => x.Identifier).ToArray();
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            disposed = true;
            owner?.Dispose();
            active = null;
        }
    }
}
