using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace WormKiller;

// Shared by the scanner and the activity view. Do not send local, reserved or
// documentation addresses to an external lookup service.
internal static class Detection
{
    internal static bool PublicAddress(string address)
    {
        if (string.IsNullOrWhiteSpace(address) || address.Contains('%') ||
            !IPAddress.TryParse(address.Trim('[', ']'), out var ip)) return false;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return (b[0] & 0xe0) == 0x20 &&
                   !(b[0] == 0x20 && b[1] == 1 && b[2] == 0x0d && b[3] == 0xb8) &&
                   !(b[0] == 0x3f && (b[1] & 0xf0) == 0xf0);

        return b[0] is not (0 or 10 or 127) && b[0] < 224 &&
               !(b[0] == 100 && b[1] is >= 64 and <= 127) &&
               !(b[0] == 169 && b[1] == 254) &&
               !(b[0] == 172 && b[1] is >= 16 and <= 31) &&
               !(b[0] == 192 && (b[1] == 168 || (b[1] == 0 && b[2] is 0 or 2) ||
                    (b[1] == 88 && b[2] == 99))) &&
               !(b[0] == 198 && (b[1] is 18 or 19 || b[1] == 51 && b[2] == 100)) &&
               !(b[0] == 203 && b[1] == 0 && b[2] == 113);
    }

    internal static string Explain(bool watched, bool writable, bool verified, string device, int score)
    {
        bool capture = !string.IsNullOrEmpty(device);
        if (score < 60 && !(writable && !verified && (watched || capture))) return "";
        var reasons = new List<string> { "اتصال خارجي" };
        if (capture) reasons.Add("استخدام " + device + " حسب سجل Windows");
        if (watched) reasons.Add("منفذ مراقب");
        if (writable && !verified) reasons.Add("مسار قابل للكتابة دون توقيع موثّق");
        if (score >= 60) reasons.Add("مؤشرات اشتباه في العملية");
        return string.Join(" • ", reasons) + " — راجع احتمال التجسس أو التحكم عن بُعد";
    }

    internal static bool NetworkFinding(int processScore, bool watched) =>
        processScore >= 60 || (watched && processScore >= 30);

    internal static string DefenderEvent(int id) => id switch
    {
        5001 => "توقفت الحماية الفورية في Microsoft Defender",
        5010 => "تعطّل فحص البرامج الضارة في Defender",
        5012 => "تعطّل فحص الفيروسات في Defender",
        5013 => "منعت حماية العبث محاولة تعديل إعدادات Defender",
        _ => ""
    };

    internal static bool InUse(long start, long stop) => start > 0 && (stop == 0 || stop < start);

    internal static int Parent(int pid, int parent, long created, long parentCreated) =>
        parent == pid || parentCreated > created && created > 0 ? 0 : parent;
}

internal sealed record Entry(string Key, string Target, string Reason);
internal sealed record Difference(string State, Entry Item);

internal static class Comparison
{
    internal static List<Difference> Compare(IEnumerable<Entry> previous, IEnumerable<Entry> current)
    {
        var old = previous.DistinctBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(x => x.Key, StringComparer.OrdinalIgnoreCase);
        var result = new List<Difference>();
        foreach (var x in current.DistinctBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
            result.Add(new Difference(old.Remove(x.Key) ? "متكرر" : "جديد", x));
        result.AddRange(old.Values.Select(x => new Difference("لم يُرصد مجددًا", x)));
        return result;
    }
}
