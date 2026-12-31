using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace WormKiller;

internal static class Reputation
{
    static readonly HttpClient Client = new(new HttpClientHandler
    {
        AllowAutoRedirect = false, UseCookies = false
    })
    {
        Timeout = TimeSpan.FromSeconds(15),
        MaxResponseContentBufferSize = 4 * 1024 * 1024
    };

    internal static async Task<string> Location(string address, CancellationToken token)
    {
        if (!Detection.PublicAddress(address)) throw new ArgumentException("عنوان غير عام.");
        string ip = IPAddress.Parse(address.Trim('[', ']')).ToString();
        using var response = await Client.GetAsync("https://ipwho.is/" + ip, token);
        response.EnsureSuccessStatusCode();
        return ParseGeo(await response.Content.ReadAsStringAsync(token));
    }

    internal static string ParseGeo(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.GetProperty("success").GetBoolean()) throw new InvalidDataException("الموقع الجغرافي غير متاح.");
        string Read(JsonElement o, string key) => o.TryGetProperty(key, out var v) ? v.GetString() ?? "—" : "—";
        string isp = root.TryGetProperty("connection", out var connection) && connection.ValueKind == JsonValueKind.Object ?
            Read(connection, "isp") : "—";
        return $"الدولة {Read(root, "country")} • المنطقة {Read(root, "region")} • المدينة {Read(root, "city")}\n" +
            $"مزوّد الخدمة {isp}\nالموقع تقريبي لعنوان الشبكة وقد يكون لخادم وسيط.";
    }

    internal static async Task<string> Lookup(string hash, string key, CancellationToken token)
    {
        if (hash.Length != 64 || !hash.All(Uri.IsHexDigit)) throw new ArgumentException("بصمة الملف غير صالحة.");
        if (string.IsNullOrWhiteSpace(key) || !key.All(char.IsAsciiLetterOrDigit))
            throw new ArgumentException("أدخل مفتاح VirusTotal صالحًا.");
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + hash);
        request.Headers.Add("x-apikey", key);
        using var response = await Client.SendAsync(request, token);
        if (response.StatusCode == HttpStatusCode.NotFound) return "البصمة غير معروفة لدى VirusTotal. لم يُرفع الملف.";
        if (response.StatusCode == HttpStatusCode.TooManyRequests) return "بلغت حد طلبات VirusTotal. حاول لاحقًا.";
        if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized) return "تحقق من المفتاح وصلاحياته.";
        response.EnsureSuccessStatusCode();
        return ParseReport(await response.Content.ReadAsStringAsync(token));
    }

    internal static string ParseReport(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var info = doc.RootElement.GetProperty("data").GetProperty("attributes");
        var stats = info.GetProperty("last_analysis_stats");
        int Count(string name) => stats.GetProperty(name).GetInt32();
        string when = info.TryGetProperty("last_analysis_date", out var date) && date.TryGetInt64(out var stamp)
            ? DateTimeOffset.FromUnixTimeSeconds(stamp).ToLocalTime().ToString("g") : "غير معروف";
        return $"آخر تحليل {when}\nمحركات صنّفته ضارًا {Count("malicious")} • مشتبهًا {Count("suspicious")}" +
            $" • سليمًا {Count("harmless")} • دون كشف {Count("undetected")}\nعدم الكشف لا يضمن السلامة.";
    }
}
