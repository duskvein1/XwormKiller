using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace WormKiller;

internal static class FeedClient
{
    static readonly HttpClient client = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        MaxResponseContentBufferSize = 32 * 1024 * 1024, Timeout = TimeSpan.FromSeconds(45)
    };

    internal static Indicator[] Decode(string source, string payload)
    {
        using var doc = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 24 });
        var root = doc.RootElement;
        if (root.GetProperty("query_status").GetString() != "ok") throw new InvalidDataException("لم يُرجع المزوّد تحديثًا صالحًا.");
        string key = source switch { "ThreatFox" => "ioc", "MalwareBazaar" => "sha256_hash", "URLhaus" => "url",
            _ => throw new ArgumentException("مصدر غير مدعوم") };
        var values = root.GetProperty(source == "URLhaus" ? "urls" : "data").EnumerateArray()
            .Where(e => source != "URLhaus" || !e.TryGetProperty("url_status", out var status) || status.GetString() != "offline")
            .Select(e => IntelStore.Parse(e.GetProperty(key).GetString() ?? ""))
            .Where(i => i != null).Distinct().ToArray();
        if (values.Length == 0) throw new InvalidDataException("القائمة فارغة.");
        return values;
    }

    internal static async Task Download(IntelStore store, string source, string key, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(key) || key.Length > 256 || key.Any(x => !char.IsAsciiLetterOrDigit(x) && x is not ('-' or '_')))
            throw new ArgumentException("أدخل مفتاح Auth-Key الخاص بخدمات abuse.ch.");
        // Only recent metadata is requested. No sample, local path or query about a user file.
        using var req = source switch
        {
            "MalwareBazaar" => new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/")
                { Content = new StringContent("query=get_recent&selector=100", Encoding.ASCII, "application/x-www-form-urlencoded") },
            "ThreatFox" => new HttpRequestMessage(HttpMethod.Post, "https://threatfox-api.abuse.ch/api/v1/")
                { Content = new StringContent("{\"query\":\"get_iocs\",\"days\":3}", Encoding.UTF8, "application/json") },
            "URLhaus" => new HttpRequestMessage(HttpMethod.Get, "https://urlhaus-api.abuse.ch/v1/urls/recent/"),
            _ => throw new ArgumentException("مصدر غير مدعوم")
        };
        req.Headers.Add("Auth-Key", key);
        using var response = await client.SendAsync(req, token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var values = Decode(source, await response.Content.ReadAsStringAsync(token).ConfigureAwait(false));
        store.Replace(source, values, true);
    }
}
