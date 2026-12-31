using System;
using System.Linq;
using System.Xml.Linq;

namespace WormKiller;

internal record Peer(string Address, int Port, string App, string Image, DateTime Last, string Reason, string Protocol = "TCP")
{
    internal string Key => $"{Address}|{Port}|{Image}|{App}|{Protocol}";

    // Windows Filtering Platform event 5156. Only outbound connections, with localized
    // event text ignored. No audit policy is requested or changed.
    internal static Peer FromAudit(string xml, DateTime time)
    {
        var data = XDocument.Parse(xml).Descendants().Where(x => x.Name.LocalName == "EventData")
            .Elements().Where(x => x.Name.LocalName == "Data").ToArray();
        string Field(string key) => data.FirstOrDefault(x => (string)x.Attribute("Name") == key)?.Value ?? "";
        string protocol = Field("Protocol") switch { "6" => "TCP", "17" => "UDP", _ => "" };
        string ip = BlockRule.NormalizeAddress(Field("DestAddress"));
        if (Field("Direction") != "%%14593" || ip == "" || protocol == "" ||
            !BlockRule.TryPort(Field("DestPort"), out int port)) return null;
        string path = Field("Application");
        string app = path.Split('\\', '/').Last();
        return new Peer(ip, port, app, path, time, "سجل أمان Windows • 5156", protocol);
    }
}
