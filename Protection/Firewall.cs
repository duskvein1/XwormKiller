using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Globalization;
using System.Runtime.Versioning;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WormKiller;

[Flags] internal enum Direction { In = 1, Out = 2, Both = 3 }

internal record BlockRule(string Name, int Protocol, Direction Direction, int Port, string Application,
    int LastPort = 0, string Address = "", long Until = 0)
{
    internal const string Group = "XwormKiller AR";
    internal static bool TryPort(string input, out int value)
    {
        string digits = new((input ?? "").Trim().Select(ch => ch switch
        {
            >= '٠' and <= '٩' => (char)('0' + ch - '٠'),
            >= '۰' and <= '۹' => (char)('0' + ch - '۰'),
            _ => ch
        }).ToArray());
        return int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out value)
            && value is >= 1 and <= 65535;
    }

    internal string PortText => LastPort > Port ? $"{Port}-{LastPort}" : Port.ToString(CultureInfo.InvariantCulture);
    internal string Target => Application ?? (Address.Length > 0 ? Address : PortText);
    internal string Kind => Address.Length > 0 ? "IP" : Application != null ? "برنامج" : Protocol == 6 ? "TCP" : "UDP";

    internal static bool TryRange(string text, out int start, out int end)
    {
        var parts = (text ?? "").Split('-');
        start = end = 0;
        if (parts.Length > 2 || !TryPort(parts[0], out start)) return false;
        end = start;
        return parts.Length == 1 || TryPort(parts[1], out end) && end >= start;
    }

    internal static string NormalizeAddress(string text)
    {
        text = text?.Trim() ?? "";
        if (!IPAddress.TryParse(text, out var ip) || text.Contains('%') || text.Contains('/') || text.Contains('[')) return "";
        if (ip.AddressFamily == AddressFamily.InterNetwork && text != ip.ToString()) return "";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.IsIPv6Multicast || ip.IsIPv6LinkLocal || ip.AddressFamily == AddressFamily.InterNetwork &&
            ip.GetAddressBytes()[0] is 0 or >= 224) return "";
        return ip.ToString();
    }

    internal BlockRule Timed(long until) => until == 0 ? this :
        this with { Name = Name + " until " + until.ToString(CultureInfo.InvariantCulture), Until = until };

    internal static BlockRule[] ForAddress(string value, Direction directions)
    {
        string ip = NormalizeAddress(value);
        if (ip.Length == 0) throw new ArgumentException("أدخل عنوان IPv4 أو IPv6 واحدًا صالحًا لوجهة بعيدة.");
        return Sides(directions).Select(d => new BlockRule($"{Group} IP {ip} " + Suffix(d), 256, d, 0, null, Address: ip)).ToArray();
    }

    static IEnumerable<Direction> Sides(Direction directions)
    {
        if (!Enum.IsDefined(directions)) throw new ArgumentException("اتجاه غير صالح.");
        return new[] { Direction.In, Direction.Out }.Where(d => directions.HasFlag(d));
    }
    static string Suffix(Direction d) => d == Direction.In ? "in" : "out";

    internal static BlockRule[] ForPort(int port, int protocol, Direction directions, int last = 0)
    {
        if (last == 0) last = port;
        if (port is < 1 or > 65535 || last < port || last > 65535 || protocol is not (6 or 17))
            throw new ArgumentException("نطاق المنافذ أو البروتوكول غير صالح.");
        string range = last == port ? port.ToString() : $"{port}-{last}";
        string prefix = $"{Group} {(protocol == 6 ? "TCP" : "UDP")} {range}";
        return Sides(directions).Select(d => new BlockRule(prefix + " " + Suffix(d), protocol, d, port, null,
            last == port ? 0 : last)).ToArray();
    }

    internal static bool MatchesAddress(string expected, string stored)
    {
        if (string.IsNullOrEmpty(stored)) return false;
        var parts = stored.Split('/');
        return parts.Length <= 2 && NormalizeAddress(parts[0]) == expected &&
            (parts.Length == 1 || (expected.Contains(':') ? parts[1] == "128" : parts[1] is "32" or "255.255.255.255"));
    }

    internal static BlockRule ForApplication(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") ||
            path.Contains('%') || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("اختر ملف برنامج محلي صالح.");
        path = Path.GetFullPath(path);
        string id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(path.ToUpperInvariant())));
        return new BlockRule($"{Group} app {id} out", 256, Direction.Out, 0, path);
    }
}

internal static class Firewall
{
    [SupportedOSPlatform("windows")]
    static dynamic Rules()
    {
        dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
        return policy.Rules;
    }

    [SupportedOSPlatform("windows")]
    internal static List<BlockRule> ListOwned()
    {
        var result = new List<BlockRule>();
        foreach (dynamic rule in Rules())
        {
            if ((string)rule.Grouping != BlockRule.Group || (int)rule.Action != 0) continue;
            string name = rule.Name;
            int protocol = rule.Protocol;
            Direction dir = (Direction)(int)rule.Direction;
            if (dir is not (Direction.In or Direction.Out)) continue;
            try
            {
                BlockRule expected;
                if (protocol == 256 && name.StartsWith(BlockRule.Group + " IP ", StringComparison.Ordinal))
                {
                    string ip = name.Split(' ')[3];
                    if (!BlockRule.MatchesAddress(ip, (string)rule.RemoteAddresses)) continue;
                    expected = BlockRule.ForAddress(ip, dir).Single();
                }
                else if (protocol == 256)
                    expected = BlockRule.ForApplication((string)rule.ApplicationName);
                else
                {
                    if (protocol is not (6 or 17)) continue;
                    string value = dir == Direction.In ? rule.LocalPorts : rule.RemotePorts;
                    if (!BlockRule.TryRange(value, out int port, out int last)) continue;
                    expected = BlockRule.ForPort(port, protocol, dir, last).Single();
                }
                if (name.StartsWith(expected.Name + " until ", StringComparison.Ordinal) &&
                    long.TryParse(name.Split(' ').Last(), out long expiry) && expiry is > 0 and <= 253402300799)
                    expected = expected.Timed(expiry);
                if (expected.Name == name && expected.Direction == dir) result.Add(expected);
            }
            catch (ArgumentException) { }
        }
        return result;
    }

    [SupportedOSPlatform("windows")]
    internal static IEnumerable<string> ListDomains()
    {
        const string prefix = "XwormKiller.Domain.";
        foreach (dynamic rule in Rules())
        {
            if ((string)rule.Grouping != "XwormKiller DNS" || (int)rule.Action != 0 || (int)rule.Direction != 2) continue;
            string name = rule.Name;
            if (name == null || !name.StartsWith(prefix, StringComparison.Ordinal)) continue;
            string domain = name[prefix.Length..];
            try { if (DomainFirewall.Normalize(domain) != domain) continue; }
            catch (ArgumentException) { continue; }
            yield return domain;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void Expire()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var expired = ListOwned().Where(r => r.Until > 0 && r.Until <= now).ToArray();
        if (expired.Length > 0) Change(expired, false);
    }

    [SupportedOSPlatform("windows")]
    internal static void Change(BlockRule[] plan, bool add) =>
        Apply(plan, add, (object)Rules(), () => Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true)));

    internal static void Apply(BlockRule[] plan, bool add, dynamic rules, Func<object> create)
    {
        var pending = new List<BlockRule>();
        foreach (var item in plan)
        {
            dynamic found = null;
            try { found = rules.Item(item.Name); }
            catch (Exception ex) when (ex.HResult == unchecked((int)0x80070002)) { }
            if (found != null && ((string)found.Grouping != BlockRule.Group || (int)found.Action != 0 ||
                (int)found.Direction != (int)item.Direction || (int)found.Protocol != item.Protocol ||
                (item.Address.Length != 0 ? !BlockRule.MatchesAddress(item.Address, (string)found.RemoteAddresses) : item.Application != null
                    ? !string.Equals((string)found.ApplicationName, item.Application, StringComparison.OrdinalIgnoreCase)
                    : (string)(item.Direction == Direction.In ? found.LocalPorts : found.RemotePorts) != item.PortText)))
                throw new InvalidOperationException("توجد قاعدة متعارضة. راجع جدار الحماية.");
            if (add == (found == null)) pending.Add(item);
            else if (add && !(bool)found.Enabled) throw new InvalidOperationException("القاعدة معطلة في جدار الحماية.");
        }

        var added = new List<string>();
        try
        {
            foreach (var item in pending)
            {
                if (!add) { rules.Remove(item.Name); continue; }
                dynamic rule = create();
                rule.Name = item.Name;
                rule.Grouping = BlockRule.Group;
                rule.Protocol = item.Protocol;
                rule.Direction = (int)item.Direction;
                if (item.Address.Length > 0) rule.RemoteAddresses = item.Address;
                else if (item.Application != null) rule.ApplicationName = item.Application;
                else if (item.Direction == Direction.In) rule.LocalPorts = item.PortText;
                else rule.RemotePorts = item.PortText;
                rule.Action = 0;
                rule.Enabled = true;
                rules.Add(rule);
                added.Add(item.Name);
            }
        }
        catch
        {
            foreach (var name in added)
                try { rules.Remove(name); } catch { }
            throw;
        }
    }
}
