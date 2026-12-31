using System;
using System.Collections.Generic;
using System.IO;
using System.Globalization;
using System.Runtime.Versioning;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace WormKiller;

[Flags] internal enum Direction { In = 1, Out = 2, Both = 3 }

internal record BlockRule(string Name, int Protocol, Direction Direction, int Port, string Application)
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

    internal static BlockRule[] ForPort(int port, int protocol, Direction directions)
    {
        if (port is < 1 or > 65535 || protocol is not (6 or 17) || !Enum.IsDefined(directions))
            throw new ArgumentException("رقم المنفذ أو البروتوكول أو الاتجاه غير صالح.");
        string prefix = $"{Group} {(protocol == 6 ? "TCP" : "UDP")} {port}";
        // Preserve names from 4.7 so existing blocks can still be removed.
        return new[] { Direction.In, Direction.Out }.Where(d => directions.HasFlag(d))
            .Select(d => new BlockRule(prefix + (d == Direction.In ? " in" : " out"), protocol, d, port, null)).ToArray();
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
            BlockRule expected;
            if (protocol == 256)
            {
                try { expected = BlockRule.ForApplication((string)rule.ApplicationName); }
                catch (ArgumentException) { continue; }
            }
            else
            {
                if (protocol is not (6 or 17)) continue;
                string value = dir == Direction.In ? rule.LocalPorts : rule.RemotePorts;
                if (!int.TryParse(value, out int port) || port is < 1 or > 65535) continue;
                expected = BlockRule.ForPort(port, protocol, dir).Single();
            }
            if (expected.Name == name && expected.Direction == dir) result.Add(expected);
        }
        return result;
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
                (item.Application != null
                    ? !string.Equals((string)found.ApplicationName, item.Application, StringComparison.OrdinalIgnoreCase)
                    : (string)(item.Direction == Direction.In ? found.LocalPorts : found.RemotePorts) != item.Port.ToString())))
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
                if (item.Application != null) rule.ApplicationName = item.Application;
                else if (item.Direction == Direction.In) rule.LocalPorts = item.Port.ToString();
                else rule.RemotePorts = item.Port.ToString();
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
