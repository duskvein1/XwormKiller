using System;
using System.IO;
using System.Linq;
using System.Text;
using WormKiller;

static void Check(bool result, string label)
{
    if (!result) throw new InvalidOperationException(label);
    Console.WriteLine("PASS " + label);
}

foreach (var address in new[] { null, "10.0.0.1", "100.126.0.1", "172.30.0.1", "169.254.0.1", "127.0.1.1",
    "[::1]", "fe80::2%9", "[fc00::5]", "::ffff:192.168.1.3", "224.0.0.1", "203.0.113.7", "2001:db8::1", "invalid" })
    Check(!Detection.PublicAddress(address), "No external lookup " + address);
Check(Detection.PublicAddress("8.8.8.8") && Detection.PublicAddress("[2606:4700:4700::1111]"), "Public IPs");
Check(!Detection.NetworkFinding(0, true) && !Detection.NetworkFinding(40, false) &&
      Detection.NetworkFinding(40, true), "Ports need a second signal");
Check(Detection.Explain(true, true, true, "", 0) == "" &&
      Detection.Explain(false, true, false, "camera", 0).Length > 0, "Correlated device and network evidence");
Check(Detection.InUse(9, 0) && !Detection.InUse(9, 10) && !Detection.InUse(0, 0), "Device activity");
Check(Detection.Parent(4, 6, 32, 75) == 0 && Detection.Parent(4, 1, 32, 20) == 1, "Parent PID reuse");
Check(Detection.DefenderEvent(5013) != "" && Detection.DefenderEvent(5007) == "", "Tamper event filtering");
var diff = Comparison.Compare(new[] { new Entry("a", "", ""), new Entry("b", "", "") },
    new[] { new Entry("A", "", ""), new Entry("a", "", ""), new Entry("c", "", "") });
Check(diff.Select(d => d.State).SequenceEqual(new[] { "متكرر", "جديد", "لم يُرصد مجددًا" }), "Stable scan comparison");
var dir = Directory.CreateTempSubdirectory();
try
{
    var file = Path.Combine(dir.FullName, "safe.txt");
    File.WriteAllText(file, "fixture");
    var history = new ProtectionHistory(dir.FullName);
    var sample = new Entry("file1", file, "review");
    history.FinishSnapshot(new[] { sample }, false, true);
    history.Track(sample, file);
    history.Save();
    history = new ProtectionHistory(dir.FullName);
    history.FinishSnapshot(Array.Empty<Entry>(), true, true);
    Check(history.Changes.Length == 0 && history.Events.Length == 0, "Quick and full baselines are separate");
    history.FinishSnapshot(Array.Empty<Entry>(), false, false);
    Check(history.Changes.Length == 0 && !history.Events.Any(x => x.Warning), "Incomplete scan cannot clear findings");
    history.FinishSnapshot(new[] { sample }, false, true);
    Check(history.Changes.Single().State == "متكرر" && history.Events.Any(x => x.Warning),
        "Detect recurring indicator after restart");
    history.FinishSnapshot(Array.Empty<Entry>(), false, true);
    Check(history.Changes.Single().State == "لم يُرصد مجددًا" && history.Events.First().Warning,
        "Check the original local path even if the scanner no longer flags it");
    Check(ProtectionHistory.CheckPath("relative") == "لم يمكن التحقق من المسار", "Do not trust paths in saved history");
    for (int i = 0; i < 505; i++) history.Log("test", i.ToString(), "fixture");
    history.Save();
    Check(new ProtectionHistory(dir.FullName).Events.Length == 500, "Bounded activity log persists");
    using (var engine = new RuleEngine(dir.FullName))
    {
        Check(engine.Scan(file).Length == 0, "No default match on harmless content");
        var markers = Path.Combine(dir.FullName, "markers.txt");
        File.WriteAllText(markers, "MZ harmless text XWorm RunPlugin", new UTF8Encoding(false));
        Check(engine.Scan(markers).Length == 0, "One auxiliary string cannot trigger built-in YARA rule");
        File.AppendAllText(markers, " SendPlugin");
        Check(engine.Scan(markers).Single() == "XWK_RemoteControl_Indicators", "Built-in rule matches multiple inert text markers");
        engine.Update(Encoding.UTF8.GetBytes("rule Harmless { strings: $a = \"fixture\" condition: $a }"));
        Check(engine.Scan(file).Single() == "Harmless", "YARA-X engine matched local rule");
        foreach (var bad in new[] { "invalid syntax", "include \"extra.yar\"", "// no rules" })
        {
            bool rejected = false;
            try { engine.Update(Encoding.UTF8.GetBytes(bad)); } catch { rejected = true; }
            Check(rejected && engine.Scan(file).Single() == "Harmless", "Reject rule and keep previous set");
        }
    }
    using var again = new RuleEngine(dir.FullName);
    Check(again.Scan(file).Single() == "Harmless", "Reload verified source");
    again.Update(null);
    Check(again.Scan(file).Length == 0, "Restore bundled rules");
}
finally { dir.Delete(true); }

Check(!BlockRule.TryPort("65536", out _) && !BlockRule.TryPort("0", out _) &&
      !BlockRule.TryPort("443,80", out _) && BlockRule.TryPort("٤٤٣", out var port) && port == 443,
      "Reject invalid ports and accept Arabic digits");
var plan = BlockRule.ForPort(65535, 17, Direction.Both);
var rules = new MockRules();
Firewall.Apply(plan, true, rules, () => new MockRule());
Firewall.Apply(plan, true, rules, () => new MockRule());
Check(rules.Items.Count == 2 && rules.Item(plan[0].Name).LocalPorts == "65535" &&
    rules.Item(plan[0].Name).RemotePorts == null && rules.Item(plan[1].Name).LocalPorts == null &&
    rules.Item(plan[1].Name).RemotePorts == "65535" && rules.Item(plan[1].Name).Protocol == 17,
    "UDP direction, port boundaries and idempotence");
rules.Item(plan[1].Name).Grouping = "other";
try { Firewall.Apply(plan, false, rules, () => new MockRule()); } catch (InvalidOperationException) { }
Check(rules.Items.Count == 2, "Preflight rejects unrelated rule before removing anything");
rules.Item(plan[1].Name).Grouping = BlockRule.Group;
Firewall.Apply(plan, false, rules, () => new MockRule());
Check(rules.Items.Count == 0, "Reversible block");
rules.FailSecond = true;
try { Firewall.Apply(plan, true, rules, () => new MockRule()); } catch (IOException) { }
Check(rules.Items.Count == 0, "Roll back first rule on second failure");
var outbound = BlockRule.ForPort(1, 6, Direction.Out);
Check(outbound.Single().Name == "XwormKiller AR TCP 1 out", "Legacy TCP rule identity");
var app = BlockRule.ForApplication(Path.GetFullPath("dummy.exe"));
Firewall.Apply(new[] { app }, true, rules, () => new MockRule());
Check(rules.Item(app.Name).ApplicationName == app.Application && rules.Item(app.Name).Direction == 2 &&
      rules.Item(app.Name).Protocol == 256, "Application block applies only to the selected outbound image");

var tcp4 = new byte[24];
tcp4[0] = 5; tcp4[4] = 10; tcp4[7] = 1; tcp4[8] = 0x12; tcp4[9] = 0x34;
tcp4[12] = 8; tcp4[15] = 1; tcp4[16] = 1; tcp4[17] = 187; tcp4[20] = 33;
var c4 = TcpTable.Decode(tcp4, false);
Check(c4.Pid == 33 && c4.LocalAddress == "10.0.0.1" && c4.RemoteAddress == "8.0.0.1" &&
    c4.LocalPort == 4660 && c4.RemotePort == 443 && c4.State == "ESTABLISHED", "Windows IPv4 TCP layout");
var tcp6 = new byte[56];
tcp6[48] = 5; tcp6[24] = 0x26; tcp6[25] = 0x06; tcp6[39] = 1;
tcp6[44] = 0x01; tcp6[45] = 0xbb; tcp6[52] = 82;
var c6 = TcpTable.Decode(tcp6, true);
Check(c6.RemoteAddress == "2606::1" && c6.RemotePort == 443 && c6.Pid == 82, "Windows IPv6 TCP layout");
Check(Reputation.ParseGeo("""{"success":true,"country":"Example","connection":{"isp":"Test ISP"}}""").Contains("Test ISP"),
    "Read location response without an external lookup");
Check(Reputation.ParseReport("""{"data":{"attributes":{"last_analysis_stats":{"malicious":6,"suspicious":2,"harmless":1,"undetected":15}}}}""").Contains("ضارًا 6"),
    "Read VirusTotal analysis statistics offline");

internal class MockRules
{
    public bool FailSecond;
    public System.Collections.Generic.Dictionary<string, MockRule> Items = new();
    public MockRule Item(string name) => Items.TryGetValue(name, out var item) ? item : throw new FileNotFoundException();
    public void Add(MockRule rule)
    {
        if (FailSecond && Items.Count > 0) throw new IOException("test failure");
        Items.Add(rule.Name, rule);
    }
    public void Remove(string name) => Items.Remove(name);
}

internal class MockRule
{
    public string Name { get; set; }
    public string Grouping { get; set; }
    public bool Enabled { get; set; }
    public int Action { get; set; }
    public int Protocol { get; set; }
    public int Direction { get; set; }
    public string ApplicationName { get; set; }
    public string LocalPorts { get; set; }
    public string RemotePorts { get; set; }
}
