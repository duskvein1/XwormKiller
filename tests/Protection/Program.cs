using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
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
        Check(engine.Scan("MZ inert GetAsyncKeyState GetForegroundWindow"u8.ToArray()).Length == 0, "Keyboard APIs alone are insufficient");
        Check(engine.Scan("MZ inert GetAsyncKeyState GetForegroundWindow keylogs"u8.ToArray()).Single() ==
            "XWK_Keystroke_Collection_Indicators", "Correlated inert keyboard markers");
        Check(engine.Scan("MZ inert Login Data Local State logins.json UploadData"u8.ToArray()).Single() ==
            "XWK_Credential_Collection_Indicators", "Correlated inert browser markers");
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
    again.Revert();
    Check(again.Scan(file).Single() == "Harmless", "Revert YARA to previous custom revision");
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

Check(BlockRule.TryRange("٤٤٣ - ٤٥٠", out int start, out int end) && start == 443 && end == 450 &&
      !BlockRule.TryRange("99-2", out _, out _) && !BlockRule.TryRange("-2", out _, out _) &&
      !BlockRule.TryRange("1-65536", out _, out _) && !BlockRule.TryRange("1-2-3", out _, out _), "Inclusive port ranges");
var range = BlockRule.ForPort(443, 6, Direction.Both, 450).Select(r => r.Timed(1700000000)).ToArray();
rules = new MockRules();
Firewall.Apply(range, true, rules, () => new MockRule());
Check(range.All(r => r.Name.EndsWith(" until 1700000000")) && rules.Item(range[0].Name).LocalPorts == "443-450" &&
    rules.Item(range[1].Name).RemotePorts == "443-450", "Timed TCP ranges with both directions");
Firewall.Apply(range, false, rules, () => new MockRule());
foreach (string ip in new[] { "10.0.0.2", "2001:db8::2", "8.8.8.8" })
{
    var block = BlockRule.ForAddress(ip, Direction.Both);
    Firewall.Apply(block, true, rules, () => new MockRule());
    Check(rules.Items.Count == 2 && rules.Items.Values.All(r => r.RemoteAddresses == ip && r.Protocol == 256), "Remote IP only " + ip);
    rules.Item(block[0].Name).RemoteAddresses += ip.Contains(':') ? "/128" : "/255.255.255.255";
    Firewall.Apply(block, false, rules, () => new MockRule());
    Check(rules.Items.Count == 0, "Remove exact host masks " + ip);
}
Check(!BlockRule.MatchesAddress("8.8.8.8", "8.8.8.8/16") && !BlockRule.MatchesAddress("8.8.8.8", "8.8.8.8,1.1.1.1"),
    "Refuse broader IP rules");
Check(new[] { "0", "*", "0.0.0.0", "::1", "ff02::1", "127.0.0.1", "1.1.1.1/24", "10.1", "10.0.0.1:80" }
    .All(v => BlockRule.NormalizeAddress(v) == ""), "Reject wildcards, local and malformed addresses");
Check(DomainFirewall.Normalize("ExAmPlE.org.") == "example.org", "Normalize fully-qualified domain");
foreach (string invalid in new[] { "*.example.org", "https://example.org", "127.0.0.1", "example.org/path" })
{
    bool rejected = false;
    try { DomainFirewall.Normalize(invalid); } catch (ArgumentException) { rejected = true; }
    Check(rejected, "Reject unsupported domain " + invalid);
}
var audit = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>
    <Data Name="Direction">%%14593</Data><Data Name="Application">\Device\HarddiskVolume4\example.exe</Data>
    <Data Name="DestAddress">10.0.0.2</Data><Data Name="DestPort">53</Data>
    <Data Name="Protocol">17</Data></EventData></Event>
    """;
Check(Peer.FromAudit(audit, DateTime.Now) is { Port: 53, App: "example.exe", Protocol: "UDP", Address: "10.0.0.2" }, "Read audited outbound UDP destination");
Check(Peer.FromAudit(audit.Replace("14593", "14592"), DateTime.Now) == null &&
      Peer.FromAudit(audit.Replace("10.0.0.2", "127.0.0.1"), DateTime.Now) == null, "Exclude inbound and loopback audit events");
var t = DateTime.UtcNow;
Check(!ScheduleClock.Due(t, t.AddMinutes(59), 1) && ScheduleClock.Due(t, t.AddHours(1), 1) &&
    !ScheduleClock.Due(t, t.AddDays(1), 0) && ScheduleClock.Due(t, t.AddHours(-1), 1), "Hourly boundary, clock change and disable");
Check(ScheduleClock.UntilNext(t, t.AddMinutes(65)) == TimeSpan.FromMinutes(55), "Hourly cadence accounts for long scans");
static byte[] Zip(string name, byte[] bytes)
{
    using var store = new MemoryStream();
    using (var zip = new ZipArchive(store, ZipArchiveMode.Create, true))
    using (var entry = zip.CreateEntry(name).Open()) entry.Write(bytes);
    return store.ToArray();
}
var workspace = Directory.CreateTempSubdirectory();
try
{
    var store = new IntelStore(workspace.FullName);
    store.Initialize();
    store.Initialize();
    Check(store.Sources().Length == 8 && !store.Enabled("ClamAV"), "Eight sources and opt-in external engine");
    byte[] sample = "fixture"u8.ToArray();
    string sha = Convert.ToHexString(SHA256.HashData(sample));
    var indicator = IntelStore.Parse(sha.ToLowerInvariant());
    var first = new[] { indicator, indicator, IntelStore.Parse("Example.org"), IntelStore.Parse("10.0.0.2:443") };
    store.Replace("Po7", first);
    Check(store.Sources().Single(x => x.Name == "Po7").Count == 3 &&
        store.NetworkMatch("10.0.0.2", 443) == "Po7" && store.NetworkMatch("10.0.0.2", 80) == "", "Deduplication and port-specific matches");
    long generation = store.Revision();
    store.Enable("Po7", false);
    Check(!store.Match(indicator).Any() && generation != store.Revision(), "Disabled source cannot match and invalidates previous scans");
    store.Enable("Po7", true);
    store.Replace("Po7", new[] { IntelStore.Parse("10.0.0.1") });
    Check(store.Match(indicator).Length == 0 && store.NetworkMatch("10.0.0.1", 22) == "Po7", "Replacement version takes effect");
    try { store.Replace("Po7", new Indicator[] { indicator, null }); } catch (InvalidDataException) { }
    Check(!store.Match(indicator).Any(), "Failed import is transactional");
    store.Undo("Po7");
    Check(store.Match(indicator).Single() == "Po7", "Restore last good revision after failed update");
    var nsrl = Path.Combine(workspace.FullName, "reference.sqlite");
    using (var db = new SqliteConnection("Data Source=" + nsrl))
    {
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "CREATE TABLE FILE(sha256 BLOB); INSERT INTO FILE VALUES($sha);";
        cmd.Parameters.AddWithValue("$sha", Convert.FromHexString(sha));
        cmd.ExecuteNonQuery();
    }
    store.Replace("NSRL", IntelStore.ReadNsrl(nsrl));
    ContentReview Review() => new(store, null, default, null);
    var evidence = Review();
    evidence.CheckHash("item", sha);
    Check(evidence.Providers.Count == 2 && evidence.Evidence.Count == 1, "Known software reference never masks other evidence");
    var a = FeedClient.Decode("MalwareBazaar", "{\"query_status\":\"ok\",\"data\":[{\"sha256_hash\":\"" + sha + "\"}]}");
    Check(a.Single() == indicator, "Recent SHA256 metadata decoding");
    var b = FeedClient.Decode("ThreatFox", """{"query_status":"ok","data":[{"ioc":"10.1.2.3:443"},{"ioc":"domain.example"}]}""");
    store.Replace("ThreatFox", b);
    store.Replace("ThreatFox", new[] { IntelStore.Parse("10.9.9.9") }, true);
    Check(store.NetworkMatch("10.1.2.3", 443) == "ThreatFox" && store.Sources().Single(s => s.Name == "ThreatFox").Count == 3, "Merge current metadata");
    using (var db = store.Open())
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = "UPDATE indicators SET expires=1 WHERE src='ThreatFox'";
        cmd.ExecuteNonQuery();
    }
    Check(store.NetworkMatch("10.1.2.3", 443) == "", "Ignore expired indicators");
    var c = FeedClient.Decode("URLhaus", """{"query_status":"ok","urls":[{"url":"https://test.example/ok"},{"url":"https://test.example/old","url_status":"offline"}]}""");
    Check(c.Single().Value == "https://test.example/ok", "Ignore offline URL metadata");
    store.Replace("URLhaus", c);
    var doc = Review();
    doc.Inspect("note.pdf", "%PDF-1.7 /OpenAction /JavaScript https://test.example/ok"u8.ToArray());
    Check(doc.Evidence.Count == 2 && doc.Providers.Contains("URLhaus"), "PDF actions and exact URL evidence");
    var addon = Review();
    addon.Inspect("manifest.json", """{"manifest_version":3,"permissions":["cookies"],"host_permissions":["<all_urls>"]}"""u8.ToArray());
    Check(addon.Evidence.Count == 1, "Correlate extension permissions");
    var archive = Review();
    var nested = Zip("inner.zip", Zip("fixture.txt", sample));
    archive.Inspect("sample.zip", nested);
    Check(archive.Entries == 2 && archive.Providers.Contains("Po7") && archive.Limits.Count == 0, "Nested ZIP hash inspection");
    for (int n = 0; n < 4; n++) nested = Zip("more.zip", nested);
    var limited = Review();
    limited.Inspect("nested.zip", nested);
    Check(limited.Entries == 4 && limited.Limits.Count > 0 && !limited.Providers.Any(), "Bound recursion depth");
    var damaged = Review();
    damaged.Inspect("broken.zip", new byte[] { 80, 75, 3, 4, 1, 2 });
    Check(damaged.Limits.Count > 0, "Malformed archive is reported as incomplete");
    store.Remember("x", 5, 12, sha);
    Check(store.Cached("x", 5, 12) == sha && store.Cached("x", 5, 13) == null, "Cache invalidation");
    using (var journal = new ScanJournal(store))
    {
        journal.Begin("A", false);
        journal.Record("x", 5, 12, "result");
    }
    using (var journal = new ScanJournal(store))
    {
        journal.Begin("A", true);
        Check(journal.Done("x", 5, 12, out string result) && result == "result" && !journal.Done("x", 6, 12, out _) &&
            !journal.Done("x", 5, 13, out _), "Resume validates path, size and modification time");
        bool rejected = false;
        try { journal.Begin("B", true); } catch (InvalidOperationException) { rejected = true; }
        Check(rejected && journal.Pending == "A", "Mismatched resume preserves progress");
        Check(!journal.Begin("A", true, "updated") && !journal.Done("x", 5, 12, out _), "Changed rules invalidate old checkpoints");
        journal.Complete();
        Check(journal.Pending == null && !journal.Done("x", 5, 12, out _), "Clear journal after success");
    }
}
finally { SqliteConnection.ClearAllPools(); workspace.Delete(true); }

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
    public string RemoteAddresses { get; set; }
    public string LocalPorts { get; set; }
    public string RemotePorts { get; set; }
}
