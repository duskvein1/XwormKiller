using Microsoft.Data.Sqlite;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;

namespace WormKiller;

internal record Indicator(string Kind, string Value);
internal record SourceInfo(string Name, bool Enabled, long Count, long Updated, bool CanUndo);

internal sealed class IntelStore
{
    internal static readonly string[] Names = { "MalwareBazaar", "ThreatFox", "URLhaus", "NSRL", "Po7", "YARA-X", "VirusTotal", "ClamAV" };
    internal static readonly string[] Feeds = Names.Take(3).ToArray();
    readonly string database;
    internal string Folder { get; }
    internal IntelStore(string folder)
    {
        Folder = folder;
        database = Path.Combine(folder, "indicators.db");
    }

    static SqliteCommand Command(SqliteConnection db, string sql, params object[] values)
    {
        var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        for (int i = 0; i < values.Length; i++) cmd.Parameters.AddWithValue("$v" + i, values[i]);
        return cmd;
    }

    internal SqliteConnection Open()
    {
        Directory.CreateDirectory(Folder);
        var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = database, DefaultTimeout = 10 }.ToString());
        db.Open();
        using var cmd = Command(db, "PRAGMA trusted_schema=OFF;");
        cmd.ExecuteNonQuery();
        return db;
    }

    internal void Initialize()
    {
        using var db = Open();
        using var create = Command(db, """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS sources(name TEXT PRIMARY KEY, enabled INTEGER, rev INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS batches(src TEXT, rev INTEGER, stamp INTEGER, PRIMARY KEY(src,rev));
            CREATE TABLE IF NOT EXISTS indicators(kind TEXT, value TEXT, src TEXT, rev INTEGER, expires INTEGER,
                PRIMARY KEY(kind,value,src,rev)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS byVersion ON indicators(src,rev,expires);
            CREATE TABLE IF NOT EXISTS generation(id INTEGER PRIMARY KEY CHECK(id=1), number INTEGER);
            INSERT OR IGNORE INTO generation VALUES(1,0);
            CREATE TRIGGER IF NOT EXISTS config_changed AFTER UPDATE ON sources BEGIN
                UPDATE generation SET number=number+1;
            END;
            CREATE TABLE IF NOT EXISTS cache(path TEXT PRIMARY KEY, size INTEGER, changed INTEGER, digest TEXT);
            """);
        create.ExecuteNonQuery();
        foreach (var name in Names)
        {
            using var add = Command(db, "INSERT OR IGNORE INTO sources(name,enabled) VALUES($v0,$v1)", name, name == "ClamAV" ? 0 : 1);
            add.ExecuteNonQuery();
        }
    }

    internal SourceInfo[] Sources()
    {
        using var db = Open();
        using var cmd = Command(db, """
            SELECT name,enabled,
                (SELECT count(*) FROM indicators WHERE src=s.name AND rev=s.rev AND expires>unixepoch()),
                coalesce((SELECT stamp FROM batches WHERE src=s.name AND rev=s.rev),0),
                EXISTS(SELECT 1 FROM batches WHERE src=s.name AND rev<>s.rev)
            FROM sources s ORDER BY rowid
            """);
        using var reader = cmd.ExecuteReader();
        var rows = new List<SourceInfo>();
        while (reader.Read()) rows.Add(new(reader.GetString(0), reader.GetBoolean(1), reader.GetInt64(2), reader.GetInt64(3), reader.GetBoolean(4)));
        return rows.ToArray();
    }

    internal long Revision()
    {
        using var db = Open();
        using var cmd = Command(db, "SELECT number FROM generation WHERE id=1");
        return Convert.ToInt64(cmd.ExecuteScalar());
    }

    internal bool Enabled(string source)
    {
        using var db = Open();
        using var cmd = Command(db, "SELECT enabled FROM sources WHERE name=$v0", source);
        return Convert.ToInt64(cmd.ExecuteScalar()) == 1;
    }

    internal void Enable(string source, bool value)
    {
        using var db = Open();
        using var cmd = Command(db, "UPDATE sources SET enabled=$v1 WHERE name=$v0", source, value);
        cmd.ExecuteNonQuery();
    }

    internal void Stamp(string name)
    {
        using var db = Open();
        using var cmd = Command(db, "INSERT OR REPLACE INTO batches VALUES($v0,0,unixepoch())", name);
        cmd.ExecuteNonQuery();
    }

    internal string NetworkMatch(string address, int port)
    {
        var ip = IPAddress.Parse(address);
        var sources = Match(new("ip", ip.ToString())).Concat(Match(new("peer", new IPEndPoint(ip, port).ToString()))).Distinct();
        return string.Join(", ", sources);
    }

    internal void Undo(string source)
    {
        using var db = Open();
        using var cmd = Command(db, """
            UPDATE sources SET rev=(SELECT b.rev FROM batches b WHERE b.src=$v0 AND b.rev<>sources.rev)
            WHERE name=$v0 AND EXISTS(SELECT 1 FROM batches b WHERE b.src=$v0 AND b.rev<>sources.rev)
            """, source);
        if (cmd.ExecuteNonQuery() != 1) throw new InvalidOperationException("لا يوجد إصدار سابق لهذا المصدر.");
    }

    internal static Indicator Parse(string text)
    {
        text = text.Trim();
        if (text.Length == 64 && text.All(Uri.IsHexDigit)) return new("hash", text.ToUpperInvariant());
        if (text.Length is 0 or > 2048 || text.Any(char.IsWhiteSpace)) return null;
        if (Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" &&
            uri.Host.Length > 0 && uri.UserInfo.Length == 0) return new("url", uri.GetLeftPart(UriPartial.Query));
        string ip = BlockRule.NormalizeAddress(text);
        if (ip != "") return new("ip", ip);
        if (text.Contains(':') && IPEndPoint.TryParse(text, out var ep) && ep.Port > 0 &&
            BlockRule.NormalizeAddress(ep.Address.ToString()) != "") return new("peer", ep.ToString());
        if (text.Contains('.') && !IPAddress.TryParse(text, out _) && Uri.CheckHostName(text) == UriHostNameType.Dns)
            return new("domain", text.TrimEnd('.').ToLowerInvariant());
        return null;
    }

    internal void Replace(string source, IEnumerable<Indicator> items, bool merge = false)
    {
        if (!Names.Take(5).Contains(source)) throw new ArgumentException("هذا المصدر لا يدعم الاستيراد.");
        using var db = Open();
        using var tx = db.BeginTransaction();
        SqliteCommand Query(string sql, params object[] values)
        {
            var c = Command(db, sql, values);
            c.Transaction = tx;
            return c;
        }
        using var old = Query("SELECT rev FROM sources WHERE name=$v0", source);
        long before = Convert.ToInt64(old.ExecuteScalar()), rev = before == 1 ? 2 : 1;
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long expires = Feeds.Contains(source) ? now + (source == "MalwareBazaar" ? 90L : 14L) * 86400 : long.MaxValue;
        using var clear = Query("DELETE FROM indicators WHERE src=$v0 AND rev=$v1", source, rev);
        clear.ExecuteNonQuery();
        if (merge)
        {
            using var keep = Query("""
                INSERT INTO indicators SELECT kind,value,src,$v1,expires FROM indicators
                WHERE src=$v0 AND rev=$v2 AND expires>$v3
                """, source, rev, before, now);
            keep.ExecuteNonQuery();
        }
        using var add = Query("INSERT OR REPLACE INTO indicators VALUES($v0,$v1,$v2,$v3,$v4)", "", "", source, rev, expires);
        add.Prepare();
        long count = 0;
        foreach (var item in items)
        {
            if (item == null || source is "NSRL" or "MalwareBazaar" && item.Kind != "hash" ||
                source == "URLhaus" && item.Kind is not ("url" or "domain")) throw new InvalidDataException("نوع مؤشر غير صالح لهذا المصدر.");
            add.Parameters[0].Value = item.Kind;
            add.Parameters[1].Value = item.Value;
            add.ExecuteNonQuery();
            count++;
        }
        if (count == 0) throw new InvalidDataException("لم تصل بيانات صالحة. بقي الإصدار السابق.");
        using var activate = Query("""
            INSERT OR REPLACE INTO batches VALUES($v0,$v1,$v2);
            UPDATE sources SET rev=$v1 WHERE name=$v0;
            DELETE FROM indicators WHERE src=$v0 AND expires<=$v2;
            """, source, rev, now);
        activate.ExecuteNonQuery();
        tx.Commit();
    }

    internal static IEnumerable<Indicator> ReadText(string path)
    {
        foreach (string line in File.ReadLines(path))
        {
            var text = line.Trim();
            if (text.Length == 0 || text.StartsWith('#')) continue;
            var value = Parse(text);
            if (value == null) throw new InvalidDataException("استخدم مؤشرًا واحدًا في كل سطر. لا تقبل القوائم أوامر أو قواعد تنفيذية.");
            yield return value;
        }
    }

    // NIST RDSv3 databases can be large. Stream SHA256 values without loading the database into memory.
    internal static IEnumerable<Indicator> ReadNsrl(string path)
    {
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        db.Open();
        using var cmd = Command(db, "PRAGMA trusted_schema=OFF; SELECT sha256 FROM FILE WHERE sha256 IS NOT NULL");
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string value = reader.GetValue(0) is byte[] bytes ? Convert.ToHexString(bytes) : reader.GetString(0);
            if (Parse(value) is { Kind: "hash" } item) yield return item;
        }
    }

    internal string[] Match(Indicator item)
    {
        if (item == null) return Array.Empty<string>();
        using var db = Open();
        using var cmd = Command(db, """
            SELECT i.src FROM indicators i JOIN sources s ON s.name=i.src AND s.rev=i.rev
            WHERE i.kind=$v0 AND i.value=$v1 AND i.expires>unixepoch() AND s.enabled=1
            """, item.Kind, item.Value);
        using var reader = cmd.ExecuteReader();
        var matches = new List<string>();
        while (reader.Read()) matches.Add(reader.GetString(0));
        return matches.ToArray();
    }

    internal string Cached(string path, long length, long stamp)
    {
        using var db = Open();
        using var cmd = Command(db, "SELECT digest FROM cache WHERE path=$v0 AND size=$v1 AND changed=$v2", path, length, stamp);
        return cmd.ExecuteScalar() as string;
    }

    internal void Remember(string path, long length, long stamp, string digest)
    {
        using var db = Open();
        using var cmd = Command(db, "INSERT OR REPLACE INTO cache VALUES($v0,$v1,$v2,$v3)", path, length, stamp, digest);
        cmd.ExecuteNonQuery();
    }
}
