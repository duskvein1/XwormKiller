using Microsoft.Data.Sqlite;
using System;

namespace WormKiller;

// Only compare against fresh enumeration. Never follow paths supplied by the saved journal.
internal sealed class ScanJournal : IDisposable
{
    readonly SqliteConnection db;
    readonly object sync = new();
    internal ScanJournal(IntelStore store)
    {
        db = store.Open();
        using var init = Query("""
            CREATE TABLE IF NOT EXISTS progress(path TEXT PRIMARY KEY, len INTEGER, stamp INTEGER, report TEXT);
            CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT);
            CREATE TABLE IF NOT EXISTS scan_config(id INTEGER PRIMARY KEY CHECK(id=1), profile TEXT);
            PRAGMA synchronous=NORMAL;
            """);
        init.ExecuteNonQuery();
    }

    SqliteCommand Query(string text, params object[] args)
    {
        var cmd = db.CreateCommand();
        cmd.CommandText = text;
        for (int i = 0; i < args.Length; i++) cmd.Parameters.AddWithValue("$p" + i, args[i]);
        return cmd;
    }

    internal string Pending
    {
        get
        {
            using var cmd = Query("SELECT scope FROM pending WHERE id=1");
            return cmd.ExecuteScalar() as string;
        }
    }

    internal bool Begin(string scope, bool resume, string profile = "")
    {
        if (resume)
        {
            if (Pending != scope) throw new InvalidOperationException("تغيّر نطاق الفحص. اختر الأقراص السابقة أو ابدأ فحصًا جديدًا.");
            using var current = Query("SELECT profile FROM scan_config WHERE id=1");
            if (profile == current.ExecuteScalar() as string) return true;
        }
        using var reset = Query("""
            BEGIN;
            DELETE FROM progress;
            INSERT OR REPLACE INTO pending VALUES(1,$p0);
            INSERT OR REPLACE INTO scan_config VALUES(1,$p1);
            COMMIT;
            """, scope, profile);
        reset.ExecuteNonQuery();
        return false;
    }

    internal bool Done(string path, long size, long stamp, out string report)
    {
        lock (sync)
        {
            using var cmd = Query("SELECT report FROM progress WHERE path=$p0 AND len=$p1 AND stamp=$p2", path, size, stamp);
            report = cmd.ExecuteScalar() as string;
            return report != null;
        }
    }

    internal void Record(string path, long size, long stamp, string report)
    {
        lock (sync)
        {
            using var cmd = Query("INSERT OR REPLACE INTO progress VALUES($p0,$p1,$p2,$p3)", path, size, stamp, report);
            cmd.ExecuteNonQuery();
        }
    }

    internal void Complete()
    {
        using var cmd = Query("BEGIN; DELETE FROM progress; DELETE FROM pending; DELETE FROM scan_config; COMMIT;");
        cmd.ExecuteNonQuery();
    }

    public void Dispose() => db.Dispose();
}
