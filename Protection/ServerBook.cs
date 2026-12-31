using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace WormKiller;

internal record Traffic(string App, string Image, ulong Sent, ulong Received);

internal sealed class ServerBook
{
    readonly object historyLock = new();
    readonly string file;
    readonly Dictionary<string, Peer> recent = new();
    readonly Dictionary<string, Traffic> traffic = new(StringComparer.OrdinalIgnoreCase);
    Dictionary<string, (ulong Sent, ulong Received)> last = new();
    DateTime saved;
    internal Peer[] Recent { get; private set; } = Array.Empty<Peer>();
    internal Traffic[] Usage { get; private set; } = Array.Empty<Traffic>();
    internal int Measured { get; private set; }

    internal ServerBook(string folder)
    {
        file = Path.Combine(folder, "servers.json");
        try
        {
            var info = new FileInfo(file);
            if (info.Exists && info.Length < 8_000_000 && !info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                foreach (var peer in JsonSerializer.Deserialize<Peer[]>(File.ReadAllBytes(file)) ?? Array.Empty<Peer>())
                    if (peer != null && peer.Last >= DateTime.Now.AddDays(-7)) recent[peer.Key] = peer;
            Recent = recent.Values.OrderByDescending(x => x.Last).Take(2000).ToArray();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { }
    }

    internal void Observe(IEnumerable<Connection> rows)
    {
        var live = new Dictionary<string, (ulong Sent, ulong Received)>();
        var peers = new List<Peer>();
        foreach (var c in rows)
        {
            var r = c.Tcp;
            var peer = new Peer(r.RemoteAddress, r.RemotePort, c.Name, c.Path, DateTime.Now, c.Reason);
            peers.Add(peer);
            var sample = TcpMeter.Read(r);
            if (!sample.HasValue) continue;
            string id = $"{c.Identity}|{r.LocalAddress}|{r.LocalPort}";
            live[id] = sample.Value;
            if (!last.TryGetValue(id, out var before)) continue;
            var (sent, received) = sample.Value;
            if (before.Sent > sent || before.Received > received) continue;
            string app = c.Path.Length > 0 ? c.Path : c.Name + " #" + r.Pid;
            var t = traffic.GetValueOrDefault(app) ?? new Traffic(c.Name, c.Path, 0, 0);
            traffic[app] = t with { Sent = t.Sent + (sent - before.Sent), Received = t.Received + (received - before.Received) };
        }
        last = live;
        Measured = live.Count;
        Usage = traffic.Values.OrderByDescending(t => t.Sent + t.Received).ToArray();
        Merge(peers);
        if (DateTime.UtcNow - saved > TimeSpan.FromMinutes(1)) Save();
    }

    internal int ReadAudit(IntelStore intel)
    {
        var query = new EventLogQuery("Security", PathType.LogName,
            "*[System[EventID=5156 and TimeCreated[timediff(@SystemTime) <= 3600000]]]") { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        var unique = new Dictionary<string, Peer>();
        for (int i = 0; i < 1000; i++)
        {
            using var record = reader.ReadEvent();
            if (record == null) break;
            if (record.TimeCreated is not DateTime at) continue;
            var peer = Peer.FromAudit(record.ToXml(), at);
            if (peer == null || unique.ContainsKey(peer.Key)) continue;
            string sources = intel.NetworkMatch(peer.Address, peer.Port);
            unique.Add(peer.Key, sources == "" ? peer : peer with { Reason = "تطابق مؤشر • " + sources + " • " + peer.Reason });
        }
        Merge(unique.Values);
        Save();
        return unique.Count;
    }

    void Merge(IEnumerable<Peer> peers)
    {
        lock (historyLock)
        {
            foreach (var p in peers)
                if (!recent.TryGetValue(p.Key, out var old) || old.Last < p.Last) recent[p.Key] = p;
            Recent = recent.Values.Where(x => x.Last >= DateTime.Now.AddDays(-7))
                .OrderByDescending(x => x.Last).Take(2000).ToArray();
            if (recent.Count > Recent.Length)
            {
                recent.Clear();
                foreach (var item in Recent) recent[item.Key] = item;
            }
        }
    }

    internal void Save()
    {
        var stage = file + Guid.NewGuid().ToString("N");
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            using (var stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write))
                JsonSerializer.Serialize(stream, Recent);
            File.Move(stage, file, true);
            saved = DateTime.UtcNow;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}

// Per-connection payload counters, without collecting packet contents.
internal static class TcpMeter
{
    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint GetPerTcpConnectionEStats(byte[] row, int type, [Out] byte[] rw, uint v, uint size,
        IntPtr ros, uint rv, uint rs, [Out] byte[] rod, uint dv, uint ds);
    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint GetPerTcp6ConnectionEStats(byte[] row, int type, [Out] byte[] rw, uint v, uint size,
        IntPtr ros, uint rv, uint rs, [Out] byte[] rod, uint dv, uint ds);
    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint SetPerTcpConnectionEStats(byte[] row, int type, byte[] rw, uint v, uint size, uint offset);
    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint SetPerTcp6ConnectionEStats(byte[] row, int type, byte[] rw, uint v, uint size, uint offset);

    internal static (ulong Sent, ulong Received)? Read(NetConnection c)
    {
        try
        {
            bool v6 = c.RemoteAddress.Contains(':');
            var row = new byte[v6 ? 52 : 20];
            row[0] = 5;
            var local = IPAddress.Parse(c.LocalAddress);
            var remote = IPAddress.Parse(c.RemoteAddress);
            local.GetAddressBytes().CopyTo(row, 4);
            remote.GetAddressBytes().CopyTo(row, v6 ? 28 : 12);
            if (v6)
            {
                BitConverter.GetBytes((uint)local.ScopeId).CopyTo(row, 20);
                BitConverter.GetBytes((uint)remote.ScopeId).CopyTo(row, 44);
            }
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(v6 ? 24 : 8), (ushort)c.LocalPort);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(v6 ? 48 : 16), (ushort)c.RemotePort);
            var enabled = new byte[1];
            var data = new byte[96];
            uint status = v6
                ? GetPerTcp6ConnectionEStats(row, 1, enabled, 0, 1, IntPtr.Zero, 0, 0, data, 0, 96)
                : GetPerTcpConnectionEStats(row, 1, enabled, 0, 1, IntPtr.Zero, 0, 0, data, 0, 96);
            if (status != 0) return null;
            if (enabled[0] == 0)
            {
                enabled[0] = 1;
                status = v6 ? SetPerTcp6ConnectionEStats(row, 1, enabled, 0, 1, 0)
                    : SetPerTcpConnectionEStats(row, 1, enabled, 0, 1, 0);
                return status == 0 ? (0UL, 0UL) : null;
            }
            return (BitConverter.ToUInt64(data, 0), BitConverter.ToUInt64(data, 16));
        }
        catch (Exception e) when (e is EntryPointNotFoundException or DllNotFoundException or FormatException) { return null; }
    }
}
