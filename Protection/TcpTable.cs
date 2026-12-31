using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace WormKiller;

internal struct NetConnection
{
    public string Protocol;
    public string LocalAddress;
    public int LocalPort;
    public string RemoteAddress;
    public int RemotePort;
    public string State;
    public int Pid;
}

internal static class TcpTable
{
    const int InsufficientBuffer = 122;
    const int TcpTableOwnerPidAll = 5;

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern int GetExtendedTcpTable([Out] byte[] data, ref int size, bool sort, int family, int tableClass, int reserved);

    internal static List<NetConnection> Read()
    {
        var result = new List<NetConnection>();
        foreach (int family in new[] { 2, 23 })
        {
            var buffer = Array.Empty<byte>();
            int size = 0, status = InsufficientBuffer;
            for (int retry = 0; retry < 4 && status == InsufficientBuffer; retry++)
            {
                status = GetExtendedTcpTable(buffer, ref size, false, family, TcpTableOwnerPidAll, 0);
                if (status == InsufficientBuffer) buffer = new byte[checked(size + 4096)];
            }
            if (status == 50 && family == 23) continue;
            if (status != 0) throw new Win32Exception(status);
            int count = BitConverter.ToInt32(buffer, 0);
            int stride = family == 2 ? 24 : 56;
            for (int i = 0; i < count; i++)
            {
                var row = Decode(buffer.AsSpan(4 + i * stride, stride), family == 23);
                if (row.State != null) result.Add(row);
            }
        }
        return result;
    }

    // Windows MIB_TCP{6}ROW_OWNER_PID stores port numbers in network byte order.
    internal static NetConnection Decode(ReadOnlySpan<byte> row, bool v6)
    {
        int state = BitConverter.ToInt32(row[(v6 ? 48 : 0)..]);
        if (state != 2 && state != 5) return default;
        return new NetConnection
        {
            Protocol = "TCP",
            State = state == 2 ? "LISTENING" : "ESTABLISHED",
            Pid = BitConverter.ToInt32(row[(v6 ? 52 : 20)..]),
            LocalAddress = v6 ? new IPAddress(row[..16], BitConverter.ToUInt32(row[16..])).ToString()
                              : new IPAddress(row[4..8]).ToString(),
            RemoteAddress = v6 ? new IPAddress(row[24..40], BitConverter.ToUInt32(row[40..])).ToString()
                               : new IPAddress(row[12..16]).ToString(),
            LocalPort = BinaryPrimitives.ReadUInt16BigEndian(row[(v6 ? 20 : 8)..]),
            RemotePort = BinaryPrimitives.ReadUInt16BigEndian(row[(v6 ? 44 : 16)..])
        };
    }
}
