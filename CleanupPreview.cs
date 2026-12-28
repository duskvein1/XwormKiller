using Microsoft.Win32.SafeHandles;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace WormKiller
{
    internal sealed class CleanupPreview
    {
        private readonly string path;
        private readonly Identity identity;
        private CleanupPreview(string path, Identity identity) { this.path = path; this.identity = identity; }
        public override string ToString() => path;

        [StructLayout(LayoutKind.Sequential)]
        private struct Identity
        {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
            public bool Matches(Identity x) => Volume == x.Volume && IndexHigh == x.IndexHigh && IndexLow == x.IndexLow &&
                SizeHigh == x.SizeHigh && SizeLow == x.SizeLow &&
                Written.dwLowDateTime == x.Written.dwLowDateTime && Written.dwHighDateTime == x.Written.dwHighDateTime;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out Identity info);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder name, uint size, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, ref byte deleteFile, uint size);

        private static SafeFileHandle Open(string path, bool delete) =>
            CreateFile(path, delete ? 0x10080u : 0x80u, delete ? 0u : 7u, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);

        private static bool Identify(SafeFileHandle h, string path, out Identity info)
        {
            info = default;
            if (h.IsInvalid || !GetFileInformationByHandle(h, out info) || info.Links != 1 ||
                (info.Attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) return false;
            var final = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandle(h, final, (uint)final.Capacity, 0);
            return length > 0 && length < final.Capacity &&
                string.Equals(final.ToString(), @"\\?\" + Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase);
        }

        public bool DeleteIfUnchanged()
        {
            using var h = Open(path, true);
            if (!Identify(h, path, out var current) || !identity.Matches(current)) return false;
            byte remove = 1;
            return SetFileInformationByHandle(h, 4, ref remove, 1);
        }

        public static List<CleanupPreview> List()
        {
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var roots = new[] { Path.GetTempPath(), Path.Combine(windows, "Temp"), Path.Combine(windows, "Prefetch"),
                Environment.GetFolderPath(Environment.SpecialFolder.InternetCache),
                Environment.GetFolderPath(Environment.SpecialFolder.History),
                Environment.GetFolderPath(Environment.SpecialFolder.Cookies) };
            return FromRoots(roots);
        }

        internal static List<CleanupPreview> FromRoots(IEnumerable<string> roots)
        {
            var candidates = new List<CleanupPreview>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var tokens = new[] { "worm", "rat", "client", "server" };
            var options = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true,
                MaxRecursionDepth = 8, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var root in roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    foreach (var file in Directory.EnumerateFiles(root, "*", options))
                    {
                        if (!tokens.Any(t => Path.GetFileName(file).Contains(t, StringComparison.OrdinalIgnoreCase)) || !seen.Add(file)) continue;
                        using var h = Open(file, false);
                        if (Identify(h, file, out var info)) candidates.Add(new CleanupPreview(file, info));
                        if (candidates.Count >= 1000) return candidates;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return candidates;
        }
    }
}
