using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace KernelStartupAudit
{
    public sealed class Image
    {
        public string Path { get; set; }
        public string Name { get; set; }
    }

    public sealed class ImageSnapshot
    {
        public Image[] Images { get; set; }
        public int Slots { get; set; }
        public int NullSlots { get; set; }
        public string PrivilegeNote { get; set; }
    }

    public static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Luid
        {
            public uint Low;
            public int High;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TokenPrivileges
        {
            public uint Count;
            public Luid Luid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool LookupPrivilegeValueW(string host, string name, out Luid luid);
        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges next,
            uint size, out TokenPrivileges previous, out uint returned);
        [DllImport("advapi32.dll", EntryPoint = "AdjustTokenPrivileges", ExactSpelling = true, SetLastError = true)]
        private static extern bool RestoreTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges previous,
            uint size, IntPtr ignored, IntPtr ignored2);
        [DllImport("psapi.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool EnumDeviceDrivers([Out] IntPtr[] images, uint bytes, out uint needed);
        [DllImport("psapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetDeviceDriverFileNameW(IntPtr image, StringBuilder path, uint chars);
        [DllImport("psapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetDeviceDriverBaseNameW(IntPtr image, StringBuilder name, uint chars);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint QueryDosDeviceW(string dosName, StringBuilder target, uint chars);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegQueryInfoKeyW(SafeRegistryHandle key, IntPtr cls, IntPtr clsLen, IntPtr reserved,
            IntPtr subKeys, IntPtr maxKey, IntPtr maxCls, IntPtr values, IntPtr maxValueName, IntPtr maxValue,
            IntPtr descriptor, out long written);

        public static DateTime? RegistryLastWriteUtc(Microsoft.Win32.RegistryKey key)
        {
            long value;
            int status = RegQueryInfoKeyW(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out value);
            return status == 0 ? (DateTime?)DateTime.FromFileTimeUtc(value) : null;
        }

        public static string DeviceForDrive(string drive)
        {
            var target = new StringBuilder(4096);
            return QueryDosDeviceW(drive, target, (uint)target.Capacity) == 0 ? null : target.ToString().Split('\0')[0];
        }

        // Windows 11 24H2 and later can return success with all NULL bases without SeDebugPrivilege.
        // Only request an existing privilege on this process token, for the duration of these queries.
        public static ImageSnapshot LoadedImages()
        {
            IntPtr token = IntPtr.Zero;
            var previous = new TokenPrivileges();
            bool restore = false;
            var result = new ImageSnapshot();
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token))
                    result.PrivilegeNote = "OpenProcessToken error " + Marshal.GetLastWin32Error();
                else
                {
                    var next = new TokenPrivileges { Count = 1, Attributes = 2 };
                    if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out next.Luid))
                        result.PrivilegeNote = "LookupPrivilegeValue error " + Marshal.GetLastWin32Error();
                    else
                    {
                        uint returned;
                        bool ok = AdjustTokenPrivileges(token, false, ref next, (uint)Marshal.SizeOf(typeof(TokenPrivileges)), out previous, out returned);
                        int error = Marshal.GetLastWin32Error();
                        restore = ok && previous.Count > 0;
                        result.PrivilegeNote = ok && error == 0 ? "SeDebugPrivilege enabled for query" : "SeDebugPrivilege unavailable (" + error + ")";
                    }
                }

                var bases = new IntPtr[512];
                uint needed = 0;
                bool fit = false;
                for (int attempt = 0; attempt < 6; attempt++)
                {
                    uint bytes = (uint)(bases.Length * IntPtr.Size);
                    if (!EnumDeviceDrivers(bases, bytes, out needed))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "EnumDeviceDrivers failed");
                    if (needed <= bytes) { fit = true; break; }
                    if (needed / IntPtr.Size > 131072) throw new InvalidOperationException("Unexpected module buffer size");
                    bases = new IntPtr[(int)(needed / IntPtr.Size) + 128];
                }
                if (!fit || needed % IntPtr.Size != 0) throw new InvalidOperationException("Module list did not fit the PSAPI buffer");

                result.Slots = (int)(needed / IntPtr.Size);
                var images = new List<Image>();
                var path = new StringBuilder(32768);
                var name = new StringBuilder(1024);
                for (int i = 0; i < result.Slots; i++)
                {
                    if (bases[i] == IntPtr.Zero) { result.NullSlots++; continue; }
                    path.Length = 0;
                    name.Length = 0;
                    uint gotPath = GetDeviceDriverFileNameW(bases[i], path, (uint)path.Capacity);
                    uint gotName = GetDeviceDriverBaseNameW(bases[i], name, (uint)name.Capacity);
                    images.Add(new Image {
                        Path = gotPath > 0 && gotPath < path.Capacity ? path.ToString() : null,
                        Name = gotName > 0 && gotName < name.Capacity ? name.ToString() : null
                    });
                }
                result.Images = images.ToArray();
                return result;
            }
            finally
            {
                if (token != IntPtr.Zero)
                {
                    if (restore && !RestoreTokenPrivileges(token, false, ref previous, 0, IntPtr.Zero, IntPtr.Zero))
                        result.PrivilegeNote += "; token restoration failed (process exits after audit)";
                    CloseHandle(token);
                }
            }
        }
    }
}
