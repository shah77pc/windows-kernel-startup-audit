using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace KernelStartupAudit
{
    // Read-only bridge to Microsoft's Offline Registry Library.  Only open,
    // query, enumerate, and close entry points are imported from offreg.dll.
    internal static class OfflineRegistryNative
    {
        internal const uint ErrorSuccess = 0;
        internal const uint ErrorFileNotFound = 2;
        internal const uint ErrorPathNotFound = 3;
        internal const uint ErrorMoreData = 234;
        internal const uint ErrorNoMoreItems = 259;

        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true,
            CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint OROpenHive(string filePath, out IntPtr hive);

        [DllImport("offreg.dll", ExactSpelling = true, CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint ORCloseHive(IntPtr hive);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true,
            CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint OROpenKey(SafeHandle key, string subKey, out IntPtr result);

        [DllImport("offreg.dll", ExactSpelling = true, CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint ORCloseKey(IntPtr key);

        [DllImport("offreg.dll", ExactSpelling = true, CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint ORQueryInfoKey(
            SafeHandle key,
            IntPtr keyClass,
            IntPtr keyClassLength,
            out uint subKeyCount,
            out uint maximumSubKeyNameLength,
            IntPtr maximumClassLength,
            out uint valueCount,
            out uint maximumValueNameLength,
            out uint maximumValueDataLength,
            IntPtr securityDescriptorLength,
            IntPtr lastWriteTime);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true,
            CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint OREnumKey(
            SafeHandle key,
            uint index,
            StringBuilder name,
            ref uint nameLength,
            IntPtr keyClass,
            IntPtr keyClassLength,
            IntPtr lastWriteTime);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true,
            CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint OREnumValue(
            SafeHandle key,
            uint index,
            StringBuilder valueName,
            ref uint valueNameLength,
            IntPtr valueType,
            IntPtr valueData,
            IntPtr valueDataLength);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true,
            CallingConvention = CallingConvention.StdCall)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint ORGetValue(
            SafeHandle key,
            string subKey,
            string valueName,
            out uint valueType,
            [Out] byte[] valueData,
            ref uint valueDataLength);

        internal static bool IsNotFound(uint status)
        {
            return status == ErrorFileNotFound || status == ErrorPathNotFound;
        }

        internal static Win32Exception Error(uint status, string operation)
        {
            return new Win32Exception(unchecked((int)status), operation + " failed");
        }
    }

    internal sealed class SafeOfflineHiveHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal SafeOfflineHiveHandle(IntPtr handleValue)
            : base(true)
        {
            SetHandle(handleValue);
        }

        protected override bool ReleaseHandle()
        {
            return OfflineRegistryNative.ORCloseHive(handle) == OfflineRegistryNative.ErrorSuccess;
        }
    }

    internal sealed class SafeOfflineKeyHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal SafeOfflineKeyHandle(IntPtr handleValue)
            : base(true)
        {
            SetHandle(handleValue);
        }

        protected override bool ReleaseHandle()
        {
            return OfflineRegistryNative.ORCloseKey(handle) == OfflineRegistryNative.ErrorSuccess;
        }
    }

    // Keeps the hive open until the hive wrapper and every key wrapper have
    // released their ownership references.  Transient references also make
    // an operation safe when another thread calls Dispose at the same time.
    internal sealed class OfflineHiveLifetime
    {
        private readonly SafeOfflineHiveHandle _handle;
        private int _references;

        internal OfflineHiveLifetime(SafeOfflineHiveHandle handle)
        {
            _handle = handle;
            _references = 1;
        }

        internal SafeOfflineHiveHandle Handle
        {
            get { return _handle; }
        }

        internal void AddReference()
        {
            while (true)
            {
                int current = Interlocked.CompareExchange(ref _references, 0, 0);
                if (current <= 0)
                    throw new ObjectDisposedException("OfflineHive");
                if (current == Int32.MaxValue)
                    throw new InvalidOperationException("Too many outstanding offline registry handles");
                if (Interlocked.CompareExchange(ref _references, current + 1, current) == current)
                    return;
            }
        }

        internal void Release()
        {
            int remaining = Interlocked.Decrement(ref _references);
            if (remaining == 0)
                _handle.Dispose();
            else if (remaining < 0)
                throw new InvalidOperationException("Offline registry hive reference count underflow");
        }
    }

    internal sealed class OfflineKeyState : IDisposable
    {
        private readonly SafeOfflineKeyHandle _handle;
        private readonly OfflineHiveLifetime _hive;
        private int _disposed;

        internal OfflineKeyState(SafeOfflineKeyHandle handle, OfflineHiveLifetime hive)
        {
            _handle = handle;
            _hive = hive;
        }

        internal SafeOfflineKeyHandle Handle
        {
            get { return _handle; }
        }

        internal OfflineHiveLifetime Hive
        {
            get { return _hive; }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            try
            {
                _handle.Dispose();
            }
            finally
            {
                _hive.Release();
            }
        }
    }

    internal static class OfflineRegistryReader
    {
        // These limits are well above documented registry name/value limits,
        // while bounding allocations if an untrusted hive is malformed.
        private const int MaximumPathCharacters = 32767;
        private const int MaximumKeyNameCharacters = 32767;
        private const int MaximumValueNameCharacters = 16383;
        private const uint MaximumEntriesPerKey = 1000000;
        private const long MaximumTotalNameCharacters = 16L * 1024L * 1024L;
        private const uint MaximumValueBytes = 64U * 1024U * 1024U;

        private const uint RegistryString = 1;
        private const uint RegistryExpandString = 2;
        private const uint RegistryDword = 4;
        private const uint RegistryMultiString = 7;
        private const uint RegistryQword = 11;

        internal static void ValidateHivePath(string path)
        {
            ValidateString(path, "path", false, MaximumPathCharacters);
        }

        internal static void ValidateRelativePath(string path)
        {
            ValidateString(path, "relativePath", false, MaximumPathCharacters);
        }

        internal static void ValidateValueName(string name)
        {
            // A null value name and an empty value name both designate the
            // unnamed/default value in the native API.
            if (name == null)
                return;
            ValidateString(name, "name", true, MaximumValueNameCharacters);
        }

        private static void ValidateString(string value, string parameterName, bool allowEmpty, int maximumLength)
        {
            if (value == null)
                throw new ArgumentNullException(parameterName);
            if (!allowEmpty && value.Length == 0)
                throw new ArgumentException("The value cannot be empty", parameterName);
            if (value.Length > maximumLength)
                throw new ArgumentOutOfRangeException(parameterName, "The value is too long for the native API");
            if (value.IndexOf('\0') >= 0)
                throw new ArgumentException("The value cannot contain a NUL character", parameterName);
        }

        internal static string[] SubKeyNames(SafeHandle key)
        {
            uint subKeyCount;
            uint maximumSubKeyNameLength;
            uint valueCount;
            uint maximumValueNameLength;
            uint maximumValueDataLength;
            QueryInfo(key, out subKeyCount, out maximumSubKeyNameLength, out valueCount,
                out maximumValueNameLength, out maximumValueDataLength);

            if (subKeyCount == 0)
                return new string[0];
            ValidateEnumerationBounds(subKeyCount, maximumSubKeyNameLength, MaximumKeyNameCharacters,
                "subkey");

            List<string> names = new List<string>(checked((int)subKeyCount));
            StringBuilder name = new StringBuilder(checked((int)maximumSubKeyNameLength + 1));
            long totalNameCharacters = 0;
            for (uint index = 0; index < subKeyCount; index++)
            {
                name.Length = 0;
                uint nameLength = checked((uint)name.Capacity);
                uint status = OfflineRegistryNative.OREnumKey(key, index, name, ref nameLength,
                    IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                CheckEnumerationStatus(status, index, "OREnumKey");
                ValidateReturnedName(name, nameLength, MaximumKeyNameCharacters, "subkey");
                string returnedName = name.ToString();
                AddNameLength(ref totalNameCharacters, returnedName.Length);
                names.Add(returnedName);
            }
            return names.ToArray();
        }

        internal static string[] ValueNames(SafeHandle key)
        {
            uint subKeyCount;
            uint maximumSubKeyNameLength;
            uint valueCount;
            uint maximumValueNameLength;
            uint maximumValueDataLength;
            QueryInfo(key, out subKeyCount, out maximumSubKeyNameLength, out valueCount,
                out maximumValueNameLength, out maximumValueDataLength);

            if (valueCount == 0)
                return new string[0];
            ValidateEnumerationBounds(valueCount, maximumValueNameLength, MaximumValueNameCharacters,
                "value");

            List<string> names = new List<string>(checked((int)valueCount));
            StringBuilder name = new StringBuilder(checked((int)maximumValueNameLength + 1));
            long totalNameCharacters = 0;
            for (uint index = 0; index < valueCount; index++)
            {
                name.Length = 0;
                uint nameLength = checked((uint)name.Capacity);
                // The data and type outputs are optional in OREnumValue.  Not
                // requesting them avoids allocating every value just to list names.
                uint status = OfflineRegistryNative.OREnumValue(key, index, name, ref nameLength,
                    IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                CheckEnumerationStatus(status, index, "OREnumValue");
                ValidateReturnedName(name, nameLength, MaximumValueNameCharacters, "value");
                string returnedName = name.ToString();
                AddNameLength(ref totalNameCharacters, returnedName.Length);
                names.Add(returnedName);
            }
            return names.ToArray();
        }

        private static void QueryInfo(
            SafeHandle key,
            out uint subKeyCount,
            out uint maximumSubKeyNameLength,
            out uint valueCount,
            out uint maximumValueNameLength,
            out uint maximumValueDataLength)
        {
            uint status = OfflineRegistryNative.ORQueryInfoKey(key, IntPtr.Zero, IntPtr.Zero,
                out subKeyCount, out maximumSubKeyNameLength, IntPtr.Zero, out valueCount,
                out maximumValueNameLength, out maximumValueDataLength, IntPtr.Zero, IntPtr.Zero);
            if (status != OfflineRegistryNative.ErrorSuccess)
                throw OfflineRegistryNative.Error(status, "ORQueryInfoKey");
        }

        private static void ValidateEnumerationBounds(uint count, uint maximumNameLength,
            int maximumAllowedNameLength, string kind)
        {
            if (count > MaximumEntriesPerKey)
                throw new InvalidDataException("Offline registry " + kind + " count exceeds the safety limit");
            if (maximumNameLength > (uint)maximumAllowedNameLength)
                throw new InvalidDataException("Offline registry " + kind + " name length exceeds the safety limit");
        }

        private static void AddNameLength(ref long totalNameCharacters, int length)
        {
            totalNameCharacters += length;
            if (totalNameCharacters > MaximumTotalNameCharacters)
                throw new InvalidDataException("Offline registry names exceed the aggregate safety limit");
        }

        private static void CheckEnumerationStatus(uint status, uint index, string operation)
        {
            if (status == OfflineRegistryNative.ErrorSuccess)
                return;
            if (status == OfflineRegistryNative.ErrorNoMoreItems)
                throw new InvalidDataException(operation + " ended before the count reported by ORQueryInfoKey at index " + index);
            if (status == OfflineRegistryNative.ErrorMoreData)
                throw new InvalidDataException(operation + " returned a name longer than ORQueryInfoKey reported at index " + index);
            throw OfflineRegistryNative.Error(status, operation);
        }

        private static void ValidateReturnedName(StringBuilder name, uint returnedLength,
            int maximumAllowedNameLength, string kind)
        {
            if (returnedLength > (uint)maximumAllowedNameLength || name.Length > maximumAllowedNameLength)
                throw new InvalidDataException("Offline registry " + kind + " name exceeds the safety limit");
            if (returnedLength >= (uint)name.Capacity)
                throw new InvalidDataException("Offline registry " + kind + " name was not safely terminated");
        }

        internal static object GetValue(SafeHandle key, string name)
        {
            ValidateValueName(name);

            uint valueType;
            uint valueLength = 0;
            uint status = OfflineRegistryNative.ORGetValue(key, null, name, out valueType, null,
                ref valueLength);
            if (OfflineRegistryNative.IsNotFound(status))
                return null;
            if (status != OfflineRegistryNative.ErrorSuccess && status != OfflineRegistryNative.ErrorMoreData)
                throw OfflineRegistryNative.Error(status, "ORGetValue");

            EnsureValueLength(valueLength);
            if (valueLength == 0)
            {
                if (status == OfflineRegistryNative.ErrorMoreData)
                    throw new InvalidDataException("ORGetValue reported more data without a required length");
                return ConvertValue(valueType, new byte[0]);
            }

            // A loaded offline hive is not expected to change, but tolerate a
            // growing size result twice while retaining a strict allocation cap.
            for (int attempt = 0; attempt < 3; attempt++)
            {
                byte[] data = new byte[checked((int)valueLength)];
                uint suppliedLength = valueLength;
                status = OfflineRegistryNative.ORGetValue(key, null, name, out valueType, data,
                    ref suppliedLength);
                if (OfflineRegistryNative.IsNotFound(status))
                    return null;
                if (status == OfflineRegistryNative.ErrorSuccess)
                {
                    if (suppliedLength > (uint)data.Length)
                        throw new InvalidDataException("ORGetValue returned a length larger than its buffer");
                    if (suppliedLength != (uint)data.Length)
                        Array.Resize(ref data, checked((int)suppliedLength));
                    return ConvertValue(valueType, data);
                }
                if (status != OfflineRegistryNative.ErrorMoreData)
                    throw OfflineRegistryNative.Error(status, "ORGetValue");
                EnsureValueLength(suppliedLength);
                if (suppliedLength <= valueLength)
                    throw new InvalidDataException("ORGetValue could not provide a stable value length");
                valueLength = suppliedLength;
            }
            throw new InvalidDataException("ORGetValue did not provide a stable value after bounded retries");
        }

        private static void EnsureValueLength(uint length)
        {
            if (length > MaximumValueBytes)
                throw new InvalidDataException("Offline registry value exceeds the 64 MiB safety limit");
        }

        private static object ConvertValue(uint valueType, byte[] data)
        {
            switch (valueType)
            {
                case RegistryString:
                case RegistryExpandString:
                    return DecodeString(data);
                case RegistryDword:
                    if (data.Length != 4)
                        throw new InvalidDataException("Malformed REG_DWORD value length");
                    return (uint)(data[0] | ((uint)data[1] << 8) | ((uint)data[2] << 16) |
                        ((uint)data[3] << 24));
                case RegistryQword:
                    if (data.Length != 8)
                        throw new InvalidDataException("Malformed REG_QWORD value length");
                    uint low = (uint)(data[0] | ((uint)data[1] << 8) | ((uint)data[2] << 16) |
                        ((uint)data[3] << 24));
                    uint high = (uint)(data[4] | ((uint)data[5] << 8) | ((uint)data[6] << 16) |
                        ((uint)data[7] << 24));
                    return ((ulong)high << 32) | low;
                case RegistryMultiString:
                    return DecodeMultiString(data);
                default:
                    // REG_BINARY, REG_NONE, resource types, REG_LINK, and any
                    // future/unknown type are intentionally returned raw.
                    return data;
            }
        }

        private static string DecodeString(byte[] data)
        {
            EnsureEvenUnicodeLength(data);
            int characterCount = data.Length / 2;
            while (characterCount > 0 && data[(characterCount - 1) * 2] == 0 &&
                data[(characterCount - 1) * 2 + 1] == 0)
            {
                characterCount--;
            }
            return Encoding.Unicode.GetString(data, 0, characterCount * 2);
        }

        private static string[] DecodeMultiString(byte[] data)
        {
            EnsureEvenUnicodeLength(data);
            string text = Encoding.Unicode.GetString(data);
            int length = text.Length;
            while (length > 0 && text[length - 1] == '\0')
                length--;
            if (length == 0)
                return new string[0];
            return text.Substring(0, length).Split(new char[] { '\0' }, StringSplitOptions.None);
        }

        private static void EnsureEvenUnicodeLength(byte[] data)
        {
            if ((data.Length & 1) != 0)
                throw new InvalidDataException("Malformed UTF-16 registry value length");
        }
    }

    public sealed class OfflineHive : IDisposable
    {
        private OfflineHiveLifetime _lifetime;

        private OfflineHive(OfflineHiveLifetime lifetime)
        {
            _lifetime = lifetime;
        }

        ~OfflineHive()
        {
            Dispose(false);
        }

        public static OfflineHive Open(string path)
        {
            OfflineRegistryReader.ValidateHivePath(path);
            IntPtr rawHandle = IntPtr.Zero;
            uint status = OfflineRegistryNative.OROpenHive(path, out rawHandle);
            if (status != OfflineRegistryNative.ErrorSuccess)
            {
                if (rawHandle != IntPtr.Zero)
                    OfflineRegistryNative.ORCloseHive(rawHandle);
                throw OfflineRegistryNative.Error(status, "OROpenHive");
            }
            if (rawHandle == IntPtr.Zero)
                throw new InvalidDataException("OROpenHive succeeded without returning a hive handle");

            SafeOfflineHiveHandle handle = new SafeOfflineHiveHandle(rawHandle);
            try
            {
                OfflineHive result = new OfflineHive(new OfflineHiveLifetime(handle));
                handle = null;
                return result;
            }
            finally
            {
                if (handle != null)
                    handle.Dispose();
            }
        }

        public OfflineKey OpenKey(string relativePath)
        {
            OfflineRegistryReader.ValidateRelativePath(relativePath);
            OfflineHiveLifetime lifetime = RetainLifetime();
            bool transferred = false;
            try
            {
                OfflineKey key = OpenKeyCore(lifetime.Handle, relativePath, lifetime);
                if (key != null)
                    transferred = true;
                return key;
            }
            finally
            {
                if (!transferred)
                    lifetime.Release();
            }
        }

        public string[] SubKeyNames()
        {
            OfflineHiveLifetime lifetime = RetainLifetime();
            try
            {
                return OfflineRegistryReader.SubKeyNames(lifetime.Handle);
            }
            finally
            {
                lifetime.Release();
            }
        }

        internal static OfflineKey OpenKeyCore(SafeHandle parent, string relativePath,
            OfflineHiveLifetime retainedLifetime)
        {
            IntPtr rawHandle = IntPtr.Zero;
            uint status = OfflineRegistryNative.OROpenKey(parent, relativePath, out rawHandle);
            if (status != OfflineRegistryNative.ErrorSuccess)
            {
                if (rawHandle != IntPtr.Zero)
                    OfflineRegistryNative.ORCloseKey(rawHandle);
                if (OfflineRegistryNative.IsNotFound(status))
                    return null;
                throw OfflineRegistryNative.Error(status, "OROpenKey");
            }
            if (rawHandle == IntPtr.Zero)
                throw new InvalidDataException("OROpenKey succeeded without returning a key handle");

            SafeOfflineKeyHandle handle = new SafeOfflineKeyHandle(rawHandle);
            try
            {
                OfflineKey result = new OfflineKey(new OfflineKeyState(handle, retainedLifetime));
                handle = null;
                return result;
            }
            finally
            {
                if (handle != null)
                    handle.Dispose();
            }
        }

        private OfflineHiveLifetime RetainLifetime()
        {
            OfflineHiveLifetime lifetime = Interlocked.CompareExchange(ref _lifetime, null, null);
            if (lifetime == null)
                throw new ObjectDisposedException("OfflineHive");
            lifetime.AddReference();
            return lifetime;
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        private void Dispose(bool disposing)
        {
            OfflineHiveLifetime lifetime = Interlocked.Exchange(ref _lifetime, null);
            if (lifetime != null)
                lifetime.Release();
        }
    }

    public sealed class OfflineKey : IDisposable
    {
        private OfflineKeyState _state;

        internal OfflineKey(OfflineKeyState state)
        {
            _state = state;
        }

        ~OfflineKey()
        {
            Dispose(false);
        }

        public OfflineKey OpenKey(string relativePath)
        {
            OfflineRegistryReader.ValidateRelativePath(relativePath);
            OfflineKeyState state = GetState();
            OfflineHiveLifetime lifetime = state.Hive;
            lifetime.AddReference();
            bool transferred = false;
            try
            {
                OfflineKey key = OfflineHive.OpenKeyCore(state.Handle, relativePath, lifetime);
                if (key != null)
                    transferred = true;
                return key;
            }
            finally
            {
                if (!transferred)
                    lifetime.Release();
            }
        }

        public string[] SubKeyNames()
        {
            OfflineKeyState state = GetState();
            OfflineHiveLifetime lifetime = state.Hive;
            lifetime.AddReference();
            try
            {
                return OfflineRegistryReader.SubKeyNames(state.Handle);
            }
            finally
            {
                lifetime.Release();
            }
        }

        public string[] ValueNames()
        {
            OfflineKeyState state = GetState();
            OfflineHiveLifetime lifetime = state.Hive;
            lifetime.AddReference();
            try
            {
                return OfflineRegistryReader.ValueNames(state.Handle);
            }
            finally
            {
                lifetime.Release();
            }
        }

        public object GetValue(string name)
        {
            OfflineKeyState state = GetState();
            OfflineHiveLifetime lifetime = state.Hive;
            lifetime.AddReference();
            try
            {
                return OfflineRegistryReader.GetValue(state.Handle, name);
            }
            finally
            {
                lifetime.Release();
            }
        }

        private OfflineKeyState GetState()
        {
            OfflineKeyState state = Interlocked.CompareExchange(ref _state, null, null);
            if (state == null)
                throw new ObjectDisposedException("OfflineKey");
            return state;
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        private void Dispose(bool disposing)
        {
            OfflineKeyState state = Interlocked.Exchange(ref _state, null);
            if (state != null)
                state.Dispose();
        }
    }
}
