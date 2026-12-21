using System;

[assembly: System.Reflection.AssemblyTitle("SC2 Lobby Autokicker")]
[assembly: System.Reflection.AssemblyDescription("Host lobby moderation for SC2 5.0.17.98745")]
[assembly: System.Reflection.AssemblyVersion("0.7.12.0")]
namespace Sc2LocalObserver
{
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;

    internal sealed partial class Inspector : IDisposable
    {
        private const string DisabledReason = "Native actions are allowed only on the isolated worker thread.";
        private const string Hash = "2400F6A90E082320238C01C9F812649366B6597EA528CD4C79372EADE5FD5AA8";
        private static readonly bool RuntimeInvocationEnabled = true;
        private readonly StringBuilder transcript = new StringBuilder();
        public Action<string> OnLog;
        private Process process;
        private IntPtr handle;
        private IntPtr window;
        private uint uiThread;
        private long imageBase;
        private long startTicks;
        public string Transcript
        {
            get
            {
                return transcript.ToString();
            }
        }

        private bool Allowed
        {
            get
            {
                if (RuntimeInvocationEnabled)
                {
                    return WorkerServer.OnWorkerThread;
                }

                return false;
            }
        }

        private void Log(string text)
        {
            transcript.AppendLine(text);
            if (OnLog != null)
            {
                try
                {
                    OnLog(text);
                }
                catch
                {
                } // A closed parent pipe must not abort native cleanup.
            }

            try
            {
                string logPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ObserverPanels.log");
                if (File.Exists(logPath) && new FileInfo(logPath).Length > 8 * 1024 * 1024)
                {
                    string previous = logPath + ".previous";
                    if (File.Exists(previous))
                        File.Delete(previous);
                    File.Move(logPath, previous);
                }

                File.AppendAllText(logPath, DateTime.Now.ToString("s") + " " + text + Environment.NewLine);
            }
            catch
            {
            }
        }

        internal int PreferredGameProcessId;
        long preferredGameStartTicks;
        internal static void VerifyGameExecutable(string path)
        {
            using (var stream = File.OpenRead(path))
            using (var sha = SHA256.Create())
            {
                string hash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
                if (hash == Hash)
                    return;
                string version = FileVersionInfo.GetVersionInfo(path).FileVersion;
                throw new InvalidOperationException("Unsupported SC2 executable (detected " +
                    (String.IsNullOrEmpty(version) ? "unknown version" : version) +
                    "). This helper requires the verified 5.0.17.98745 executable.");
            }
        }

        private void Connect()
        {
            Process[] processesByName = Process.GetProcessesByName("SC2_x64");
            Process selected = null;
            foreach (var candidate in processesByName)
            {
                if (PreferredGameProcessId > 0 ? candidate.Id == PreferredGameProcessId : processesByName.Length == 1)
                    selected = candidate;
                else
                    candidate.Dispose();
            }

            if (selected == null)
                throw new Exception(PreferredGameProcessId > 0 ? "Selected SC2 process is unavailable; target PID " +
                    PreferredGameProcessId + ". No other instance will be attached." : processesByName.Length == 0 ? "Waiting for StarCraft II to start." : "Multiple SC2 instances. Launch with --game-pid PID to select the development instance.");
            Process process = selected;
            long ticks = process.StartTime.ToUniversalTime().Ticks;
            if (PreferredGameProcessId > 0)
            {
                if (preferredGameStartTicks != 0 && preferredGameStartTicks != ticks)
                {
                    process.Dispose();
                    throw new Exception("Selected PID was reused; restart the helper with an explicit target.");
                }

                preferredGameStartTicks = ticks;
            }

            if (this.process != null && this.process.Id == process.Id && startTicks == ticks && handle != IntPtr.Zero &&
                process.MainWindowHandle == window)
            {
                process.Dispose();
                return;
            }

            Dispose();
            this.process = process;
            startTicks = ticks;
            try
            {
                if (IntPtr.Size != 8)
                {
                    throw new Exception("The x64 build is required.");
                }

                VerifyGameExecutable(process.MainModule.FileName);
                imageBase = process.MainModule.BaseAddress.ToInt64();
                window = process.MainWindowHandle;
                uint processId;
                uiThread = Native.GetWindowThreadProcessId(window, out processId);
                if (window == IntPtr.Zero || processId != (uint)process.Id)
                {
                    throw new Exception("The game window is not ready.");
                }

                handle = Native.OpenProcess(1080u, false, (uint)process.Id);
                if (handle == IntPtr.Zero)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "Could not open the game. Run both applications at the same privilege level.");
                }

                Log("Verified SC2 5.0.17.98745, process " + process.Id + ".");
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        private long Resolve(string name, string moduleName = "user32.dll")
        {
            IntPtr moduleHandleW = Native.GetModuleHandleW(moduleName);
            long num = Native.GetProcAddress(moduleHandleW, name).ToInt64();
            ProcessModule processModule = null;
            ProcessModule processModule2 = null;
            using (Process process = Process.GetCurrentProcess())
            {
                foreach (ProcessModule module in process.Modules)
                {
                    if (module.ModuleName.Equals(moduleName, StringComparison.OrdinalIgnoreCase))
                    {
                        processModule = module;
                        break;
                    }
                }
            }

            foreach (ProcessModule module2 in this.process.Modules)
            {
                if (module2.ModuleName.Equals(moduleName, StringComparison.OrdinalIgnoreCase))
                {
                    processModule2 = module2;
                    break;
                }
            }

            if (processModule == null || processModule2 == null)
            {
                throw new Exception("Could not resolve UI library.");
            }

            long num2 = num - processModule.BaseAddress.ToInt64();
            if (num2 < 0 || num2 >= processModule.ModuleMemorySize)
            {
                throw new Exception("Unexpected UI API export.");
            }

            byte[] array = new byte[32];
            Marshal.Copy(new IntPtr(num), array, 0, 32);
            long num3 = processModule2.BaseAddress.ToInt64() + num2;
            byte[] array2 = Read(num3, 32);
            for (int i = 0; i < 32; i++)
            {
                if (array[i] != array2[i])
                {
                    throw new Exception("UI API validation failed.");
                }
            }

            return num3;
        }

        private byte[] Read(long address, int count)
        {
            byte[] array = new byte[count];
            UIntPtr read;
            if (!Native.ReadProcessMemory(handle, new IntPtr(address), array, (UIntPtr)(uint)count, out read) ||
                read.ToUInt64() != (ulong)count)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Game memory read failed; the map may have changed.");
            }

            return array;
        }

        private uint U32(long address)
        {
            return BitConverter.ToUInt32(Read(address, 4), 0);
        }

        private long I64(long address)
        {
            return BitConverter.ToInt64(Read(address, 8), 0);
        }

        private void Write(long address, byte[] b)
        {
            UIntPtr written;
            if (!Native.WriteProcessMemory(handle, new IntPtr(address), b, (UIntPtr)(uint)b.Length, out written) ||
                written.ToUInt64() != (ulong)b.Length)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Callback memory write failed.");
            }
        }

        private void QueueLeaf(long routine, long argument)
        {
            ActivationContext.RequireNull();
            IntPtr intPtr = Native.OpenThread(16u, false, uiThread);
            if (intPtr == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                if (!Native.QueueUserAPC2(new IntPtr(routine), intPtr, (UIntPtr)(ulong)argument, 1u))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }
            finally
            {
                Native.CloseHandle(intPtr);
            }
        }

        private static void Put(byte[] b, int offset, long value)
        {
            Buffer.BlockCopy(BitConverter.GetBytes(value), 0, b, offset, 8);
        }

        private static void Put32(byte[] b, int offset, int value)
        {
            Buffer.BlockCopy(BitConverter.GetBytes(value), 0, b, offset, 4);
        }

        public void Dispose()
        {
            try
            {
                StopFastLobbyGuard();
            }
            catch (Exception lobbyStop)
            {
                Log("Lobby guard cleanup: " + lobbyStop.Message);
            }

            if (handle != IntPtr.Zero)
            {
                Native.CloseHandle(handle);
                handle = IntPtr.Zero;
            }

            if (process != null)
            {
                process.Dispose();
                process = null;
            }

            ForgetLobbyGuard();
        }
    }
}

namespace Sc2LocalObserver
{
    using System;
    using System.Runtime.InteropServices;

    internal static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenThread(uint access, bool inherit, uint id);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, UIntPtr n, out UIntPtr read);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool WriteProcessMemory(IntPtr h, IntPtr a, byte[] b, UIntPtr n, out UIntPtr written);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr a, UIntPtr n, uint type, uint protection);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualProtectEx(IntPtr h, IntPtr a, UIntPtr n, uint protection, out uint old);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool FlushInstructionCache(IntPtr h, IntPtr a, UIntPtr n);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool QueueUserAPC2(IntPtr routine, IntPtr thread, UIntPtr data, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr GetModuleHandleW(string name);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
        public static extern IntPtr GetProcAddress(IntPtr module, string name);
        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);
        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool KillTimer(IntPtr hwnd, UIntPtr timer);
    }
}
