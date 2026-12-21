using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Sc2LocalObserver
{
    // Stdio is private to the parent-created worker; no listening socket or named public pipe.
    sealed class WorkerClient : IDisposable
    {
        Process child;
        int nextId;
        bool broken;
        readonly string[] extraArgs;
        public string LastResult { get; private set; }
        public Action<string> OnLog { get; set; }

        public WorkerClient(params string[] args)
        {
            extraArgs = args;
        }

        void Start()
        {
            if (broken)
                throw new InvalidOperationException("Worker failed. Close and reopen the tool before retrying.");
            if (child != null)
            {
                if (child.HasExited)
                    throw new InvalidOperationException("Native worker exited. Reopen the tool.");
                return;
            }

            var arguments = "--worker";
            foreach (string a in extraArgs)
                arguments += " \"" + a.Replace("\"", "\\\"") + "\"";
            child = Process.Start(new ProcessStartInfo
            {
                FileName = System.Reflection.Assembly.GetExecutingAssembly().Location,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            child.ErrorDataReceived += delegate (object sender, DataReceivedEventArgs e)
            {
                if (e.Data != null && OnLog != null)
                    OnLog("Worker: " + e.Data);
            };
            child.BeginErrorReadLine();
            if (ReadLine(5000) != "READY\t1")
                throw new InvalidOperationException("Worker startup handshake failed.");
        }

        string ReadLine(int timeout)
        {
            var t = Task.Factory.StartNew(() => child.StandardOutput.ReadLine());
            if (!t.Wait(timeout))
            {
                broken = true;
                throw new TimeoutException("Native worker did not respond. Do not retry in this process.");
            }

            string line = t.Result;
            if (line == null)
            {
                broken = true;
                throw new IOException("Native worker disconnected.");
            }

            return line;
        }

        public void Command(string command)
        {
            Start();
            int id = ++nextId;
            child.StandardInput.WriteLine(id + "\t" + command);
            child.StandardInput.Flush();
            while (true)
            {
                string[] parts = ReadLine(45000).Split('\t');
                if (parts.Length < 2)
                    throw new IOException("Malformed worker response.");
                if (parts[0] == "LOG")
                {
                    if (OnLog != null)
                        OnLog(Decode(parts[1]));
                    continue;
                }

                if (parts.Length != 4 || parts[1] != id.ToString())
                {
                    broken = true;
                    throw new IOException("Worker response identity mismatch.");
                }

                if (parts[0] == "ERROR")
                    throw new InvalidOperationException(Decode(parts[3]));
                if (parts[0] != "OK")
                    throw new IOException("Unexpected worker response.");
                LastResult = Decode(parts[3]);
                return;
            }
        }

        static string Decode(string s)
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(s));
        }

        public void Dispose()
        {
            if (child == null)
                return;
            try
            {
                if (!broken && !child.HasExited)
                {
                    Command("QUIT");
                    child.StandardInput.Close();
                    child.WaitForExit(3000);
                }
            }
            catch
            {
            }
            finally
            {
                // Closing stdin also tells the server to exit. Never kill it mid-native request.
                try
                {
                    child.StandardInput.Close();
                }
                catch
                {
                }

                child.Dispose();
                child = null;
            }
        }
    }

    static class WorkerServer
    {
        static int nativeThread;
        public static bool OnWorkerThread
        {
            get
            {
                return nativeThread == System.Threading.Thread.CurrentThread.ManagedThreadId && nativeThread != 0;
            }
        }

        public static string Encode(string s)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
        }

        public static int Run(string[] args)
        {
            // Entry occurs before any WinForms initialization. Guard this thread again per request.
            try
            {
                ActivationContext.RequireNull();
                nativeThread = System.Threading.Thread.CurrentThread.ManagedThreadId;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine(e.Message);
                return 2;
            }

            using (var inspector = new Inspector())
            {
                int gameIndex = Array.IndexOf(args, "--game-pid");
                if (gameIndex >= 0)
                {
                    int gameId;
                    if (gameIndex + 1 >= args.Length || !int.TryParse(args[gameIndex + 1], out gameId) || gameId <= 0)
                    {
                        Console.Error.WriteLine("Invalid --game-pid");
                        return 2;
                    }

                    inspector.PreferredGameProcessId = gameId;
                }

                inspector.OnLog = delegate (string message)
                {
                    Console.WriteLine("LOG\t" + Encode(message));
                    Console.Out.Flush();
                };
                Console.WriteLine("READY\t1");
                Console.Out.Flush();
                string line;
                while ((line = Console.ReadLine()) != null)
                {
                    if (line.Length > 256)
                        return 3;
                    var p = line.Split('\t');
                    int id;
                    if (p.Length != 2 || !int.TryParse(p[0], out id) || id <= 0)
                        return 3;
                    try
                    {
                        ActivationContext.RequireNull();
                        string result = "Completed";
                        // Only expose the combined tool commands verified for 98745.
                        switch (p[1])
                        {
                            case "LOBBYPOLL":
                                result = inspector.PollLobbyGuard();
                                break;
                            case "LOBBYREFRESH":
                                result = inspector.PollLobbyGuard(true);
                                break;
                            case "LOBBYREAD":
                                result = inspector.ReadLobbySnapshot();
                                break;
                            case "STATUS":
                                break;
                            case "QUIT":
                                inspector.Dispose();
                                Console.WriteLine("OK\t" + id + "\t0\t" + Encode("Closed"));
                                Console.Out.Flush();
                                return 0;
                            default:
                                throw new InvalidOperationException("Unknown lobby worker request.");
                        }

                        Console.WriteLine("OK\t" + id + "\t0\t" + Encode(result));
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine("ERROR\t" + id + "\t0\t" + Encode(e.Message));
                    }

                    Console.Out.Flush();
                }
            }

            return 0;
        }
    }

    static class ActivationContext
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetCurrentActCtx(out IntPtr handle);
        [DllImport("kernel32.dll")]
        static extern void ReleaseActCtx(IntPtr handle);
        public static bool IsNull()
        {
            IntPtr h;
            if (!GetCurrentActCtx(out h))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            bool empty = h == IntPtr.Zero;
            if (!empty)
                ReleaseActCtx(h);
            return empty;
        }

        public static void RequireNull()
        {
            if (!IsNull())
                throw new InvalidOperationException("Active Windows activation context detected in native worker. Callback submission refused.");
        }
    }
}
