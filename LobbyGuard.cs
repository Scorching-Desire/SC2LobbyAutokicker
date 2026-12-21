using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using System.Xml;

namespace Sc2LocalObserver
{
    sealed class LobbyMember
    {
        public int Slot;
        public string Name, Handle;
        public bool IsSelf, IsHost, Blocked, Pending;
        [ScriptIgnore]
        public long MemberPointer;
        [ScriptIgnore]
        public byte[] Identity;
    }

    sealed class LobbySnapshot
    {
        public int ProcessId;
        public bool Active, IsHost;
        public string Status;
        public List<LobbyMember> Members = new List<LobbyMember>();
        [ScriptIgnore]
        public long Service, Lobby;
        [ScriptIgnore]
        public int LocalSlot;
    }

    sealed class LobbyBlacklist
    {
        public bool Enabled;
        public readonly SortedDictionary<string, string> Entries = new SortedDictionary<string,
            string>(StringComparer.Ordinal);
        public static string FilePath
        {
            get
            {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SC2DevTool",
                    "lobby-blacklist.xml");
            }
        }

        // Display names can change. Use the full SC2 handle as the key.
        public static string Normalize(string value)
        {
            var m = Regex.Match((value ?? "").Trim(), @"^([1-9][0-9]*)-[Ss]2-([1-9][0-9]*)-([1-9][0-9]*)$");
            uint region, realm;
            ulong id;
            if (!m.Success || !uint.TryParse(m.Groups[1].Value, out region) || region > 99 ||
                !uint.TryParse(m.Groups[2].Value, out realm) || realm > 65535 || !ulong.TryParse(m.Groups[3].Value, out id))
                throw new FormatException("Enter an exact SC2 handle, for example 2-S2-1-123456. Display names and BattleTags are not SC2 handles.");
            return region + "-S2-" + realm + "-" + id;
        }

        public static LobbyBlacklist Load(string path)
        {
            var result = new LobbyBlacklist();
            if (!File.Exists(path))
                return result;
            if (new FileInfo(path).Length > 1024 * 1024)
                throw new InvalidDataException("Blacklist file exceeds 1MiB.");
            // The settings file is self-contained; do not resolve external XML references.
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            var doc = new XmlDocument
            {
                XmlResolver = null
            };
            using (var reader = XmlReader.Create(path, settings))
                doc.Load(reader);
            if (doc.DocumentElement == null || doc.DocumentElement.Name != "lobbyBlacklist")
                throw new InvalidDataException("Invalid blacklist file.");
            result.Enabled = doc.DocumentElement.GetAttribute("enabled") == "true";
            foreach (XmlNode node in doc.DocumentElement.ChildNodes)
            {
                var entry = node as XmlElement;
                if (entry == null || entry.Name != "player")
                    continue;
                if (result.Entries.Count >= 4096)
                    throw new InvalidDataException("Blacklist limit:4096 handles.");
                string handle = Normalize(entry.GetAttribute("handle")), name = entry.GetAttribute("name");
                if (name.Length > 256)
                    throw new InvalidDataException("Blacklist name too long.");
                result.Entries[handle] = name;
            }

            return result;
        }

        public void Save(string path)
        {
            if (Entries.Count > 4096)
                throw new InvalidDataException("Blacklist limit:4096 handles.");
            var doc = new XmlDocument
            {
                XmlResolver = null
            };
            var root = doc.CreateElement("lobbyBlacklist");
            root.SetAttribute("enabled", Enabled ? "true" : "false");
            doc.AppendChild(root);
            foreach (var entry in Entries)
            {
                var e = doc.CreateElement("player");
                e.SetAttribute("handle", Normalize(entry.Key));
                e.SetAttribute("name", entry.Value ?? "");
                root.AppendChild(e);
            }

            // Finish writing the new file before replacing the previous one.
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            string temp = path + ".tmp";
            doc.Save(temp);
            if (File.Exists(path))
                File.Replace(temp, path, null);
            else
                File.Move(temp, path);
        }
    }

    sealed partial class Inspector
    {
        long lobbyGuardCode, lobbyGuardData, lobbyGuardTable;
        bool lobbyGuardFaulted, lobbyCodeValidated, lobbyTimerArmed;
        string lobbyTableSignature;
        LobbyBlacklist lobbySettingsCache;
        int lobbySettingsReadTick, lobbyConnectTick;
        string lobbyDesiredSignature;
        void ForgetLobbyGuard()
        {
            lobbyGuardCode = lobbyGuardData = lobbyGuardTable = 0;
            lobbyGuardFaulted = lobbyCodeValidated = lobbyTimerArmed = false;
            lobbyTableSignature = lobbyDesiredSignature = null;
            lobbySettingsCache = null;
            lobbySettingsReadTick = lobbyConnectTick = 0;
        }

        void ValidateLobbyCode()
        {
            if (lobbyCodeValidated)
                return;
            using (var sha = SHA256.Create())
                foreach (var item in LobbyCodeHashes)
                {
                    string hash = BitConverter.ToString(sha.ComputeHash(Read(imageBase + item.Key, 64))).Replace("-", "");
                    if (hash != item.Value)
                        throw new InvalidOperationException("Lobby code differs from verified build at RVA0x" +
                            item.Key.ToString("X"));
                }

            lobbyCodeValidated = true;
        }

        // Filled from the read-only 98745 lobby capture; each function is checked before use.
        static readonly Dictionary<long, string> LobbyCodeHashes = new Dictionary<long, string>
        {
            {
                0x22B5140,
                "7A5F6A637DEE23E8019A0A2B198B5559F4F847A6DCA9B9B0D5AA102782CA1A07"
            },
            {
                0x232EED0,
                "23C28416FBC22D751EE115E1C8F680651ADB47D0EBC7F3A7A1DDB099F53311C0"
            },
            {
                0x116FAA0,
                "AACF6E5323BEC6E720D3B8A644EFB2495E58FCC2EBF1D63A75C30F95CE62ABD9"
            },
            {
                0x1170870,
                "9E4D74A9D9151921B8CC27989F8197CD0438A0AB6ACCFD653AB2EF27811C5A2D"
            },
            {
                0x232FB00,
                "7574E44F53B8734AFA46010964DFB30C4F9D24495401739FFB8981705366DCDD"
            },
            {
                0x2335CC0,
                "EB77D74A74351E77CB4BA353E8790B4228F08C07B2651BBE8CE8FCEE84AFF2CC"
            },
            {
                0x115E6E0,
                "D060445814D24634805E9664399F63A05413AFFA615A8F2C56B9EDD1F7F15FC6"
            },
            {
                0x232F480,
                "E6CA321ABBB3A9D18B22E4C07BFC6BF1077CD62B133A8A0E8EEB9B39A851CD7B"
            },
            {
                0x22DB060,
                "7C4BA93C1DA135B45E3CDC594238C01EB39B2B03B498460F3E20DAEC8BE9551D"
            },
            {
                0x218F600,
                "51F95B8D1FC51EB8F47A6D0FE96FD38E23CA49CC854617830BE7EE147431BF64"
            }
        };
        static uint? LobbyControl(byte[] attributes)
        {
            for (int at = 0; at + 0x98 <= attributes.Length; at += 0x98)
                if (BitConverter.ToUInt32(attributes, at) == 999 && BitConverter.ToUInt32(attributes, at + 4) == 500)
                    return BitConverter.ToUInt32(attributes, at + 8);
            return null;
        }

        internal static uint PresenceHash(uint value)
        {
            uint h = 0x811C9DC5;
            for (int i = 0; i < 4; i++)
            {
                h = unchecked((h ^ (byte)(value >> (i * 8))) * 0x1000193);
            }

            return h | 0x80000000;
        }

        internal static byte[] PresencePayload(Func<long, int, byte[]> read, long cache, uint presenceId, uint field,
            int kind, int maximum)
        {
            byte[] map = read(cache + 0x88, 24);
            long table = BitConverter.ToInt64(map, 0);
            ulong capacity = BitConverter.ToUInt64(map, 16);
            if (table < 0x10000 || capacity == 0 || capacity > 65536 || (capacity & (capacity - 1)) != 0)
                return null;
            uint hash = PresenceHash(presenceId);
            long properties = 0;
            for (ulong i = 0; i < 128 && i < capacity; i++)
            {
                byte[] entry = read(table + (long)(((hash + i) & (capacity - 1)) * 24), 24);
                uint stored = BitConverter.ToUInt32(entry, 0);
                if (stored == 0)
                    return null;
                if (stored == hash && BitConverter.ToUInt32(entry, 4) == presenceId)
                {
                    properties = BitConverter.ToInt64(entry, 8);
                    break;
                }
            }

            if (properties < 0x10000)
                return null;
            map = read(properties + 0x10, 24);
            table = BitConverter.ToInt64(map, 0);
            capacity = BitConverter.ToUInt64(map, 16);
            if (table < 0x10000 || capacity == 0 || capacity > 4096 || (capacity & (capacity - 1)) != 0)
                return null;
            hash = PresenceHash(field);
            for (ulong i = 0; i < 128 && i < capacity; i++)
            {
                byte[] entry = read(table + (long)(((hash + i) & (capacity - 1)) * 16), 16);
                uint stored = BitConverter.ToUInt32(entry, 0);
                if (stored == 0)
                    return null;
                if (stored != hash || BitConverter.ToUInt32(entry, 4) != field)
                    continue;
                long value = BitConverter.ToInt64(entry, 8);
                if (value < 0x10000)
                    return null;
                byte[] header = read(value, 32);
                long data = BitConverter.ToInt64(header, 8), length = BitConverter.ToInt64(header, 16);
                if (BitConverter.ToInt32(header, 0) != kind || data < 0x10000 || length < 1 || length > maximum)
                    return null;
                byte[] payload = read(data, (int)length), after = read(value, 32);
                for (int n = 0; n < 32; n++)
                    if (header[n] != after[n])
                        return null;
                return payload;
            }

            return null;
        }

        internal static string PresenceString(byte[] payload)
        {
            if (payload == null || payload.Length < 17)
                return null;
            ulong length = BitConverter.ToUInt64(payload, 0), capacity = BitConverter.ToUInt64(payload, 8);
            if (length < 1 || length > 256 || capacity < length || capacity > 512 || 16 + (long)length > payload.Length)
                return null;
            try
            {
                return new UTF8Encoding(false, true).GetString(payload, 16, (int)length).TrimEnd('\0');
            }
            catch (DecoderFallbackException)
            {
                return null;
            }
        }

        internal static string CanonicalToon(byte[] bytes)
        {
            if (bytes == null || bytes.Length != 24)
                return "";
            uint region = BitConverter.ToUInt32(bytes, 0), program = BitConverter.ToUInt32(bytes, 4),
                realm = BitConverter.ToUInt32(bytes, 8);
            ulong id = BitConverter.ToUInt64(bytes, 16);
            return program == 0x5332 && region > 0 && region <= 99 && realm > 0 && realm <= 65535 &&
                id > 0 ? region + "-S2-" + realm + "-" + id : "";
        }

        void ResolvePendingPresence(LobbyMember member, long lobby)
        {
            if (!member.Pending)
                return;
            long pointer = member.MemberPointer;
            uint id = U32(pointer);
            if (id == 0)
                return;
            long root = I64(imageBase + 0x7907E10);
            if (root < 0x10000)
                return;
            long cache = I64(root + 0x70);
            if (cache < 0x10000)
                return;
            Func<long, int, byte[]> reader = delegate (long address, int count)
            {
                return Read(address, count);
            };
            byte[] identity = PresencePayload(reader, cache, id, 0x10019, 22, 24);
            string handleValue = CanonicalToon(identity);
            string name = null;
            try
            {
                name = PresenceString(PresencePayload(reader, cache, id, 0x1000A, 13, 528));
                if (string.IsNullOrEmpty(name))
                {
                    long profile = I64(pointer + 0x18);
                    if (profile >= 0x10000)
                    {
                        byte[] text = Read(profile + 0x138, 128);
                        int length = Array.IndexOf(text, (byte)0);
                        if (length > 0 && I64(pointer + 0x18) == profile)
                            try
                            {
                                name = new UTF8Encoding(false, true).GetString(text, 0, length);
                            }
                            catch (DecoderFallbackException)
                            {
                            }
                    }
                }

                if (string.IsNullOrEmpty(name))
                {
                    string tag = PresenceString(PresencePayload(reader, cache, id, 0x1001E, 25, 128));
                    if (!string.IsNullOrEmpty(tag))
                        name = tag + " (BattleTag)";
                }
            }
            catch (Win32Exception)
            {
            }

            if (U32(pointer) != id || I64(lobby + 0x90 + member.Slot * 0x1B8 + 0x28) != pointer)
                return;
            if (!string.IsNullOrEmpty(handleValue))
            {
                member.Handle = handleValue;
                member.Identity = identity;
            }

            if (!string.IsNullOrEmpty(name))
                member.Name = name;
        }

        internal static LobbyMember ParseLobbyMember(byte[] state, int slot, uint? control, uint human, uint open,
            int local, int host)
        {
            int at = 0x90 + slot * 0x1B8;
            long member = BitConverter.ToInt64(state, at + 0x28);
            bool pending = state[at + 0x34] == 1;
            if (member < 0x10000 || BitConverter.ToInt32(state, at) != slot || control == open || (!pending &&
                control != human))
                return null;
            uint region = BitConverter.ToUInt32(state, at + 0x38), program = BitConverter.ToUInt32(state, at + 0x3C),
                realm = BitConverter.ToUInt32(state, at + 0x40);
            ulong id = BitConverter.ToUInt64(state, at + 0x48);
            bool known = program == 0x5332 && region > 0 && region <= 99 && realm > 0 && realm <= 65535 && id > 0;
            if (!known && !pending)
                return null;
            string name = pending ? "Loading…" : "Name pending";
            ulong length = BitConverter.ToUInt64(state, at + 0x6C), capacity = BitConverter.ToUInt64(state, at + 0x74);
            if (length > 0 && length <= 256 && capacity >= length && capacity <= 300)
            {
                try
                {
                    name = new UTF8Encoding(false, true).GetString(state, at + 0x7C, (int)length).TrimEnd('\0');
                }
                catch (DecoderFallbackException)
                {
                }
            }

            var identity = new byte[24];
            Buffer.BlockCopy(state, at + 0x38, identity, 0, 24);
            return new LobbyMember
            {
                Slot = slot,
                Name = name,
                Handle = known ? region + "-S2-" + realm + "-" + id : "",
                IsSelf = slot == local,
                IsHost = slot == host,
                Pending = pending,
                MemberPointer = member,
                Identity = identity
            };
        }

        LobbySnapshot ReadLobby()
        {
            if (handle == IntPtr.Zero || process == null || process.HasExited ||
                (uint)(Environment.TickCount - lobbyConnectTick) >= 250)
            {
                Connect();
                lobbyConnectTick = Environment.TickCount;
            }

            ValidateLobbyCode();
            var result = new LobbySnapshot
            {
                ProcessId = process.Id,
                Status = "Waiting for a lobby."
            };
            if (Read(imageBase + 0x3E87059, 1)[0] != 0)
            {
                result.Status = "Match active. Lobby actions suspended.";
                return result;
            }

            long service = I64(imageBase + 0x5A8F248);
            if (service < 0x10000)
                return result;
            long lobby = I64(service + 0x60);
            if (lobby < 0x10000)
                return result;
            byte[] state = Read(lobby, 0x1F00);
            int local = BitConverter.ToInt32(state, 0x48), host = BitConverter.ToInt32(state, 0x4C);
            uint flags = BitConverter.ToUInt32(state, 0x1EC8), count = BitConverter.ToUInt32(state, 0x88),
                human = U32(imageBase + 0x5A9E4E0);
            if (count != 16 || local < 0 || local >= 16 || host < 0 || host >= 16 || (flags & 3) != 2)
            {
                result.Status = "Lobby unavailable or starting. Actions suspended.";
                return result;
            }

            for (int i = 0; i < 16; i++)
            {
                int at = 0x90 + i * 0x1B8;
                if (BitConverter.ToInt64(state, at + 0x28) < 0x10000)
                    continue;
                uint attrs = BitConverter.ToUInt32(state, at + 8);
                long attrPointer = BitConverter.ToInt64(state, at + 0x18);
                uint? control = null;
                try
                {
                    if (attrs > 0 && attrs <= 128 && attrPointer >= 0x10000)
                        control = LobbyControl(Read(attrPointer, (int)attrs * 0x98));
                }
                catch (Win32Exception)
                {
                }

                var member = ParseLobbyMember(state, i, control, human, U32(imageBase + 0x5A9E4A4), local, host);
                if (member != null)
                {
                    try
                    {
                        ResolvePendingPresence(member, lobby);
                    }
                    catch (Win32Exception)
                    {
                    }

                    result.Members.Add(member);
                }
            }

            if (I64(imageBase + 0x5A8F248) != service || I64(service + 0x60) != lobby || Read(imageBase + 0x3E87059,
                1)[0] != 0 || U32(lobby + 0x48) != (uint)local || U32(lobby + 0x4C) != (uint)host ||
                (U32(lobby + 0x1EC8) & 3) != 2)
                throw new InvalidOperationException("Lobby changed while reading; retrying next poll.");
            bool self = false, hostFound = false;
            foreach (var member in result.Members)
            {
                self |= member.IsSelf;
                hostFound |= member.IsHost;
            }

            if (!self || !hostFound)
            {
                result.Members.Clear();
                result.Status = "Waiting for complete lobby identities.";
                return result;
            }

            result.Active = true;
            result.IsHost = local == host;
            result.LocalSlot = local;
            result.Service = service;
            result.Lobby = lobby;
            result.Status = result.IsHost ? "Lobby host. Exact handle matching ready." : "Lobby guest. Autokick disabled.";
            return result;
        }

        void AllocateLobbyGuard()
        {
            if (lobbyGuardCode != 0)
                return;
            lobbyGuardCode = Native.VirtualAllocEx(handle, IntPtr.Zero, (UIntPtr)8192, 0x3000, 4).ToInt64();
            if (lobbyGuardCode == 0)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            lobbyGuardData = lobbyGuardCode + 4096;
            lobbyGuardTable = Native.VirtualAllocEx(handle, IntPtr.Zero, (UIntPtr)(8192 * 32), 0x3000, 4).ToInt64();
            if (lobbyGuardTable == 0)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            Write(lobbyGuardCode, LobbyGuardImage.Build(lobbyGuardData));
            uint old;
            if (!Native.VirtualProtectEx(handle, new IntPtr(lobbyGuardCode), (UIntPtr)4096, 0x20, out old) ||
                !Native.FlushInstructionCache(handle, new IntPtr(lobbyGuardCode), (UIntPtr)4096))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var registration = new byte[32];
            Put(registration, 0, lobbyGuardCode + LobbyGuardImage.TableRva);
            Put32(registration, 8, 4);
            Put(registration, 16, lobbyGuardCode);
            Put(registration, 24, Resolve("RtlAddFunctionTable", "ntdll.dll"));
            Write(lobbyGuardData + 0x200, registration);
            QueueLeaf(lobbyGuardCode + LobbyGuardImage.RegisterRva, lobbyGuardData + 0x200);
            var lookup = new byte[48];
            Put(lookup, 0, lobbyGuardCode + LobbyGuardImage.CodeRva);
            Put(lookup, 8, lobbyGuardData + 0x280);
            Put(lookup, 16, Resolve("RtlLookupFunctionEntry", "ntdll.dll"));
            Write(lobbyGuardData + 0x240, lookup);
            QueueLeaf(lobbyGuardCode + LobbyGuardImage.LookupRva, lobbyGuardData + 0x240);
            var wait = Stopwatch.StartNew();
            while (I64(lobbyGuardData + 0x280) != lobbyGuardCode)
            {
                if (wait.ElapsedMilliseconds > 3000)
                {
                    lobbyGuardFaulted = true;
                    throw new TimeoutException("Lobby unwind registration timed out. Reopen the guard before retrying.");
                }

                Thread.Sleep(5);
            }
        }

        internal static byte[] BuildLobbyTable(LobbyBlacklist settings)
        {
            var table = new byte[8192 * 32];
            foreach (var entry in settings.Entries)
            {
                string[] parts = LobbyBlacklist.Normalize(entry.Key).Split('-');
                uint region = uint.Parse(parts[0]), realm = uint.Parse(parts[2]);
                ulong id = ulong.Parse(parts[3]);
                int hash = (int)((id ^ (id >> 32) ^ region ^ realm) & 8191);
                bool placed = false;
                for (int probe = 0; probe < 64; probe++)
                {
                    int at = ((hash + probe) & 8191) * 32;
                    if (BitConverter.ToInt64(table, at) != 0)
                        continue;
                    Put(table, at, unchecked((long)((0x5332UL << 32) | region)));
                    Put(table, at + 8, realm);
                    Put(table, at + 16, unchecked((long)id));
                    placed = true;
                    break;
                }

                if (!placed)
                    throw new InvalidDataException("Too many colliding handles in the fixed blacklist table; autokick disabled.");
            }

            return table;
        }

        void WaitLobbyCallback()
        {
            var wait = Stopwatch.StartNew();
            while (U32(lobbyGuardData + 96) != 0)
            {
                if (wait.ElapsedMilliseconds > 3000)
                {
                    lobbyGuardFaulted = true;
                    throw new TimeoutException("Lobby callback did not quiesce; autokick disabled.");
                }

                Thread.Sleep(2);
            }
        }

        void EnsureFastLobbyGuard(LobbyBlacklist settings, string signature)
        {
            if (lobbyGuardFaulted)
                throw new InvalidOperationException("Lobby action faulted; reopen the guard.");
            try
            {
                AllocateLobbyGuard();
                if (lobbyTimerArmed && signature == lobbyTableSignature && U32(lobbyGuardData) != 0)
                    return;
                if (signature != lobbyTableSignature)
                {
                    Write(lobbyGuardData, new byte[4]);
                    WaitLobbyCallback();
                    byte[] table = BuildLobbyTable(settings);
                    Write(lobbyGuardTable, table);
                    Write(lobbyGuardData + 80, new byte[8]);
                    lobbyTableSignature = signature;
                }

                var control = new byte[40];
                Put32(control, 0, 0);
                Put32(control, 4, unchecked((int)U32(imageBase + 0x5A9E4E0)));
                Put(control, 8, imageBase + 0x5A8F248);
                Put(control, 16, imageBase + 0x3E87059);
                Put(control, 24, lobbyGuardTable);
                Put(control, 32, lobbyGuardCode + LobbyGuardImage.CodeRva);
                // Pause before changing callback pointers; no target allocation grows per tick/join.
                Write(lobbyGuardData, new byte[4]);
                WaitLobbyCallback();
                Write(lobbyGuardData, control);
                Write(lobbyGuardData + 40, BitConverter.GetBytes(imageBase + 0x232FB00));
                Write(lobbyGuardData + 104, BitConverter.GetBytes(lobbyGuardTable + 8192 * 32));
                Write(lobbyGuardData + 112, BitConverter.GetBytes(U32(imageBase + 0x5A9E4A4)));
                Write(lobbyGuardData + 120, BitConverter.GetBytes(imageBase + 0x22DB060));
                if (!lobbyTimerArmed)
                {
                    long request = lobbyGuardData + 0x800;
                    var q = new byte[64];
                    Put(q, 0, Resolve("SetTimer"));
                    Put(q, 8, window.ToInt64());
                    Put(q, 16, lobbyGuardData);
                    Put32(q, 24, 16);
                    Put(q, 32, lobbyGuardCode + LobbyGuardImage.TimerRva);
                    Write(request, q);
                    QueueLeaf(lobbyGuardCode + LobbyGuardImage.InstallRva, request);
                    var wait = Stopwatch.StartNew();
                    while (U32(request + 48) == 0)
                    {
                        if (wait.ElapsedMilliseconds > 3000)
                        {
                            Write(request + 56, BitConverter.GetBytes(1));
                            throw new TimeoutException("Lobby timer install timed out; policy remains disabled.");
                        }

                        Thread.Sleep(5);
                    }

                    if (I64(request + 40) != lobbyGuardData)
                        throw new InvalidOperationException("Lobby UI timer was not installed.");
                    lobbyTimerArmed = true;
                }

                Write(lobbyGuardData, BitConverter.GetBytes(1));
            }
            catch
            {
                lobbyGuardFaulted = true;
                if (lobbyGuardData != 0)
                    try
                    {
                        Write(lobbyGuardData, new byte[4]);
                    }
                    catch
                    {
                    }

                throw;
            }
        }

        void StopFastLobbyGuard()
        {
            if (lobbyGuardCode == 0 || handle == IntPtr.Zero || process == null || process.HasExited)
            {
                lobbyTimerArmed = false;
                return;
            }

            if (!lobbyTimerArmed)
                return;
            Write(lobbyGuardData, new byte[4]);
            long request = lobbyGuardData + 0x880;
            var q = new byte[64];
            Put(q, 0, Resolve("KillTimer"));
            Put(q, 8, window.ToInt64());
            Put(q, 16, lobbyGuardData);
            Write(request, q);
            QueueLeaf(lobbyGuardCode + LobbyGuardImage.KillRva, request);
            var wait = Stopwatch.StartNew();
            while (U32(request + 48) == 0)
            {
                if (wait.ElapsedMilliseconds > 3000)
                {
                    lobbyGuardFaulted = true;
                    throw new TimeoutException("Lobby timer removal timed out; callback policy disabled.");
                }

                Thread.Sleep(5);
            }

            WaitLobbyCallback();
            lobbyTimerArmed = false;
        }

        public string PollLobbyGuard(bool refreshSettings = false)
        {
            try
            {
                var lobby = ReadLobby();
                if (refreshSettings || lobbySettingsCache == null ||
                    (uint)(Environment.TickCount - lobbySettingsReadTick) >= 250)
                {
                    lobbySettingsCache = LobbyBlacklist.Load(LobbyBlacklist.FilePath);
                    lobbyDesiredSignature = string.Join("\n", new List<string>(lobbySettingsCache.Entries.Keys).ToArray());
                    lobbySettingsReadTick = Environment.TickCount;
                }

                var settings = lobbySettingsCache;
                foreach (var member in lobby.Members)
                    member.Blocked = settings.Entries.ContainsKey(member.Handle);
                if (!settings.Enabled || settings.Entries.Count == 0)
                    StopFastLobbyGuard();
                else if (lobby.Active && lobby.IsHost)
                    EnsureFastLobbyGuard(settings, lobbyDesiredSignature);
                else if (lobbyGuardData != 0 && lobbyTableSignature != lobbyDesiredSignature)
                    StopFastLobbyGuard();
                if (lobby.Active && lobby.IsHost && lobbyTimerArmed)
                {
                    uint submitted = U32(lobbyGuardData + 56);
                    lobby.Status += " Autokick armed:16ms UI timer; submitted=" + submitted + ", stale-target skips=" +
                        U32(lobbyGuardData + 60) + ".";
                    if (submitted > 0)
                    {
                        byte[] last = Read(lobbyGuardData + 0x430, 24);
                        lobby.Status += " Last request: " + BitConverter.ToUInt32(last,
                            0) + "-S2-" + BitConverter.ToUInt32(last, 8) + "-" + BitConverter.ToUInt64(last, 16) + ".";
                    }
                }

                return new JavaScriptSerializer().Serialize(lobby);
            }
            catch
            {
                if (lobbyGuardData != 0 && handle != IntPtr.Zero)
                    try
                    {
                        Write(lobbyGuardData, new byte[4]);
                    }
                    catch
                    {
                    }

                throw;
            }
        }

        public string ReadLobbySnapshot()
        {
            return new JavaScriptSerializer().Serialize(ReadLobby());
        }
    }

    static class LobbyGuardProgram
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (Array.IndexOf(args, "--worker") >= 0)
                return WorkerServer.Run(args);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            int target = 0, index = Array.IndexOf(args, "--game-pid");
            if (index >= 0 && (index + 1 >= args.Length || !int.TryParse(args[index + 1], out target) || target <= 0))
                return 2;
            // Keep two standalone windows from editing the same blacklist at once.
            bool created;
            using (var mutex = new Mutex(true, "Local\\SC2LobbyGuard", out created))
            {
                if (!created)
                {
                    MessageBox.Show("Lobby Guard is already open.");
                    return 0;
                }

                Application.Run(new LobbyGuardForm(target));
            }

            return 0;
        }
    }

    sealed class LobbyRosterView : ListView
    {
        public LobbyRosterView()
        {
            DoubleBuffered = true;
        }
    }

    sealed class LobbyGuardForm : Form
    {
        readonly ListView roster = new LobbyRosterView(), blocked = new LobbyRosterView();
        readonly CheckBox enabled = new CheckBox();
        readonly Label state = new Label();
        readonly BackgroundWorker worker = new BackgroundWorker();
        System.Threading.Timer sampler;
        readonly WorkerClient client;
        LobbyBlacklist settings;
        volatile bool closing;
        int pollQueued, reloadSettings;
        public LobbyGuardForm(int target)
        {
            client = target > 0 ? new WorkerClient("--game-pid", target.ToString()) : new WorkerClient();
            settings = LobbyBlacklist.Load(LobbyBlacklist.FilePath);
            Text = "SC2 Lobby Guard";
            ClientSize = new Size(850, 630);
            Font = new Font("Segoe UI", 10);
            StartPosition = FormStartPosition.CenterScreen;
            var help = new Label
            {
                Text = "Lobby players and stable SC2 handles. Select a player to blacklist them.\r\nAutokick runs only while you are host; it waits during matches.",
                AutoSize = true,
                Location = new Point(16, 14)
            };
            Controls.Add(help);
            enabled.Text = "Autokick blacklisted handles when I am host";
            enabled.SetBounds(16, 68, 750, 28);
            enabled.Checked = settings.Enabled;
            enabled.CheckedChanged += delegate
            {
                try
                {
                    settings.Enabled = enabled.Checked;
                    settings.Save(LobbyBlacklist.FilePath);
                    Interlocked.Exchange(ref reloadSettings, 1);
                }
                catch (Exception ex)
                {
                    state.Text = ex.Message;
                }
            };
            Controls.Add(enabled);
            state.SetBounds(16, 102, 818, 44);
            state.Text = "Reading lobby…";
            Controls.Add(state);
            SetupList(roster, 16, 150, 818, 205);
            roster.Columns.Add("Player", 250);
            roster.Columns.Add("SC2 handle", 290);
            roster.Columns.Add("Status", 220);
            var add = new Button
            {
                Text = "Blacklist selected",
                Location = new Point(16, 365),
                Size = new Size(180, 34)
            };
            add.Click += delegate
            {
                if (roster.SelectedItems.Count == 0)
                    return;
                var member = roster.SelectedItems[0].Tag as LobbyMember;
                if (member == null || member.IsSelf || member.IsHost || string.IsNullOrEmpty(member.Handle))
                {
                    state.Text = "Your own/host entry cannot be blacklisted from the lobby list.";
                    return;
                }

                try
                {
                    settings.Entries[member.Handle] = member.Name;
                    settings.Save(LobbyBlacklist.FilePath);
                    Interlocked.Exchange(ref reloadSettings, 1);
                    RefreshBlacklist();
                    state.Text = "Blacklisted " + member.Handle;
                }
                catch (Exception ex)
                {
                    state.Text = ex.Message;
                }
            };
            Controls.Add(add);
            var copy = new Button
            {
                Text = "Copy handle",
                Location = new Point(206, 365),
                Size = new Size(150, 34)
            };
            copy.Click += delegate
            {
                if (roster.SelectedItems.Count > 0)
                {
                    var member = (LobbyMember)roster.SelectedItems[0].Tag;
                    if (!string.IsNullOrEmpty(member.Handle))
                        Clipboard.SetText(member.Handle);
                }
            };
            Controls.Add(copy);
            SetupList(blocked, 16, 412, 818, 145);
            blocked.Columns.Add("Blacklisted SC2 handle", 320);
            blocked.Columns.Add("Last known player name", 440);
            var entry = new TextBox
            {
                Location = new Point(16, 575),
                Size = new Size(295, 28)
            };
            Controls.Add(entry);
            var manual = new Button
            {
                Text = "Add handle",
                Location = new Point(323, 571),
                Size = new Size(140, 34)
            };
            manual.Click += delegate
            {
                try
                {
                    settings.Entries[LobbyBlacklist.Normalize(entry.Text)] = "";
                    settings.Save(LobbyBlacklist.FilePath);
                    Interlocked.Exchange(ref reloadSettings, 1);
                    entry.Clear();
                    RefreshBlacklist();
                }
                catch (Exception ex)
                {
                    state.Text = ex.Message;
                }
            };
            Controls.Add(manual);
            var remove = new Button
            {
                Text = "Remove selected",
                Location = new Point(477, 571),
                Size = new Size(180, 34)
            };
            remove.Click += delegate
            {
                if (blocked.SelectedItems.Count == 0)
                    return;
                try
                {
                    settings.Entries.Remove(blocked.SelectedItems[0].Text);
                    settings.Save(LobbyBlacklist.FilePath);
                    Interlocked.Exchange(ref reloadSettings, 1);
                    RefreshBlacklist();
                }
                catch (Exception ex)
                {
                    state.Text = ex.Message;
                }
            };
            Controls.Add(remove);
            worker.DoWork += delegate (object sender, DoWorkEventArgs e)
            {
                client.Command((bool)e.Argument ? "LOBBYREFRESH" : "LOBBYPOLL");
                e.Result = new JavaScriptSerializer().Deserialize<LobbySnapshot>(client.LastResult);
            };
            worker.RunWorkerCompleted += delegate (object sender, RunWorkerCompletedEventArgs e)
            {
                if (closing)
                    return;
                if (e.Error != null)
                {
                    SetStatus(e.Error.Message);
                }
                else
                {
                    var snapshot = (LobbySnapshot)e.Result;
                    SetStatus("PID " + snapshot.ProcessId + ": " + snapshot.Status);
                    UpdateRoster(roster, snapshot.Members);
                }
            };
            Shown += delegate
            {
                RefreshBlacklist();
                worker.RunWorkerAsync(true);
                sampler = new System.Threading.Timer(QueuePoll, null, 10, 10);
            };
            // Let the current refresh finish before disposing the worker it uses.
            FormClosing += delegate (object sender, FormClosingEventArgs e)
            {
                if (worker.IsBusy)
                {
                    e.Cancel = true;
                    SetStatus("Waiting for the current lobby operation.");
                }
                else
                {
                    closing = true;
                    if (sampler != null)
                        sampler.Change(Timeout.Infinite, Timeout.Infinite);
                }
            };
            FormClosed += delegate
            {
                if (sampler != null)
                    sampler.Dispose();
                client.Dispose();
            };
        }

        void SetStatus(string text)
        {
            if (state.Text != text)
                state.Text = text;
        }

        // If a refresh is already queued or running, let the next timer tick try again.
        void QueuePoll(object unused)
        {
            if (closing || Interlocked.CompareExchange(ref pollQueued, 1, 0) != 0)
                return;
            try
            {
                BeginInvoke((System.Action)delegate
                {
                    Interlocked.Exchange(ref pollQueued, 0);
                    if (!closing && !worker.IsBusy)
                        worker.RunWorkerAsync(Interlocked.Exchange(ref reloadSettings, 0) != 0);
                });
            }
            catch (InvalidOperationException)
            {
                Interlocked.Exchange(ref pollQueued, 0);
            }
        }

        static string RowKey(LobbyMember member)
        {
            return string.IsNullOrEmpty(member.Handle)
                ? "pending:" + member.Slot + ":" + member.MemberPointer
                : member.Handle;
        }

        internal static bool UpdateRoster(ListView list, IList<LobbyMember> members)
        {
            var wanted = new HashSet<ListViewItem>();
            var ordered = new List<ListViewItem>();
            var changed = new List<ListViewItem>();
            bool different = false, sort = false;
            ListViewItem top = list.IsHandleCreated ? list.TopItem : null;
            foreach (var member in members)
            {
                ListViewItem row = null;
                string key = RowKey(member);
                // Reuse the row as a player loads so the selection and scroll do not jump.
                foreach (ListViewItem candidate in list.Items)
                {
                    var previous = candidate.Tag as LobbyMember;
                    if (previous != null && !wanted.Contains(candidate) && (RowKey(previous) == key ||
                        (string.IsNullOrEmpty(previous.Handle) && previous.Slot == member.Slot &&
                        previous.MemberPointer == member.MemberPointer)))
                    {
                        row = candidate;
                        break;
                    }
                }

                string[] cells =
                {
                    member.Name,
                    member.Handle,
                    MemberStatus(member)
                };
                if (row == null)
                {
                    row = new ListViewItem(cells);
                    different = sort = true;
                }
                else
                {
                    var previous = (LobbyMember)row.Tag;
                    if (previous.Slot != member.Slot)
                        sort = true;
                    for (int i = 0; i < 3; i++)
                        if (row.SubItems[i].Text != cells[i])
                        {
                            if (!changed.Contains(row))
                                changed.Add(row);
                            different = true;
                        }
                }

                row.Tag = member;
                wanted.Add(row);
                ordered.Add(row);
            }

            if (list.Items.Count != wanted.Count)
                different = true;
            foreach (ListViewItem row in list.Items)
                if (!wanted.Contains(row))
                {
                    different = sort = true;
                    break;
                }

            // Polling is frequent; skip redraws when the visible roster is unchanged.
            if (!different && !sort)
                return false;
            list.BeginUpdate();
            try
            {
                for (int i = list.Items.Count - 1; i >= 0; i--)
                    if (!wanted.Contains(list.Items[i]))
                        list.Items.RemoveAt(i);
                foreach (var row in ordered)
                {
                    var member = (LobbyMember)row.Tag;
                    if (row.ListView == null)
                        list.Items.Add(row);
                    if (changed.Contains(row))
                    {
                        row.SubItems[0].Text = member.Name;
                        row.SubItems[1].Text = member.Handle;
                        row.SubItems[2].Text = MemberStatus(member);
                    }
                }

                if (sort)
                {
                    list.ListViewItemSorter = new LobbySlotComparer();
                    list.Sort();
                    list.ListViewItemSorter = null;
                }

                if (top != null && top.ListView == list && list.IsHandleCreated && list.TopItem != top)
                    list.TopItem = top;
            }
            finally
            {
                list.EndUpdate();
            }

            return true;
        }

        sealed class LobbySlotComparer : System.Collections.IComparer
        {
            public int Compare(object a, object b)
            {
                return ((LobbyMember)((ListViewItem)a).Tag).Slot.CompareTo(((LobbyMember)((ListViewItem)b).Tag).Slot);
            }
        }

        void SetupList(ListView list, int x, int y, int w, int h)
        {
            list.SetBounds(x, y, w, h);
            list.View = View.Details;
            list.FullRowSelect = true;
            list.HideSelection = false;
            list.MultiSelect = false;
            Controls.Add(list);
        }

        static string MemberStatus(LobbyMember member)
        {
            return (member.IsSelf ? "You / " + (member.IsHost ? "host" : "guest") :
                    member.IsHost ? "Host" :
                    member.Blocked ? "Blacklisted" : "Player") +
                   (member.Pending ? " / Loading" : "");
        }

        void RefreshBlacklist()
        {
            blocked.Items.Clear();
            foreach (var entry in settings.Entries)
                blocked.Items.Add(new ListViewItem(new[] { entry.Key, entry.Value }));
        }
    }
}
