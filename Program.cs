// LAN chat over raw UDP sockets (Lab 3). No server: every copy is a peer.
//
// Sockets (see control question 5):
//   mc : bound to 0.0.0.0:<chat port>, SO_REUSEADDR, SO_BROADCAST.
//        Carries the general channel and the control messages (hello / hb / bye).
//        Everything on it is sent as a BROADCAST to the broadcast address of every
//        active IPv4 network of this computer (e.g. 172.20.10.15 on a phone hotspot).
//   uc : bound to 0.0.0.0:<ephemeral port>. Unique per peer, so it is the peer's own
//        "private address". Carries private messages, hello answers ("ack") and "taken".
//
// Usage: dotnet run -- <name> <port> [passphrase]
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

class Msg
{
    [JsonPropertyName("t")] public string? T { get; set; }     // hello|ack|hb|bye|taken|msg|pm
    [JsonPropertyName("id")] public string? Id { get; set; }   // unique id of the sender peer
    [JsonPropertyName("name")] public string? Name { get; set; }
    [JsonPropertyName("port")] public int Port { get; set; }   // sender's private (unicast) port
    [JsonPropertyName("to")] public string? To { get; set; }
    [JsonPropertyName("text")] public string? Text { get; set; } // plaintext (general / unencrypted pm)
    [JsonPropertyName("n")] public string? Nonce { get; set; }   // base64, AES-GCM nonce
    [JsonPropertyName("c")] public string? Cipher { get; set; }  // base64, ciphertext
    [JsonPropertyName("g")] public string? Tag { get; set; }     // base64, GCM auth tag
}

class Peer
{
    public string Id = "", Name = "";
    public IPEndPoint Ep = null!;   // where its private messages go
    public DateTime LastSeen;
}

static class Program
{
    const int MaxText = 500, MaxDatagram = 1400, MaxName = 20;
    static readonly JsonSerializerOptions Json = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    static string name = "", myId = Guid.NewGuid().ToString("N");
    static int port, ucPort;
    static Socket mc = null!, uc = null!;
    static List<IPEndPoint> targets = new();   // broadcast endpoints of the general channel
    static byte[]? key;
    static volatile bool joined, taken;
    static readonly ConcurrentDictionary<string, Peer> peers = new();
    static readonly object consoleLock = new(), logLock = new();
    static StreamWriter log = null!;

    static int Main(string[] args)
    {
        if (args.Length < 2 || !int.TryParse(args[1], out port) || port is < 1024 or > 65535)
        { Console.WriteLine("Usage: LanChat <name> <port 1024-65535> [passphrase]"); return 1; }
        name = args[0];
        if (!ValidName(name)) { Console.WriteLine($"Name must be 1-{MaxName} chars, no spaces/control chars."); return 1; }
        if (args.Length >= 3 && args[2].Length > 0)
            // Key derivation (PBKDF2-HMAC-SHA256, 200k iterations) -> same 256-bit key on every peer.
            key = Rfc2898DeriveBytes.Pbkdf2(args[2], Encoding.UTF8.GetBytes("lanchat-lab3-salt"), 200_000, HashAlgorithmName.SHA256, 32);

        log = new StreamWriter($"chat-{name}-{port}.log", append: true) { AutoFlush = true };

        // General channel socket: shared port, broadcast allowed.
        mc = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        mc.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        mc.EnableBroadcast = true;
        mc.Bind(new IPEndPoint(IPAddress.Any, port));

        // Private socket: its own ephemeral port.
        uc = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        uc.Bind(new IPEndPoint(IPAddress.Any, 0));
        ucPort = ((IPEndPoint)uc.LocalEndPoint!).Port;

        // Windows: ICMP "port unreachable" would otherwise make ReceiveFrom throw.
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            foreach (var s in new[] { mc, uc }) s.IOControl(-1744830452, new byte[] { 0 }, null);

        targets = BuildTargets();
        Log("INFO", new IPEndPoint(IPAddress.Any, port), "broadcast targets: " + string.Join(", ", targets.Select(t => t.Address)), 0);

        new Thread(() => Receiver(mc, true)) { IsBackground = true }.Start();
        new Thread(() => Receiver(uc, false)) { IsBackground = true }.Start();

        // --- join: announce, wait for answers (and for a possible "taken") ---
        SendGroup(new Msg { T = "hello", Id = myId, Name = name, Port = ucPort });
        Thread.Sleep(1200);
        if (taken) { Print($"The name '{name}' is already in use. Choose another one."); return 2; }
        joined = true;
        Print($"Joined as {name} (chat port {port}, private port {ucPort}, encryption {(key != null ? "ON" : "OFF")}). Commands: /msg name text, /users, /quit");
        PrintUsers();

        new Thread(Maintenance) { IsBackground = true }.Start();

        string? line;
        while ((line = Console.ReadLine()) != null)
        {
            line = line.Trim();
            if (line.Length == 0) continue;
            if (!line.StartsWith('/')) SendGeneral(line);
            else if (line == "/quit") break;
            else if (line == "/users") PrintUsers();
            else if (line.StartsWith("/msg ")) SendPrivate(line);
            else Print("Unknown command.");
        }
        SendGroup(new Msg { T = "bye", Id = myId, Name = name, Port = ucPort });
        log.Dispose();
        return 0;
    }

    // ---------------- sending ----------------

    // One broadcast address per active IPv4 network (e.g. 172.20.10.15 on an iPhone hotspot).
    // Sending to the directed broadcast address of each network is more reliable than
    // 255.255.255.255, which some systems send out of the wrong adapter.
    static List<IPEndPoint> BuildTargets()
    {
        var list = new List<IPEndPoint>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask == null) continue;
                var ip = ua.Address.GetAddressBytes();
                if (ip[0] == 169 && ip[1] == 254) continue;              // link-local, not a real network
                var mask = ua.IPv4Mask.GetAddressBytes();
                var b = new byte[4];
                for (int i = 0; i < 4; i++) b[i] = (byte)(ip[i] | ~mask[i]);
                var ep = new IPEndPoint(new IPAddress(b), port);
                if (!list.Any(x => x.Address.Equals(ep.Address))) list.Add(ep);
            }
        }
        if (list.Count == 0) list.Add(new IPEndPoint(IPAddress.Broadcast, port));
        return list;
    }

    // Send one message to the general channel: one datagram per active network.
    static bool SendGroup(Msg m)
    {
        bool any = false;
        foreach (var t in targets) any |= Send(mc, t, m);
        return any;
    }

    static bool Send(Socket s, EndPoint ep, Msg m)
    {
        var data = JsonSerializer.SerializeToUtf8Bytes(m, Json);
        if (data.Length > MaxDatagram) { Log("DROP", ep, m.T + "(too big to send)", data.Length); return false; }
        try { s.SendTo(data, ep); Log("SEND", ep, m.T!, data.Length); return true; }
        catch (SocketException e) { Log("DROP", ep, $"{m.T}(send error {e.SocketErrorCode})", data.Length); return false; }
    }

    static void SendGeneral(string text)
    {
        if (text.Length > MaxText) { Print($"Message too long ({text.Length} > {MaxText})."); return; }
        if (SendGroup(new Msg { T = "msg", Id = myId, Name = name, Port = ucPort, Text = text }))
            Print($"[general] {name}: {text}");          // our own echo is ignored on receive (same Id)
        else Print("Message could not be sent.");
    }

    static void SendPrivate(string line)
    {
        var parts = line.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3) { Print("Usage: /msg name text"); return; }
        string to = parts[1], text = parts[2];
        if (text.Length > MaxText) { Print($"Message too long ({text.Length} > {MaxText})."); return; }
        var peer = peers.Values.FirstOrDefault(p => p.Name == to);
        if (peer == null) { Print($"Error: '{to}' is not online."); return; }

        var m = new Msg { T = "pm", Id = myId, Name = name, Port = ucPort, To = to };
        if (key == null) m.Text = text;
        else
        {
            // AES-256-GCM, a fresh random 96-bit nonce for EVERY message; sender+receiver names are authenticated (AAD).
            var plain = Encoding.UTF8.GetBytes(text);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ct = new byte[plain.Length];
            var tag = new byte[16];
            using var gcm = new AesGcm(key, 16);
            gcm.Encrypt(nonce, plain, ct, tag, Aad(name, to));
            m.Nonce = Convert.ToBase64String(nonce);
            m.Cipher = Convert.ToBase64String(ct);
            m.Tag = Convert.ToBase64String(tag);
        }
        if (Send(uc, peer.Ep, m)) Print($"[private] (to {to}) {name}: {text}");
        else Print("Message could not be sent (too long once encrypted?).");
    }

    static byte[] Aad(string from, string to) => Encoding.UTF8.GetBytes(from + "\n" + to);

    // ---------------- receiving ----------------

    static void Receiver(Socket sock, bool isGroup)
    {
        var buf = new byte[65536];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        while (true)
        {
            int n;
            EndPoint from = any;
            try { n = sock.ReceiveFrom(buf, ref from); }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            try { Handle(buf, n, (IPEndPoint)from, isGroup); }
            catch (Exception e) { Log("DROP", from, "error: " + e.GetType().Name, n); } // never crash on bad input
        }
    }

    static void Handle(byte[] buf, int n, IPEndPoint from, bool isGroup)
    {
        if (n > MaxDatagram) { Log("DROP", from, "too big", n); return; }
        Msg? m;
        try { m = JsonSerializer.Deserialize<Msg>(new ReadOnlySpan<byte>(buf, 0, n), Json); }
        catch (JsonException) { Log("DROP", from, "not a chat message", n); return; }
        if (m?.T == null || m.Id is not { Length: > 0 and <= 64 } || !ValidName(m.Name))
        { Log("DROP", from, "invalid message", n); return; }

        // Allowed kinds per socket
        bool ok = isGroup ? m.T is "hello" or "hb" or "bye" or "msg"
                          : m.T is "ack" or "taken" or "pm";
        if (!ok) { Log("DROP", from, $"{m.T} on wrong channel", n); return; }
        if (m.Id == myId) return;                       // our own datagram coming back (broadcast loopback)

        Log("RECV", from, m.T, n);
        var ep = new IPEndPoint(from.Address, m.Port);

        switch (m.T)
        {
            case "hello":
                if (m.Name == name)
                {   // same name: whoever is already joined wins; if both are joining, lower id wins
                    if (joined || string.CompareOrdinal(myId, m.Id) < 0)
                        Send(uc, ep, new Msg { T = "taken", Id = myId, Name = name, Port = ucPort });
                    return;
                }
                if (!ValidPort(m.Port)) { Log("DROP", from, "bad port", n); return; }
                Upsert(m, ep, announce: true);
                Send(uc, ep, new Msg { T = "ack", Id = myId, Name = name, Port = ucPort });
                break;
            case "ack":
                if (ValidPort(m.Port) && m.Name != name) Upsert(m, ep, announce: false);
                break;
            case "hb":
                if (ValidPort(m.Port) && m.Name != name) Upsert(m, ep, announce: true);
                break;
            case "taken":
                if (!joined && m.Name == name) taken = true;
                break;
            case "bye":
                if (peers.TryRemove(m.Id, out var gone)) Print($"* {gone.Name} left the chat");
                break;
            case "msg":
                if (string.IsNullOrEmpty(m.Text) || m.Text.Length > MaxText) { Log("DROP", from, "bad text", n); return; }
                Print($"[general] {m.Name}: {m.Text}");
                break;
            case "pm":
                if (m.To != name) { Log("DROP", from, "pm for someone else", n); return; }
                string? text = Decrypt(m);
                if (text == null) { Log("DROP", from, "pm failed authentication/decoding", n); return; }
                if (text.Length > MaxText) { Log("DROP", from, "pm too long", n); return; }
                Print($"[private] {m.Name}: {text}");
                break;
        }
    }

    static string? Decrypt(Msg m)
    {
        if (key == null) return m.Text;
        if (m.Nonce == null || m.Cipher == null || m.Tag == null) return null;   // plaintext pm refused when we use a key
        try
        {
            var nonce = Convert.FromBase64String(m.Nonce);
            var ct = Convert.FromBase64String(m.Cipher);
            var tag = Convert.FromBase64String(m.Tag);
            if (nonce.Length != 12 || tag.Length != 16) return null;
            var plain = new byte[ct.Length];
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(nonce, ct, tag, plain, Aad(m.Name!, name));  // throws if tampered or wrong key
            return Encoding.UTF8.GetString(plain);
        }
        catch (Exception e) when (e is CryptographicException or FormatException) { return null; }
    }

    // ---------------- peers ----------------

    static void Upsert(Msg m, IPEndPoint ep, bool announce)
    {
        if (peers.Values.Any(p => p.Name == m.Name && p.Id != m.Id)) return;  // name already taken by another peer
        bool isNew = false;
        var p = peers.GetOrAdd(m.Id!, _ => { isNew = true; return new Peer { Id = m.Id!, Name = m.Name! }; });
        p.Ep = ep;
        p.LastSeen = DateTime.UtcNow;
        if (isNew && announce) Print($"* {p.Name} joined the chat");
    }

    static void Maintenance()
    {
        int tick = 0;
        while (true)
        {
            Thread.Sleep(1000);
            if (++tick % 5 == 0) SendGroup(new Msg { T = "hb", Id = myId, Name = name, Port = ucPort });
            foreach (var p in peers.Values)
                if ((DateTime.UtcNow - p.LastSeen).TotalSeconds > 15 && peers.TryRemove(p.Id, out _))
                    Print($"* {p.Name} left the chat (timeout)");
        }
    }

    static void PrintUsers()
    {
        var sb = new StringBuilder($"Online ({peers.Count + 1}):\n  {name} (you)");
        foreach (var p in peers.Values.OrderBy(p => p.Name)) sb.Append($"\n  {p.Name}  {p.Ep}");
        Print(sb.ToString());
    }

    // ---------------- helpers ----------------

    static bool ValidName(string? s) =>
        s != null && s.Length is >= 1 and <= MaxName && s.All(c => !char.IsWhiteSpace(c) && !char.IsControl(c));
    static bool ValidPort(int p) => p is >= 1 and <= 65535;

    static void Print(string s) { lock (consoleLock) Console.WriteLine(s); }

    static void Log(string dir, EndPoint ep, string kind, int size)
    {
        lock (logLock)
            log.WriteLine($"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {dir,-4} {ep} {kind} {size}B");
    }
}