using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CivisLink;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args is ["--verify", var route, var result])
        {
            try
            {
                LinkSession.VerifyAsync(new Uri(route)).GetAwaiter().GetResult();
                File.WriteAllText(result, "PASS: host proof, attended consent, unattended authorization, credential rejection, local screen capture, encrypted frame and bidirectional payload.");
                return 0;
            }
            catch (Exception exception)
            {
                File.WriteAllText(result, $"FAIL: {exception.GetType().Name}: {exception.Message}");
                return 1;
            }
        }
        bool startAtLogin = args is ["--unattended"];
        if (startAtLogin && UnattendedSettings.LoadOrNull() is null) return 0;
        using var oneInstance = new Mutex(true, @"Local\CivisGIS-CivisLink", out bool ownsMutex);
        if (!ownsMutex) return 0;
        ApplicationConfiguration.Initialize();
        Application.Run(new LinkWindow(startAtLogin));
        return 0;
    }
}

internal sealed class LinkSession(Wire wire, SecureWire channel) : IDisposable
{
    public static readonly Uri PublicRelay = new("wss://olly-esprimod757.tail00d1ad.ts.net:8443/civis-unattended/ws");
    private readonly SemaphoreSlim sending = new(1, 1);
    public static readonly byte[] Approval = "Civis Link: sessione autorizzata"u8.ToArray();

    public static async Task<JsonElement> ReadSignal(Wire wire, CancellationToken token)
    {
        var message = await wire.ReceiveAsync(token);
        if (message?.Json is not JsonElement json || json.ValueKind != JsonValueKind.Object)
            throw new IOException("Olly ha chiuso la connessione.");
        if (Kind(json) == "error")
            throw new IOException("Il PC non è raggiungibile o la richiesta è stata rifiutata.");
        return json;
    }

    public static string Kind(JsonElement json) => json.GetProperty("type").GetString() ?? "";
    public static byte[] Bytes(JsonElement json, string property) => json.GetProperty(property).GetBytesFromBase64();

    public static async Task<(string Id, byte[] Epoch)> RegisterAsync(Wire wire, ECDiffieHellman key, CancellationToken token)
    {
        var publicKey = key.ExportSubjectPublicKeyInfo();
        var id = SecureWire.DeviceId(publicKey);
        var epoch = RandomNumberGenerator.GetBytes(16);
        await wire.SendJsonAsync(new { type = "host", id, publicKey, epoch }, token);
        var challenge = await ReadSignal(wire, token);
        if (Kind(challenge) != "challenge") throw new IOException("Olly non ha presentato una verifica di identità.");
        using var verifier = ECDiffieHellman.Create();
        var verifierKey = Bytes(challenge, "publicKey");
        var nonce = Bytes(challenge, "nonce");
        if (verifierKey.Length != 91 || nonce.Length != 32)
            throw new CryptographicException("Verifica di registrazione non valida.");
        verifier.ImportSubjectPublicKeyInfo(verifierKey, out int consumed);
        if (consumed != verifierKey.Length || verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new CryptographicException("Chiave del relay non valida.");
        using var publicVerifier = verifier.PublicKey;
        var secret = key.DeriveRawSecretAgreement(publicVerifier);
        try { await wire.SendJsonAsync(new { type = "hostProof", proof = HMACSHA256.HashData(secret, nonce) }, token); }
        finally { CryptographicOperations.ZeroMemory(secret); }
        if (Kind(await ReadSignal(wire, token)) != "hosting") throw new IOException("Olly non ha registrato il computer.");
        return (id, epoch);
    }

    public static async Task<SecureWire> RequestAsync(Wire wire, string id, string code, string name, CancellationToken token)
    {
        await wire.SendJsonAsync(new { type = "lookup", id }, token);
        var lookup = await ReadSignal(wire, token);
        if (Kind(lookup) != "hostKey") throw new IOException("Il PC non è disponibile.");
        var peerKey = Bytes(lookup, "publicKey");
        if (SecureWire.DeviceId(peerKey) != id) throw new CryptographicException("Identità del PC non valida.");
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var secure = SecureWire.Create(key, peerKey, false, Bytes(lookup, "epoch"));
        try
        {
            var proof = secure.Seal(JsonSerializer.SerializeToUtf8Bytes(new { code, name }));
            await wire.SendJsonAsync(new { type = "join", publicKey = key.ExportSubjectPublicKeyInfo(), proof }, token);
            while (true)
            {
                var response = await ReadSignal(wire, token);
                if (Kind(response) == "waiting") continue;
                if (Kind(response) != "ready" || !secure.Open(Bytes(response, "proof")).AsSpan().SequenceEqual(Approval))
                    throw new CryptographicException("Conferma del PC non valida.");
                return secure;
            }
        }
        catch { secure.Dispose(); throw; }
    }

    public static async Task<SecureWire> AwaitApprovalAsync(Wire wire, ECDiffieHellman key, byte[] epoch,
        string code, Func<string, bool> ask, CancellationToken token, bool unattended = false)
    {
        int failures = 0;
        using var expiry = CancellationTokenSource.CreateLinkedTokenSource(token);
        if (!unattended) expiry.CancelAfter(TimeSpan.FromMinutes(10));
        token = expiry.Token;
        while (true)
        {
            var signal = await ReadSignal(wire, token);
            if (Kind(signal) != "request") continue;
            SecureWire? secure = null;
            string? name = null;
            try
            {
                secure = SecureWire.Create(key, Bytes(signal, "publicKey"), true, epoch);
                using var proof = JsonDocument.Parse(secure.Open(Bytes(signal, "proof")));
                var supplied = proof.RootElement.GetProperty("code").GetString() ?? "";
                if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(supplied), Encoding.UTF8.GetBytes(code)))
                    name = proof.RootElement.GetProperty("name").GetString();
            }
            catch (Exception ex) when (ex is CryptographicException or JsonException or ArgumentException or
                KeyNotFoundException or InvalidOperationException or FormatException) { }
            try
            {
                if (name is null || secure is null)
                {
                    if (++failures >= 5) throw new IOException("Troppi tentativi. Genera un nuovo codice.");
                }
                else if (ask(CleanLabel(name)))
                {
                    await wire.SendJsonAsync(new { type = "accept", proof = secure.Seal(Approval) }, token);
                    if (Kind(await ReadSignal(wire, token)) != "ready") throw new IOException("Connessione scaduta.");
                    var accepted = secure;
                    secure = null;
                    return accepted;
                }
                await wire.SendJsonAsync(new { type = "reject" }, token);
            }
            finally { secure?.Dispose(); }
        }
    }

    public static string CleanLabel(string label) =>
        string.Concat(label.Where(c => !char.IsControl(c) && System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c)
            != System.Globalization.UnicodeCategory.Format).Take(64));

    public async Task SendAsync(byte type, byte[] data, CancellationToken token)
    {
        var plain = new byte[data.Length + 1];
        plain[0] = type;
        data.CopyTo(plain, 1);
        await sending.WaitAsync(token);
        try { await wire.SendBinaryAsync(channel.Seal(plain), token); }
        finally { sending.Release(); }
    }

    public Task SignalAsync(object signal, CancellationToken token) =>
        SendAsync(2, JsonSerializer.SerializeToUtf8Bytes(signal), token);

    public async Task<byte[]?> ReceiveAsync(CancellationToken token)
    {
        var message = await wire.ReceiveAsync(token);
        if (message is null) return null;
        if (message.Binary is null) throw new IOException("Sessione terminata.");
        var data = channel.Open(message.Binary);
        if (data.Length < 1) throw new IOException("Messaggio vuoto.");
        return data;
    }

    public void Dispose() => channel.Dispose();

    public static async Task VerifyAsync(Uri uri)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var token = timeout.Token;
        using var hostKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        await using var host = await Wire.ConnectAsync(uri, token);
        var (id, epoch) = await RegisterAsync(host, hostKey, token);
        var hostAuth = AwaitApprovalAsync(host, hostKey, epoch, "TESTCODE", _ => true, token);
        await using (var denied = await Wire.ConnectAsync(uri, token))
        {
            try
            {
                using var unexpected = await RequestAsync(denied, id, "BADDCODE", "Verifica", token);
                throw new CryptographicException("Il codice errato è stato accettato.");
            }
            catch (IOException) { }
        }
        await using var viewer = await Wire.ConnectAsync(uri, token);
        var viewerAuth = RequestAsync(viewer, id, "TESTCODE", "Verifica", token);
        await Task.WhenAll(hostAuth, viewerAuth);
        using var a = new LinkSession(host, await hostAuth);
        using var b = new LinkSession(viewer, await viewerAuth);
        var localCapture = WindowsDesktop.CaptureJpeg();
        if (localCapture.Length < 4 || localCapture[0] != 0xff || localCapture[1] != 0xd8) throw new IOException();
        using var sample = new Bitmap(24, 24);
        using var imageBytes = new MemoryStream();
        sample.Save(imageBytes, System.Drawing.Imaging.ImageFormat.Jpeg);
        var jpeg = imageBytes.ToArray();
        await a.SendAsync(1, jpeg, token);
        var frame = await b.ReceiveAsync(token);
        if (frame is null || frame[0] != 1 || !frame.AsSpan(1).SequenceEqual(jpeg)) throw new IOException();
        var testFile = RandomNumberGenerator.GetBytes(65536);
        await b.SendAsync(3, testFile, token);
        var received = await a.ReceiveAsync(token);
        if (received is null || received[0] != 3 || !received.AsSpan(1).SequenceEqual(testFile)) throw new IOException();
        await a.SendAsync(3, testFile, token);
        received = await b.ReceiveAsync(token);
        if (received is null || received[0] != 3 || !received.AsSpan(1).SequenceEqual(testFile)) throw new IOException();
        await VerifyUnattendedAsync(uri, token);
    }

    private static async Task VerifyUnattendedAsync(Uri uri, CancellationToken token)
    {
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        await using var host = await Wire.ConnectAsync(uri, token);
        var (id, epoch) = await RegisterAsync(host, key, token);
        var publicPeer = peer.ExportSubjectPublicKeyInfo();
        var publicHost = key.ExportSubjectPublicKeyInfo();
        using var stale = SecureWire.Create(peer, publicHost, false, RandomNumberGenerator.GetBytes(16));
        using var current = SecureWire.Create(key, publicPeer, true, epoch);
        try
        {
            current.Open(stale.Seal("replay"u8.ToArray()));
            throw new InvalidOperationException("Un messaggio della registrazione precedente è stato accettato.");
        }
        catch (CryptographicException) { }
        var permanent = Convert.ToHexString(RandomNumberGenerator.GetBytes(13));
        var listener = AwaitApprovalAsync(host, key, epoch, permanent, _ => true, token, unattended: true);
        await using var viewer = await Wire.ConnectAsync(uri, token);
        var authorization = RequestAsync(viewer, id, permanent, "Verifica", token);
        await Task.WhenAll(listener, authorization);
        using var a = new LinkSession(host, await listener);
        using var b = new LinkSession(viewer, await authorization);
        var marker = "Civis Link: unattended test"u8.ToArray();
        await a.SendAsync(3, marker, token);
        var record = await b.ReceiveAsync(token);
        if (record is null || record[0] != 3 || !record.AsSpan(1).SequenceEqual(marker)) throw new IOException();
    }
}
