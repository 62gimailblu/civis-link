using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CivisLink;

internal sealed record WireMessage(JsonElement? Json, byte[]? Binary);

internal sealed class Wire : IAsyncDisposable
{
    internal const int MaximumMessageBytes = 2 * 1024 * 1024;
    private readonly ClientWebSocket socket;
    private readonly SemaphoreSlim sender = new(1, 1);

    private Wire(ClientWebSocket socket) => this.socket = socket;

    public static async Task<Wire> ConnectAsync(Uri uri, CancellationToken ct)
    {
        if (!uri.IsAbsoluteUri || !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            (uri.Scheme != "wss" && !(uri.Scheme == "ws" && uri.IsLoopback)))
        {
            throw new ArgumentException("È richiesto un indirizzo WSS.", nameof(uri));
        }

        var client = new ClientWebSocket();
        try
        {
            await client.ConnectAsync(uri, ct).ConfigureAwait(false);
            return new Wire(client);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public Task SendJsonAsync(object obj, CancellationToken ct) =>
        SendAsync(JsonSerializer.SerializeToUtf8Bytes(obj), WebSocketMessageType.Text, ct);

    public Task SendBinaryAsync(byte[] bytes, CancellationToken ct) =>
        SendAsync(bytes, WebSocketMessageType.Binary, ct);

    private async Task SendAsync(byte[] message, WebSocketMessageType type, CancellationToken ct)
    {
        if (message.Length > MaximumMessageBytes)
        {
            throw new InvalidDataException("Messaggio troppo grande.");
        }

        await sender.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await socket.SendAsync(message.AsMemory(), type, endOfMessage: true, ct).ConfigureAwait(false);
        }
        finally
        {
            sender.Release();
        }
    }

    public async Task<WireMessage?> ReceiveAsync(CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        byte[] chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            ValueWebSocketReceiveResult result;
            do
            {
                result = await socket.ReceiveAsync(chunk.AsMemory(), ct).ConfigureAwait(false);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    return null;
                }

                if (buffer.Length + result.Count > MaximumMessageBytes)
                {
                    throw new InvalidDataException("Messaggio troppo grande.");
                }

                buffer.Write(chunk, 0, result.Count);
            } while (!result.EndOfMessage);

            if (result.MessageType == WebSocketMessageType.Binary)
            {
                return new WireMessage(null, buffer.ToArray());
            }

            using var json = JsonDocument.Parse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length));
            if (json.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Messaggio di servizio non valido.");
            }

            return new WireMessage(json.RootElement.Clone(), null);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }
    }

    public ValueTask DisposeAsync()
    {
        socket.Dispose();
        return ValueTask.CompletedTask;
    }
}

internal sealed class SecureWire : IDisposable
{
    private const int HeaderSize = sizeof(ulong);
    private const int TagSize = 16;
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int PublicKeySize = 91;
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const uint HostToController = 0x484f5354;
    private const uint ControllerToHost = 0x4354524c;
    internal const int MaximumPlaintextBytes = Wire.MaximumMessageBytes - HeaderSize - TagSize;

    private readonly AesGcm outgoing;
    private readonly AesGcm incoming;
    private readonly uint outgoingDirection;
    private readonly uint incomingDirection;
    private readonly object outgoingLock = new();
    private readonly object incomingLock = new();
    private ulong outgoingSequence;
    private ulong incomingSequence;
    private bool disposed;

    private SecureWire(ReadOnlySpan<byte> keys, bool isHost)
    {
        ReadOnlySpan<byte> hostKey = keys[..KeySize];
        ReadOnlySpan<byte> controllerKey = keys[KeySize..];
        outgoing = new AesGcm(isHost ? hostKey : controllerKey, TagSize);
        incoming = new AesGcm(isHost ? controllerKey : hostKey, TagSize);
        outgoingDirection = isHost ? HostToController : ControllerToHost;
        incomingDirection = isHost ? ControllerToHost : HostToController;
    }

    public static string DeviceId(byte[] subjectPublicKeyInfo) =>
        Convert.ToHexStringLower(SHA256.HashData(subjectPublicKeyInfo).AsSpan(0, 12));

    public static SecureWire Create(ECDiffieHellman localKey, byte[] remoteKey, bool isHost, ReadOnlySpan<byte> epoch)
    {
        ValidateCurve(localKey);
        byte[] ownPublicKey = localKey.ExportSubjectPublicKeyInfo();
        if (epoch.Length != 16 || remoteKey.Length != PublicKeySize || ownPublicKey.Length != PublicKeySize ||
            remoteKey.AsSpan().SequenceEqual(ownPublicKey))
        {
            throw new CryptographicException("Chiave pubblica non valida.");
        }

        using var remote = ECDiffieHellman.Create();
        remote.ImportSubjectPublicKeyInfo(remoteKey, out int consumed);
        ValidateCurve(remote);
        if (consumed != remoteKey.Length ||
            !remote.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(remoteKey))
        {
            throw new CryptographicException("Chiave pubblica non valida.");
        }

        Span<byte> transcript = stackalloc byte[PublicKeySize * 2 + 16];
        (isHost ? ownPublicKey : remoteKey).CopyTo(transcript[..PublicKeySize]);
        (isHost ? remoteKey : ownPublicKey).CopyTo(transcript.Slice(PublicKeySize, PublicKeySize));
        epoch.CopyTo(transcript[(PublicKeySize * 2)..]);
        Span<byte> salt = stackalloc byte[KeySize];
        SHA256.HashData(transcript, salt);
        using ECDiffieHellmanPublicKey peerPublicKey = remote.PublicKey;
        byte[] secret = localKey.DeriveRawSecretAgreement(peerPublicKey);
        Span<byte> keys = stackalloc byte[KeySize * 2];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, keys, salt, "Civis Link v2 traffic"u8);
            return new SecureWire(keys, isHost);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    public byte[] Seal(byte[] plaintext)
    {
        if (plaintext.Length > MaximumPlaintextBytes)
        {
            throw new InvalidDataException("Messaggio troppo grande.");
        }

        lock (outgoingLock)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (outgoingSequence == ulong.MaxValue)
            {
                throw new CryptographicException("Limite della sessione raggiunto.");
            }

            var message = new byte[HeaderSize + plaintext.Length + TagSize];
            Span<byte> header = message.AsSpan(0, HeaderSize);
            BinaryPrimitives.WriteUInt64BigEndian(header, outgoingSequence);
            Span<byte> nonce = stackalloc byte[NonceSize];
            WriteNonce(nonce, outgoingDirection, outgoingSequence);
            outgoing.Encrypt(nonce, plaintext, message.AsSpan(HeaderSize, plaintext.Length),
                message.AsSpan(HeaderSize + plaintext.Length), header);
            outgoingSequence++;
            return message;
        }
    }

    public byte[] Open(byte[] ciphertext)
    {
        if (ciphertext.Length < HeaderSize + TagSize || ciphertext.Length > Wire.MaximumMessageBytes)
        {
            throw new CryptographicException("Messaggio cifrato di dimensione non valida.");
        }

        lock (incomingLock)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            ReadOnlySpan<byte> header = ciphertext.AsSpan(0, HeaderSize);
            ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(header);
            if (sequence != incomingSequence || incomingSequence == ulong.MaxValue)
            {
                throw new CryptographicException("Messaggio cifrato fuori sequenza.");
            }

            int length = ciphertext.Length - HeaderSize - TagSize;
            var plaintext = new byte[length];
            Span<byte> nonce = stackalloc byte[NonceSize];
            WriteNonce(nonce, incomingDirection, sequence);
            incoming.Decrypt(nonce, ciphertext.AsSpan(HeaderSize, length),
                ciphertext.AsSpan(HeaderSize + length), plaintext, header);
            incomingSequence++;
            return plaintext;
        }
    }

    private static void WriteNonce(Span<byte> nonce, uint direction, ulong sequence)
    {
        BinaryPrimitives.WriteUInt32BigEndian(nonce, direction);
        BinaryPrimitives.WriteUInt64BigEndian(nonce[sizeof(uint)..], sequence);
    }

    private static void ValidateCurve(ECDiffieHellman key)
    {
        if (key.ExportParameters(false).Curve.Oid.Value != P256Oid)
        {
            throw new CryptographicException("Curva della chiave non supportata.");
        }
    }

    public void Dispose()
    {
        lock (outgoingLock)
        lock (incomingLock)
        {
            if (disposed)
            {
                return;
            }

            disposed = true;
            outgoing.Dispose();
            incoming.Dispose();
        }
    }
}
