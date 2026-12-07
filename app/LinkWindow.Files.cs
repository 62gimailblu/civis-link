using System;
using System.IO;
using System.Linq;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace CivisLink;

internal sealed partial class LinkWindow
{
    private const int FileIdBytes = 16;
    private const int FileChunkBytes = 64 * 1024;
    private const long MaximumFileBytes = 64 * 1024 * 1024;
    private OutgoingFile? outgoingFile;
    private IncomingFile? incomingFile;

    private async Task OfferFileAsync()
    {
        if (session is not { } link || active is not { } run || run.IsCancellationRequested)
        {
            SetStatus("Avvia una sessione per inviare un file.");
            return;
        }

        if (outgoingFile is not null)
        {
            SetStatus("Un file è già in preparazione o in invio.");
            return;
        }

        using var picker = new OpenFileDialog
        {
            Title = "Scegli un file da inviare",
            Multiselect = false,
            CheckFileExists = true,
            CheckPathExists = true,
        };
        if (picker.ShowDialog(this) != DialogResult.OK ||
            !ReferenceEquals(session, link) || run.IsCancellationRequested)
        {
            return;
        }

        CancellationToken token = run.Token;
        OutgoingFile? transfer = null;
        try
        {
            var source = new FileStream(picker.FileName, FileMode.Open, FileAccess.Read, FileShare.Read,
                FileChunkBytes, FileOptions.Asynchronous | FileOptions.SequentialScan);
            byte[] identifier = RandomNumberGenerator.GetBytes(FileIdBytes);
            transfer = new OutgoingFile(identifier, Path.GetFileName(picker.FileName), source);
            outgoingFile = transfer;
            long length = source.Length;
            if (length > MaximumFileBytes)
            {
                DropOutgoing(transfer);
                SetStatus("Il file supera il limite di 64 MB.");
                return;
            }

            SetStatus("Verifica del file da inviare…");
            string hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(source, token));
            source.Position = 0;
            transfer.Offered = true;
            await link.SignalAsync(new { kind = "fileOffer", id = transfer.Id, name = transfer.Name, length, hash }, token);
            if (ReferenceEquals(outgoingFile, transfer) && !transfer.Started)
            {
                SetStatus("In attesa che l'altro PC accetti il file.");
            }
        }
        catch (Exception error) when (IsTransferError(error))
        {
            if (transfer is not null)
            {
                DropOutgoing(transfer);
            }

            if (!token.IsCancellationRequested && ReferenceEquals(session, link))
            {
                SetStatus("Impossibile preparare o inviare il file.");
            }
        }
    }

    private async Task HandleFileSignalAsync(JsonElement signal, CancellationToken token)
    {
        if (session is not { } link || !TryReadText(signal, "kind", out string kind) ||
            !TryReadText(signal, "id", out string id) || !IsLowerHex(id, FileIdBytes * 2))
        {
            return;
        }

        switch (kind)
        {
            case "fileOffer":
                await ReceiveFileOfferAsync(link, signal, id, token);
                break;
            case "fileAccept":
                if (outgoingFile is { Offered: true, Started: false } accepted && accepted.Id == id)
                {
                    accepted.Started = true;
                    _ = SendAcceptedFileAsync(link, accepted, token);
                }
                break;
            case "fileReject":
                if (outgoingFile is { } rejected && rejected.Id == id)
                {
                    DropOutgoing(rejected);
                    SetStatus("Il file è stato rifiutato o il trasferimento è stato annullato.");
                }
                else if (incomingFile is { } canceled && canceled.Id == id)
                {
                    DropIncoming(canceled);
                    SetStatus("L'altro PC ha interrotto l'invio.");
                }
                break;
            case "fileEnd":
                if (incomingFile is { } finished && finished.Id == id)
                {
                    await FinishFileAsync(link, finished, token);
                }
                break;
        }
    }

    private async Task ReceiveFileOfferAsync(LinkSession link, JsonElement signal, string id, CancellationToken token)
    {
        if (incomingFile is not null || !TryReadText(signal, "name", out string name) ||
            !TryReadText(signal, "hash", out string hash) || !IsLowerHex(hash, 64) ||
            !signal.TryGetProperty("length", out JsonElement size) || size.ValueKind != JsonValueKind.Number ||
            !size.TryGetInt64(out long length) || length < 0 || length > MaximumFileBytes)
        {
            await RejectFileAsync(link, id, token);
            return;
        }

        using var picker = new SaveFileDialog
        {
            Title = $"Ricevi file ({length:N0} byte)",
            FileName = SafeFileName(name),
            Filter = "Tutti i file (*.*)|*.*",
            OverwritePrompt = false,
            CheckPathExists = true,
            ValidateNames = true,
            RestoreDirectory = true,
        };
        if (picker.ShowDialog(this) != DialogResult.OK)
        {
            await RejectFileAsync(link, id, token);
            return;
        }

        if (token.IsCancellationRequested || !ReferenceEquals(session, link))
        {
            return;
        }

        IncomingFile? transfer = null;
        try
        {
            string target = Path.GetFullPath(picker.FileName);
            if (File.Exists(target) || Directory.Exists(target))
            {
                SetStatus("Esiste già un file con questo nome. Il file in arrivo è stato rifiutato.");
                await RejectFileAsync(link, id, token);
                return;
            }

            string directory = Path.GetDirectoryName(target) ?? throw new IOException("Cartella non valida.");
            string temporary = Path.Combine(directory, $".civis-{Guid.NewGuid():N}.part");
            var destination = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                FileChunkBytes, FileOptions.Asynchronous | FileOptions.SequentialScan);
            transfer = new IncomingFile(id, target, temporary, length, Convert.FromHexString(hash), destination);
            incomingFile = transfer;
            await link.SignalAsync(new { kind = "fileAccept", id }, token);
            SetStatus("Ricezione del file in corso…");
        }
        catch (Exception error) when (IsTransferError(error))
        {
            if (transfer is not null)
            {
                DropIncoming(transfer);
            }

            await RejectFileAsync(link, id, token);
            if (!token.IsCancellationRequested && ReferenceEquals(session, link))
            {
                SetStatus("Impossibile salvare il file nella cartella scelta.");
            }
        }
    }

    private async Task SendAcceptedFileAsync(LinkSession link, OutgoingFile transfer, CancellationToken token)
    {
        try
        {
            SetStatus("Invio del file in corso…");
            var buffer = new byte[FileChunkBytes];
            int count;
            while (ReferenceEquals(outgoingFile, transfer) &&
                (count = await transfer.Source.ReadAsync(buffer, token)) != 0)
            {
                if (!ReferenceEquals(outgoingFile, transfer) || !ReferenceEquals(session, link))
                {
                    return;
                }

                var frame = new byte[FileIdBytes + count];
                transfer.Identifier.CopyTo(frame, 0);
                buffer.AsSpan(0, count).CopyTo(frame.AsSpan(FileIdBytes));
                await link.SendAsync(3, frame, token);
            }

            if (ReferenceEquals(outgoingFile, transfer) && ReferenceEquals(session, link))
            {
                await link.SignalAsync(new { kind = "fileEnd", id = transfer.Id }, token);
                if (ReferenceEquals(outgoingFile, transfer))
                {
                    SetStatus("File trasmesso.");
                }
            }
        }
        catch (Exception error) when (IsTransferError(error))
        {
            if (ReferenceEquals(outgoingFile, transfer) && ReferenceEquals(session, link))
            {
                await RejectFileAsync(link, transfer.Id, token);
                if (!token.IsCancellationRequested)
                {
                    SetStatus("Invio del file interrotto.");
                }
            }
        }
        finally
        {
            DropOutgoing(transfer);
        }
    }

    private async Task HandleFileChunkAsync(ReadOnlyMemory<byte> chunk, CancellationToken token)
    {
        if (session is not { } link || incomingFile is not { } transfer ||
            chunk.Length < FileIdBytes || !chunk.Span[..FileIdBytes].SequenceEqual(transfer.Identifier))
        {
            return;
        }

        ReadOnlyMemory<byte> content = chunk[FileIdBytes..];
        try
        {
            if (content.Length == 0 || content.Length > FileChunkBytes ||
                content.Length > transfer.Length - transfer.Received)
            {
                throw new InvalidDataException("Dimensione della parte non valida.");
            }

            await transfer.Destination.WriteAsync(content, token);
            transfer.Hash.AppendData(content.Span);
            transfer.Received += content.Length;
        }
        catch (Exception error) when (IsTransferError(error))
        {
            DropIncoming(transfer);
            await RejectFileAsync(link, transfer.Id, token);
            if (!token.IsCancellationRequested && ReferenceEquals(session, link))
            {
                SetStatus("Ricezione del file interrotta.");
            }
        }
    }

    private async Task FinishFileAsync(LinkSession link, IncomingFile transfer, CancellationToken token)
    {
        try
        {
            if (transfer.Received != transfer.Length ||
                !CryptographicOperations.FixedTimeEquals(transfer.Hash.GetHashAndReset(), transfer.ExpectedHash))
            {
                throw new InvalidDataException("Verifica del file fallita.");
            }

            await transfer.Destination.FlushAsync(token);
            token.ThrowIfCancellationRequested();
            transfer.Destination.Dispose();
            File.Move(transfer.Temporary, transfer.Target, overwrite: false);
            SetStatus($"File salvato: {Path.GetFileName(transfer.Target)}");
        }
        catch (Exception error) when (IsTransferError(error))
        {
            await RejectFileAsync(link, transfer.Id, token);
            if (!token.IsCancellationRequested && ReferenceEquals(session, link))
            {
                SetStatus("File non salvato. Controlla l'integrità e il nome di destinazione.");
            }
        }
        finally
        {
            DropIncoming(transfer);
        }
    }

    private void ResetFiles()
    {
        if (outgoingFile is { } outgoing)
        {
            DropOutgoing(outgoing);
        }

        if (incomingFile is { } incoming)
        {
            DropIncoming(incoming);
        }
    }

    private void DropOutgoing(OutgoingFile transfer)
    {
        if (!ReferenceEquals(outgoingFile, transfer))
        {
            return;
        }

        outgoingFile = null;
        transfer.Source.Dispose();
    }

    private void DropIncoming(IncomingFile transfer)
    {
        if (!ReferenceEquals(incomingFile, transfer))
        {
            return;
        }

        incomingFile = null;
        transfer.Hash.Dispose();
        try
        {
            transfer.Destination.Dispose();
        }
        catch (IOException)
        {
        }

        try
        {
            File.Delete(transfer.Temporary);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static async Task RejectFileAsync(LinkSession link, string id, CancellationToken token)
    {
        if (token.IsCancellationRequested)
        {
            return;
        }

        try
        {
            await link.SignalAsync(new { kind = "fileReject", id }, token);
        }
        catch (Exception error) when (IsTransferError(error))
        {
        }
    }

    private static bool TryReadText(JsonElement signal, string property, out string value)
    {
        value = string.Empty;
        if (signal.ValueKind != JsonValueKind.Object || !signal.TryGetProperty(property, out JsonElement element) ||
            element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = element.GetString() ?? string.Empty;
        return true;
    }

    private static bool IsLowerHex(string value, int length) =>
        value.Length == length && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static string SafeFileName(string name)
    {
        if (name.Length > 240)
        {
            return "file-ricevuto";
        }

        char[] invalid = Path.GetInvalidFileNameChars();
        string safe = new string(name.Select(character => invalid.Contains(character) ? '_' : character).ToArray())
            .Trim(' ', '.');
        return safe.Length == 0 ? "file-ricevuto" : safe;
    }

    private static bool IsTransferError(Exception error) =>
        error is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException or ArgumentException or
            InvalidOperationException or OperationCanceledException or WebSocketException;

    private sealed class OutgoingFile(byte[] identifier, string name, FileStream source)
    {
        public byte[] Identifier { get; } = identifier;
        public string Id { get; } = Convert.ToHexStringLower(identifier);
        public string Name { get; } = name;
        public FileStream Source { get; } = source;
        public bool Offered { get; set; }
        public bool Started { get; set; }
    }

    private sealed class IncomingFile(string id, string target, string temporary, long length, byte[] expectedHash,
        FileStream destination)
    {
        public string Id { get; } = id;
        public byte[] Identifier { get; } = Convert.FromHexString(id);
        public string Target { get; } = target;
        public string Temporary { get; } = temporary;
        public long Length { get; } = length;
        public byte[] ExpectedHash { get; } = expectedHash;
        public FileStream Destination { get; } = destination;
        public IncrementalHash Hash { get; } = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        public long Received { get; set; }
    }
}
