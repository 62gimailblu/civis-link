using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace CivisLink;

internal sealed partial class LinkWindow : Form
{
    private static readonly Color Navy = ColorTranslator.FromHtml("#101D36");
    private static readonly Color Gold = ColorTranslator.FromHtml("#E7BF69");
    private readonly TextBox remoteId = new() { Width = 260, PlaceholderText = "ID del PC remoto", AccessibleName = "ID del PC remoto" };
    private readonly TextBox remoteCode = new() { Width = 140, PlaceholderText = "Codice temporaneo", AccessibleName = "Codice temporaneo", UseSystemPasswordChar = true };
    private readonly TextBox currentId = new() { ReadOnly = true, Width = 280, AccessibleName = "Il tuo ID" };
    private readonly TextBox currentCode = new() { ReadOnly = true, Width = 145, AccessibleName = "Il tuo codice temporaneo" };
    private readonly Button hostButton = Button("Ricevi assistenza");
    private readonly Button joinButton = Button("Collegati");
    private readonly Button endButton = Button("Termina");
    private readonly Button fileButton = Button("Invia file");
    private readonly Button saveButton = Button("Salva PC");
    private readonly Button shareButton = Button("Copia ID e codice");
    private readonly ComboBox savedPcs = new() { Width = 180, DropDownStyle = ComboBoxStyle.DropDownList, AccessibleName = "PC salvati" };
    private readonly Label status = new() { AutoSize = true, ForeColor = Color.White };
    private readonly Preview preview = new() { Dock = DockStyle.Fill, BackColor = ColorTranslator.FromHtml("#071326"), SizeMode = PictureBoxSizeMode.Zoom, TabStop = true, AccessibleName = "Schermo remoto" };
    private readonly HashSet<int> heldKeys = [];
    private readonly HashSet<int> heldButtons = [];
    private CancellationTokenSource? active;
    private CancellationTokenSource? unattendedRun;
    private LinkSession? session;
    private bool viewer;
    private string? connectedId;
    private int mouseX, mouseY;
    private long nextMove;

    public LinkWindow(bool startAtLogin = false)
    {
        Text = "Civis Link | Assistenza remota";
        Width = 1110; Height = 750; MinimumSize = new Size(990, 530);
        StartPosition = FormStartPosition.CenterScreen;
        KeyPreview = true;
        BackColor = Navy;
        Font = new Font("Segoe UI", 10);
        var icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        if (icon is not null) Icon = icon;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(18), ColumnCount = 1, RowCount = 5 };
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 41));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 41));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
        layout.Controls.Add(new Label { Text = "Civis Link", Font = new Font("Segoe UI", 24, FontStyle.Bold), ForeColor = Gold, AutoSize = true }, 0, 0);
        layout.Controls.Add(Row(hostButton, Label("Il tuo ID"), currentId, Label("Codice"), currentCode, shareButton, unattendedButton), 0, 1);
        layout.Controls.Add(Row(savedPcs, remoteId, remoteCode, joinButton, saveButton, fileButton, endButton), 0, 2);
        layout.Controls.Add(preview, 0, 3);
        layout.Controls.Add(status, 0, 4);
        Controls.Add(layout);

        hostButton.Click += async (_, _) => await RunAsync(false);
        joinButton.Click += async (_, _) => await RunAsync(true);
        endButton.Click += (_, _) => StopHosting();
        fileButton.Click += async (_, _) => await OfferFileAsync();
        saveButton.Click += (_, _) => SavePeer();
        shareButton.Click += (_, _) =>
        {
            if (currentCode.Text.Length == 0) return;
            try
            {
                Clipboard.SetText($"CIVIS {currentId.Text} {currentCode.Text}");
                SetStatus("ID e codice copiati. Comunicali solo alla persona che ti assisterà.");
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                SetStatus("Appunti non disponibili. Usa l’ID e il codice mostrati.");
            }
        };
        currentCode.TextChanged += (_, _) => shareButton.Enabled = currentCode.Text.Length != 0;
        shareButton.Enabled = false;
        remoteId.TextChanged += (_, _) =>
        {
            var shared = Regex.Match(remoteId.Text, @"^CIVIS\s+([0-9a-f-]{24,27})\s+([2-9A-HJ-NP-Z]{8})\s*$",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            if (!shared.Success) return;
            remoteId.Text = shared.Groups[1].Value;
            remoteCode.Text = shared.Groups[2].Value;
        };
        savedPcs.SelectedIndexChanged += (_, _) =>
        {
            if (savedPcs.SelectedItem is SavedPeer peer) { remoteId.Text = peer.Id; remoteCode.Clear(); }
        };
        FormClosing += (_, _) => StopHosting();
        preview.MouseMove += async (_, e) =>
        {
            long now = Environment.TickCount64;
            if (nextMove > now || !TryPoint(e.Location, out var x, out var y)) return;
            nextMove = now + 40;
            await SendInputAsync(new { kind = "move", x, y });
        };
        preview.MouseDown += async (_, e) =>
        {
            if (!TryPoint(e.Location, out var x, out var y) || ButtonIndex(e.Button) is not int button) return;
            preview.Focus();
            await SendInputAsync(new { kind = "click", x, y, button, down = true });
        };
        preview.MouseUp += async (_, e) =>
        {
            if (ButtonIndex(e.Button) is not int button) return;
            if (!TryPoint(e.Location, out var x, out var y)) { x = mouseX / 10000d; y = mouseY / 10000d; }
            await SendInputAsync(new { kind = "click", x, y, button, down = false });
        };
        preview.KeyDown += async (_, e) => { e.SuppressKeyPress = true; await SendInputAsync(new { kind = "key", key = e.KeyValue, down = true }); };
        preview.KeyUp += async (_, e) => { e.SuppressKeyPress = true; await SendInputAsync(new { kind = "key", key = e.KeyValue, down = false }); };
        preview.LostFocus += async (_, _) => await SendInputAsync(new { kind = "release" });
        LoadPeers();
        SetupUnattendedUi(startAtLogin);
        UpdateButtons();
        SetStatus("Per condividere il tuo schermo premi Ricevi assistenza.");
    }

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var row = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
        row.Controls.AddRange(controls);
        return row;
    }

    private static Label Label(string value) =>
        new() { Text = value, ForeColor = Color.White, AutoSize = true, Margin = new Padding(6, 8, 0, 0) };

    private static Button Button(string value) =>
        new() { Text = value, AutoSize = true, BackColor = Gold, ForeColor = Navy, FlatStyle = FlatStyle.Flat };

    private void SetStatus(string value) { if (!IsDisposed) status.Text = value; }

    private void UpdateButtons()
    {
        bool idle = active is null && unattendedRun is null;
        hostButton.Enabled = joinButton.Enabled = remoteId.Enabled = remoteCode.Enabled = idle;
        unattendedButton.Enabled = idle;
        savedPcs.Enabled = idle && savedPcs.Items.Count != 0;
        endButton.Enabled = !idle;
        fileButton.Enabled = session is not null;
        saveButton.Enabled = connectedId is not null && session is not null;
    }

    private void StopHosting()
    {
        unattendedRun?.Cancel();
        active?.Cancel();
    }

    private async Task RunUnattendedAsync(string permanentCode)
    {
        if (unattendedRun is not null || !UnattendedSettings.IsPermanentCode(permanentCode)) return;
        using var lifetime = new CancellationTokenSource();
        unattendedRun = lifetime;
        UpdateButtons();
        try
        {
            while (!lifetime.IsCancellationRequested)
            {
                if (!string.Equals(UnattendedSettings.LoadOrNull(), permanentCode, StringComparison.Ordinal)) break;
                await RunAsync(false, permanentCode, lifetime.Token);
                if (lifetime.IsCancellationRequested) break;
                SetStatus("Accesso non presidiato. Ripristino della disponibilità in corso…");
                await Task.Delay(TimeSpan.FromSeconds(4), lifetime.Token);
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        finally
        {
            unattendedRun = null;
            if (!IsDisposed) { UpdateButtons(); SetStatus("Disponibilità non presidiata terminata."); }
        }
    }

    private const string SavedPeersPath = @"Software\CivisGIS\Civis Link\PC";
    private sealed record SavedPeer(string Id, string Name)
    {
        public override string ToString() => Name;
    }

    private void LoadPeers()
    {
        savedPcs.Items.Clear();
        try
        {
            using var registry = Registry.CurrentUser.OpenSubKey(SavedPeersPath);
            if (registry is null) return;
            var peers = registry.GetValueNames()
                .Where(id => Regex.IsMatch(id, "^[a-f0-9]{24}$"))
                .Select(id => new SavedPeer(id, registry.GetValue(id) as string ?? id))
                .OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase);
            foreach (var peer in peers) savedPcs.Items.Add(peer);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
    }

    private void SavePeer()
    {
        if (connectedId is not string id) return;
        using var dialog = new Form { Text = "Salva PC", StartPosition = FormStartPosition.CenterParent,
            ClientSize = new Size(380, 105), FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false };
        var field = new TextBox { PlaceholderText = "Nome del PC", MaxLength = 64, Width = 330, AccessibleName = "Nome del PC" };
        field.Text = savedPcs.Items.OfType<SavedPeer>().FirstOrDefault(peer => peer.Id == id)?.Name ?? "";
        var save = new Button { Text = "Salva", AutoSize = true, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Annulla", AutoSize = true, DialogResult = DialogResult.Cancel };
        var rows = new FlowLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), FlowDirection = FlowDirection.TopDown };
        var actions = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        actions.Controls.AddRange([save, cancel]);
        rows.Controls.Add(field); rows.Controls.Add(actions);
        dialog.Controls.Add(rows);
        dialog.AcceptButton = save; dialog.CancelButton = cancel;
        if (dialog.ShowDialog(this) != DialogResult.OK || string.IsNullOrWhiteSpace(field.Text)) return;
        try
        {
            using var registry = Registry.CurrentUser.CreateSubKey(SavedPeersPath);
            registry.SetValue(id, LinkSession.CleanLabel(field.Text.Trim()), RegistryValueKind.String);
            LoadPeers();
            SetStatus("PC salvato nella rubrica di questo computer.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            SetStatus("Windows non ha permesso di salvare la rubrica.");
        }
    }

    private static ECDiffieHellman CreateHostKey()
    {
        const string keyName = "CivisLinkHost-v1";
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        using var key = CngKey.Exists(keyName, provider)
            ? CngKey.Open(keyName, provider)
            : CngKey.Create(CngAlgorithm.ECDiffieHellmanP256, keyName, new CngKeyCreationParameters
                { Provider = provider, KeyUsage = CngKeyUsages.KeyAgreement });
        return new ECDiffieHellmanCng(key);
    }

    private static string NewCode() => string.Create(8, "23456789ABCDEFGHJKLMNPQRSTUVWXYZ",
        (chars, alphabet) =>
        {
            for (int i = 0; i < chars.Length; ++i) chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        });

    private async Task RunAsync(bool connect, string? permanentCode = null, CancellationToken lifetime = default)
    {
        if (active is not null) return;
        string id = remoteId.Text.Replace("-", "").Trim().ToLowerInvariant();
        string code = remoteCode.Text.Trim().ToUpperInvariant();
        if (connect && (!Regex.IsMatch(id, "^[a-f0-9]{24}$") ||
            (!Regex.IsMatch(code, "^[2-9A-HJ-NP-Z]{8}$") && !UnattendedSettings.IsPermanentCode(code))))
        {
            SetStatus("Inserisci l’ID e il codice che compaiono sul PC remoto.");
            return;
        }
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        active = cancellation;
        viewer = connect;
        UpdateButtons();
        var token = cancellation.Token;
        try
        {
            SetStatus("Connessione sicura a Civis Link…");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            await using var wire = await Wire.ConnectAsync(LinkSession.PublicRelay, timeout.Token);
            SecureWire channel;
            if (connect)
            {
                SetStatus(UnattendedSettings.IsPermanentCode(code) ? "Verifica dell’accesso non presidiato…" : "Attendi l’autorizzazione sul PC remoto…");
                channel = await LinkSession.RequestAsync(wire, id, code, Environment.MachineName, token);
                remoteCode.Clear();
                connectedId = id;
            }
            else
            {
                using var key = CreateHostKey();
                var registered = await LinkSession.RegisterAsync(wire, key, timeout.Token);
                id = registered.Id;
                code = permanentCode ?? NewCode();
                currentId.Text = string.Join("-", Enumerable.Range(0, 4).Select(n => id.Substring(n * 6, 6)));
                if (permanentCode is not null)
                {
                    SetStatus("Accesso non presidiato attivo mentre Windows è sbloccato. Usa Termina per fermarlo.");
                }
                else
                {
                    currentCode.Text = code;
                    SetStatus("Comunica ID e codice alla persona che ti assisterà. Il codice scade dopo dieci minuti.");
                }
                channel = await LinkSession.AwaitApprovalAsync(wire, key, registered.Epoch, code, name =>
                    permanentCode is not null
                        ? WindowsDesktop.IsInteractiveDesktop() && string.Equals(UnattendedSettings.LoadOrNull(), permanentCode, StringComparison.Ordinal)
                        : MessageBox.Show(this, $"Il PC «{name}» chiede di vedere e controllare il tuo schermo. Autorizzi questa sessione?",
                        "Civis Link | Richiesta di assistenza", MessageBoxButtons.YesNo,
                        MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes, token, unattended: permanentCode is not null);
                currentCode.Clear();
            }
            using var connected = new LinkSession(wire, channel);
            session = connected;
            UpdateButtons();
            SetStatus(connect ? "Collegato. Fai clic sull’immagine per usare mouse e tastiera." :
                "Lo schermo è condiviso e il PC remoto può usare mouse e tastiera. Premi Termina per interrompere.");
            var receive = ReceiveAsync(connected, token);
            if (connect) await receive;
            else
            {
                var capture = CaptureAsync(connected, token);
                var first = await Task.WhenAny(receive, capture);
                cancellation.Cancel();
                try { await first; }
                finally
                {
                    try { await Task.WhenAll(receive, capture); }
                    catch (OperationCanceledException) { }
                }
            }
            SetStatus("Sessione terminata.");
        }
        catch (OperationCanceledException) { SetStatus(token.IsCancellationRequested ? "Sessione terminata." : "Tempo scaduto. Avvia un nuovo collegamento."); }
        catch (Exception ex) when (ex is IOException or CryptographicException or JsonException or
            FormatException or ArgumentException or InvalidOperationException or
            System.Net.WebSockets.WebSocketException or System.Net.Http.HttpRequestException or
            System.ComponentModel.Win32Exception or KeyNotFoundException)
        {
            SetStatus(ex is IOException ? ex.Message : "Collegamento interrotto. Verifica Internet e riprova.");
        }
        finally
        {
            cancellation.Cancel();
            session = null;
            connectedId = null;
            ResetFiles();
            try { ReleaseHostInput(); }
            catch (System.ComponentModel.Win32Exception) { }
            if (!IsDisposed)
            {
                currentId.Clear(); currentCode.Clear();
                var old = preview.Image; preview.Image = null; old?.Dispose();
            }
            active = null;
            if (!IsDisposed) UpdateButtons();
        }
    }

    private static async Task CaptureAsync(LinkSession connection, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            if (!WindowsDesktop.IsInteractiveDesktop()) throw new IOException("Windows ha bloccato il desktop.");
            var jpeg = await Task.Run(WindowsDesktop.CaptureJpeg, token);
            await connection.SendAsync(1, jpeg, token);
            await Task.Delay(235, token);
        }
    }

    private async Task ReceiveAsync(LinkSession connection, CancellationToken token)
    {
        while (await connection.ReceiveAsync(token) is byte[] data)
        {
            if (data[0] == 1 && viewer)
            {
                using var stream = new MemoryStream(data, 1, data.Length - 1);
                using var decoded = Image.FromStream(stream);
                if (decoded.Width is < 1 or > 1280 || decoded.Height is < 1 or > 720)
                    throw new IOException("Immagine remota oltre i limiti consentiti.");
                var next = new Bitmap(decoded);
                var old = preview.Image;
                preview.Image = next;
                old?.Dispose();
            }
            else if (data[0] == 2)
            {
                using var json = JsonDocument.Parse(data.AsMemory(1));
                var signal = json.RootElement;
                if (signal.GetProperty("kind").GetString()?.StartsWith("file", StringComparison.Ordinal) == true)
                    await HandleFileSignalAsync(signal, token);
                else if (!viewer) HandleHostInput(signal);
            }
            else if (data[0] == 3) await HandleFileChunkAsync(data.AsMemory(1), token);
        }
    }

    private async Task SendInputAsync(object signal)
    {
        if (!viewer || session is not LinkSession link || active is null) return;
        try { await link.SignalAsync(signal, active.Token); }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or System.Net.WebSockets.WebSocketException) { active?.Cancel(); }
    }

    private void HandleHostInput(JsonElement signal)
    {
        if (!WindowsDesktop.IsInteractiveDesktop()) { active?.Cancel(); return; }
        switch (signal.GetProperty("kind").GetString())
        {
            case "move":
                WindowsDesktop.MovePointer(signal.GetProperty("x").GetDouble(), signal.GetProperty("y").GetDouble());
                break;
            case "click":
                var x = signal.GetProperty("x").GetDouble();
                var y = signal.GetProperty("y").GetDouble();
                var button = signal.GetProperty("button").GetInt32();
                var clickDown = signal.GetProperty("down").GetBoolean();
                WindowsDesktop.Click(x, y, button, clickDown);
                mouseX = (int)(x * 10000); mouseY = (int)(y * 10000);
                if (clickDown) heldButtons.Add(button); else heldButtons.Remove(button);
                break;
            case "key":
                var key = signal.GetProperty("key").GetInt32();
                var keyDown = signal.GetProperty("down").GetBoolean();
                WindowsDesktop.Key(key, keyDown);
                if (keyDown) heldKeys.Add(key); else heldKeys.Remove(key);
                break;
            case "release": ReleaseHostInput(); break;
        }
    }

    private void ReleaseHostInput()
    {
        foreach (var key in heldKeys) WindowsDesktop.Key(key, false);
        foreach (var button in heldButtons) WindowsDesktop.Click(mouseX / 10000d, mouseY / 10000d, button, false);
        heldKeys.Clear();
        heldButtons.Clear();
    }

    private bool TryPoint(Point point, out double x, out double y)
    {
        x = y = 0;
        if (!viewer || preview.Image is not Image image || preview.Width < 1 || preview.Height < 1) return false;
        double scale = Math.Min((double)preview.Width / image.Width, (double)preview.Height / image.Height);
        double width = image.Width * scale, height = image.Height * scale;
        x = (point.X - (preview.Width - width) / 2) / width;
        y = (point.Y - (preview.Height - height) / 2) / height;
        if (x is < 0 or > 1 || y is < 0 or > 1) return false;
        mouseX = (int)(x * 10000); mouseY = (int)(y * 10000);
        return true;
    }

    private static int? ButtonIndex(MouseButtons button) => button switch
        { MouseButtons.Left => 0, MouseButtons.Middle => 1, MouseButtons.Right => 2, _ => null };

    private sealed class Preview : PictureBox
    {
        public Preview() => SetStyle(ControlStyles.Selectable, true);
        protected override bool IsInputKey(Keys keyData) => true;
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (Image is null)
                TextRenderer.DrawText(e.Graphics, "Lo schermo remoto comparirà qui", Font, ClientRectangle,
                    Color.LightGray, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
    }
}
