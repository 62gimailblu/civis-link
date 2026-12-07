namespace CivisLink;

internal sealed partial class LinkWindow
{
    private readonly Button unattendedButton = Button("Accesso non presidiato");

    private const string UnattendedScope =
        "Civis Link può avviarsi quando questo utente accede a Windows. " +
        "L’accesso è disponibile mentre la sua sessione rimane aperta e sbloccata. " +
        "La schermata di accesso e la schermata di blocco di Windows restano protette.";

    private void SetupUnattendedUi(bool startAtLogin)
    {
        unattendedButton.Click += async (_, _) => await ConfigureUnattendedAsync();
        if (startAtLogin)
        {
            Shown += async (_, _) =>
            {
                try
                {
                    if (active is null && UnattendedSettings.LoadOrNull() is string code)
                        await RunUnattendedAsync(code);
                }
                catch (Exception ex) when (IsUnattendedSettingsError(ex))
                {
                    SetStatus("Non è stato possibile avviare l’accesso non presidiato.");
                }
            };
        }
    }

    private async Task ConfigureUnattendedAsync()
    {
        if (active is not null) return;

        try
        {
            string? existingCode = UnattendedSettings.LoadOrNull();
            bool enabled = existingCode is not null;
            string message = UnattendedScope + (enabled
                ? "\r\n\r\nL’accesso è configurato. Puoi avviarlo o revocarlo da qui."
                : "\r\n\r\nChi possiede il codice permanente potrà collegarsi senza una conferma locale. Attiva l’accesso solo su un PC che gestisci.");

            var decision = ShowUnattendedDialog(message,
                enabled ? "Avvia adesso" : "Attiva e genera codice",
                enabled ? "Revoca accesso" : null);

            if (decision == DialogResult.No && enabled)
            {
                UnattendedSettings.Disable();
                SetStatus("Accesso non presidiato revocato su questo PC.");
            }
            else if (decision == DialogResult.Yes)
            {
                if (existingCode is string code)
                {
                    await RunUnattendedAsync(code);
                    return;
                }

                string newCode = UnattendedSettings.Enable();
                SetStatus("Accesso non presidiato configurato per questa sessione utente.");
                if (ShowUnattendedDialog(
                        "Conserva il codice permanente e consegnalo solo a chi autorizzi a collegarsi. " +
                        "Per invalidarlo, revoca l’accesso da questa finestra.",
                        "Avvia adesso", codeToDisplay: newCode) == DialogResult.Yes)
                {
                    await RunUnattendedAsync(newCode);
                }
            }
        }
        catch (Exception ex) when (IsUnattendedSettingsError(ex))
        {
            SetStatus("Non è stato possibile modificare l’accesso non presidiato.");
        }
    }

    private DialogResult ShowUnattendedDialog(string message, string primaryText,
        string? revokeText = null, string? codeToDisplay = null)
    {
        using var dialog = new Form
        {
            Text = "Civis Link | Accesso non presidiato",
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            ShowInTaskbar = false,
            ClientSize = new Size(530, 185),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowOnly,
            BackColor = Navy,
            ForeColor = Color.White,
            Font = Font,
        };
        var content = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            Padding = new Padding(18),
        };
        content.Controls.Add(new Label
        {
            Text = message,
            AutoSize = true,
            MaximumSize = new Size(480, 0),
            Margin = new Padding(3, 3, 3, 11),
        });

        var notice = new Label { ForeColor = Gold, AutoSize = true };
        if (codeToDisplay is string secret)
        {
            var codeRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
            var codeField = new TextBox
            {
                Text = secret,
                Width = 260,
                ReadOnly = true,
                AccessibleName = "Codice permanente",
            };
            var copy = Button("Copia codice");
            copy.Click += (_, _) =>
            {
                try
                {
                    Clipboard.SetText(secret);
                    notice.Text = "Codice copiato.";
                }
                catch (System.Runtime.InteropServices.ExternalException)
                {
                    notice.Text = "Appunti non disponibili. Usa il codice mostrato.";
                }
            };
            codeRow.Controls.AddRange([codeField, copy]);
            content.Controls.Add(codeRow);
            content.Controls.Add(notice);
        }

        var choices = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        var primary = Button(primaryText);
        primary.DialogResult = DialogResult.Yes;
        choices.Controls.Add(primary);
        if (revokeText is not null)
        {
            var revoke = Button(revokeText);
            revoke.DialogResult = DialogResult.No;
            choices.Controls.Add(revoke);
        }
        var close = Button("Chiudi");
        close.DialogResult = DialogResult.Cancel;
        choices.Controls.Add(close);
        content.Controls.Add(choices);
        dialog.Controls.Add(content);
        dialog.CancelButton = close;
        dialog.ActiveControl = close;
        return dialog.ShowDialog(this);
    }

    private static bool IsUnattendedSettingsError(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or System.Security.SecurityException
            or System.Security.Cryptography.CryptographicException or InvalidOperationException
            or System.ComponentModel.Win32Exception;
}
