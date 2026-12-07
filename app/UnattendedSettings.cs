using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace CivisLink;

internal static class UnattendedSettings
{
    private const string SettingsPath = @"Software\CivisGIS\Civis Link";
    private const string RunPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string CredentialName = "UnattendedCredential";
    private const string RunName = "Civis Link";
    private const string LockName = @"Local\CivisGIS.CivisLink.UnattendedSettings.v1";
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const int CodeLength = 26;
    private const int MaxBlobLength = 4096;
    private const uint UiForbidden = 0x1;

    public static bool IsPermanentCode(string? code)
    {
        if (code is null || code.Length != CodeLength)
        {
            return false;
        }

        foreach (char symbol in code)
        {
            if (Alphabet.IndexOf(symbol) < 0)
            {
                return false;
            }
        }

        return true;
    }

    public static string? LoadOrNull()
    {
        try
        {
            return WithLock(() =>
            {
                using var run = Registry.CurrentUser.OpenSubKey(RunPath);
                var registered = run?.GetValue(RunName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                if (!string.Equals(registered, StartupCommand(), StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                using var settings = Registry.CurrentUser.OpenSubKey(SettingsPath);
                if (settings?.GetValue(CredentialName) is not byte[] protectedCode ||
                    protectedCode.Length is 0 or > MaxBlobLength)
                {
                    return null;
                }

                byte[] cleartext = Transform(protectedCode, protect: false);
                try
                {
                    string code = Encoding.ASCII.GetString(cleartext);
                    return IsPermanentCode(code) ? code : null;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(cleartext);
                }
            });
        }
        catch (Exception error) when (IsSettingsFailure(error))
        {
            return null;
        }
    }

    public static string Enable() => WithLock(() =>
    {
        string command = StartupCommand();
        string code = string.Create(CodeLength, Alphabet, (characters, alphabet) =>
        {
            foreach (ref char symbol in characters)
            {
                symbol = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
            }
        });

        byte[] cleartext = Encoding.ASCII.GetBytes(code);
        byte[] protectedCode;
        try
        {
            protectedCode = Transform(cleartext, protect: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cleartext);
        }

        using var settings = Registry.CurrentUser.CreateSubKey(SettingsPath) ??
            throw new IOException("Impossibile aprire le impostazioni Civis Link.");
        settings.DeleteValue(CredentialName, throwOnMissingValue: false);
        try
        {
            using var run = Registry.CurrentUser.CreateSubKey(RunPath) ??
                throw new IOException("Impossibile aprire le impostazioni di avvio di Windows.");
            run.SetValue(RunName, command, RegistryValueKind.String);
            settings.SetValue(CredentialName, protectedCode, RegistryValueKind.Binary);
            return code;
        }
        catch (Exception error) when (IsSettingsFailure(error))
        {
            try
            {
                ClearRegistration();
            }
            catch (Exception cleanupError) when (IsSettingsFailure(cleanupError))
            {
                throw new IOException("Attivazione non riuscita. Non è stato possibile rimuovere tutte le impostazioni di avvio.",
                    new AggregateException(error, cleanupError));
            }

            throw;
        }
    });

    public static void Disable()
    {
        WithLock(() =>
        {
            ClearRegistration();
            return true;
        });
    }

    private static void ClearRegistration()
    {
        try
        {
            using var settings = Registry.CurrentUser.OpenSubKey(SettingsPath, writable: true);
            settings?.DeleteValue(CredentialName, throwOnMissingValue: false);
        }
        finally
        {
            using var run = Registry.CurrentUser.OpenSubKey(RunPath, writable: true);
            run?.DeleteValue(RunName, throwOnMissingValue: false);
        }
    }

    private static string StartupCommand()
    {
        string? executable = Environment.ProcessPath;
        if (executable is null || !Path.IsPathFullyQualified(executable) ||
            !executable.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(Path.GetFileName(executable), "dotnet.exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException("Avvia l'eseguibile Civis Link da una cartella permanente.");
        }

        string command = $"\"{executable}\" --unattended";
        if (command.Length > 260)
        {
            throw new IOException("Sposta Civis Link in una cartella con un percorso più breve.");
        }

        return command;
    }

    private static T WithLock<T>(Func<T> operation)
    {
        using var mutex = new Mutex(initiallyOwned: false, LockName);
        bool acquired = false;
        try
        {
            try
            {
                acquired = mutex.WaitOne(TimeSpan.FromSeconds(5));
            }
            catch (AbandonedMutexException)
            {
                acquired = true;
            }

            if (!acquired)
            {
                throw new IOException("Le impostazioni Civis Link sono occupate. Riprova.");
            }

            return operation();
        }
        finally
        {
            if (acquired)
            {
                mutex.ReleaseMutex();
            }
        }
    }

    private static bool IsSettingsFailure(Exception error) =>
        error is IOException or UnauthorizedAccessException or SecurityException or CryptographicException or Win32Exception;

    private static byte[] Transform(byte[] input, bool protect)
    {
        var source = new DataBlob { Length = input.Length, Pointer = Marshal.AllocHGlobal(input.Length) };
        DataBlob output = default;
        try
        {
            Marshal.Copy(input, 0, source.Pointer, input.Length);
            bool success = protect
                ? CryptProtectData(ref source, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, out output)
                : CryptUnprotectData(ref source, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, out output);
            if (!success || output.Pointer == IntPtr.Zero || output.Length is <= 0 or > MaxBlobLength)
            {
                throw new CryptographicException("Protezione Windows del codice di accesso non riuscita.");
            }

            var result = new byte[output.Length];
            Marshal.Copy(output.Pointer, result, 0, output.Length);
            return result;
        }
        finally
        {
            ZeroBlob(source);
            Marshal.FreeHGlobal(source.Pointer);
            if (output.Pointer != IntPtr.Zero)
            {
                ZeroBlob(output);
                LocalFree(output.Pointer);
            }
        }
    }

    private static void ZeroBlob(DataBlob blob)
    {
        for (int index = 0; index < blob.Length; index++)
        {
            Marshal.WriteByte(blob.Pointer, index, 0);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Length;
        public IntPtr Pointer;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob dataIn, IntPtr description, IntPtr optionalEntropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description, IntPtr optionalEntropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob dataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr pointer);
}
