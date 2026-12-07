using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using StringBuilder = System.Text.StringBuilder;
using System.Windows.Forms;

namespace CivisLink;

internal static class WindowsDesktop
{
    public static bool IsInteractiveDesktop()
    {
        const uint desktopReadObjects = 1;
        const int userObjectName = 2;
        IntPtr desktop = OpenInputDesktop(0, false, desktopReadObjects);
        if (desktop == IntPtr.Zero) return false;
        try
        {
            var name = new StringBuilder(128);
            return GetUserObjectInformation(desktop, userObjectName, name, 256, out _) &&
                name.ToString().Equals("Default", StringComparison.OrdinalIgnoreCase);
        }
        finally { CloseDesktop(desktop); }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr desktop);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetUserObjectInformation(IntPtr handle, int index, StringBuilder buffer, uint size, out uint needed);

    private const int MaxFrameWidth = 1280;
    private const int MaxFrameHeight = 720;
    private const int MaxJpegBytes = 512 * 1024;
    private static readonly long[] JpegQualities = [74L, 55L, 36L];
    private static readonly ImageCodecInfo JpegEncoder =
        Array.Find(ImageCodecInfo.GetImageEncoders(), codec => codec.FormatID == ImageFormat.Jpeg.Guid)
        ?? throw new InvalidOperationException("Windows JPEG encoder is unavailable.");

    private const uint InputMouse = 0;
    private const uint InputKeyboard = 1;
    private const uint MouseMove = 0x0001;
    private const uint MouseLeftDown = 0x0002;
    private const uint MouseLeftUp = 0x0004;
    private const uint MouseRightDown = 0x0008;
    private const uint MouseRightUp = 0x0010;
    private const uint MouseMiddleDown = 0x0020;
    private const uint MouseMiddleUp = 0x0040;
    private const uint MouseVirtualDesktop = 0x4000;
    private const uint MouseAbsolute = 0x8000;
    private const uint KeyExtended = 0x0001;
    private const uint KeyUp = 0x0002;

    public static byte[] CaptureJpeg()
    {
        Rectangle bounds = PrimaryBounds();
        using var source = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppRgb);
        using (Graphics capture = Graphics.FromImage(source))
        {
            capture.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size, CopyPixelOperation.SourceCopy);
        }

        double scale = Math.Min(1, Math.Min((double)MaxFrameWidth / bounds.Width, (double)MaxFrameHeight / bounds.Height));
        int width = Math.Max(1, (int)Math.Round(bounds.Width * scale));
        int height = Math.Max(1, (int)Math.Round(bounds.Height * scale));
        using var encoded = new MemoryStream();

        for (int attempt = 0; attempt < 4; attempt++)
        {
            using var frame = new Bitmap(width, height, PixelFormat.Format24bppRgb);
            using (Graphics resize = Graphics.FromImage(frame))
            {
                resize.InterpolationMode = InterpolationMode.HighQualityBilinear;
                resize.DrawImage(source, new Rectangle(0, 0, width, height));
            }

            foreach (long quality in JpegQualities)
            {
                encoded.SetLength(0);
                encoded.Position = 0;
                using var settings = new EncoderParameters(1);
                settings.Param[0] = new EncoderParameter(Encoder.Quality, quality);
                frame.Save(encoded, JpegEncoder, settings);
                if (encoded.Length <= MaxJpegBytes)
                {
                    return encoded.ToArray();
                }
            }

            width = Math.Max(1, width / 2);
            height = Math.Max(1, height / 2);
        }

        throw new InvalidOperationException("Could not encode the desktop within the JPEG size limit.");
    }

    public static void MovePointer(double x, double y)
    {
        Send(PointerMove(x, y));
    }

    public static void Click(double x, double y, int button, bool down)
    {
        uint flags = (button, down) switch
        {
            (0, true) => MouseLeftDown,
            (0, false) => MouseLeftUp,
            (1, true) => MouseMiddleDown,
            (1, false) => MouseMiddleUp,
            (2, true) => MouseRightDown,
            (2, false) => MouseRightUp,
            _ => throw new ArgumentOutOfRangeException(nameof(button)),
        };
        Send(PointerMove(x, y), MouseEvent(0, 0, flags));
    }

    public static void Key(int virtualKey, bool down)
    {
        if (virtualKey is < 0x08 or > 0xFE)
        {
            throw new ArgumentOutOfRangeException(nameof(virtualKey));
        }

        uint flags = down ? 0 : KeyUp;
        if (virtualKey is 0x21 or 0x22 or 0x23 or 0x24 or 0x25 or 0x26 or 0x27 or 0x28
            or 0x2C or 0x2D or 0x2E or 0x5B or 0x5C or 0x5D or 0x6F or 0x90 or 0xA3 or 0xA5)
        {
            flags |= KeyExtended;
        }

        Send(new Input
        {
            Type = InputKeyboard,
            Data = new InputData
            {
                Keyboard = new KeyboardInput { VirtualKey = (ushort)virtualKey, Flags = flags },
            },
        });
    }

    private static Rectangle PrimaryBounds()
    {
        Rectangle bounds = Screen.PrimaryScreen?.Bounds ?? Rectangle.Empty;
        if (bounds.Width < 1 || bounds.Height < 1)
        {
            throw new InvalidOperationException("No interactive primary display is available.");
        }
        return bounds;
    }

    private static Input PointerMove(double x, double y)
    {
        if (!double.IsFinite(x) || x < 0 || x > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(x));
        }
        if (!double.IsFinite(y) || y < 0 || y > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(y));
        }

        Rectangle primary = PrimaryBounds();
        Rectangle virtualBounds = SystemInformation.VirtualScreen;
        int pixelX = primary.Left + (int)Math.Round(x * (primary.Width - 1));
        int pixelY = primary.Top + (int)Math.Round(y * (primary.Height - 1));
        return MouseEvent(
            AbsoluteCoordinate(pixelX, virtualBounds.Left, virtualBounds.Width),
            AbsoluteCoordinate(pixelY, virtualBounds.Top, virtualBounds.Height),
            MouseMove | MouseAbsolute | MouseVirtualDesktop);
    }

    private static int AbsoluteCoordinate(int pixel, int origin, int extent) =>
        Math.Clamp((int)((pixel - origin + 0.5) * 65536 / Math.Max(1, extent)), 0, 65535);

    private static Input MouseEvent(int x, int y, uint flags) => new()
    {
        Type = InputMouse,
        Data = new InputData { Mouse = new MouseInput { X = x, Y = y, Flags = flags } },
    };

    private static void Send(params Input[] inputs)
    {
        // Windows may refuse input when the target has a higher integrity level.
        // Leave that decision to Windows and never retry with elevated privileges.
        _ = SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<Input>());
    }

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern uint SendInput(uint count, [In] Input[] inputs, int inputSize);

    [StructLayout(LayoutKind.Sequential)]
    private struct Input
    {
        public uint Type;
        public InputData Data;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct InputData
    {
        [FieldOffset(0)] public MouseInput Mouse;
        [FieldOffset(0)] public KeyboardInput Keyboard;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MouseInput
    {
        public int X;
        public int Y;
        public uint MouseData;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyboardInput
    {
        public ushort VirtualKey;
        public ushort ScanCode;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }
}
