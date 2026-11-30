using System.Runtime.InteropServices;

namespace GrapeTD.Calls.NTgCalls;

/// <summary>Where NTgCalls should read or write one media stream.</summary>
public enum NTgCallsMediaSourceKind
{
    /// <summary>A platform capture/playback device. An empty input selects the default device.</summary>
    Device,

    /// <summary>A local file containing raw or container media.</summary>
    File,

    /// <summary>A shell command that writes raw frames to stdout.</summary>
    Shell,

    /// <summary>Desktop capture; only valid for a video source.</summary>
    Desktop,
}

/// <summary>Audio capture or playback configuration passed to NTgCalls.</summary>
public sealed class NTgCallsAudioSource
{
    public NTgCallsMediaSourceKind Kind { get; init; } = NTgCallsMediaSourceKind.Device;

    /// <summary>Device name, file path, or shell command, depending on <see cref="Kind"/>.</summary>
    public string Input { get; init; } = "";

    public uint SampleRate { get; init; } = 48_000;

    public byte ChannelCount { get; init; } = 2;

    public bool KeepOpen { get; init; }

    internal void Validate(string name)
    {
        if (Kind == NTgCallsMediaSourceKind.Desktop)
            throw new ArgumentException($"{name} cannot use desktop capture for audio.", name);
        if (Kind is NTgCallsMediaSourceKind.File or NTgCallsMediaSourceKind.Shell &&
            string.IsNullOrWhiteSpace(Input))
            throw new ArgumentException($"{name} requires an input for {Kind}.", name);
        if (SampleRate is < 8_000 or > 192_000)
            throw new ArgumentOutOfRangeException(name, "Sample rate must be 8000..192000.");
        if (ChannelCount is < 1 or > 8)
            throw new ArgumentOutOfRangeException(name, "Channel count must be 1..8.");
    }
}

/// <summary>Video capture configuration passed to NTgCalls.</summary>
public sealed class NTgCallsVideoSource
{
    public NTgCallsMediaSourceKind Kind { get; init; } = NTgCallsMediaSourceKind.Device;

    /// <summary>Device name, file path, shell command, or desktop name.</summary>
    public string Input { get; init; } = "";

    public short Width { get; init; } = 1280;

    public short Height { get; init; } = 720;

    public byte Fps { get; init; } = 30;

    public bool KeepOpen { get; init; }

    internal void Validate(string name)
    {
        if (Kind is NTgCallsMediaSourceKind.File or NTgCallsMediaSourceKind.Shell &&
            string.IsNullOrWhiteSpace(Input))
            throw new ArgumentException($"{name} requires an input for {Kind}.", name);
        if (Width <= 0 || Height <= 0)
            throw new ArgumentOutOfRangeException(name, "Video width and height must be positive.");
        if (Fps == 0)
            throw new ArgumentOutOfRangeException(name, "Video frame rate must be positive.");
    }
}

/// <summary>
/// Media sources for one engine. The defaults use the platform's default microphone, speaker,
/// and camera; no source is created unless the call needs it.
/// </summary>
public sealed class NTgCallsMediaOptions
{
    public NTgCallsAudioSource? Microphone { get; init; } = new();

    public NTgCallsAudioSource? Speaker { get; init; } = new();

    public NTgCallsVideoSource? Camera { get; init; } = new();

    /// <summary>Screen source for group-call presentations. Null disables presenting.</summary>
    public NTgCallsVideoSource? Screen { get; init; }

    /// <summary>Enables bounded delivery of incoming camera and presentation frames from the engine.</summary>
    public bool ReceiveVideo { get; init; }

    internal void Validate()
    {
        Microphone?.Validate(nameof(Microphone));
        Speaker?.Validate(nameof(Speaker));
        Camera?.Validate(nameof(Camera));
        Screen?.Validate(nameof(Screen));
    }
}

/// <summary>Owns the unmanaged UTF-8 strings and description structs for one native call.</summary>
internal sealed unsafe class NTgCallsMediaDescription : IDisposable
{
    private readonly List<IntPtr> _strings = [];
    private readonly List<IntPtr> _blocks = [];

    internal NTgCallsNative.NtgMediaDescription BuildCapture(NTgCallsMediaOptions media, bool video, bool includeScreen) =>
        new()
        {
            Microphone = media.Microphone is null ? IntPtr.Zero : Audio(media.Microphone),
            Camera = video && media.Camera is not null ? Video(media.Camera) : IntPtr.Zero,
            Screen = includeScreen && media.Screen is not null ? Video(media.Screen) : IntPtr.Zero,
        };

    internal NTgCallsNative.NtgMediaDescription BuildPlayback(NTgCallsMediaOptions media) =>
        new()
        {
            // NTgCalls attaches the incoming audio track to the microphone slot in playback mode.
            Microphone = media.Speaker is null ? IntPtr.Zero : Audio(media.Speaker),
            Camera = media.ReceiveVideo ? ExternalVideo() : IntPtr.Zero,
            Screen = media.ReceiveVideo ? ExternalVideo() : IntPtr.Zero,
        };

    // External playback accepts zero dimensions to keep the decoded frame size.
    private IntPtr ExternalVideo() => Alloc(new NTgCallsNative.NtgVideoDescription { MediaSource = 6 });

    private IntPtr Audio(NTgCallsAudioSource source)
    {
        var value = new NTgCallsNative.NtgAudioDescription
        {
            MediaSource = NativeSource(source.Kind),
            SampleRate = source.SampleRate,
            ChannelCount = source.ChannelCount,
            Input = Utf8(source.Input),
            KeepOpen = source.KeepOpen ? (byte)1 : (byte)0,
        };
        return Alloc(value);
    }

    private IntPtr Video(NTgCallsVideoSource source)
    {
        var value = new NTgCallsNative.NtgVideoDescription
        {
            MediaSource = NativeSource(source.Kind),
            Width = source.Width,
            Height = source.Height,
            Fps = source.Fps,
            Input = Utf8(source.Input),
            KeepOpen = source.KeepOpen ? (byte)1 : (byte)0,
        };
        return Alloc(value);
    }

    // Ordinals from the v3.0.7 C header, not the public managed enum or the C++ bit flags.
    private static int NativeSource(NTgCallsMediaSourceKind kind) => kind switch
    {
        NTgCallsMediaSourceKind.File => 1,
        NTgCallsMediaSourceKind.Shell => 2,
        NTgCallsMediaSourceKind.Device => 4,
        NTgCallsMediaSourceKind.Desktop => 5,
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private IntPtr Utf8(string value)
    {
        IntPtr pointer = Marshal.StringToCoTaskMemUTF8(value);
        _strings.Add(pointer);
        return pointer;
    }

    private IntPtr Alloc<T>(T value) where T : unmanaged
    {
        IntPtr pointer = Marshal.AllocCoTaskMem(sizeof(T));
        *(T*)pointer = value;
        _blocks.Add(pointer);
        return pointer;
    }

    public void Dispose()
    {
        foreach (IntPtr pointer in _blocks)
            Marshal.FreeCoTaskMem(pointer);
        foreach (IntPtr pointer in _strings)
            Marshal.FreeCoTaskMem(pointer);
        _blocks.Clear();
        _strings.Clear();
    }
}
