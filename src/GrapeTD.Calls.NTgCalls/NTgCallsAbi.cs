using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace GrapeTD.Calls.NTgCalls;

/// <summary>
/// Pinned C ABI of NTgCalls 3.0.7. The declarations mirror the generated
/// <c>ntgcalls.h</c> shipped in the v3.0.7 release archive; they are intentionally
/// internal and are not a stable managed API.
/// </summary>
/// <remarks>
/// Structs use <see cref="byte"/> instead of <see cref="bool"/> because the native
/// header uses C99 <c>bool</c> (one byte). Keeping the fields blittable lets the
/// source-generated interop pass them by value on Native AOT without marshalling
/// stubs.
/// </remarks>
internal static unsafe partial class NTgCallsNative
{
    internal const string LibraryName = "ntgcalls";

    internal const int NtgOk = 0;
    internal const int NtgErrNullPointer = -2;

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgBytes
    {
        internal IntPtr Data;
        internal nuint Length;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgAudioDescription
    {
        internal int MediaSource;
        internal uint SampleRate;
        internal byte ChannelCount;
        internal IntPtr Input;
        internal byte KeepOpen;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgVideoDescription
    {
        internal int MediaSource;
        internal short Width;
        internal short Height;
        internal byte Fps;
        internal IntPtr Input;
        internal byte KeepOpen;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgMediaDescription
    {
        internal IntPtr Microphone;
        internal IntPtr Speaker;
        internal IntPtr Camera;
        internal IntPtr Screen;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgDhConfig
    {
        internal int G;
        internal IntPtr P;
        internal nuint PLength;
        internal IntPtr Random;
        internal nuint RandomLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgAuthParams
    {
        internal long KeyFingerprint;
        internal IntPtr GAOrB;
        internal nuint GAOrBLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgProtocol
    {
        internal int MinLayer;
        internal int MaxLayer;
        internal byte UdpP2p;
        internal byte UdpReflector;
        internal IntPtr LibraryVersions;
        internal nuint LibraryVersionsLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgRtcServer
    {
        internal ulong Id;
        internal IntPtr Ipv4;
        internal IntPtr Ipv6;
        internal ushort Port;
        internal IntPtr Username;
        internal IntPtr Password;
        internal byte Turn;
        internal byte Stun;
        internal byte Tcp;
        internal IntPtr PeerTag;
        internal nuint PeerTagLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgConnectionInfo
    {
        internal int State;
        internal int Kind;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgFrameData
    {
        internal long CaptureTimestamp;
        internal int Rotation;
        internal ushort Width;
        internal ushort Height;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgFrame
    {
        internal long Ssrc;
        internal byte* Data;
        internal nuint Length;
        internal NtgFrameData Metadata;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgMediaState
    {
        internal byte Muted;
        internal byte VideoPaused;
        internal byte VideoStopped;
        internal byte PresentationPaused;
        internal byte PresentationStopped;
    }

    [LibraryImport(LibraryName, EntryPoint = "ntg_get_version")]
    internal static partial IntPtr GetVersion();

    [LibraryImport(LibraryName, EntryPoint = "ntg_last_error")]
    internal static partial IntPtr LastError();

    [LibraryImport(LibraryName, EntryPoint = "ntg_instance_create")]
    internal static partial IntPtr InstanceCreate();

    [LibraryImport(LibraryName, EntryPoint = "ntg_instance_destroy")]
    internal static partial void InstanceDestroy(IntPtr handle);

    [LibraryImport(LibraryName, EntryPoint = "ntg_string_free")]
    internal static partial void StringFree(IntPtr value);

    [LibraryImport(LibraryName, EntryPoint = "ntg_protocol_free")]
    internal static partial void ProtocolFree(NtgProtocol* value);

    [LibraryImport(LibraryName, EntryPoint = "ntg_create_p2p_call")]
    internal static partial int CreateP2PCall(IntPtr handle, long userId);

    [LibraryImport(LibraryName, EntryPoint = "ntg_skip_exchange")]
    internal static partial int SkipExchange(IntPtr handle, long userId, byte* encryptionKey,
        nuint encryptionKeyLength, byte isOutgoing);

    [LibraryImport(LibraryName, EntryPoint = "ntg_connect_p2p")]
    internal static partial int ConnectP2P(IntPtr handle, long userId, NtgRtcServer* servers,
        nuint serversLength, IntPtr* versions, nuint versionsLength, byte p2pAllowed,
        IntPtr customParameters);

    [LibraryImport(LibraryName, EntryPoint = "ntg_create_call")]
    internal static partial int CreateCall(IntPtr handle, long chatId, IntPtr* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_init_presentation")]
    internal static partial int InitPresentation(IntPtr handle, long chatId, IntPtr* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_connect")]
    internal static partial int Connect(IntPtr handle, long chatId, IntPtr parameters, byte isPresentation);

    [LibraryImport(LibraryName, EntryPoint = "ntg_set_stream_sources")]
    internal static partial int SetStreamSources(IntPtr handle, long chatId, int mode,
        NtgMediaDescription media);

    [LibraryImport(LibraryName, EntryPoint = "ntg_mute")]
    internal static partial int Mute(IntPtr handle, long chatId, byte* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_unmute")]
    internal static partial int Unmute(IntPtr handle, long chatId, byte* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_pause")]
    internal static partial int Pause(IntPtr handle, long chatId, byte* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_resume")]
    internal static partial int Resume(IntPtr handle, long chatId, byte* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_stop")]
    internal static partial int Stop(IntPtr handle, long chatId);

    [LibraryImport(LibraryName, EntryPoint = "ntg_stop_presentation")]
    internal static partial int StopPresentation(IntPtr handle, long chatId);

    [LibraryImport(LibraryName, EntryPoint = "ntg_send_signaling_data")]
    internal static partial int SendSignalingData(IntPtr handle, long chatId, byte* data, nuint length);

    [LibraryImport(LibraryName, EntryPoint = "ntg_get_connection_mode")]
    internal static partial int GetConnectionMode(IntPtr handle, long chatId, int* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_get_state")]
    internal static partial int GetState(IntPtr handle, long chatId, NtgMediaState* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_get_protocol")]
    internal static partial int GetProtocol(NtgProtocol* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_get_emojis_fingerprint")]
    internal static partial int GetEmojisFingerprint(IntPtr handle, long chatId, IntPtr* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_on_connection_change_callback")]
    internal static partial int OnConnectionChangeCallback(IntPtr handle, IntPtr callback, IntPtr userData);

    [LibraryImport(LibraryName, EntryPoint = "ntg_on_signaling_data_callback")]
    internal static partial int OnSignalingDataCallback(IntPtr handle, IntPtr callback, IntPtr userData);

    [LibraryImport(LibraryName, EntryPoint = "ntg_on_stream_end_callback")]
    internal static partial int OnStreamEndCallback(IntPtr handle, IntPtr callback, IntPtr userData);

    [LibraryImport(LibraryName, EntryPoint = "ntg_on_update_emojis_callback")]
    internal static partial int OnUpdateEmojisCallback(IntPtr handle, IntPtr callback, IntPtr userData);

    [LibraryImport(LibraryName, EntryPoint = "ntg_on_frames_callback")]
    internal static partial int OnFramesCallback(IntPtr handle, IntPtr callback, IntPtr userData);

    internal static string ReadUtf8(IntPtr value) =>
        value == IntPtr.Zero ? string.Empty : Marshal.PtrToStringUTF8(value) ?? string.Empty;

    internal static string ReadLastError()
    {
        string message = ReadUtf8(LastError());
        return string.IsNullOrWhiteSpace(message) ? "NTgCalls reported an error without a message." : message;
    }

    internal static void ThrowIfFailed(int result, string operation)
    {
        if (result == NtgOk)
            return;
        throw new NTgCallsException($"{operation} failed with NTgCalls code {result}: {ReadLastError()}", result);
    }
}

/// <summary>A native NTgCalls call failed.</summary>
public sealed class NTgCallsException : GrapeTD.Client.Calls.CallException
{
    public NTgCallsException(string message, int nativeCode) : base(message) => NativeCode = nativeCode;

    /// <summary>Negative <c>ntg_result</c> value returned by the native library.</summary>
    public int NativeCode { get; }
}
