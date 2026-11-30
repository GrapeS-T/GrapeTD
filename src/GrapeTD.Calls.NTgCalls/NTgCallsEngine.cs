using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using GrapeTD.Client.Calls;

namespace GrapeTD.Calls.NTgCalls;

/// <summary>Configuration for one <see cref="NTgCallsEngine"/>.</summary>
public sealed class NTgCallsEngineOptions
{
    /// <summary>
    /// Absolute path to the platform <c>libntgcalls</c> shared library. When null, the normal
    /// .NET native-library search (application directory, <c>LD_LIBRARY_PATH</c>, system paths)
    /// is used.
    /// </summary>
    public string? LibraryPath { get; init; }

    public NTgCallsMediaOptions Media { get; init; } = new();
}

/// <summary>
/// Managed adapter over the pinned NTgCalls 3.0.7 C ABI. The native library is LGPL-3.0 and is
/// not redistributed by GrapeTD; see <c>docs/design/calls.md</c> for provenance and installation.
/// </summary>
/// <remarks>
/// One engine owns one native instance and may host several concurrent calls. Calls are keyed in
/// NTgCalls by peer user id (one-to-one) or negated call id (group), so two concurrent one-to-one
/// calls with the same peer are rejected by the native library.
/// </remarks>
public sealed partial class NTgCallsEngine : ICallMediaEngine, ICallProtocolProvider, IAsyncDisposable
{
    private static readonly object ResolverGate = new();
    private static bool _resolverInstalled;
    private static string? _resolverPath;

    private static readonly IntPtr ConnectionChangeCallback = CreateConnectionChangeCallback();
    private static readonly IntPtr SignalingDataCallback = CreateSignalingDataCallback();
    private static readonly IntPtr StreamEndCallback = CreateStreamEndCallback();
    private static readonly IntPtr UpdateEmojisCallback = CreateUpdateEmojisCallback();

    private static unsafe IntPtr CreateConnectionChangeCallback() =>
        (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, long, NTgCallsNative.NtgConnectionInfo, IntPtr, void>)
        &OnConnectionChange;

    private static unsafe IntPtr CreateSignalingDataCallback() =>
        (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, long, byte*, nuint, IntPtr, void>)&OnSignalingData;

    private static unsafe IntPtr CreateStreamEndCallback() =>
        (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, long, int, int, IntPtr, void>)&OnStreamEnd;

    private static unsafe IntPtr CreateUpdateEmojisCallback() =>
        (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, long, byte*, IntPtr, void>)&OnUpdateEmojis;

    private readonly NTgCallsEngineOptions _options;
    private readonly CallProtocolProfile _protocol;
    private readonly string _version;
    private readonly Dictionary<long, INTgCallsSession> _sessions = [];
    private readonly CancellationTokenSource _lifetime = new();
    private GCHandle _self;
    private IntPtr _instance;
    private bool _disposed;

    public NTgCallsEngine(NTgCallsEngineOptions? options = null)
    {
        options ??= new NTgCallsEngineOptions();
        options.Media.Validate();
        _options = options;
        InstallResolver(options.LibraryPath);
        try
        {
            _instance = NTgCallsNative.InstanceCreate();
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            throw new CallMediaUnavailableException(
                "NTgCalls is not loadable. Install the pinned libntgcalls 3.0.7 shared library for this " +
                "platform and set NTgCallsEngineOptions.LibraryPath, or place it on the native library path. " +
                $"Native loader said: {error.Message}", error);
        }
        if (_instance == IntPtr.Zero)
            throw new NTgCallsException("NTgCalls instance creation failed.", -1);

        _self = GCHandle.Alloc(this);
        IntPtr userData = GCHandle.ToIntPtr(_self);
        try
        {
            NTgCallsNative.ThrowIfFailed(
                NTgCallsNative.OnConnectionChangeCallback(_instance, ConnectionChangeCallback, userData),
                "ntg_on_connection_change_callback");
            NTgCallsNative.ThrowIfFailed(
                NTgCallsNative.OnSignalingDataCallback(_instance, SignalingDataCallback, userData),
                "ntg_on_signaling_data_callback");
            NTgCallsNative.ThrowIfFailed(
                NTgCallsNative.OnStreamEndCallback(_instance, StreamEndCallback, userData),
                "ntg_on_stream_end_callback");
            NTgCallsNative.ThrowIfFailed(
                NTgCallsNative.OnUpdateEmojisCallback(_instance, UpdateEmojisCallback, userData),
                "ntg_on_update_emojis_callback");
            if (options.Media.ReceiveVideo)
                EnableVideoReception(userData);
            _version = NTgCallsNative.ReadUtf8(NTgCallsNative.GetVersion());
            _protocol = ReadProtocol();
        }
        catch
        {
            NTgCallsNative.InstanceDestroy(_instance);
            _instance = IntPtr.Zero;
            _self.Free();
            throw;
        }
    }

    public string Name => $"NTgCalls {_version}";

    public IReadOnlyList<string> SupportedProtocolVersions => _protocol.LibraryVersions;

    /// <summary>Layers, UDP flags, and library versions reported by the native engine.</summary>
    public CallProtocolProfile Protocol => _protocol;

    /// <summary>Version string reported by <c>ntg_get_version</c>.</summary>
    public string Version => _version;

    /// <summary>
    /// Resolves the native library from an explicit path for the current process. Calling this
    /// more than once with different paths is rejected because the resolver is assembly-wide.
    /// </summary>
    public static void InstallResolver(string? libraryPath)
    {
        if (string.IsNullOrWhiteSpace(libraryPath))
            return;
        string fullPath = Path.GetFullPath(libraryPath);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException("The NTgCalls shared library was not found.", fullPath);
        lock (ResolverGate)
        {
            if (_resolverInstalled)
            {
                if (!string.Equals(_resolverPath, fullPath, StringComparison.Ordinal))
                    throw new InvalidOperationException(
                        $"The NTgCalls resolver is already pinned to '{_resolverPath}'.");
                return;
            }
            NativeLibrary.SetDllImportResolver(typeof(NTgCallsNative).Assembly, static (name, _, _) =>
                string.Equals(name, NTgCallsNative.LibraryName, StringComparison.Ordinal)
                    ? NativeLibrary.Load(_resolverPath!)
                    : IntPtr.Zero);
            _resolverPath = fullPath;
            _resolverInstalled = true;
        }
    }

    public unsafe ValueTask<ICallMediaSession> CreatePersonalCallAsync(PersonalCallMediaRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        EnsureActive();
        cancellationToken.ThrowIfCancellationRequested();
        if (request.EncryptionKey.Length != 256)
            throw new CallProtocolException(
                $"NTgCalls requires the 256-byte Telegram call key; got {request.EncryptionKey.Length} bytes.");
        if (request.Connections.Count == 0)
            throw new CallProtocolException("The final phoneCall has no media connections.");

        long key = request.PeerUserId != 0 ? request.PeerUserId : request.CallId;
        NTgCallsPersonalSession session;
        lock (_sessions)
        {
            EnsureCallKeyAvailableLocked(key);
            session = new NTgCallsPersonalSession(this, key, request, _options.Media);
            _sessions.Add(key, session);
        }
        try
        {
            NTgCallsNative.ThrowIfFailed(NTgCallsNative.CreateP2PCall(_instance, key), "ntg_create_p2p_call");
            session.MarkNativeCreated();
            fixed (byte* keyBytes = request.EncryptionKey.Span)
            {
                NTgCallsNative.ThrowIfFailed(
                    NTgCallsNative.SkipExchange(_instance, key, keyBytes, (nuint)request.EncryptionKey.Length,
                        request.Outgoing ? (byte)1 : (byte)0),
                    "ntg_skip_exchange");
            }
            ApplyPersonalSources(session, key, request.Video);
            using var servers = new RtcServerBuffer(request.Connections);
            using var versions = new Utf8Array(request.Protocol.LibraryVersions.Count == 0
                ? _protocol.LibraryVersions
                : request.Protocol.LibraryVersions);
            using var custom = new Utf8Value(request.CustomParametersJson);
            NTgCallsNative.ThrowIfFailed(
                NTgCallsNative.ConnectP2P(_instance, key, servers.Pointer, (nuint)servers.Count,
                    versions.Pointer, (nuint)versions.Count, request.P2pAllowed ? (byte)1 : (byte)0,
                    custom.Pointer),
                "ntg_connect_p2p");
            return ValueTask.FromResult<ICallMediaSession>(session);
        }
        catch
        {
            session.StopAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    public ValueTask<IGroupCallMediaSession> CreateGroupCallAsync(GroupCallMediaRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        EnsureActive();
        cancellationToken.ThrowIfCancellationRequested();
        if (request.RtmpStream)
            throw new CallNotSupportedException(
                "NTgCalls RTMP group calls are not exposed by this adapter; join an RTC group call instead.");
        long key = GroupKey(request.CallId);
        NTgCallsGroupSession session;
        lock (_sessions)
        {
            EnsureCallKeyAvailableLocked(key);
            session = new NTgCallsGroupSession(this, key, request, _options.Media);
            _sessions.Add(key, session);
        }
        return ValueTask.FromResult<IGroupCallMediaSession>(session);
    }

    internal void ApplyPersonalSources(NTgCallsPersonalSession session, long key, bool video)
    {
        ApplyCaptureSources(key, video, includeScreen: false);
        ApplyPlaybackSources(key);
        session.SetVideoState(video);
    }

    internal void ApplyCaptureSources(long key, bool video, bool includeScreen)
    {
        using var capture = new NTgCallsMediaDescription();
        NTgCallsNative.NtgMediaDescription captureDescription = capture.BuildCapture(_options.Media, video, includeScreen);
        NTgCallsNative.ThrowIfFailed(
            NTgCallsNative.SetStreamSources(_instance, key, 0, captureDescription),
            "ntg_set_stream_sources(capture)");
    }

    internal void ApplyPlaybackSources(long key)
    {
        using var playback = new NTgCallsMediaDescription();
        NTgCallsNative.NtgMediaDescription playbackDescription = playback.BuildPlayback(_options.Media);
        NTgCallsNative.ThrowIfFailed(
            NTgCallsNative.SetStreamSources(_instance, key, 1, playbackDescription),
            "ntg_set_stream_sources(playback)");
    }

    internal unsafe void Mute(long key, bool muted)
    {
        byte changed;
        int result = muted
            ? NTgCallsNative.Mute(_instance, key, &changed)
            : NTgCallsNative.Unmute(_instance, key, &changed);
        NTgCallsNative.ThrowIfFailed(result, muted ? "ntg_mute" : "ntg_unmute");
    }

    internal unsafe void SendSignaling(long key, ReadOnlySpan<byte> data)
    {
        fixed (byte* pointer = data)
        {
            NTgCallsNative.ThrowIfFailed(
                NTgCallsNative.SendSignalingData(_instance, key, pointer, (nuint)data.Length),
                "ntg_send_signaling_data");
        }
    }

    internal void Stop(long key)
    {
        if (Volatile.Read(ref _disposed))
            return;
        NTgCallsNative.ThrowIfFailed(NTgCallsNative.Stop(_instance, key), "ntg_stop");
    }

    internal bool IsDisposed => Volatile.Read(ref _disposed);

    internal IntPtr Instance => _instance;

    internal void StopPresentation(long key)
    {
        if (Volatile.Read(ref _disposed))
            return;
        NTgCallsNative.ThrowIfFailed(
            NTgCallsNative.StopPresentation(_instance, key), "ntg_stop_presentation");
    }

    internal void Remove(long key) => Unregister(key);

    internal unsafe int ConnectionMode(long key)
    {
        int mode = 0;
        NTgCallsNative.ThrowIfFailed(
            NTgCallsNative.GetConnectionMode(_instance, key, &mode), "ntg_get_connection_mode");
        return mode;
    }

    internal CancellationToken Lifetime => _lifetime.Token;

    private void EnsureCallKeyAvailableLocked(long key)
    {
        EnsureActive();
        if (_sessions.ContainsKey(key))
            throw new CallStateException("NTgCalls already has an active session for this call key.");
    }

    private void Unregister(long key)
    {
        lock (_sessions)
            _sessions.Remove(key);
    }

    private bool TryFind(long key, out INTgCallsSession? session)
    {
        lock (_sessions)
            return _sessions.TryGetValue(key, out session);
    }

    private static long GroupKey(long callId) => callId > 0 ? -callId : callId;

    private unsafe CallProtocolProfile ReadProtocol()
    {
        NTgCallsNative.NtgProtocol native;
        NTgCallsNative.ThrowIfFailed(NTgCallsNative.GetProtocol(&native), "ntg_get_protocol");
        try
        {
            var versions = new List<string>((int)native.LibraryVersionsLength);
            for (nuint i = 0; i < native.LibraryVersionsLength; ++i)
            {
                IntPtr value = ((IntPtr*)native.LibraryVersions)[(int)i];
                versions.Add(NTgCallsNative.ReadUtf8(value));
            }
            return new CallProtocolProfile(versions, native.MinLayer, native.MaxLayer,
                native.UdpP2p != 0, native.UdpReflector != 0);
        }
        finally
        {
            NTgCallsNative.ProtocolFree(&native);
        }
    }

    private void EnsureActive() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, true))
            return;
        _videoFrames?.Writer.TryComplete();
        INTgCallsSession[] sessions;
        lock (_sessions)
        {
            sessions = [.. _sessions.Values];
            _sessions.Clear();
        }
        foreach (INTgCallsSession session in sessions)
        {
            try { await session.StopAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
        await _lifetime.CancelAsync().ConfigureAwait(false);
        if (_instance != IntPtr.Zero)
        {
            NTgCallsNative.InstanceDestroy(_instance);
            _instance = IntPtr.Zero;
        }
        if (_self.IsAllocated)
            _self.Free();
        _lifetime.Dispose();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnConnectionChange(IntPtr handle, long chatId,
        NTgCallsNative.NtgConnectionInfo info, IntPtr userData)
    {
        NTgCallsEngine? engine = FromHandle(userData);
        engine?.DispatchConnection(chatId, info);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnSignalingData(IntPtr handle, long chatId, byte* data, nuint length, IntPtr userData)
    {
        NTgCallsEngine? engine = FromHandle(userData);
        if (engine is null || data is null || length == 0 || length > 1 << 20)
            return;
        engine.DispatchSignaling(chatId, new ReadOnlySpan<byte>(data, (int)length));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnStreamEnd(IntPtr handle, long chatId, int type, int device, IntPtr userData)
    {
        NTgCallsEngine? engine = FromHandle(userData);
        if (engine is null)
            return;
        if (engine.TryFind(chatId, out INTgCallsSession? session))
            session!.OnStreamEnd(type, device);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnUpdateEmojis(IntPtr handle, long chatId, byte* emojis, IntPtr userData)
    {
        NTgCallsEngine? engine = FromHandle(userData);
        if (engine is null || emojis is null)
            return;
        string value = Marshal.PtrToStringUTF8((IntPtr)emojis) ?? string.Empty;
        if (engine.TryFind(chatId, out INTgCallsSession? session))
            session!.OnEmojis(value);
    }

    private static NTgCallsEngine? FromHandle(IntPtr userData)
    {
        if (userData == IntPtr.Zero)
            return null;
        try
        {
            return GCHandle.FromIntPtr(userData).Target as NTgCallsEngine;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private void DispatchConnection(long key, NTgCallsNative.NtgConnectionInfo info)
    {
        if (Volatile.Read(ref _disposed))
            return;
        if (TryFind(key, out INTgCallsSession? session))
            session!.OnConnection(info.State, info.Kind);
    }

    private void DispatchSignaling(long key, ReadOnlySpan<byte> data)
    {
        if (Volatile.Read(ref _disposed))
            return;
        if (TryFind(key, out INTgCallsSession? session))
            session!.OnSignaling(data.ToArray());
    }

    private sealed class Utf8Value : IDisposable
    {
        private IntPtr _pointer;

        internal Utf8Value(string? value)
        {
            if (!string.IsNullOrEmpty(value))
                _pointer = Marshal.StringToCoTaskMemUTF8(value);
        }

        internal IntPtr Pointer => _pointer;

        public void Dispose()
        {
            if (_pointer != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(_pointer);
                _pointer = IntPtr.Zero;
            }
        }
    }

    private sealed unsafe class Utf8Array : IDisposable
    {
        private readonly IntPtr[] _values;
        private IntPtr _block;

        internal Utf8Array(IReadOnlyList<string> values)
        {
            _values = new IntPtr[values.Count];
            for (int i = 0; i < values.Count; ++i)
                _values[i] = Marshal.StringToCoTaskMemUTF8(values[i]);
            _block = Marshal.AllocCoTaskMem(IntPtr.Size * Math.Max(1, values.Count));
            for (int i = 0; i < values.Count; ++i)
                ((IntPtr*)_block)[i] = _values[i];
        }

        internal IntPtr* Pointer => (IntPtr*)_block;

        internal int Count => _values.Length;

        public void Dispose()
        {
            foreach (IntPtr value in _values)
                Marshal.FreeCoTaskMem(value);
            if (_block != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(_block);
                _block = IntPtr.Zero;
            }
        }
    }

    private sealed unsafe class RtcServerBuffer : IDisposable
    {
        private readonly List<IntPtr> _strings = [];
        private readonly int _count;
        private IntPtr _block;

        internal RtcServerBuffer(IReadOnlyList<CallConnectionInfo> connections)
        {
            _count = connections.Count;
            _block = Marshal.AllocCoTaskMem(sizeof(NTgCallsNative.NtgRtcServer) * connections.Count);
            var servers = (NTgCallsNative.NtgRtcServer*)_block;
            for (int i = 0; i < connections.Count; ++i)
            {
                CallConnectionInfo connection = connections[i];
                bool webrtc = connection.Kind == CallConnectionKind.Webrtc;
                byte[] peerTag = connection.PeerTag;
                IntPtr peerTagPointer = IntPtr.Zero;
                if (peerTag.Length > 0)
                {
                    peerTagPointer = Marshal.AllocCoTaskMem(peerTag.Length);
                    Marshal.Copy(peerTag, 0, peerTagPointer, peerTag.Length);
                    _strings.Add(peerTagPointer);
                }
                servers[i] = new NTgCallsNative.NtgRtcServer
                {
                    Id = unchecked((ulong)connection.Id),
                    Ipv4 = Utf8(connection.Ip),
                    Ipv6 = Utf8(connection.Ipv6),
                    Port = (ushort)connection.Port,
                    Username = webrtc ? Utf8(connection.Username) : IntPtr.Zero,
                    Password = webrtc ? Utf8(connection.Password) : IntPtr.Zero,
                    Turn = webrtc ? Bool(connection.Turn) : (byte)1,
                    Stun = Bool(connection.Stun),
                    Tcp = connection.Kind == CallConnectionKind.Tcp ? (byte)1 : (byte)0,
                    PeerTag = peerTagPointer,
                    PeerTagLength = (nuint)peerTag.Length,
                };
            }
        }

        internal NTgCallsNative.NtgRtcServer* Pointer => (NTgCallsNative.NtgRtcServer*)_block;

        internal int Count => _count;

        private static byte Bool(bool value) => value ? (byte)1 : (byte)0;

        private IntPtr Utf8(string value)
        {
            IntPtr pointer = Marshal.StringToCoTaskMemUTF8(value ?? string.Empty);
            _strings.Add(pointer);
            return pointer;
        }

        public void Dispose()
        {
            foreach (IntPtr pointer in _strings)
                Marshal.FreeCoTaskMem(pointer);
            if (_block != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(_block);
                _block = IntPtr.Zero;
            }
        }
    }
}
