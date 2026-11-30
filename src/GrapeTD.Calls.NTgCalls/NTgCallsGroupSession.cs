using System.Threading.Channels;
using GrapeTD.Client.Calls;

namespace GrapeTD.Calls.NTgCalls;

/// <summary>One NTgCalls group-call media session.</summary>
internal sealed class NTgCallsGroupSession : IGroupCallMediaSession, INTgCallsSession, IGroupCallVideoReceiver
{
    private const int ConnectionModeRtc = 1;

    // Local resource bounds for participant video descriptors taken from group call snapshots.
    private const int MaxIncomingVideoTracks = 256;
    private const int MaxSourceGroupsPerTrack = 4;
    private const int MaxSourcesPerGroup = 8;
    private const int MaxVideoEndpointLength = 256;
    private const int MaxSemanticsLength = 16;

    private readonly NTgCallsEngine _engine;
    private readonly GroupCallMediaRequest _request;
    private readonly NTgCallsMediaOptions _media;
    private readonly Channel<(bool Presentation, CallMediaState State, string? Error)> _states;
    private readonly CancellationTokenSource _stop;
    private readonly CancellationToken _stopToken;
    private readonly Task _statePump;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, GroupCallVideoTrack> _appliedVideoTracks = new(StringComparer.Ordinal);
    private GroupCallVideoTrack[] _desiredVideoTracks = [];
    private bool _videoTransportReady;
    private int _videoStale;
    private int _videoRefreshScheduled;
    private bool _nativeCreated;
    private bool _created;
    private bool _presentationPrepared;
    private bool _video;
    private int _failed;
    private int _stopped;

    internal NTgCallsGroupSession(NTgCallsEngine engine, long key, GroupCallMediaRequest request,
        NTgCallsMediaOptions media)
    {
        _engine = engine;
        Key = key;
        _request = request;
        _media = media;
        _states = Channel.CreateBounded<(bool, CallMediaState, string?)>(new BoundedChannelOptions(32)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });
        _stop = CancellationTokenSource.CreateLinkedTokenSource(engine.Lifetime);
        _stopToken = _stop.Token;
        _statePump = PumpStatesAsync(_stop.Token);
    }

    public long Key { get; }

    public long CallId => _request.CallId;

    /// <summary>Incoming participant video is only attached when the engine was configured to receive frames.</summary>
    public bool ReceivesVideo => _media.ReceiveVideo;

    /// <summary>
    /// Reconciles the native incoming video channels with the manager's complete desired set. The
    /// call is diff-based: unchanged endpoints are left alone, changed endpoints are re-added, and
    /// endpoints missing from <paramref name="tracks"/> are removed. An empty list removes all.
    /// </summary>
    public ValueTask SynchronizeVideoTracksAsync(IReadOnlyList<GroupCallVideoTrack> tracks,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(tracks);
        cancellationToken.ThrowIfCancellationRequested();
        // A stopped session owns no native channels, and the manager may still be draining a
        // snapshot that raced the stop; that is not an error the call should report.
        if (!_media.ReceiveVideo || Volatile.Read(ref _stopped) != 0)
            return ValueTask.CompletedTask;

        GroupCallVideoTrack[] desired = ValidateVideoTracks(tracks);
        lock (_gate)
        {
            if (Volatile.Read(ref _stopped) != 0)
                return ValueTask.CompletedTask;
            cancellationToken.ThrowIfCancellationRequested();
            _desiredVideoTracks = desired;
            if (_videoTransportReady)
                ApplyVideoTracksLocked(cancellationToken);
        }
        return ValueTask.CompletedTask;
    }

    public unsafe ValueTask<GroupCallJoinPayload> PrepareJoinAsync(GroupCallJoinOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
            if (_nativeCreated)
                throw new CallStateException("The NTgCalls group media session cannot be prepared twice.");
            IntPtr result = IntPtr.Zero;
            try
            {
                NTgCallsNative.ThrowIfFailed(
                    NTgCallsNative.CreateCall(_engine.Instance, Key, &result), "ntg_create_call");
                _nativeCreated = true;
                string json = NTgCallsNative.ReadUtf8(result);
                if (string.IsNullOrWhiteSpace(json))
                    throw new NTgCallsException("ntg_create_call returned an empty join payload.", -1);
                _video = !options.VideoStopped;
                _engine.ApplyCaptureSources(Key, _video, includeScreen: false);
                _engine.ApplyPlaybackSources(Key);
                if (options.Muted)
                    _engine.Mute(Key, true);
                _created = true;
                return ValueTask.FromResult(new GroupCallJoinPayload(json));
            }
            finally
            {
                if (result != IntPtr.Zero)
                    NTgCallsNative.StringFree(result);
            }
        }
    }

    public ValueTask ApplyServerTransportAsync(string paramsJson, bool presentation,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(paramsJson);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
            if (!_created)
                throw new CallStateException("The NTgCalls group media session is not prepared.");
            if (presentation && !_presentationPrepared)
                throw new CallStateException("The NTgCalls presentation is no longer prepared.");
            using var parameters = new NTgCallsUtf8(paramsJson);
            NTgCallsNative.ThrowIfFailed(
                NTgCallsNative.Connect(_engine.Instance, Key, parameters.Pointer, presentation ? (byte)1 : (byte)0),
                "ntg_connect");
            int mode = _engine.ConnectionMode(Key);
            if (mode != ConnectionModeRtc)
            {
                if (presentation)
                    StopPresentation();
                throw new CallNotSupportedException(
                    $"NTgCalls selected connection mode {mode}, which needs Telegram stream-part or RTMP " +
                    "callbacks that GrapeTD does not expose. Only RTC group calls are supported.");
            }
            if (!presentation && _media.ReceiveVideo)
            {
                // `ntg_connect` builds a new remote connection; incoming channels registered on
                // the previous one are gone, so the bookkeeping must not suppress re-adding them.
                _appliedVideoTracks.Clear();
                _videoTransportReady = true;
                // Participant video is only negotiable once the main RTC transport exists. A failure
                // here must not break audio: keep the desired set and retry on the next snapshot.
                ApplyVideoTracksLocked();
            }
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask SetMutedAsync(bool muted, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
            try
            {
                _engine.Mute(Key, muted);
            }
            catch (Exception error)
            {
                Fail(false, $"Changing the NTgCalls group microphone state failed: {error.Message}");
                throw;
            }
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask SetVideoEnabledAsync(bool enabled, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
            if (enabled && _media.Camera is null)
                throw new CallMediaUnavailableException(
                    "NTgCallsMediaOptions.Camera is not configured, so group video cannot be enabled.");
            if (_video == enabled)
                return ValueTask.CompletedTask;
            try
            {
                _engine.ApplyCaptureSources(Key, enabled, _presentationPrepared);
                _video = enabled;
            }
            catch (Exception error)
            {
                Fail(false, $"Changing the NTgCalls group camera state failed: {error.Message}");
                throw;
            }
        }
        return ValueTask.CompletedTask;
    }

    public unsafe ValueTask<GroupCallJoinPayload> PreparePresentationJoinAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
            if (_presentationPrepared)
                throw new CallStateException("The NTgCalls presentation is already prepared.");
            if (_media.Screen is null)
                throw new CallMediaUnavailableException(
                    "NTgCallsMediaOptions.Screen is not configured, so a presentation cannot be started.");
            IntPtr result = IntPtr.Zero;
            bool configureAttempted = false;
            try
            {
                configureAttempted = true;
                _engine.ApplyCaptureSources(Key, _video, includeScreen: true);
                NTgCallsNative.ThrowIfFailed(
                    NTgCallsNative.InitPresentation(_engine.Instance, Key, &result), "ntg_init_presentation");
                _presentationPrepared = true;
                string json = NTgCallsNative.ReadUtf8(result);
                if (string.IsNullOrWhiteSpace(json))
                    throw new NTgCallsException("ntg_init_presentation returned an empty join payload.", -1);
                return ValueTask.FromResult(new GroupCallJoinPayload(json));
            }
            catch
            {
                try
                {
                    if (_presentationPrepared)
                        StopPresentation();
                    else if (configureAttempted)
                        _engine.ApplyCaptureSources(Key, _video, includeScreen: false);
                }
                catch (NTgCallsException) { }
                throw;
            }
            finally
            {
                if (result != IntPtr.Zero)
                    NTgCallsNative.StringFree(result);
            }
        }
    }

    public ValueTask StopPresentationAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
            if (_presentationPrepared)
                StopPresentation();
        }
        return ValueTask.CompletedTask;
    }

    private void StopPresentation()
    {
        // Remove the screen source even though the main call remains connected.
        _engine.ApplyCaptureSources(Key, _video, includeScreen: false);
        _engine.StopPresentation(Key);
        _presentationPrepared = false;
    }

    public void OnConnection(int state, int kind)
    {
        if (Volatile.Read(ref _stopped) != 0)
            return;
        bool presentation = kind == 1;
        if (!presentation && state == 1 && _media.ReceiveVideo && Volatile.Read(ref _videoStale) != 0)
            ScheduleVideoTrackRefresh();
        switch (state)
        {
            case 1:
                Report(presentation, CallMediaState.Connected, null);
                break;
            case 2:
                Fail(presentation, "NTgCalls reported a failed group media connection.");
                break;
            case 3:
                Fail(presentation, "NTgCalls group media connection timed out.");
                break;
            case 4:
                Fail(presentation, "NTgCalls group media connection closed.");
                break;
        }
    }

    public void OnSignaling(byte[] data)
    {
        // RTC group calls exchange their transport in the join params; no opaque signaling is used.
    }

    public void OnStreamEnd(int type, int device)
    {
        if (Volatile.Read(ref _stopped) != 0)
            return;
        if (device == 0 && _media.Microphone?.Kind == NTgCallsMediaSourceKind.Device)
            Fail(false, "The NTgCalls group microphone capture stream ended.");
        else if (device == 2 && _media.Camera?.Kind == NTgCallsMediaSourceKind.Device)
            Fail(false, "The NTgCalls group camera capture stream ended.");
    }

    public void OnEmojis(string emojis)
    {
        // Group calls do not expose an emoji fingerprint to this adapter.
    }

    public async ValueTask StopAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
            return;
        await _stop.CancelAsync().ConfigureAwait(false);
        _states.Writer.TryComplete();
        try
        {
            await _statePump.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (Exception) { }
        // A later media session can reuse Key as soon as we unregister this one.
        lock (_gate)
        {
            _appliedVideoTracks.Clear();
            _desiredVideoTracks = [];
            _videoTransportReady = false;
            if (_nativeCreated)
            {
                try { _engine.Stop(Key); }
                catch (NTgCallsException) { }
            }
            _engine.Remove(Key);
        }
        _stop.Dispose();
    }

    public ValueTask DisposeAsync() => StopAsync();

    private async Task PumpStatesAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var (presentation, state, error) in _states.Reader
                               .ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                try
                {
                    if (presentation)
                    {
                        if (_request.ReportPresentationStateAsync is { } report)
                            await report(state, error).ConfigureAwait(false);
                    }
                    else
                    {
                        await _request.ReportStateAsync(state, error).ConfigureAwait(false);
                    }
                }
                catch (Exception) { }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (ChannelClosedException) { }
    }

    private void Report(bool presentation, CallMediaState state, string? error) =>
        _states.Writer.TryWrite((presentation, state, error));

    /// <summary>
    /// Snapshots and bounds the manager's descriptor set. Endpoints identify a native channel, so
    /// two tracks sharing one endpoint with different SSRCs cannot both be attached. Descriptors
    /// that fail a protocol or resource bound are skipped: they come from remote participants and
    /// must never abort the caller's reconciliation or break audio.
    /// </summary>
    private static GroupCallVideoTrack[] ValidateVideoTracks(IReadOnlyList<GroupCallVideoTrack> tracks)
    {
        var byEndpoint = new Dictionary<string, GroupCallVideoTrack>(StringComparer.Ordinal);
        var ordered = new List<GroupCallVideoTrack>(Math.Min(tracks.Count, MaxIncomingVideoTracks));
        for (int i = 0; i < tracks.Count && ordered.Count < MaxIncomingVideoTracks; ++i)
        {
            if (tracks[i] is not { } track)
                continue;
            string endpoint = track.Endpoint ?? string.Empty;
            if (track.PeerId == 0 || endpoint.Length is 0 or > MaxVideoEndpointLength ||
                endpoint.IndexOf('\0') >= 0)
                continue;
            if (byEndpoint.ContainsKey(endpoint))
                continue;
            if (track.SourceGroups is not { Count: > 0 and <= MaxSourceGroupsPerTrack } groups)
                continue;

            var copiedGroups = new GroupCallVideoSourceGroup[groups.Count];
            bool valid = true;
            for (int g = 0; g < groups.Count && valid; ++g)
            {
                if (groups[g] is not { } group)
                {
                    valid = false;
                    break;
                }
                string semantics = group.Semantics ?? string.Empty;
                if (semantics.Length is 0 or > MaxSemanticsLength || semantics.IndexOf('\0') >= 0)
                {
                    valid = false;
                    break;
                }
                if (group.Sources is not { Count: > 0 and <= MaxSourcesPerGroup } sources)
                {
                    valid = false;
                    break;
                }
                var copiedSources = new uint[sources.Count];
                for (int s = 0; s < copiedSources.Length; ++s)
                    copiedSources[s] = sources[s];
                copiedGroups[g] = new GroupCallVideoSourceGroup(semantics, copiedSources);
            }
            if (!valid)
                continue;

            var validated = new GroupCallVideoTrack(track.PeerId, endpoint, copiedGroups);
            byEndpoint.Add(endpoint, validated);
            ordered.Add(validated);
        }
        return [.. ordered];
    }

    private static bool SameTrack(GroupCallVideoTrack left, GroupCallVideoTrack right)
    {
        if (left.PeerId != right.PeerId || left.SourceGroups.Count != right.SourceGroups.Count)
            return false;
        for (int g = 0; g < left.SourceGroups.Count; ++g)
        {
            GroupCallVideoSourceGroup a = left.SourceGroups[g];
            GroupCallVideoSourceGroup b = right.SourceGroups[g];
            if (!string.Equals(a.Semantics, b.Semantics, StringComparison.Ordinal) || a.Sources.Count != b.Sources.Count)
                return false;
            for (int s = 0; s < a.Sources.Count; ++s)
                if (a.Sources[s] != b.Sources[s])
                    return false;
        }
        return true;
    }

    /// <summary>
    /// Applies the last desired set to the native connection. Callers hold <see cref="_gate"/>.
    /// Unchanged endpoints are not re-added; changed endpoints are removed first because the
    /// native engine keys incoming video channels by endpoint. Failures are recorded so a later
    /// snapshot, connection report, or coalesced retry converges instead of failing the call.
    /// </summary>
    private void ApplyVideoTracksLocked(CancellationToken cancellationToken = default, bool scheduleRetry = true)
    {
        if (Volatile.Read(ref _stopped) != 0 || _engine.IsDisposed || !_videoTransportReady)
            return;

        // Mark the set dirty first: if cancellation or an exception interrupts a partial pass, the
        // retry path still converges instead of leaving a half-applied descriptor set.
        Volatile.Write(ref _videoStale, 1);
        var desired = new HashSet<string>(StringComparer.Ordinal);
        bool failed = false;
        foreach (GroupCallVideoTrack track in _desiredVideoTracks)
        {
            cancellationToken.ThrowIfCancellationRequested();
            desired.Add(track.Endpoint);
            if (_appliedVideoTracks.TryGetValue(track.Endpoint, out GroupCallVideoTrack? applied))
            {
                if (SameTrack(applied, track))
                    continue;
                try
                {
                    RemoveVideoTrackLocked(track.Endpoint);
                }
                catch (Exception)
                {
                    // The native channel may still be live, so keep the old descriptor: the next
                    // reconciliation sees it differ from the desired one and retries the removal.
                    failed = true;
                    continue;
                }
            }
            try
            {
                AddVideoTrackLocked(track);
            }
            catch (Exception)
            {
                _appliedVideoTracks.Remove(track.Endpoint);
                failed = true;
            }
        }

        List<string>? removed = null;
        foreach (string endpoint in _appliedVideoTracks.Keys)
            if (!desired.Contains(endpoint))
                (removed ??= []).Add(endpoint);
        if (removed is not null)
        {
            foreach (string endpoint in removed)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    RemoveVideoTrackLocked(endpoint);
                }
                catch (Exception)
                {
                    failed = true;
                }
            }
        }

        if (failed)
        {
            if (scheduleRetry)
                ScheduleVideoTrackRefresh();
            return;
        }
        Volatile.Write(ref _videoStale, 0);
    }

    private unsafe void AddVideoTrackLocked(GroupCallVideoTrack track)
    {
        using var groups = new NTgCallsSsrcGroupBuffer(track.SourceGroups);
        using var endpoint = new NTgCallsUtf8(track.Endpoint);
        uint ssrc;
        NTgCallsNative.ThrowIfFailed(
            NTgCallsNative.AddIncomingVideo(_engine.Instance, Key, track.PeerId, endpoint.Pointer,
                groups.Pointer, (nuint)groups.Count, &ssrc),
            "ntg_add_incoming_video");
        // A zero SSRC is a valid answer: the native engine reports main_ssrc(), which is 0 when the
        // participant publishes a single non-SIM group. The endpoint still identifies the channel.
        _appliedVideoTracks[track.Endpoint] = track;
    }

    private unsafe void RemoveVideoTrackLocked(string endpointValue)
    {
        using var endpoint = new NTgCallsUtf8(endpointValue);
        byte removed;
        NTgCallsNative.ThrowIfFailed(
            NTgCallsNative.RemoveIncomingVideo(_engine.Instance, Key, endpoint.Pointer, &removed),
            "ntg_remove_incoming_video");
        // `false` means the native channel was already gone; our bookkeeping is still correct.
        _appliedVideoTracks.Remove(endpointValue);
    }

    /// <summary>
    /// Retries a deferred or failed video reconciliation off the native callback thread. Native
    /// media calls block on the network thread, which may be the thread that reported the
    /// connection, so they must never run inline here.
    /// </summary>
    private void ScheduleVideoTrackRefresh()
    {
        if (Interlocked.Exchange(ref _videoRefreshScheduled, 1) != 0)
            return;
        _ = Task.Run(RefreshVideoTracksAsync);
    }

    private async Task RefreshVideoTracksAsync()
    {
        try
        {
            // Messaging can bounce the transport; retry a bounded number of times with backoff.
            for (int attempt = 0; attempt < 3; ++attempt)
            {
                if (attempt > 0)
                    await Task.Delay(TimeSpan.FromMilliseconds(250 * attempt), _stopToken)
                        .ConfigureAwait(false);
                lock (_gate)
                {
                    if (Volatile.Read(ref _stopped) != 0 || Volatile.Read(ref _videoStale) == 0)
                        return;
                    ApplyVideoTracksLocked(_stopToken, scheduleRetry: false);
                    if (Volatile.Read(ref _videoStale) == 0)
                        return;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception) { }
        finally
        {
            Volatile.Write(ref _videoRefreshScheduled, 0);
            // The final retry may have failed; leave a later connection report or manager snapshot
            // to drive the next attempt instead of spinning.
        }
    }

    private void Fail(bool presentation, string message)
    {
        if (!presentation && Interlocked.Exchange(ref _failed, 1) != 0)
            return;
        _states.Writer.TryWrite((presentation, CallMediaState.Failed, message));
    }

    private sealed class NTgCallsUtf8 : IDisposable
    {
        private IntPtr _pointer;

        internal NTgCallsUtf8(string value) => _pointer = System.Runtime.InteropServices.Marshal
            .StringToCoTaskMemUTF8(value);

        internal IntPtr Pointer => _pointer;

        public void Dispose()
        {
            if (_pointer != IntPtr.Zero)
            {
                System.Runtime.InteropServices.Marshal.FreeCoTaskMem(_pointer);
                _pointer = IntPtr.Zero;
            }
        }
    }
}
