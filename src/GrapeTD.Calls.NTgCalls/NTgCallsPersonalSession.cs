using System.Threading.Channels;
using GrapeTD.Client.Calls;

namespace GrapeTD.Calls.NTgCalls;

/// <summary>One NTgCalls one-to-one media session.</summary>
internal sealed class NTgCallsPersonalSession : ICallMediaSession, INTgCallsSession
{
    private const int SignalingCapacity = 256;
    private const int MaxSignalingBytes = 1 << 20;

    private readonly NTgCallsEngine _engine;
    private readonly PersonalCallMediaRequest _request;
    private readonly NTgCallsMediaOptions _media;
    private readonly Channel<byte[]> _signaling;
    private readonly Channel<(CallMediaState State, string? Error)> _states;
    private readonly CancellationTokenSource _stop;
    private readonly Task _signalingPump;
    private readonly Task _statePump;
    private bool _video;
    private bool _nativeCreated;
    private int _failed;
    private int _stopped;

    internal NTgCallsPersonalSession(NTgCallsEngine engine, long key, PersonalCallMediaRequest request,
        NTgCallsMediaOptions media)
    {
        _engine = engine;
        Key = key;
        _request = request;
        _media = media;
        _video = request.Video;
        _signaling = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(SignalingCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false,
        });
        _states = Channel.CreateBounded<(CallMediaState, string?)>(new BoundedChannelOptions(32)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });
        _stop = CancellationTokenSource.CreateLinkedTokenSource(engine.Lifetime);
        _signalingPump = PumpSignalingAsync(_stop.Token);
        _statePump = PumpStatesAsync(_stop.Token);
    }

    public long Key { get; }
    public long CallId => _request.CallId;

    public ValueTask PushSignalingDataAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
        if (data.Length is 0 or > MaxSignalingBytes)
            throw new ArgumentException($"Signaling data must be 1..{MaxSignalingBytes} bytes.", nameof(data));
        try
        {
            _engine.SendSignaling(Key, data.Span);
        }
        catch (Exception error)
        {
            Fail($"Sending NTgCalls signaling failed: {error.Message}");
            throw;
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask SetMutedAsync(bool muted, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
        try
        {
            _engine.Mute(Key, muted);
        }
        catch (Exception error)
        {
            Fail($"Changing NTgCalls microphone state failed: {error.Message}");
            throw;
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask SetVideoEnabledAsync(bool enabled, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _stopped) != 0, this);
        if (enabled && _media.Camera is null)
            throw new CallMediaUnavailableException(
                "NTgCallsMediaOptions.Camera is not configured, so video cannot be enabled.");
        if (_video == enabled)
            return ValueTask.CompletedTask;
        try
        {
            _engine.ApplyPersonalSources(this, Key, enabled);
        }
        catch (Exception error)
        {
            Fail($"Changing NTgCalls camera state failed: {error.Message}");
            throw;
        }
        return ValueTask.CompletedTask;
    }

    internal void SetVideoState(bool video) => _video = video;

    internal void MarkNativeCreated() => _nativeCreated = true;

    public void OnConnection(int state, int kind)
    {
        if (kind != 0 || Volatile.Read(ref _stopped) != 0)
            return;
        switch (state)
        {
            case 1:
                _states.Writer.TryWrite((CallMediaState.Connected, null));
                break;
            case 2:
                Fail("NTgCalls reported a failed media connection.");
                break;
            case 3:
                Fail("NTgCalls media connection timed out.");
                break;
            case 4:
                Fail("NTgCalls media connection closed.");
                break;
        }
    }

    public void OnSignaling(byte[] data)
    {
        if (Volatile.Read(ref _stopped) != 0)
            return;
        if (!_signaling.Writer.TryWrite(data))
            Fail("The bounded NTgCalls signaling queue overflowed.");
    }

    public void OnStreamEnd(int type, int device)
    {
        if (Volatile.Read(ref _stopped) != 0)
            return;
        bool capture = device is 0 or 2;
        if (!capture)
            return;
        bool deviceSource = device == 0
            ? _media.Microphone?.Kind == NTgCallsMediaSourceKind.Device
            : _media.Camera?.Kind == NTgCallsMediaSourceKind.Device;
        if (deviceSource)
            Fail($"The NTgCalls {(device == 0 ? "microphone" : "camera")} capture stream ended.");
    }

    public void OnEmojis(string emojis)
    {
        // The call manager derives and verifies the emoji fingerprint itself.
    }

    public async ValueTask StopAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
            return;
        await _stop.CancelAsync().ConfigureAwait(false);
        _signaling.Writer.TryComplete();
        _states.Writer.TryComplete();
        try
        {
            await Task.WhenAll(_signalingPump, _statePump).WaitAsync(TimeSpan.FromSeconds(5))
                .ConfigureAwait(false);
        }
        catch (Exception) { }
        try
        {
            if (_nativeCreated)
                _engine.Stop(Key);
        }
        catch (Exception) { }
        _engine.Remove(Key);
        _stop.Dispose();
    }

    public ValueTask DisposeAsync() => StopAsync();

    private async Task PumpSignalingAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (byte[] data in _signaling.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                try
                {
                    await _request.SendSignalingDataAsync(data).ConfigureAwait(false);
                }
                catch (Exception error)
                {
                    Fail($"Sending call signaling through Telegram failed: {error.Message}");
                    return;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (ChannelClosedException) { }
    }

    private async Task PumpStatesAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var (state, error) in _states.Reader.ReadAllAsync(cancellationToken)
                               .ConfigureAwait(false))
            {
                try
                {
                    await _request.ReportStateAsync(state, error).ConfigureAwait(false);
                }
                catch (Exception) { }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (ChannelClosedException) { }
    }

    private void Fail(string message)
    {
        if (Interlocked.Exchange(ref _failed, 1) != 0)
            return;
        _states.Writer.TryWrite((CallMediaState.Failed, message));
    }
}
