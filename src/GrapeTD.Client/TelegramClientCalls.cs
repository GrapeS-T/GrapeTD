using GrapeTD.Client.Calls;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    private readonly Lock _callsGate = new();
    private CallManager? _calls;
    private readonly CallManagerOptions? _callOptions;
    private bool _callsClosed;

    /// <summary>
    /// Typed call signaling for this account. The manager is created on first access and shares
    /// <see cref="Raw"/>; it does not open a second session. Dispose it before <see cref="Raw"/>.
    /// </summary>
    public CallManager Calls
    {
        get
        {
            lock (_callsGate)
            {
                ObjectDisposedException.ThrowIf(_callsClosed, this);
                return _calls ??= new CallManager(Raw, _callOptions);
            }
        }
    }

    private CallManager? CloseCalls()
    {
        lock (_callsGate)
        {
            _callsClosed = true;
            return _calls;
        }
    }
}
