using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private readonly Lock _dialogRefreshGate = new();
    private Task? _dialogRefresh;

    internal async ValueTask RefreshDialogPeersAsync(CancellationToken cancellationToken)
    {
        Task pending;
        lock (_dialogRefreshGate)
        {
            if (_dialogRefresh is null || _dialogRefresh.IsCompleted)
                _dialogRefresh = Task.Run(LoadDialogPeersAsync);
            pending = _dialogRefresh;
        }
        await pending.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task LoadDialogPeersAsync()
    {
        try
        {
            var budget = CreateBudget(null);
            InputPeerBase offsetPeer = new InputPeerEmpty();
            int offsetId = 0;
            int offsetDate = 0;
            for (int page = 0; page < 10; ++page)
            {
                var result = await InvokeFacadeAsync(new MessagesGetDialogs
                {
                    ExcludePinned = page != 0,
                    OffsetDate = offsetDate,
                    OffsetId = offsetId,
                    OffsetPeer = offsetPeer,
                    Limit = 100,
                }, budget.Remaining(), 1, _updateStop.Token).ConfigureAwait(false);
                if (result is not MessagesDialogsSlice { Messages.Length: > 0 } slice)
                    return;

                var last = slice.Messages[^1];
                var peer = UpdateProjection.MessagePeer(last);
                int nextId, nextDate;
                switch (last)
                {
                    case Message message: nextId = message.Id; nextDate = message.Date; break;
                    case MessageService service: nextId = service.Id; nextDate = service.Date; break;
                    default: return;
                }
                if (peer is null || (offsetId == nextId && offsetDate == nextDate) ||
                    !TryResolvePeer(PeerIdentity(peer), out offsetPeer))
                    return;
                offsetId = nextId;
                offsetDate = nextDate;
            }
        }
        catch (Exception error)
        {
            ReportUpdateError(error);
            throw;
        }
    }
}
