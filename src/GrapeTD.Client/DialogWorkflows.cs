using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Loads one page of dialogs, optionally from a folder, with resolved peers and top messages.</summary>
    public async ValueTask<DialogPage> GetDialogsAsync(int? folderId = null, int limit = 100,
        DialogOffset? offset = null, bool excludePinned = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (folderId is < 0)
            throw new ArgumentOutOfRangeException(nameof(folderId));
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        InputPeerBase offsetPeer = new InputPeerEmpty();
        int offsetDate = 0;
        int offsetId = 0;
        if (offset is { } anchor)
        {
            if (anchor.Date < 0)
                throw new ArgumentOutOfRangeException(nameof(offset), "The dialog offset date cannot be negative.");
            if (anchor.MessageId < 0)
                throw new ArgumentOutOfRangeException(nameof(offset), "The dialog offset message ID cannot be negative.");
            offsetPeer = await ResolveTargetAsync(anchor.Peer, cancellationToken).ConfigureAwait(false);
            offsetDate = anchor.Date;
            offsetId = anchor.MessageId;
        }

        var result = await Raw.InvokeFacadeAsync(new MessagesGetDialogs
        {
            ExcludePinned = excludePinned,
            FolderId = folderId,
            OffsetDate = offsetDate,
            OffsetId = offsetId,
            OffsetPeer = offsetPeer,
            Limit = limit,
            Hash = 0,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
        return WorkflowProjection.Dialogs(result, ResolveCachedPeer);
    }

    /// <summary>Loads the current state of the given dialogs without enumerating the whole list.</summary>
    public async ValueTask<DialogPage> GetPeerDialogsAsync(IReadOnlyList<PeerTarget> peers,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peers);
        if (peers.Count == 0)
            throw new ArgumentException("At least one peer is required.", nameof(peers));
        var targets = new InputDialogPeerBase[peers.Count];
        for (int i = 0; i < targets.Length; ++i)
        {
            targets[i] = new InputDialogPeer
            {
                Peer = await ResolveTargetAsync(peers[i], cancellationToken).ConfigureAwait(false),
            };
        }

        var result = await Raw.InvokeFacadeAsync(new MessagesGetPeerDialogs { Peers = targets },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
        return WorkflowProjection.PeerDialogs(result, ResolveCachedPeer);
    }

    /// <summary>Loads the pinned dialogs of a folder; folder zero is the main list.</summary>
    public async ValueTask<DialogPage> GetPinnedDialogsAsync(int folderId = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (folderId < 0)
            throw new ArgumentOutOfRangeException(nameof(folderId));
        var result = await Raw.InvokeFacadeAsync(new MessagesGetPinnedDialogs { FolderId = folderId },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
        return WorkflowProjection.PeerDialogs(result, ResolveCachedPeer);
    }

    /// <summary>Lists the account's dialog filters (folders).</summary>
    public ValueTask<MessagesDialogFilters> GetFoldersAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetDialogFilters(), timeout, WorkflowRetry.Read, cancellationToken);

    /// <summary>Returns the server-suggested folders for this account.</summary>
    public ValueTask<DialogFilterSuggested[]> GetSuggestedFoldersAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetSuggestedDialogFilters(), timeout, WorkflowRetry.Read, cancellationToken);

    /// <summary>Creates or replaces a folder; a null filter removes it.</summary>
    public ValueTask<bool> SetFolderAsync(int id, DialogFilterBase? filter, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (id < 0)
            throw new ArgumentOutOfRangeException(nameof(id));
        return Raw.InvokeFacadeAsync(new MessagesUpdateDialogFilter { Id = id, Filter = filter },
            timeout, WorkflowRetry.Idempotent, cancellationToken);
    }

    /// <summary>Stores the folder order; the first identifier is shown first.</summary>
    public ValueTask<bool> ReorderFoldersAsync(IReadOnlyList<int> order, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(order);
        var ids = new int[order.Count];
        for (int i = 0; i < ids.Length; ++i)
        {
            int id = order[i];
            if (id < 0)
                throw new ArgumentOutOfRangeException(nameof(order), $"Folder ID at index {i} cannot be negative.");
            ids[i] = id;
        }
        return Raw.InvokeFacadeAsync(new MessagesUpdateDialogFiltersOrder { Order = ids },
            timeout, WorkflowRetry.Idempotent, cancellationToken);
    }

    /// <summary>Pins or unpins a dialog in the main list.</summary>
    public async ValueTask<bool> SetDialogPinnedAsync(PeerTarget peer, bool pinned, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesToggleDialogPin
        {
            Pinned = pinned,
            Peer = new InputDialogPeer { Peer = target },
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stores the pinned dialog order of a folder; an empty list removes all pins.</summary>
    public async ValueTask<bool> ReorderPinnedDialogsAsync(int folderId, IReadOnlyList<PeerTarget> order,
        bool force = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(order);
        if (folderId < 0)
            throw new ArgumentOutOfRangeException(nameof(folderId));
        var targets = new InputDialogPeerBase[order.Count];
        for (int i = 0; i < targets.Length; ++i)
        {
            targets[i] = new InputDialogPeer
            {
                Peer = await ResolveTargetAsync(order[i], cancellationToken).ConfigureAwait(false),
            };
        }
        return await Raw.InvokeFacadeAsync(new MessagesReorderPinnedDialogs
        {
            Force = force,
            FolderId = folderId,
            Order = targets,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Marks a dialog read or unread in the dialog list.</summary>
    public async ValueTask<bool> MarkDialogUnreadAsync(PeerTarget peer, bool unread,
        PeerTarget? parentPeer = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        InputPeerBase? parent = null;
        if (parentPeer is { } parentTarget)
            parent = await ResolveTargetAsync(parentTarget, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesMarkDialogUnread
        {
            Unread = unread,
            ParentPeer = parent,
            Peer = new InputDialogPeer { Peer = target },
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Returns the dialogs explicitly marked unread, optionally within one forum.</summary>
    public async ValueTask<DialogPeerBase[]> GetUnreadDialogMarksAsync(PeerTarget? parentPeer = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        InputPeerBase? parent = null;
        if (parentPeer is { } parentTarget)
            parent = await ResolveTargetAsync(parentTarget, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetDialogUnreadMarks { ParentPeer = parent },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    private InputPeerBase? ResolveCachedPeer(PeerKey key) =>
        Raw.TryResolvePeer(key, out var peer) ? peer : null;
}
