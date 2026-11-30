using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Exports a chat invite link with an optional expiry, usage limit and approval requirement.</summary>
    public async ValueTask<ExportedChatInviteBase> ExportInviteAsync(PeerTarget peer,
        ChatInviteOptions? options = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new ChatInviteOptions();
        if (options.UsageLimit is <= 0)
            throw new ArgumentOutOfRangeException(nameof(options), "The invite usage limit must be positive.");
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesExportChatInvite
        {
            Peer = target,
            ExpireDate = ScheduleSeconds(options.ExpiresAt, nameof(options)),
            UsageLimit = options.UsageLimit,
            RequestNeeded = options.RequestNeeded,
            Title = options.Title,
            LegacyRevokePermanent = options.RevokePermanent,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Inspects an invite hash without joining.</summary>
    public ValueTask<ChatInviteBase> CheckInviteAsync(string hash, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hash);
        return Raw.InvokeFacadeAsync(new MessagesCheckChatInvite { Hash = hash },
            timeout, WorkflowRetry.Read, cancellationToken);
    }

    /// <summary>Joins a chat through an invite hash.</summary>
    public async ValueTask<ChannelJoinResult> ImportInviteAsync(string hash, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hash);
        var result = await Raw.InvokeFacadeAsync(new MessagesImportChatInvite { Hash = hash },
            timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        return WorkflowProjection.Join(result);
    }

    /// <summary>Lists exported invite links, optionally only revoked ones or those of one admin.</summary>
    public async ValueTask<MessagesExportedChatInvites> GetInvitesAsync(PeerTarget peer,
        bool revoked = false, PeerTarget? admin = null, int limit = 100,
        DateTimeOffset? offsetDate = null, string? offsetLink = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (offsetDate.HasValue != (offsetLink is not null))
            throw new ArgumentException("An invite cursor needs both the date and the link.");
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        InputUserBase adminId = admin is { } adminTarget
            ? await ResolveUserTargetAsync(adminTarget, cancellationToken).ConfigureAwait(false)
            : new InputUserEmpty();
        return await Raw.InvokeFacadeAsync(new MessagesGetExportedChatInvites
        {
            Peer = target,
            AdminId = adminId,
            Revoked = revoked,
            OffsetDate = offsetDate is null ? null : UnixSeconds(offsetDate, nameof(offsetDate)),
            OffsetLink = offsetLink,
            Limit = limit,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads one exported invite link by its URL.</summary>
    public async ValueTask<MessagesExportedChatInviteBase> GetInviteAsync(PeerTarget peer, string link,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(link);
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetExportedChatInvite { Peer = target, Link = link },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Changes an exported invite link or revokes it.</summary>
    public async ValueTask<MessagesExportedChatInviteBase> EditInviteAsync(PeerTarget peer, string link,
        ChatInviteEdit? edit = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(link);
        edit ??= new ChatInviteEdit();
        if (edit.UsageLimit is <= 0)
            throw new ArgumentOutOfRangeException(nameof(edit), "The invite usage limit must be positive.");
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesEditExportedChatInvite
        {
            Peer = target,
            Link = link,
            Revoked = edit.Revoke,
            ExpireDate = ScheduleSeconds(edit.ExpiresAt, nameof(edit)),
            UsageLimit = edit.UsageLimit,
            RequestNeeded = edit.RequestNeeded,
            Title = edit.Title,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes one exported invite link.</summary>
    public async ValueTask<bool> DeleteInviteAsync(PeerTarget peer, string link, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(link);
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesDeleteExportedChatInvite { Peer = target, Link = link },
            timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes all revoked invite links of one admin; null selects this account.</summary>
    public async ValueTask<bool> DeleteRevokedInvitesAsync(PeerTarget peer, PeerTarget? admin = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        InputUserBase adminId = admin is { } adminTarget
            ? await ResolveUserTargetAsync(adminTarget, cancellationToken).ConfigureAwait(false)
            : new InputUserSelf();
        return await Raw.InvokeFacadeAsync(new MessagesDeleteRevokedExportedChatInvites
        {
            Peer = target,
            AdminId = adminId,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Lists users that joined through an invite, or those waiting for approval.</summary>
    public async ValueTask<MessagesChatInviteImporters> GetInviteImportersAsync(PeerTarget peer,
        string? link = null, bool requested = false, string? query = null, int limit = 100,
        DateTimeOffset? offsetDate = null, PeerTarget? offsetUser = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        InputUserBase offset = offsetUser is { } offsetTarget
            ? await ResolveUserTargetAsync(offsetTarget, cancellationToken).ConfigureAwait(false)
            : new InputUserEmpty();
        return await Raw.InvokeFacadeAsync(new MessagesGetChatInviteImporters
        {
            Peer = target,
            Link = link,
            Requested = requested,
            Q = query,
            OffsetDate = UnixSeconds(offsetDate, nameof(offsetDate)),
            OffsetUser = offset,
            Limit = limit,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Lists admins together with the number of invite links they created.</summary>
    public async ValueTask<MessagesChatAdminsWithInvites> GetAdminsWithInvitesAsync(PeerTarget peer,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetAdminsWithInvites { Peer = target },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Approves a pending join request.</summary>
    public ValueTask<UpdatesBase> ApproveJoinRequestAsync(PeerTarget peer, PeerTarget user,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        HideJoinRequestAsync(peer, user, approved: true, timeout, cancellationToken);

    /// <summary>Declines a pending join request.</summary>
    public ValueTask<UpdatesBase> DeclineJoinRequestAsync(PeerTarget peer, PeerTarget user,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        HideJoinRequestAsync(peer, user, approved: false, timeout, cancellationToken);

    /// <summary>Approves every pending join request, optionally only through one invite link.</summary>
    public async ValueTask<UpdatesBase> ApproveAllJoinRequestsAsync(PeerTarget peer, string? link = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesHideAllChatJoinRequests
        {
            Approved = true,
            Peer = target,
            Link = link,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Declines every pending join request, optionally only through one invite link.</summary>
    public async ValueTask<UpdatesBase> DeclineAllJoinRequestsAsync(PeerTarget peer, string? link = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesHideAllChatJoinRequests
        {
            Approved = false,
            Peer = target,
            Link = link,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<UpdatesBase> HideJoinRequestAsync(PeerTarget peer, PeerTarget user,
        bool approved, TimeSpan? timeout, CancellationToken cancellationToken)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        var userId = await ResolveUserTargetAsync(user, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesHideChatJoinRequest
        {
            Approved = approved,
            Peer = target,
            UserId = userId,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }
}
