using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Reads the boost state of a channel or group. A retry re-reads the snapshot.</summary>
    public ValueTask<PremiumBoostsStatus> GetBoostsStatusAsync(InputPeerBase peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PremiumGetBoostsStatus { Peer = peer },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the boosts owned by this account. A retry re-reads the snapshot.</summary>
    public ValueTask<PremiumMyBoosts> GetMyBoostsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PremiumGetMyBoosts(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads one page of boosts of a peer. A retry reads a new page snapshot.</summary>
    public ValueTask<PremiumBoostsList> GetBoostsListAsync(InputPeerBase peer, string offset = "", int limit = 100,
        bool gifts = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new PremiumGetBoostsList
        {
            Peer = peer,
            Offset = offset,
            Limit = limit,
            Gifts = gifts,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the boosts a user contributed to a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<PremiumBoostsList> GetUserBoostsAsync(InputPeerBase peer, InputUserBase userId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(userId);
        return Raw.InvokeFacadeAsync(new PremiumGetUserBoosts { Peer = peer, UserId = userId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Applies available boosts to a peer, optionally to specific slots. Telegram treats the call as
    /// state-setting for the supplied slots; an unknown outcome is not replayed automatically.
    /// </summary>
    public ValueTask<PremiumMyBoosts> ApplyBoostAsync(InputPeerBase peer, int[]? slots = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PremiumApplyBoost { Peer = peer, Slots = slots },
            timeout, unknownRetries: 0, cancellationToken);
    }
}
