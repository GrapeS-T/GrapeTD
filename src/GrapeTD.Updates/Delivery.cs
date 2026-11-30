using System.Linq;
using System.Threading.Channels;

namespace GrapeTD.Updates;

/// <summary>Bounds and filters for one subscription.</summary>
public sealed class UpdateSubscriptionOptions
{
    /// <summary>Maximum queued updates. Overflow marks the subscription, it never blocks the engine.</summary>
    public int Capacity { get; init; } = 256;

    /// <summary>Deliver coalescible live updates (typing, presence).</summary>
    public bool IncludeLive { get; init; } = true;

    /// <summary>Deliver latency-critical updates such as calls.</summary>
    public bool IncludeLatencyCritical { get; init; } = true;

    /// <summary>Independent budget for latency-critical events.</summary>
    public int LatencyCriticalCapacity { get; init; } = 32;
}

public enum UpdateSubscriptionState
{
    Active,

    /// <summary>A normal update was dropped; the application must resynchronize.</summary>
    ResyncRequired,

    /// <summary>Live or latency-critical events were lost; verify current state where possible.</summary>
    LiveEventsLost,

    Completed,
}

/// <summary>One update handed to a consumer, carrying its sequence contribution for acknowledgment.</summary>
public sealed class DeliveredUpdate
{
    public required object Payload { get; init; }

    public UpdateCursor Cursor { get; init; }

    public UpdateCategory Category { get; init; }

    /// <summary>Number of newer live updates collapsed into this one.</summary>
    public int CoalescedCount { get; init; }

    /// <summary>Coalescing key carried from <see cref="UpdateEvent"/>; zero disables coalescing.</summary>
    internal long CoalesceKey { get; init; }

    /// <summary>
    /// Automatic checkpoint contribution of this delivery. Present for a sequenced update and for
    /// a cursor-less payload inside a difference, which gates that difference's point; it is
    /// settled when every matching <c>On&lt;T&gt;</c> handler finishes or the delivery is dropped,
    /// so an automatic path never acknowledges unprocessed work.
    /// </summary>
    internal AutoAckTicket? Ticket { get; init; }
}

/// <summary>
/// One sequenced event published to <see cref="UpdateSubscription.AutoAck"/> handlers. The event's
/// contribution reaches the checkpoint only after every matching handler settled it, and any
/// failure or drop blocks the sequence until the application acknowledges explicitly.
/// </summary>
internal sealed class AutoAckTicket
{
    public AutoAckTicket(AutoAckSequence sequence, UpdateCursor cursor)
    {
        Sequence = sequence;
        Cursor = cursor;
        Generation = sequence.Generation;
    }

    public AutoAckSequence Sequence { get; }

    public UpdateCursor Cursor { get; }

    public long Generation { get; }

    /// <summary>Matching handler deliveries that have not settled yet.</summary>
    public int Remaining { get; set; }
}

/// <summary>Automatic acknowledgment point of one sequence, owned by the engine under its gate.</summary>
internal sealed class AutoAckSequence
{
    /// <summary>Sequence this point belongs to.</summary>
    public UpdateScope Scope { get; init; }

    /// <summary>Channel id for <see cref="UpdateScope.ChannelPts"/>.</summary>
    public long ChannelId { get; init; }

    /// <summary>Highest value covered by delivery or by an authoritative difference point.</summary>
    public long Covered { get; set; }

    /// <summary>Deliveries whose handlers have not settled yet.</summary>
    public int Pending { get; set; }

    /// <summary>A delivery failed, was dropped or was never claimed; only an explicit ack clears it.</summary>
    public bool Blocked { get; set; }

    /// <summary>Bumped whenever the sequence is re-based, which invalidates outstanding tickets.</summary>
    public long Generation { get; set; }

    public void Rebase(long covered)
    {
        Covered = covered;
        Pending = 0;
        Blocked = false;
        ++Generation;
    }
}

public readonly record struct DeliveredUpdate<T>(T Payload, UpdateCursor Cursor, int CoalescedCount)
    where T : class;

internal enum PublishOutcome
{
    Accepted,
    Coalesced,
    Ignored,
    NormalOverflow,
    LiveLost,
}

/// <summary>
/// A bounded consumer queue. A normal overflow turns into a persistent <see cref="State"/> of
/// <see cref="UpdateSubscriptionState.ResyncRequired"/> rather than a notification that could
/// itself be lost; published updates are never allowed to block the engine.
/// </summary>
public sealed class UpdateSubscription : IAsyncDisposable
{
    private readonly object _gate = new();
    private readonly LinkedList<DeliveredUpdate> _queue = new();
    private readonly Queue<DeliveredUpdate> _urgent = new();
    private readonly Dictionary<long, LinkedListNode<DeliveredUpdate>> _live = new();
    private readonly int _capacity;
    private readonly int _urgentCapacity;
    private readonly bool _includeLive;
    private readonly bool _includeLatencyCritical;
    private readonly Type? _filter;
    private readonly bool _autoAck;
    private readonly Action<UpdateSubscription>? _onRemoved;
    private readonly Action<AutoAckTicket>? _onTicketDropped;
    private TaskCompletionSource<bool> _signal = NewSignal();
    private UpdateSubscriptionState _state = UpdateSubscriptionState.Active;
    private bool _liveEventsLost;
    private bool _completed;

    internal UpdateSubscription(UpdateSubscriptionOptions? options, Type? filter, bool autoAck,
        Action<UpdateSubscription>? onRemoved, Action<AutoAckTicket>? onTicketDropped)
    {
        options ??= new UpdateSubscriptionOptions();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Capacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.LatencyCriticalCapacity);
        _urgentCapacity = options.LatencyCriticalCapacity;
        _capacity = options.Capacity;
        _includeLive = options.IncludeLive;
        _includeLatencyCritical = options.IncludeLatencyCritical;
        _filter = filter;
        _autoAck = autoAck;
        _onRemoved = onRemoved;
        _onTicketDropped = onTicketDropped;
    }

    internal Type? Filter => _filter;

    /// <summary>True for a subscription owned by an <c>On&lt;T&gt;</c> handler, which settles tickets.</summary>
    internal bool AutoAck => _autoAck;

    /// <summary>True when this subscription's payload filter accepts <paramref name="payload"/>.</summary>
    internal bool Matches(object payload) => _filter is null || _filter.IsInstanceOfType(payload);

    public UpdateSubscriptionState State
    {
        get
        {
            lock (_gate)
                return _state;
        }
    }

    public bool RequiresResync => State == UpdateSubscriptionState.ResyncRequired;

    public bool LiveEventsLost { get { lock (_gate) return _liveEventsLost; } }

    public int PendingCount
    {
        get
        {
            lock (_gate)
                return _queue.Count + _urgent.Count;
        }
    }

    /// <summary>Waits for the next queued update; throws <see cref="ChannelClosedException"/> after completion.</summary>
    public async ValueTask<DeliveredUpdate> ReadAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task signal;
            lock (_gate)
            {
                if (_urgent.TryDequeue(out var urgent))
                    return urgent;
                if (_queue.Count != 0)
                    return DequeueLocked();
                if (_completed)
                    throw new ChannelClosedException("The update subscription is completed.");
                signal = _signal.Task;
            }
            await signal.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public bool TryRead(out DeliveredUpdate update)
    {
        lock (_gate)
        {
            if (_urgent.TryDequeue(out var urgent))
            {
                update = urgent;
                return true;
            }
            if (_queue.Count != 0)
            {
                update = DequeueLocked();
                return true;
            }
        }
        update = null!;
        return false;
    }

    /// <summary>Drops queued updates and clears a resync/live-loss condition.</summary>
    public void Reset()
    {
        List<AutoAckTicket>? dropped;
        lock (_gate)
        {
            dropped = CollectTicketsLocked();
            _queue.Clear();
            _urgent.Clear();
            _liveEventsLost = false;
            _live.Clear();
            if (!_completed)
                _state = UpdateSubscriptionState.Active;
        }
        DropTickets(dropped);
    }

    public ValueTask DisposeAsync()
    {
        List<AutoAckTicket>? dropped;
        lock (_gate)
        {
            if (_completed)
                return ValueTask.CompletedTask;
            _completed = true;
            _state = UpdateSubscriptionState.Completed;
            dropped = CollectTicketsLocked();
            _queue.Clear();
            _urgent.Clear();
            _live.Clear();
            _signal.TrySetResult(true);
        }
        DropTickets(dropped);
        _onRemoved?.Invoke(this);
        return ValueTask.CompletedTask;
    }

    internal PublishOutcome Publish(DeliveredUpdate update)
    {
        if (_filter is not null && !_filter.IsInstanceOfType(update.Payload))
            return PublishOutcome.Ignored;

        lock (_gate)
        {
            if (_completed)
                return PublishOutcome.Ignored;
            if (update.Category == UpdateCategory.Live && !_includeLive)
                return PublishOutcome.Ignored;
            if (update.Category == UpdateCategory.LatencyCritical && !_includeLatencyCritical)
                return PublishOutcome.Ignored;

            if (update.Category == UpdateCategory.LatencyCritical)
            {
                if (_urgent.Count == _urgentCapacity)
                    return MarkLiveLossLocked();
                _urgent.Enqueue(update);
                WakeReaderLocked();
                return PublishOutcome.Accepted;
            }

            if (_state == UpdateSubscriptionState.ResyncRequired && update.Category == UpdateCategory.Normal)
                return PublishOutcome.Ignored;

            if (update.Category == UpdateCategory.Live && update.CoalesceKey != 0
                && update.Ticket is null
                && _live.TryGetValue(update.CoalesceKey, out var existing))
            {
                existing.Value = new DeliveredUpdate
                {
                    Payload = update.Payload,
                    Cursor = update.Cursor,
                    Category = update.Category,
                    CoalesceKey = update.CoalesceKey,
                    CoalescedCount = existing.Value.CoalescedCount + 1,
                };
                return PublishOutcome.Coalesced;
            }

            if (_queue.Count >= _capacity)
            {
                if (update.Category == UpdateCategory.Live)
                    return MarkLiveLossLocked();
                _state = UpdateSubscriptionState.ResyncRequired;
                return PublishOutcome.NormalOverflow;
            }

            AddLocked(update);
            return PublishOutcome.Accepted;
        }
    }

    private void AddLocked(DeliveredUpdate update)
    {
        var node = _queue.AddLast(update);
        if (update.Category == UpdateCategory.Live && update.CoalesceKey != 0)
            _live[update.CoalesceKey] = node;
        WakeReaderLocked();
    }

    private void WakeReaderLocked()
    {
        var signal = _signal;
        _signal = NewSignal();
        signal.TrySetResult(true);
    }

    private List<AutoAckTicket>? CollectTicketsLocked()
    {
        // A manual subscription shares the delivered object but is never counted in
        // <see cref="AutoAckTicket.Remaining"/>; dropping its queue must not settle a ticket that
        // belongs to the automatic handlers.
        if (!_autoAck)
            return null;
        List<AutoAckTicket>? dropped = null;
        foreach (var update in _queue)
        {
            if (update.Ticket is { } ticket)
                (dropped ??= []).Add(ticket);
        }
        foreach (var update in _urgent)
        {
            if (update.Ticket is { } ticket)
                (dropped ??= []).Add(ticket);
        }
        return dropped;
    }

    private void DropTickets(List<AutoAckTicket>? dropped)
    {
        if (dropped is null || _onTicketDropped is null)
            return;
        // Called without this subscription's lock: the engine takes its own gate in the callback.
        foreach (var ticket in dropped)
            _onTicketDropped(ticket);
    }

    private DeliveredUpdate DequeueLocked()
    {
        var node = _queue.First!;
        _queue.RemoveFirst();
        var update = node.Value;
        if (update.Category == UpdateCategory.Live && update.CoalesceKey != 0
            && _live.TryGetValue(update.CoalesceKey, out var live) && ReferenceEquals(live, node))
            _live.Remove(update.CoalesceKey);
        return update;
    }

    private PublishOutcome MarkLiveLossLocked()
    {
        _liveEventsLost = true;
        if (_state != UpdateSubscriptionState.ResyncRequired)
            _state = UpdateSubscriptionState.LiveEventsLost;
        return PublishOutcome.LiveLost;
    }

    private static TaskCompletionSource<bool> NewSignal() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);
}

/// <summary>Typed view over a filtered <see cref="UpdateSubscription"/>.</summary>
public sealed class TypedUpdateSubscription<T> : IAsyncDisposable
    where T : class
{
    private readonly UpdateSubscription _inner;

    internal TypedUpdateSubscription(UpdateSubscription inner)
    {
        _inner = inner;
    }

    public UpdateSubscriptionState State => _inner.State;

    public bool RequiresResync => _inner.RequiresResync;

    public bool LiveEventsLost => _inner.LiveEventsLost;

    public int PendingCount => _inner.PendingCount;

    public async ValueTask<DeliveredUpdate<T>> ReadAsync(CancellationToken cancellationToken = default)
    {
        var update = await _inner.ReadAsync(cancellationToken).ConfigureAwait(false);
        return new DeliveredUpdate<T>((T)update.Payload, update.Cursor, update.CoalescedCount);
    }

    public bool TryRead(out DeliveredUpdate<T> update)
    {
        if (_inner.TryRead(out var delivered))
        {
            update = new DeliveredUpdate<T>((T)delivered.Payload, delivered.Cursor, delivered.CoalescedCount);
            return true;
        }
        update = default;
        return false;
    }

    public void Reset() => _inner.Reset();

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}
