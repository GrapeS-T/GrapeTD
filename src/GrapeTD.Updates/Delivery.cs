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
    private readonly Action<UpdateSubscription>? _onRemoved;
    private TaskCompletionSource<bool> _signal = NewSignal();
    private UpdateSubscriptionState _state = UpdateSubscriptionState.Active;
    private bool _liveEventsLost;
    private bool _completed;

    internal UpdateSubscription(UpdateSubscriptionOptions? options, Type? filter, Action<UpdateSubscription>? onRemoved)
    {
        options ??= new UpdateSubscriptionOptions();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Capacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.LatencyCriticalCapacity);
        _urgentCapacity = options.LatencyCriticalCapacity;
        _capacity = options.Capacity;
        _includeLive = options.IncludeLive;
        _includeLatencyCritical = options.IncludeLatencyCritical;
        _filter = filter;
        _onRemoved = onRemoved;
    }

    internal Type? Filter => _filter;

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
        lock (_gate)
        {
            _queue.Clear();
            _urgent.Clear();
            _liveEventsLost = false;
            _live.Clear();
            if (!_completed)
                _state = UpdateSubscriptionState.Active;
        }
    }

    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (_completed)
                return ValueTask.CompletedTask;
            _completed = true;
            _state = UpdateSubscriptionState.Completed;
            _queue.Clear();
            _urgent.Clear();
            _live.Clear();
            _signal.TrySetResult(true);
        }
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
