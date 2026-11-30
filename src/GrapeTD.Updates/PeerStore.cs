namespace GrapeTD.Updates;

/// <summary>
/// One user or chat entity with the access data needed to address it. It is a value type so a
/// snapshot, a batch or a cached lookup copies the record instead of sharing mutable state.
/// </summary>
public readonly record struct PeerRecord
{
    public PeerKind Kind { get; init; }

    public long Id { get; init; }

    /// <summary>Access hash; zero when only a <c>min</c> entity was seen.</summary>
    public long AccessHash { get; init; }

    /// <summary>
    /// True for <c>min</c> entities. A minimal record carries a username and photo placeholder
    /// but no usable access hash, so it never replaces a full record.
    /// </summary>
    public bool Min { get; init; }

    public string? Username { get; init; }

    public PeerKey Key => new(Kind, Id);

    /// <summary>True when this record can build an <c>InputPeer</c> without further resolution.</summary>
    public bool HasAccessHash => AccessHash != 0;

    public static PeerRecord MinOf(PeerKind kind, long id, string? username = null) =>
        new() { Kind = kind, Id = id, Min = true, Username = username };
}

/// <summary>
/// Identity of one message inside the peer that contains it. This is the key of the
/// <c>InputPeerFromMessage</c> map: a message id is only unique inside its chat, so the containing
/// peer is part of the key.
/// </summary>
public readonly record struct MessageContextKey(PeerKey ContainingPeer, long MessageId);

/// <summary>Bounds for <see cref="PeerStore"/>.</summary>
public sealed class PeerStoreOptions
{
    /// <summary>Maximum peer entries; the table is an LRU and allocates no initial capacity for this limit.</summary>
    public int MaxEntries { get; init; } = 100_000;

    /// <summary>Maximum retained <c>InputPeerFromMessage</c> contexts, kept apart from the peer table.</summary>
    public int MaxMessageContexts { get; init; } = 4_096;
}

/// <summary>
/// Per-authorization bounded peer table shared by the <c>InputPeer</c> resolver and the
/// update engine. The key is <see cref="PeerKey"/>; entries live in an LRU so a rarely used
/// access hash can be evicted, after which ordinary resolution applies again.
/// </summary>
/// <remarks>
/// Records never cross an authorization boundary: every instance belongs to one authorization
/// context (given at construction) and nothing is shared statically, so the caller must pass the
/// checkpoint and the store of the same account. Every member locks the table.
/// </remarks>
public sealed class PeerStore
{
    private readonly object _gate = new();
    private readonly Dictionary<PeerKey, LinkedListNode<Entry>> _entries;
    private readonly LinkedList<Entry> _lru = new();
    private readonly Dictionary<MessageContextKey, ContextEntry> _messageContexts;
    private readonly LinkedList<MessageContextKey> _contextLru = new();
    private readonly int _maxEntries;
    private readonly int _maxMessageContexts;

    public PeerStore(PeerStoreOptions? options, string authorizationContext)
    {
        ArgumentException.ThrowIfNullOrEmpty(authorizationContext);
        options ??= new PeerStoreOptions();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxEntries);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxMessageContexts);
        _maxEntries = options.MaxEntries;
        _maxMessageContexts = options.MaxMessageContexts;
        _entries = new Dictionary<PeerKey, LinkedListNode<Entry>>();
        _messageContexts = new Dictionary<MessageContextKey, ContextEntry>();
        AuthorizationContext = authorizationContext;
    }

    /// <summary>Opaque per-authorization key this store belongs to.</summary>
    public string AuthorizationContext { get; }

    public int Count
    {
        get
        {
            lock (_gate)
                return _entries.Count;
        }
    }

    public int MessageContextCount
    {
        get
        {
            lock (_gate)
                return _messageContexts.Count;
        }
    }

    /// <summary>
    /// Stores one entity. A <c>min</c> record with no access hash never erases a full one; a full
    /// record always wins the hash while a <c>min</c> update may still refresh a missing username.
    /// </summary>
    public void Put(PeerRecord peer)
    {
        lock (_gate)
            PutCore(peer);
    }

    /// <summary>Stores a batch of entities in order.</summary>
    public void PutRange(IEnumerable<PeerRecord> peers)
    {
        ArgumentNullException.ThrowIfNull(peers);
        lock (_gate)
        {
            foreach (var peer in peers)
                PutCore(peer);
        }
    }

    /// <summary>Reads the best-known record; touching it refreshes its LRU position.</summary>
    public bool TryGet(PeerKey key, out PeerRecord peer)
    {
        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
                peer = node.Value.Record;
                return true;
            }
        }
        peer = default;
        return false;
    }

    /// <summary>Reads a usable access hash; a <c>min</c>-only record does not satisfy this.</summary>
    public bool TryGetFull(PeerKey key, out long accessHash)
    {
        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
                var record = node.Value.Record;
                if (!record.Min && record.AccessHash != 0)
                {
                    accessHash = record.AccessHash;
                    return true;
                }
            }
        }
        accessHash = 0;
        return false;
    }

    public bool Remove(PeerKey key)
    {
        lock (_gate)
        {
            if (!_entries.Remove(key, out var node))
                return false;
            _lru.Remove(node);
            return true;
        }
    }

    /// <summary>Invalidates an access hash only if no newer entity has replaced it.</summary>
    public bool InvalidateAccessHash(PeerKey key, long accessHash)
    {
        lock (_gate)
        {
            if (!_entries.TryGetValue(key, out var node) || node.Value.Record.AccessHash != accessHash)
                return false;
            node.Value = new Entry(node.Value.Record with { AccessHash = 0, Min = true });
            return true;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _entries.Clear();
            _lru.Clear();
            _messageContexts.Clear();
            _contextLru.Clear();
        }
    }

    /// <summary>
    /// Records that <paramref name="messageId"/> was seen in <paramref name="containingPeer"/> and
    /// belongs to <paramref name="target"/>, so a later <c>InputPeerFromMessage</c> can be built
    /// without another lookup.
    /// </summary>
    public void PutMessageContext(PeerKey containingPeer, long messageId, PeerKey target)
    {
        var key = new MessageContextKey(containingPeer, messageId);
        lock (_gate)
        {
            if (_messageContexts.TryGetValue(key, out var existing))
                _contextLru.Remove(existing.Node);
            var node = _contextLru.AddFirst(key);
            _messageContexts[key] = new ContextEntry(target, node);
            while (_messageContexts.Count > _maxMessageContexts)
            {
                var evicted = _contextLru.Last!.Value;
                _contextLru.RemoveLast();
                _messageContexts.Remove(evicted);
            }
        }
    }

    /// <summary>Records a message whose target peer is the containing peer itself (a reply source).</summary>
    public void PutMessageContext(PeerKey containingPeer, long messageId) =>
        PutMessageContext(containingPeer, messageId, containingPeer);

    public bool TryGetMessageContext(MessageContextKey key, out PeerKey target)
    {
        lock (_gate)
        {
            if (_messageContexts.TryGetValue(key, out var entry))
            {
                _contextLru.Remove(entry.Node);
                _contextLru.AddFirst(entry.Node);
                target = entry.Target;
                return true;
            }
        }
        target = default;
        return false;
    }

    public bool TryGetMessageContext(PeerKey containingPeer, long messageId, out PeerKey target) =>
        TryGetMessageContext(new MessageContextKey(containingPeer, messageId), out target);

    /// <summary>Finds the most recent message with a usable containing peer for this target.</summary>
    public bool TryFindMessageContext(PeerKey target, out MessageContextKey context)
    {
        lock (_gate)
        {
            for (var node = _contextLru.First; node is not null; node = node.Next)
            {
                var key = node.Value;
                if (_messageContexts[key].Target != target || key.ContainingPeer == target)
                    continue;
                if (key.ContainingPeer.Kind == PeerKind.Chat ||
                    (_entries.TryGetValue(key.ContainingPeer, out var entry) &&
                        entry.Value.Record is { Min: false, HasAccessHash: true }))
                {
                    context = key;
                    return true;
                }
            }
        }
        context = default;
        return false;
    }

    /// <summary>Most-recently used peers for a persisted snapshot.</summary>
    public IReadOnlyList<PeerRecord> Snapshot(int max)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(max);
        lock (_gate)
        {
            var result = new List<PeerRecord>(Math.Min(max, _lru.Count));
            foreach (var entry in _lru)
            {
                if (result.Count == max)
                    break;
                result.Add(entry.Record);
            }
            return result;
        }
    }

    /// <summary>Restores records from a snapshot, keeping the LRU bound.</summary>
    public void Load(IEnumerable<PeerRecord> peers)
    {
        ArgumentNullException.ThrowIfNull(peers);
        PutRange(peers);
    }

    private void PutCore(PeerRecord peer)
    {
        var key = peer.Key;
        if (_entries.TryGetValue(key, out var node))
        {
            // Merge decides field by field: a full record keeps its hash, a min record can still
            // fill in a username the full record lacks.
            node.Value = new Entry(Merge(node.Value.Record, peer));
            _lru.Remove(node);
            _lru.AddFirst(node);
            return;
        }

        var created = _lru.AddFirst(new Entry(peer));
        _entries[key] = created;
        while (_entries.Count > _maxEntries)
        {
            var last = _lru.Last!;
            _lru.RemoveLast();
            _entries.Remove(last.Value.Record.Key);
        }
    }

    /// <summary>
    /// Combines known fields. A full record always wins the access hash; a <c>min</c> update may
    /// still refresh a username that the full record lacks.
    /// </summary>
    private static PeerRecord Merge(PeerRecord existing, PeerRecord incoming)
    {
        if (existing.Min && !incoming.Min)
            return incoming;
        if (!existing.Min && incoming.Min)
        {
            return existing.Username is null && incoming.Username is not null
                ? existing with { Username = incoming.Username }
                : existing;
        }
        return incoming;
    }

    private sealed record Entry(PeerRecord Record);

    private readonly record struct ContextEntry(PeerKey Target, LinkedListNode<MessageContextKey> Node);
}
