using System.Buffers.Binary;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.MtProto;
using GrapeTD.Storage;
using PeerKind = GrapeTD.Updates.PeerKind;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private readonly Lock _keysGate = new();
    private readonly Dictionary<int, StoredDc> _keys = [];
    private readonly ISessionKeyProtector _protector;
    private readonly AesSessionKeyProtector? _ownedProtector;
    private readonly Lazy<Task> _load;
    private readonly CancellationTokenSource _snapshotStop = new();
    private readonly SnapshotWriter _snapshotWriter;
    private readonly Task _snapshotLoop;
    private int _forgetAuthorization;

    private readonly record struct StoredDc(DcKeyData Key, long KeyId, long Salt, long ClockOffset, MtSession? Session);

    /// <summary>A background snapshot could not be saved. The previous snapshot remains authoritative.</summary>
    public event Action<Exception>? SnapshotSaveFailed;

    private async Task LoadSnapshotAsync()
    {
        using var deadline = new CancellationTokenSource(_options.DefaultTimeout, _options.TimeProvider);
        if (_secretChats is { } manager)
            await manager.InitializeAsync(deadline.Token).ConfigureAwait(false);
        var snapshot = await _options.SessionStore.LoadAsync(deadline.Token).ConfigureAwait(false);
        if (snapshot is null)
            return;
        var home = ReadStoredDc(snapshot.HomeDcId, snapshot.DcKey, snapshot.ServerSalt, snapshot.ClockOffsetSeconds);
        var additional = new StoredDc[snapshot.AdditionalDcs.Count];
        for (int i = 0; i < additional.Length; ++i)
        {
            var dc = snapshot.AdditionalDcs[i];
            additional[i] = ReadStoredDc(dc.DcId, dc.Key, dc.ServerSalt, dc.ClockOffsetSeconds);
        }
        lock (_keysGate)
        {
            _keys.Add(snapshot.HomeDcId, home);
            for (int i = 0; i < additional.Length; ++i)
                _keys.Add(snapshot.AdditionalDcs[i].DcId, additional[i]);
        }
        foreach (var peer in snapshot.Peers)
            if (peer.AuthorizationId == home.KeyId)
                _peers.Put(new() { Kind = FromStoredKind(peer.Kind), Id = peer.Id, AccessHash = peer.AccessHash, Min = peer.IsMin });
        RestoreUpdateCheckpoint(snapshot);
        foreach (var dc in snapshot.AdditionalDcs)
            SetAuthorizedOn(dc.DcId);
        Volatile.Write(ref _homeDc, snapshot.HomeDcId);
        SetAuthorizedOn(snapshot.HomeDcId);
    }

    private StoredDc ReadStoredDc(int dcId, DcKeyData key, long salt, long clock)
    {
        byte[] plaintext = _protector.Unprotect(dcId, key);
        try { return new StoredDc(key, AuthorizationKeyId(plaintext), salt, clock, null); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    private DcAuthContext? RestoreDc(int dcId)
    {
        StoredDc key;
        lock (_keysGate)
        {
            if (!_keys.TryGetValue(dcId, out key))
                return null;
        }
        byte[] plaintext = _protector.Unprotect(dcId, key.Key);
        try { return DcAuthContext.Restore(plaintext, key.Salt, key.ClockOffset); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    private void RememberDc(int dcId, DcAuthContext auth, MtSession session)
    {
        var protectedKey = _protector.Protect(dcId, auth.AuthKey);
        long id = AuthorizationKeyId(auth.AuthKey);
        lock (_keysGate)
            _keys[dcId] = new(protectedKey, id, auth.ServerSalt, auth.ClockOffsetSeconds, session);
    }

    private AccountSnapshot? CaptureSnapshot()
    {
        if (Volatile.Read(ref _forgetAuthorization) != 0)
            return null;
        int dcId = HomeDcId;
        if (!IsAuthorizedOn(dcId))
            return null;
        StoredDc key;
        List<StoredDcAuthorization>? additional = null;
        lock (_keysGate)
        {
            if (!_keys.TryGetValue(dcId, out key))
                return null;
            foreach (var (id, other) in _keys)
            {
                if (id == dcId || !IsAuthorizedOn(id))
                    continue;
                var (otherSalt, otherClock) = other.Session?.AuthState ?? (other.Salt, other.ClockOffset);
                (additional ??= []).Add(new(id, other.Key, otherSalt, otherClock));
            }
        }
        var checkpoint = CaptureUpdateCheckpoint();
        var peers = new List<StoredPeer>();
        var records = checkpoint.Peers;
        for (int i = records.Count - 1; i >= 0; --i)
        {
            var peer = records[i];
            if (!peer.Min && peer.AccessHash != 0)
                peers.Add(new(key.KeyId, ToStoredKind(peer.Kind), peer.Id, peer.AccessHash, false));
        }
        additional?.Sort(static (a, b) => a.DcId.CompareTo(b.DcId));
        var (salt, clock) = key.Session?.AuthState ?? (key.Salt, key.ClockOffset);
        return new AccountSnapshot(dcId, key.Key, salt, clock, checkpoint.Global, checkpoint.Channels, peers, additional);
    }

    internal async ValueTask<AuthLoggedOut> LogOutAndForgetAsync(TimeSpan? timeout, CancellationToken cancellationToken)
    {
        var result = await InvokeFacadeAsync(new AuthLogOut(), timeout, unknownRetries: 0, cancellationToken)
            .ConfigureAwait(false);
        Volatile.Write(ref _forgetAuthorization, 1);
        try
        {
            // Stop both normal RPCs and the writer before clearing; otherwise shutdown could
            // publish a fresh snapshot of credentials that Telegram has already revoked.
            await DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            ClearAuthorizations();
            await _options.SessionStore.ClearAsync().ConfigureAwait(false);
            if (_options.SecretChats is { } secret)
                await secret.Store.ClearAsync().ConfigureAwait(false);
        }
        return result;
    }

    public ValueTask DisposeAsync()
    {
        lock (_shutdownGate)
        {
            _shutdown ??= ShutdownAsync();
            return new(_shutdown);
        }
    }

    private async Task ShutdownAsync()
    {
        var drained = _calls.Close();
        try { await drained.WaitAsync(_options.ShutdownTimeout, _options.TimeProvider).ConfigureAwait(false); }
        catch (TimeoutException) { }
        await _snapshotStop.CancelAsync().ConfigureAwait(false);
        try
        {
            await _snapshotLoop.ConfigureAwait(false);
            await StopReconnectAsync().ConfigureAwait(false);
            await _sessions.DisposeAsync().ConfigureAwait(false);
            try
            {
                using var deadline = new CancellationTokenSource(_options.ShutdownTimeout, _options.TimeProvider);
                await _snapshotWriter.SaveAsync(deadline.Token).ConfigureAwait(false);
            }
            finally
            {
                MarkOfflineDisposed();
                await StopUpdatesAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            MarkOfflineDisposed();
            _peers.Clear();
            lock (_keysGate)
                _keys.Clear();
            _snapshotStop.Dispose();
            _ownedProtector?.Dispose();
        }
    }

    private static PeerKind FromStoredKind(Storage.PeerKind kind) => kind switch
    {
        Storage.PeerKind.User => PeerKind.User,
        Storage.PeerKind.Chat => PeerKind.Chat,
        Storage.PeerKind.Channel => PeerKind.Channel,
        _ => throw new InvalidDataException("Invalid stored peer kind."),
    };

    private static Storage.PeerKind ToStoredKind(PeerKind kind) => kind switch
    {
        PeerKind.User => Storage.PeerKind.User,
        PeerKind.Chat => Storage.PeerKind.Chat,
        PeerKind.Channel => Storage.PeerKind.Channel,
        _ => throw new InvalidDataException("Invalid peer kind."),
    };

    private static long AuthorizationKeyId(ReadOnlySpan<byte> key)
    {
        if (key.Length != 256)
            throw new InvalidDataException("The saved MTProto authorization key has an invalid size.");
        Span<byte> hash = stackalloc byte[20];
        SHA1.HashData(key, hash);
        long id = BinaryPrimitives.ReadInt64LittleEndian(hash[12..]);
        if (id == 0)
            throw new CryptographicException("An encrypted authorization key cannot use ID zero.");
        return id;
    }

    private void ReportSnapshotFailure(Exception error)
    {
        var handler = SnapshotSaveFailed;
        if (handler is null)
            return;
        foreach (Action<Exception> report in handler.GetInvocationList())
        {
            try { report(error); }
            catch { /* A subscriber must not terminate the snapshot writer. */ }
        }
    }
}
