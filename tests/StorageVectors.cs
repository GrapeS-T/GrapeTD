using System.Buffers.Binary;
using GrapeTD.Storage;

namespace GrapeTD.Tests;

/// <summary>Account snapshot encoding and session-store vectors: round trips, bounds, and failures.</summary>
public static class StorageVectors
{
    private const long AuthorizationA = 0x101;
    private const long AuthorizationB = 0x202;

    public static async Task RunAsync()
    {
        await InMemoryRoundTripAsync();
        CheckSnapshotValidation();
        CheckKeyProtection();
        CheckDecodeRejectsMalformedPayloads();
        CheckMultiDcMigration();
        await FileStoreRoundTripAsync();
        await FileStoreFailsClosedAsync();
        await FailedReplacementKeepsPreviousSnapshotAsync();
        await ConcurrentSavesPublishOneSnapshotAsync();
        await ForgetSessionAsync();
    }

    private static async Task ForgetSessionAsync()
    {
        string directory = Directory.CreateTempSubdirectory("grapetd-forget-").FullName;
        try
        {
            string path = Path.Combine(directory, "session.bin");
            byte[] key = new byte[EncryptedFileSessionStore.ProtectionKeyBytes];
            ISessionStore store = EncryptedFileSessionStore.Create(path, key);
            await store.SaveAsync(CreateSnapshot(definedKey: true));
            await store.ClearAsync();
            Require(await EncryptedFileSessionStore.Create(path, key).LoadAsync() is null,
                "A new store loaded authorization that had been forgotten.");

            store = new InMemorySessionStore(CreateSnapshot(definedKey: true));
            await store.ClearAsync();
            Require(await store.LoadAsync() is null, "The in-memory store retained a forgotten account.");
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static void CheckKeyProtection()
    {
        using var protector = new AesSessionKeyProtector(new byte[32]);
        byte[] plaintext = new byte[256];
        plaintext[24] = 0x71;
        var protectedKey = protector.Protect(2, plaintext);
        Require(protector.Unprotect(2, protectedKey).AsSpan().SequenceEqual(plaintext), "Wrapped DC key was not restored.");
        try { _ = protector.Unprotect(3, protectedKey); }
        catch (InvalidDataException) { return; }
        throw new Exception("A wrapped key was accepted for a different DC.");
    }

    private static async Task InMemoryRoundTripAsync()
    {
        var store = new InMemorySessionStore();
        Require(await store.LoadAsync() is null, "An empty in-memory store must load no snapshot.");

        var snapshot = CreateSnapshot(definedKey: true);
        await store.SaveAsync(snapshot);
        var loaded = await store.LoadAsync();
        Require(loaded is not null && Equal(snapshot, loaded), "The in-memory store did not round-trip the snapshot.");
        Require(loaded!.Version == AccountSnapshot.CurrentVersion, "The restored snapshot reports the wrong version.");

        var referenced = CreateSnapshot(definedKey: false);
        await store.SaveAsync(referenced);
        loaded = await store.LoadAsync();
        Require(loaded is not null && !loaded.DcKey.IsProtected && Equal(referenced, loaded),
            "The in-memory store did not round-trip referenced DC key data.");

        Require(loaded!.Peers.Count == 4, "The restored snapshot dropped authorization-scoped peers.");
        Require(loaded.Peers.Count(peer => peer is { Kind: PeerKind.User, Id: 42 }) == 2,
            "Peers from different authorizations were merged.");
        Require(loaded.Channels.Any(channel => channel is { ChannelId: 1234567, Pts: 0, HasGap: true }),
            "The channel gap flag was not restored.");
    }

    private static void CheckSnapshotValidation()
    {
        var valid = CreateSnapshot(definedKey: true);
        var protectedKey = DcKeyData.Protected(KeyBytes(), KeySalt());
        var baseChannels = valid.Channels.ToArray();
        var basePeers = valid.Peers.ToArray();

        Reject(() => new AccountSnapshot(0, protectedKey, 1, 0, default), "A zero home DC was accepted.");
        Reject(() => new AccountSnapshot(AccountSnapshot.MaxDcId + 1, protectedKey, 1, 0, default), "An oversized home DC was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, AccountSnapshot.MaxClockOffsetSeconds + 1, default), "An oversized clock offset was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, -AccountSnapshot.MaxClockOffsetSeconds - 1, default), "A negative oversized clock offset was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, new GlobalCheckpoint(-1, 0, 0, 0)), "A negative pts was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, new GlobalCheckpoint(0, -1, 0, 0)), "A negative qts was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, new GlobalCheckpoint(0, 0, -1, 0)), "A negative seq was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, new GlobalCheckpoint(0, 0, 0, -1)), "A negative date was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [new(0, 1, false)]), "A zero channel id was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [new(5, -1, false)]), "A negative channel pts was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [new(5, 1, false), new(5, 2, false)]), "Duplicate channel checkpoints were accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [], [new(AuthorizationA, PeerKind.User, 7, 8, false), new(AuthorizationA, PeerKind.User, 7, 9, false)]),
            "Duplicate peer records were accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [], [new(0, PeerKind.User, 7, 8, false)]), "A zero authorization id was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [], [new(AuthorizationA, (PeerKind)9, 7, 8, false)]), "An unknown peer kind was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [], [new(AuthorizationA, PeerKind.User, 0, 8, false)]), "A zero peer id was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [], [new(AuthorizationA, PeerKind.User, 7, 0, false)]), "A zero access hash was accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, new ChannelCheckpoint[AccountSnapshot.MaxChannels + 1]),
            "Too many channel checkpoints were accepted.");
        Reject(() => new AccountSnapshot(1, protectedKey, 1, 0, default, [], new StoredPeer[AccountSnapshot.MaxPeers + 1]),
            "Too many peers were accepted.");

        Reject(() => DcKeyData.Protected([], KeySalt()), "An empty wrapped key was accepted.");
        Reject(() => DcKeyData.Protected(new byte[AccountSnapshot.MaxProtectedKeyBytes + 1], KeySalt()), "An oversized wrapped key was accepted.");
        Reject(() => DcKeyData.Protected(KeyBytes(), []), "An empty key salt was accepted.");
        Reject(() => DcKeyData.Protected(KeyBytes(), new byte[AccountSnapshot.MaxKeySaltBytes + 1]), "An oversized key salt was accepted.");
        Reject(() => DcKeyData.Referenced(string.Empty), "An empty external reference was accepted.");
        Reject(() => DcKeyData.Referenced(new string('x', AccountSnapshot.MaxExternalReferenceLength + 1)), "An oversized external reference was accepted.");
        Reject(() => DcKeyData.Referenced("bad\u0000reference"), "A control character in the external reference was accepted.");

        var minimum = new AccountSnapshot(AccountSnapshot.MinDcId, protectedKey, 0, 0, default);
        Require(minimum.HomeDcId == AccountSnapshot.MinDcId, "The smallest valid home DC was rejected.");
        var maximum = new AccountSnapshot(AccountSnapshot.MaxDcId, protectedKey, 0, 0, default);
        Require(maximum.HomeDcId == AccountSnapshot.MaxDcId, "The largest valid home DC was rejected.");
        Require(baseChannels.Length == 2 && basePeers.Length == 4, "The sample snapshot lost entries.");
    }

    private static void CheckDecodeRejectsMalformedPayloads()
    {
        var snapshot = CreateSnapshot(definedKey: true);
        byte[] payload = snapshot.Encode();
        Require(payload.Length <= AccountSnapshot.MaxEncodedPayloadBytes, "The sample payload exceeds the size limit.");
        Require(Equal(snapshot, AccountSnapshot.Decode(payload)), "The encoded payload did not round-trip through the decoder.");

        for (int length = 0; length < payload.Length; length++)
        {
            RejectDecode(payload.AsSpan(0, length).ToArray(), $"A truncated payload of {length} bytes was accepted.");
        }

        var trailing = new byte[payload.Length + 1];
        payload.CopyTo(trailing, 0);
        RejectDecode(trailing, "Trailing bytes were accepted.");

        var version = (byte[])payload.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(version, AccountSnapshot.CurrentVersion + 1);
        RejectDecode(version, "An unsupported snapshot version was accepted.");

        var noVersion = (byte[])payload.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(noVersion, 0);
        RejectDecode(noVersion, "A zero snapshot version was accepted.");

        var (versionOffset, keyKindOffset, channelCountOffset, firstChannelOffset, peerCountOffset, firstPeerOffset) = Locate(payload);
        Require(versionOffset == 0 && keyKindOffset == 8 && payload[keyKindOffset] == 1,
            "The sample payload does not use the wrapped-key representation.");

        var keyKind = (byte[])payload.Clone();
        keyKind[keyKindOffset] = 3;
        RejectDecode(keyKind, "An unknown DC key representation was accepted.");

        var gap = (byte[])payload.Clone();
        gap[firstChannelOffset + 12] = 8;
        RejectDecode(gap, "An invalid channel gap flag was accepted.");

        var channelCount = (byte[])payload.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(channelCount.AsSpan(channelCountOffset), AccountSnapshot.MaxChannels + 1);
        RejectDecode(channelCount, "An oversized channel count was accepted.");

        var negativeChannels = (byte[])payload.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(negativeChannels.AsSpan(channelCountOffset), -1);
        RejectDecode(negativeChannels, "A negative channel count was accepted.");

        var peerCount = (byte[])payload.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(peerCount.AsSpan(peerCountOffset), AccountSnapshot.MaxPeers + 1);
        RejectDecode(peerCount, "An oversized peer count was accepted.");

        var peerKind = (byte[])payload.Clone();
        peerKind[firstPeerOffset + 8] = 9;
        RejectDecode(peerKind, "An unknown peer kind was accepted.");

        var peerMin = (byte[])payload.Clone();
        peerMin[firstPeerOffset + 25] = 2;
        RejectDecode(peerMin, "An invalid peer min flag was accepted.");

        RejectDecode(new byte[AccountSnapshot.MaxEncodedPayloadBytes + 1], "An oversized payload was accepted.");
    }

    private static void CheckMultiDcMigration()
    {
        // Version 1 had no trailing DC count; the preceding fields are unchanged.
        var original = CreateSnapshot(definedKey: true);
        byte[] legacy = original.Encode()[..^4];
        BinaryPrimitives.WriteInt32LittleEndian(legacy, 1);
        var migrated = AccountSnapshot.Decode(legacy);
        Require(Equal(migrated, original) && migrated.AdditionalDcs.Count == 0, "A version 1 snapshot did not migrate.");

        var next = new AccountSnapshot(2, original.DcKey, original.ServerSalt, original.ClockOffsetSeconds,
            original.Global, original.Channels, original.Peers,
            [new(5, DcKeyData.Referenced("protected/dc-5"), -42, 310)]);
        var loaded = AccountSnapshot.Decode(next.Encode());
        Require(Equal(migrated, loaded) && loaded.AdditionalDcs is
            [{ DcId: 5, Key.ExternalReference: "protected/dc-5", ServerSalt: -42, ClockOffsetSeconds: 310 }],
            "A different DC's key reference, salt or clock did not survive restoration.");
        Reject(() => new AccountSnapshot(2, original.DcKey, 0, 0, default, additionalDcs:
            [new(2, original.DcKey, 0, 0)]), "A second authorization for the home DC was accepted.");
    }

    private static async Task FileStoreRoundTripAsync()
    {
        string directory = CreateTempDirectory();
        try
        {
            string path = Path.Combine(directory, "state", "account.snapshot");
            string duplicatePath = Path.Combine(directory, "account.snapshot");
            byte[] key = ProtectionKey(1);
            var store = EncryptedFileSessionStore.Create(path, key);
            Require(store.Path == Path.GetFullPath(path), "The store did not expose its absolute path.");
            Require(Directory.Exists(Path.GetDirectoryName(path)), "The store did not create the snapshot directory.");
            Require(await store.LoadAsync() is null, "A missing snapshot file must load as no state.");

            Reject(() => EncryptedFileSessionStore.Create(duplicatePath, new byte[31]), "A 248-bit protection key was accepted.");
            Reject(() => EncryptedFileSessionStore.Create(duplicatePath, []), "An empty protection key was accepted.");

            var first = CreateSnapshot(definedKey: false, pts: 20);
            await store.SaveAsync(first);
            var loaded = await store.LoadAsync();
            Require(loaded is not null && Equal(first, loaded), "The encrypted file store did not round-trip the snapshot.");
            Require(loaded!.DcKey is { IsProtected: false, ExternalReference: "keyring:grapetd/account-1" },
                "Referenced DC key data was not restored.");

            byte[] file = await File.ReadAllBytesAsync(path);
            byte[] payload = first.Encode();
            Require(!Contains(file, payload.AsSpan(0, payload.Length < 16 ? payload.Length : 16)), "The encoded payload appears in plaintext.");
            Require(!Contains(file, "keyring:grapetd/account-1"u8), "The external key reference appears in plaintext.");
            Require(Directory.GetFiles(directory, "*.tmp", SearchOption.AllDirectories).Length == 0, "A temporary file was left behind.");

            await store.SaveAsync(first);
            byte[] rewritten = await File.ReadAllBytesAsync(path);
            Require(!file.AsSpan().SequenceEqual(rewritten), "Two saves reused the same salt or nonce.");

            var second = CreateSnapshot(definedKey: true, pts: 33);
            await store.SaveAsync(second);
            loaded = await store.LoadAsync();
            Require(loaded is not null && Equal(second, loaded), "The replaced snapshot was not loaded.");

            byte[] secondFile = await File.ReadAllBytesAsync(path);
            var protectedKey = second.DcKey.ProtectedKey.ToArray();
            Require(!Contains(secondFile, protectedKey), "The wrapped DC key appears without snapshot encryption.");
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    private static async Task FileStoreFailsClosedAsync()
    {
        string directory = CreateTempDirectory();
        try
        {
            string path = Path.Combine(directory, "account.snapshot");
            byte[] key = ProtectionKey(7);
            var store = EncryptedFileSessionStore.Create(path, key);
            await store.SaveAsync(CreateSnapshot(definedKey: true));
            byte[] good = await File.ReadAllBytesAsync(path);

            var wrongKey = EncryptedFileSessionStore.Create(path, ProtectionKey(8));
            await RejectLoadAsync(wrongKey, "A snapshot written with another protection key was accepted.");

            await WriteAndRejectAsync("empty", []);
            await WriteAndRejectAsync("short", good[..10]);
            await WriteAndRejectAsync("truncated", good[..^1]);
            await WriteAndRejectAsync("garbage", new byte[128]);

            var badMagic = (byte[])good.Clone();
            badMagic[0] ^= 0xFF;
            await WriteAndRejectAsync("magic", badMagic);

            var badVersion = (byte[])good.Clone();
            badVersion[4] = 2;
            await WriteAndRejectAsync("version", badVersion);

            var badSalt = (byte[])good.Clone();
            badSalt[10] ^= 0x80;
            await WriteAndRejectAsync("salt", badSalt);

            var badTag = (byte[])good.Clone();
            badTag[^1] ^= 0x01;
            await WriteAndRejectAsync("tag", badTag);

            var badCiphertext = (byte[])good.Clone();
            badCiphertext[^20] ^= 0x01;
            await WriteAndRejectAsync("ciphertext", badCiphertext);

            var missing = EncryptedFileSessionStore.Create(Path.Combine(directory, "missing.snapshot"), key);
            Require(await missing.LoadAsync() is null, "A missing file was not reported as no state.");

            async Task WriteAndRejectAsync(string name, byte[] contents)
            {
                string casePath = Path.Combine(directory, name + ".snapshot");
                await File.WriteAllBytesAsync(casePath, contents);
                var caseStore = EncryptedFileSessionStore.Create(casePath, key);
                await RejectLoadAsync(caseStore, $"A malformed snapshot ({name}) was accepted.");
            }
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    private static async Task FailedReplacementKeepsPreviousSnapshotAsync()
    {
        if ((!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS()) || Environment.IsPrivilegedProcess)
        {
            return;
        }

        string directory = CreateTempDirectory();
        try
        {
            string path = Path.Combine(directory, "account.snapshot");
            var store = EncryptedFileSessionStore.Create(path, ProtectionKey(3));
            var first = CreateSnapshot(definedKey: true, pts: 40);
            await store.SaveAsync(first);

            UnixFileMode mode = File.GetUnixFileMode(directory);
            bool failed = false;
            try
            {
                File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                try
                {
                    await store.SaveAsync(CreateSnapshot(definedKey: true, pts: 41));
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    failed = true;
                }
            }
            finally
            {
                File.SetUnixFileMode(directory, mode);
            }

            Require(failed, "A save into a read-only directory unexpectedly succeeded.");
            var loaded = await store.LoadAsync();
            Require(loaded is not null && Equal(first, loaded), "The previous snapshot became unreadable after a failed replacement.");
            Require(Directory.GetFiles(directory, "*.tmp").Length == 0, "A failed save left a temporary file.");

            var next = CreateSnapshot(definedKey: true, pts: 42);
            await store.SaveAsync(next);
            loaded = await store.LoadAsync();
            Require(loaded is not null && Equal(next, loaded), "The store did not accept a save after the failure was cleared.");
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    private static async Task ConcurrentSavesPublishOneSnapshotAsync()
    {
        string directory = CreateTempDirectory();
        try
        {
            string path = Path.Combine(directory, "account.snapshot");
            var store = EncryptedFileSessionStore.Create(path, ProtectionKey(5));
            var first = CreateSnapshot(definedKey: true, pts: 50);
            var second = CreateSnapshot(definedKey: true, pts: 51);

            await Task.WhenAll(store.SaveAsync(first).AsTask(), store.SaveAsync(second).AsTask());

            var loaded = await store.LoadAsync();
            Require(loaded is not null && (Equal(first, loaded) || Equal(second, loaded)),
                "Concurrent saves produced a snapshot other than the last published one.");
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    private static async Task RejectLoadAsync(EncryptedFileSessionStore store, string message)
    {
        try
        {
            _ = await store.LoadAsync();
        }
        catch (InvalidDataException)
        {
            return;
        }

        throw new Exception(message);
    }

    private static (
        int VersionOffset,
        int KeyKindOffset,
        int ChannelCountOffset,
        int FirstChannelOffset,
        int PeerCountOffset,
        int FirstPeerOffset) Locate(byte[] payload)
    {
        const int header = 8;
        int offset = header;
        int keyKind = offset;
        byte kind = payload[offset++];
        if (kind != 1)
            throw new Exception("The sample payload does not use a wrapped key.");

        int keyLength = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(offset));
        offset += 4 + keyLength;
        int saltLength = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(offset));
        offset += 4 + saltLength;
        offset += 8 + 8 + 17;
        int channelCount = offset;
        offset += 4;
        int firstChannel = offset;
        int channels = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(channelCount));
        offset += channels * 13;
        int peerCount = offset;
        offset += 4;
        return (0, keyKind, channelCount, firstChannel, peerCount, offset);
    }

    private static AccountSnapshot CreateSnapshot(bool definedKey, int pts = 20) => new(
        homeDcId: definedKey ? 2 : 4,
        key: definedKey
            ? DcKeyData.Protected(KeyBytes(), KeySalt())
            : DcKeyData.Referenced("keyring:grapetd/account-1"),
        serverSalt: 0x0123456789ABCDEF,
        clockOffsetSeconds: -1800,
        global: new GlobalCheckpoint(pts, 5, 9, 1_700_000_000),
        channels:
        [
            new ChannelCheckpoint(-1001234567890, 501, HasGap: false),
            new ChannelCheckpoint(1234567, 0, HasGap: true),
        ],
        peers:
        [
            new StoredPeer(AuthorizationA, PeerKind.User, 42, 0x1122334455667788, false),
            new StoredPeer(AuthorizationA, PeerKind.Channel, -1001234567890, 0x7F01020304050607, false),
            new StoredPeer(AuthorizationA, PeerKind.Chat, 77, 0x5501020304050607, true),
            new StoredPeer(AuthorizationB, PeerKind.User, 42, 0x1901020304050607, false),
        ]);

    private static byte[] KeyBytes()
    {
        byte[] key = new byte[32];
        for (int i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(0xA0 + i);
        }

        return key;
    }

    private static byte[] KeySalt()
    {
        byte[] salt = new byte[16];
        for (int i = 0; i < salt.Length; i++)
        {
            salt[i] = (byte)(0x10 + i);
        }

        return salt;
    }

    private static byte[] ProtectionKey(int seed)
    {
        byte[] key = new byte[EncryptedFileSessionStore.ProtectionKeyBytes];
        for (int i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(seed * 37 + i * 11);
        }

        return key;
    }

    private static bool Equal(AccountSnapshot left, AccountSnapshot right)
    {
        if (left.HomeDcId != right.HomeDcId ||
            left.ServerSalt != right.ServerSalt ||
            left.ClockOffsetSeconds != right.ClockOffsetSeconds ||
            left.Global != right.Global ||
            left.Version != right.Version ||
            left.DcKey.IsProtected != right.DcKey.IsProtected ||
            !left.DcKey.ProtectedKey.SequenceEqual(right.DcKey.ProtectedKey) ||
            !left.DcKey.KeySalt.SequenceEqual(right.DcKey.KeySalt) ||
            !string.Equals(left.DcKey.ExternalReference, right.DcKey.ExternalReference, StringComparison.Ordinal))
        {
            return false;
        }

        return left.Channels.SequenceEqual(right.Channels) && left.Peers.SequenceEqual(right.Peers);
    }

    private static bool Contains(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle) =>
        needle.Length != 0 && haystack.IndexOf(needle) >= 0;

    private static void RejectDecode(byte[] payload, string message)
    {
        try
        {
            _ = AccountSnapshot.Decode(payload);
        }
        catch (InvalidDataException)
        {
            return;
        }

        throw new Exception(message);
    }

    private static void Reject(Action action, string message)
    {
        try
        {
            action();
        }
        catch (ArgumentException)
        {
            return;
        }

        throw new Exception(message);
    }

    private static string CreateTempDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "grapetd-storage-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void DeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new Exception(message);
        }
    }
}
