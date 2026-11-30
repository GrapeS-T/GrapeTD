using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.Client.Calls;
using GrapeTD.Crypto;

namespace GrapeTD.Tests;

/// <summary>
/// One-to-one call handshake vectors checked against the rules published in
/// <c>core.telegram.org/api/end-to-end/video-calls</c>: the <c>SHA256(g_a)</c> commitment, the
/// lower 64 bits of <c>SHA1(key)</c> fingerprint, and the <c>SHA256(key || g_a)</c> emoji indexes.
/// The two-party exchange runs over the published 2048-bit safe prime, so both sides derive the
/// same key without any network access.
/// </summary>
public static class CallVectors
{
    public static void Run()
    {
        CheckFingerprint();
        CheckEmoji();
        CheckCommitment();
        CheckHandshake();
    }

    private static void CheckFingerprint()
    {
        byte[] key = Enumerable.Range(0, CallKeyFingerprint.KeyBytes).Select(static value => (byte)value).ToArray();
        Span<byte> sha1 = stackalloc byte[20];
        SHA1.HashData(key, sha1);
        long expected = BinaryPrimitives.ReadInt64LittleEndian(sha1[12..]);

        Require(CallKeyFingerprint.Compute(key) == expected,
            "The call key fingerprint is not the lower 64 bits of SHA1(key) as a little-endian long.");
        Require(CallKeyFingerprint.Matches(expected, expected), "Equal call fingerprints did not match.");
        Require(!CallKeyFingerprint.Matches(expected, expected ^ 1), "Different call fingerprints matched.");
        RequireThrows<ArgumentException>(() => CallKeyFingerprint.Compute(key.AsSpan(1)),
            "A short call key was accepted.");
    }

    private static void CheckEmoji()
    {
        byte[] key = new byte[CallKeyFingerprint.KeyBytes];
        for (int i = 0; i < key.Length; ++i)
            key[i] = (byte)(i * 31 + 7);
        byte[] callerPublic = new byte[256];
        for (int i = 0; i < callerPublic.Length; ++i)
            callerPublic[i] = (byte)(255 - i);

        byte[] input = [.. key, .. callerPublic];
        byte[] digest = SHA256.HashData(input);
        var expected = new int[4];
        for (int i = 0; i < 4; ++i)
        {
            ulong value = BinaryPrimitives.ReadUInt64BigEndian(digest.AsSpan(i * 8, 8));
            value &= 0x7FFF_FFFF_FFFF_FFFFUL;
            expected[i] = (int)(value % CallKeyEmoji.TableSize);
        }

        CallKeyEmoji emojis = CallKeyFingerprint.Emoji(key, callerPublic);
        for (int i = 0; i < 4; ++i)
        {
            Require(emojis[i] == expected[i],
                $"Call emoji index {i} does not follow SHA256(key || g_a) with the top bit cleared.");
            Require(emojis[i] >= 0 && emojis[i] < CallKeyEmoji.TableSize, "A call emoji index is out of range.");
        }

        // The fingerprint commits to the caller's public value, not the callee's.
        byte[] otherPublic = (byte[])callerPublic.Clone();
        otherPublic[^1] ^= 1;
        Require(CallKeyFingerprint.Emoji(key, otherPublic) != emojis,
            "The call emoji fingerprint does not depend on the caller's public value.");
        RequireThrows<ArgumentException>(() => CallKeyFingerprint.Emoji(key, callerPublic.AsSpan(1)),
            "A short caller public value was accepted.");
    }

    private static void CheckCommitment()
    {
        byte[] gA = Enumerable.Repeat((byte)0x5A, 256).ToArray();
        byte[] gB = Enumerable.Repeat((byte)0xA5, 256).ToArray();
        byte[] commitment = CallKeyFingerprint.ComputeCommitment(gA);

        Require(commitment.Length == 32, "The call commitment is not 32 bytes.");
        Require(commitment.AsSpan().SequenceEqual(SHA256.HashData(gA)),
            "The call commitment is not SHA256(g_a).");
        Require(CallKeyFingerprint.CommitmentMatches(gA, commitment), "A matching call commitment was rejected.");
        Require(!CallKeyFingerprint.CommitmentMatches(gB, commitment),
            "A commitment of g_a matched a different public value.");
        Require(!CallKeyFingerprint.CommitmentMatches(gA, commitment.AsSpan(0, 31)),
            "A truncated call commitment was accepted.");
    }

    private static void CheckHandshake()
    {
        var parameters = new CallDhParameters(3, DhMath.KnownPrime);

        // Caller: g_a_hash is sent in phone.requestCall and g_a in phone.confirmCall.
        using CallDhSecret caller = parameters.CreateSecret();
        byte[] gA = caller.PublicValue.ToArray();
        byte[] gAHash = caller.PublicHash.ToArray();
        Require(gA.Length == CallDhParameters.PrimeBytes, "g_a is not 256 bytes.");
        Require(gAHash.AsSpan().SequenceEqual(SHA256.HashData(gA)), "g_a_hash is not SHA256(g_a).");

        // Callee: stores the commitment, answers phone.acceptCall with g_b.
        using CallDhSecret callee = parameters.CreateSecret();
        byte[] gB = callee.PublicValue.ToArray();
        Require(CallKeyFingerprint.CommitmentMatches(gA, gAHash),
            "The callee cannot verify the caller's commitment.");

        // Caller: derives the key from g_b in phoneCallAccepted.
        using CallDhAgreement callerAgreement = caller.AgreeWith(gB);
        long callerFingerprint = callerAgreement.Fingerprint;
        CallKeyEmoji callerEmojis = callerAgreement.GetEmojiFingerprint(gA);

        // Callee: verifies the commitment and derives the key from g_a in the final phoneCall.
        Require(CallKeyFingerprint.CommitmentMatches(gA, gAHash),
            "The final g_a does not match the commitment received in phoneCallRequested.");
        using CallDhAgreement calleeAgreement = callee.AgreeWith(gA);
        Require(calleeAgreement.Key.Span.SequenceEqual(callerAgreement.Key.Span),
            "The two sides derived different call keys.");
        Require(CallKeyFingerprint.Matches(callerFingerprint, calleeAgreement.Fingerprint),
            "The two sides derived different call key fingerprints.");
        Require(callerEmojis == calleeAgreement.GetEmojiFingerprint(gA),
            "The two sides derive different emoji fingerprints from the same key and g_a.");

        // The caller's emoji fingerprint must use its own g_a, never g_b.
        if (!gA.AsSpan().SequenceEqual(gB))
            Require(callerEmojis != callerAgreement.GetEmojiFingerprint(gB),
                "The call emoji fingerprint does not commit to the caller's g_a.");

        RequireThrows<InvalidOperationException>(() => caller.AgreeWith(gB),
            "The call DH secret was reused for a second key agreement.");
        using CallDhSecret probe = parameters.CreateSecret();
        RequireThrows<InvalidDataException>(() => probe.AgreeWith(new byte[256]),
            "A zero peer public value was accepted.");
    }

    internal static async Task CheckMediaStartupAsync(bool overflow)
    {
        const long callId = 42;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        using var peer = new CallDhParameters(3, DhMath.KnownPrime).CreateSecret();
        using var engine = new BlockingMediaEngine();
        await using var account = new RawAccountClient(new TelegramClientOptions
        {
            Profile = new ClientProfile(1, "offline", "vectors", "test", "test", "en", "en"),
            BootstrapDcId = 1,
            BootstrapEndpoints = new Dictionary<int, IPEndPoint> { [1] = new(IPAddress.Loopback, 1) },
        });
        await using var manager = new CallManager(account,
            new CallManagerOptions { MediaEngine = engine, MediaQueueCapacity = 1 }, InvokeAsync);
        await manager.StartCallAsync(new InputUser { UserId = 2, AccessHash = 3 }, cancellationToken: token);
        var request = await engine.Started.Task.WaitAsync(token);
        Require(CallKeyFingerprint.Matches(request.KeyFingerprint, CallKeyFingerprint.Compute(request.EncryptionKey.Span)),
            "The engine did not receive a verified call key.");
        if (overflow)
        {
            // RPC results can carry call updates too. Keep media startup blocked so the queue cannot drain.
            await manager.SetCallRatingAsync(callId, 5, cancellationToken: token);
            await manager.SetCallRatingAsync(callId, 5, cancellationToken: token);
            Require(manager.TryGetPersonalCall(callId, out var failed) && failed is { MediaState: CallMediaState.Failed },
                "A full signaling queue silently dropped an update instead of failing media.");
            await request.ReportStateAsync(CallMediaState.Connected, null);
        }
        else
        {
            var ended = await manager.EndCallAsync(callId, cancellationToken: token);
            Require(ended.State == PersonalCallState.Ended, "Ending a call waited for media startup.");
        }
        Require(CallKeyFingerprint.Matches(request.KeyFingerprint, CallKeyFingerprint.Compute(request.EncryptionKey.Span)),
            "Stopping media wiped the call key while the engine was still reading it.");

        engine.AllowCreation.TrySetResult();
        await engine.Session.Disposed.Task.WaitAsync(token);
        Require(request.EncryptionKey.Span.IndexOfAnyExcept((byte)0) < 0,
            "The completed media request retained a copy of the key.");

        ValueTask<object> InvokeAsync(IApiMethod method, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<object>(method switch
            {
                MessagesGetDhConfig => new MessagesDhConfig { G = 3, P = DhMath.KnownPrime.ToArray(), Version = 1 },
                PhoneRequestCall start => new PhonePhoneCall
                {
                    PhoneCall = new PhoneCallAccepted
                    {
                        Id = callId, AccessHash = 4, ParticipantId = 2,
                        GB = peer.PublicValue.ToArray(), Protocol = start.Protocol,
                    },
                },
                PhoneConfirmCall confirm => Confirm(confirm),
                PhoneSetCallRating => new UpdateShort
                {
                    Update = new UpdatePhoneCallSignalingData { PhoneCallId = callId, Data = [1] },
                },
                PhoneDiscardCall => new UpdatesTooLong(),
                _ => throw new InvalidOperationException($"Unexpected call RPC: {method.Name}."),
            });
        }

        PhonePhoneCall Confirm(PhoneConfirmCall request)
        {
            using var agreement = peer.AgreeWith(request.GA);
            return new PhonePhoneCall
            {
                PhoneCall = new PhoneCall
                {
                    Id = callId, AccessHash = 4, ParticipantId = 2, Protocol = request.Protocol,
                    KeyFingerprint = agreement.Fingerprint,
                },
            };
        }
    }

    private sealed class BlockingMediaEngine : ICallMediaEngine, IDisposable
    {
        public string Name => "offline";
        public IReadOnlyList<string> SupportedProtocolVersions => [];
        public TaskCompletionSource<PersonalCallMediaRequest> Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource AllowCreation { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public MediaSession Session { get; } = new();

        public async ValueTask<ICallMediaSession> CreatePersonalCallAsync(PersonalCallMediaRequest request,
            CancellationToken cancellationToken)
        {
            Started.SetResult(request);
            await AllowCreation.Task.WaitAsync(cancellationToken);
            return Session;
        }

        public ValueTask<IGroupCallMediaSession> CreateGroupCallAsync(GroupCallMediaRequest request,
            CancellationToken cancellationToken) => throw new NotSupportedException();

        public void Dispose() => AllowCreation.TrySetCanceled();
    }

    private sealed class MediaSession : ICallMediaSession
    {
        public TaskCompletionSource Disposed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ValueTask PushSignalingDataAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
        public ValueTask SetMutedAsync(bool muted, CancellationToken cancellationToken) => throw new NotSupportedException();
        public ValueTask SetVideoEnabledAsync(bool enabled, CancellationToken cancellationToken) => throw new NotSupportedException();

        public ValueTask DisposeAsync()
        {
            Disposed.SetResult();
            return ValueTask.CompletedTask;
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private static void RequireThrows<T>(Action action, string message) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }
        throw new Exception(message);
    }
}
