using System.Net;
using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.Client.Calls;

namespace GrapeTD.Tests;

internal static class GroupCallVectors
{
    public static async Task RunAsync()
    {
        const long callId = 42;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        var call = new GroupCall { Id = callId, AccessHash = 123, Version = 1 };
        await using var account = new RawAccountClient(new TelegramClientOptions
        {
            Profile = new ClientProfile(1, "offline", "vectors", "test", "test", "en", "en"),
            BootstrapDcId = 1,
            BootstrapEndpoints = new Dictionary<int, IPEndPoint> { [1] = new(IPAddress.Loopback, 1) },
        });
        var engine = new MediaEngine();
        var clock = new GapClock();
        int serverVersion = call.Version;
        int joinCount = 0;
        int presentationJoins = 0;
        var participantUpdates = new Queue<UpdateBase>();
        await using var manager = new CallManager(account,
            new CallManagerOptions { MediaEngine = engine, TimeProvider = clock }, InvokeAsync);
        await manager.GetGroupCallAsync(new InputGroupCall { Id = callId, AccessHash = call.AccessHash }, cancellationToken: token);

        var first = await manager.JoinGroupCallAsync(callId, new InputPeerSelf(), cancellationToken: token);
        await engine.Sessions[0].TransportApplied.Task.WaitAsync(token);
        Require(first.Joined, "The group join did not record server membership.");
        await engine.Sessions[0].Request.ReportStateAsync(CallMediaState.Failed, "first transport failed");

        await manager.RejoinGroupCallAsync(callId, new InputPeerSelf(), cancellationToken: token);
        var replacement = engine.Sessions[1];
        await replacement.TransportApplied.Task.WaitAsync(token);
        await engine.Sessions[0].Request.ReportStateAsync(CallMediaState.Failed, "stale transport failure");
        Require(manager.TryGetGroupCall(callId, out var current) && current is
            { Joined: true, MediaState: CallMediaState.Connected, MediaError: null, SelfSource: int.MinValue },
            "A callback or participant snapshot from the previous media session changed the replacement state.");
        Require(joinCount == 2, "Rejoining did not send exactly one fresh join RPC.");

        await manager.JoinPresentationAsync(callId, cancellationToken: token);
        Require(manager.TryGetGroupCall(callId, out var failedShare) && failedShare is
            { MediaState: CallMediaState.Connected, PresentationMediaState: CallMediaState.Failed },
            "Missing presentation parameters did not fail only the screen share.");
        await manager.LeavePresentationAsync(callId, cancellationToken: token);
        Require(manager.TryGetGroupCall(callId, out var stoppedShare) && stoppedShare is
            { PresentationMediaState: CallMediaState.Closed }, "Leaving the failed screen share did not close it.");

        await manager.JoinPresentationAsync(callId, cancellationToken: token);
        await replacement.PresentationApplied.Task.WaitAsync(token);
        Require(manager.TryGetGroupCall(callId, out var activeShare) && activeShare is
            { MediaState: CallMediaState.Connected, PresentationMediaState: CallMediaState.Connected },
            "Retrying the screen share did not establish its own transport.");
        await manager.LeavePresentationAsync(callId, cancellationToken: token);

        Require(replacement.SyncCount == 0,
            "Remote video was synchronized without the receiver opting in.");
        replacement.ReceivesVideo = true;

        var camera7 = new GroupCallParticipantVideo
        {
            Endpoint = "cam7",
            SourceGroups =
            [
                new GroupCallParticipantVideoSourceGroup { Semantics = "SIM", Sources = [101, -1] },
            ],
        };
        var screen7 = new GroupCallParticipantVideo
        {
            Endpoint = "screen7",
            SourceGroups =
            [
                new GroupCallParticipantVideoSourceGroup { Semantics = "SIM", Sources = [201] },
            ],
        };
        var camera9 = new GroupCallParticipantVideo
        {
            Endpoint = "cam9",
            SourceGroups =
            [
                new GroupCallParticipantVideoSourceGroup { Semantics = "SIM", Sources = [301] },
            ],
        };
        participantUpdates.Enqueue(new UpdateGroupCallParticipants
        {
            Call = new InputGroupCall { Id = callId, AccessHash = call.AccessHash },
            Version = 0,
            Participants =
            [
                new GroupCallParticipant
                {
                    Peer = new PeerUser { UserId = 5 },
                    Self = true,
                    Video = new GroupCallParticipantVideo
                    {
                        Endpoint = "self",
                        SourceGroups =
                        [
                            new GroupCallParticipantVideoSourceGroup { Semantics = "SIM", Sources = [99] },
                        ],
                    },
                },
                new GroupCallParticipant { Peer = new PeerUser { UserId = 7 }, Video = camera7, Presentation = screen7 },
                new GroupCallParticipant { Peer = new PeerChannel { ChannelId = 7 }, Video = camera9 },
            ],
        });
        await manager.EditParticipantAsync(callId, new InputPeerUser { UserId = 7 }, muted: true,
            cancellationToken: token);

        var received = await replacement.WaitForSyncAsync(1, token);
        Require(received.Count == 3, "The accepted participant video set was not propagated.");
        Require(received[0] is { PeerId: -1_000_000_000_007, Endpoint: "cam9" } && received[1] is
            { PeerId: 7, Endpoint: "cam7" } && received[2] is { PeerId: 7, Endpoint: "screen7" },
            "Remote camera and presentation variants were not ordered deterministically.");
        Require(received[1].SourceGroups is
            [{ Semantics: "SIM", Sources: [101, 4294967295] }],
            "A high-bit RTP SSRC was not preserved as an unsigned source.");
        Require(received.All(static track => track.PeerId != 5),
            "The local participant's own video was synchronized back to the engine.");

        participantUpdates.Enqueue(new UpdateGroupCallParticipants
        {
            Call = new InputGroupCall { Id = callId, AccessHash = call.AccessHash },
            Version = 2,
            Participants =
            [
                new GroupCallParticipant
                {
                    Peer = new PeerUser { UserId = 5 },
                    Self = true,
                    Left = true,
                    Source = 1,
                },
                new GroupCallParticipant
                {
                    Peer = new PeerUser { UserId = 7 },
                    Left = true,
                    Video = camera7,
                    Presentation = screen7,
                },
            ],
        });
        await manager.EditParticipantAsync(callId, new InputPeerUser { UserId = 7 }, muted: false,
            cancellationToken: token);

        var afterRemoval = await replacement.WaitForSyncAsync(2, token);
        Require(afterRemoval.Count == 1 && afterRemoval[0] is { PeerId: -1_000_000_000_007, Endpoint: "cam9" },
            "Leaving participant video tracks were not removed from the desired set.");

        // The test server still returns its original version-1 snapshot after the version-2 leave.
        var refreshed = await manager.RefreshGroupCallAsync(callId, cancellationToken: token);
        Require(refreshed.Version == 2 && refreshed.Participants.Any(static participant =>
                participant.Peer is PeerChannel { ChannelId: 7 }) &&
            refreshed.Participants.All(static participant => participant.Peer is not PeerUser { UserId: 7 }),
            "A stale refresh rolled back the accepted participant state.");

        // Version 5 is skipped; receiving version 3 must not cancel the pending refetch.
        await DeliverVersionAsync(5);
        var gapTimer = await clock.Pending.Task.WaitAsync(token);
        await DeliverVersionAsync(3);
        Require(manager.TryGetGroupCall(callId, out var partial) && partial is { Version: 3 },
            "The contiguous update did not advance the cache to version 3.");
        Volatile.Write(ref serverVersion, 5);
        gapTimer.Fire();
        while (await manager.ReadEventAsync(token) is not GroupCallChanged { Call.Version: 5 }) { }

        var left = await manager.LeaveGroupCallAsync(callId, cancellationToken: token);
        Require(!left.Joined && left.SelfSource == 0, "Leaving preserved the active local source.");

        async Task DeliverVersionAsync(int version)
        {
            participantUpdates.Enqueue(new UpdateGroupCallParticipants
            {
                Call = new InputGroupCall { Id = callId, AccessHash = call.AccessHash },
                Version = version,
                Participants = [new GroupCallParticipant { Peer = new PeerUser { UserId = 18 }, Versioned = true }],
            });
            await manager.EditParticipantAsync(callId, new InputPeerUser { UserId = 18 }, muted: false,
                cancellationToken: token);
        }

        ValueTask<object> InvokeAsync(IApiMethod method, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (method is PhoneGetGroupCall)
                return ValueTask.FromResult<object>(new PhoneGroupCall
                {
                    Call = new GroupCall { Id = call.Id, AccessHash = call.AccessHash, Version = Volatile.Read(ref serverVersion) },
                    Participants = joinCount == 2 && Volatile.Read(ref serverVersion) == 1
                        ? [new GroupCallParticipant { Peer = new PeerUser { UserId = 5 }, Self = true, Source = 1 }]
                        : [],
                });
            if (method is PhoneLeaveGroupCall leave)
            {
                Require(leave.Source == int.MinValue, "Leaving did not use the new join SSRC.");
                return ValueTask.FromResult<object>(new UpdatesTooLong());
            }
            if (method is PhoneLeaveGroupCallPresentation)
                return ValueTask.FromResult<object>(new UpdatesTooLong());
            if (method is PhoneJoinGroupCallPresentation)
            {
                // The first response contains only a main-call transport, not the requested presentation.
                bool presentation = ++presentationJoins == 2;
                return ValueTask.FromResult<object>(new UpdateShort
                {
                    Update = new UpdateGroupCallConnection
                    {
                        Presentation = presentation,
                        Params = new DataJSON { Data = PresentationParams },
                    },
                });
            }
            if (method is PhoneEditGroupCallParticipant)
                return ValueTask.FromResult<object>(new UpdateShort { Update = participantUpdates.Dequeue() });
            if (method is not PhoneJoinGroupCall join)
                throw new InvalidOperationException($"Unexpected call RPC: {method.Name}.");

            int generation = ++joinCount;
            Require(join.Params.Data == JoinPayload(generation), "Join RPC reused the previous media payload.");
            return ValueTask.FromResult<object>(new UpdateShort
            {
                Update = new UpdateGroupCallConnection { Params = new DataJSON { Data = TransportParams(generation) } },
            });
        }
    }

    private sealed class GapClock : TimeProvider
    {
        public TaskCompletionSource<GapTimer> Pending { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new GapTimer(callback, state);
            Pending.SetResult(timer);
            return timer;
        }
    }

    private sealed class GapTimer(TimerCallback callback, object? state) : ITimer
    {
        public void Fire() => callback(state);
        public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static string JoinPayload(int generation) => generation == 1 ? "{\"ssrc\":1}" : "{\"ssrc\":2147483648}";
    private static string TransportParams(int generation) => generation == 1 ? "{\"server\":1}" : "{\"server\":2}";
    private const string PresentationParams = "{\"screen\":true}";

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private sealed class MediaEngine : ICallMediaEngine
    {
        public List<MediaSession> Sessions { get; } = [];
        public string Name => "offline";
        public IReadOnlyList<string> SupportedProtocolVersions => [];

        public ValueTask<ICallMediaSession> CreatePersonalCallAsync(PersonalCallMediaRequest request,
            CancellationToken cancellationToken) => throw new NotSupportedException();

        public ValueTask<IGroupCallMediaSession> CreateGroupCallAsync(GroupCallMediaRequest request,
            CancellationToken cancellationToken)
        {
            Require(Sessions.Count == 0 || Sessions[^1].Disposed,
                "The replacement was created before the previous session released its media resources.");
            var session = new MediaSession(request, Sessions.Count + 1);
            Sessions.Add(session);
            return ValueTask.FromResult<IGroupCallMediaSession>(session);
        }
    }

    private sealed class MediaSession(GroupCallMediaRequest request, int generation) :
        IGroupCallMediaSession, IGroupCallVideoReceiver
    {
        public GroupCallMediaRequest Request => request;
        public TaskCompletionSource TransportApplied { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource PresentationApplied { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly SemaphoreSlim _syncSignal = new(0);
        private readonly List<List<GroupCallVideoTrack>> _syncs = [];
        private bool _presenting;
        public bool Disposed { get; private set; }
        public bool ReceivesVideo { get; set; }

        public int SyncCount
        {
            get
            {
                lock (_syncs)
                    return _syncs.Count;
            }
        }

        public async Task<List<GroupCallVideoTrack>> WaitForSyncAsync(int count,
            CancellationToken cancellationToken)
        {
            while (true)
            {
                lock (_syncs)
                    if (_syncs.Count >= count)
                        return _syncs[count - 1];
                await _syncSignal.WaitAsync(cancellationToken);
            }
        }

        public ValueTask SynchronizeVideoTracksAsync(IReadOnlyList<GroupCallVideoTrack> tracks,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_syncs)
                _syncs.Add(new List<GroupCallVideoTrack>(tracks));
            _syncSignal.Release();
            return ValueTask.CompletedTask;
        }

        public ValueTask<GroupCallJoinPayload> PrepareJoinAsync(GroupCallJoinOptions options,
            CancellationToken cancellationToken) => ValueTask.FromResult(new GroupCallJoinPayload(JoinPayload(generation)));

        public async ValueTask ApplyServerTransportAsync(string paramsJson, bool presentation,
            CancellationToken cancellationToken)
        {
            if (presentation)
            {
                Require(!Disposed && _presenting && paramsJson == PresentationParams,
                    "The presentation response reached the wrong media session.");
                await request.ReportPresentationStateAsync!(CallMediaState.Connected, null);
                PresentationApplied.SetResult();
                return;
            }
            if (Disposed || paramsJson != TransportParams(generation))
            {
                var error = new InvalidOperationException("Join response reached the wrong media session.");
                TransportApplied.TrySetException(error);
                throw error;
            }
            await request.ReportStateAsync(CallMediaState.Connected, null);
            TransportApplied.SetResult();
        }

        public ValueTask SetMutedAsync(bool muted, CancellationToken cancellationToken) => throw new NotSupportedException();
        public ValueTask SetVideoEnabledAsync(bool enabled, CancellationToken cancellationToken) => throw new NotSupportedException();
        public ValueTask<GroupCallJoinPayload> PreparePresentationJoinAsync(CancellationToken cancellationToken)
        {
            Require(!_presenting && !Disposed, "The previous presentation was not stopped.");
            _presenting = true;
            return ValueTask.FromResult(new GroupCallJoinPayload(PresentationParams));
        }

        public ValueTask StopPresentationAsync(CancellationToken cancellationToken)
        {
            Require(_presenting, "Stopping a presentation that was not prepared.");
            _presenting = false;
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }
}
