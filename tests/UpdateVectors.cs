using GrapeTD.Updates;

namespace GrapeTD.Tests;

/// <summary>
/// Behavioral vectors for <see cref="UpdateEngine"/> and <see cref="PeerStore"/>. Each vector
/// exercises one observable rule from the architecture: cursor independence, consumer
/// acknowledgment, gap recovery, the two-stage channel reset, bounded state and the peer table.
/// The backend is a scripted fake, so no network is involved.
/// </summary>
internal static class UpdateVectors
{
    private static readonly UpdateEngineOptions FastOptions = new()
    {
        RetryDelay = TimeSpan.Zero,
        GlobalLiveBufferCapacity = 8,
        ChannelLiveBufferCapacity = 8,
        MaxTrackedChannels = 8,
    };

    internal static async Task RunAsync()
    {
        await FirstLoginSeedsFromServerStateAsync();
        await AcknowledgmentAdvancesCheckpointOnlyAsync();
        await GlobalGapRecoversThroughDifferenceAsync();
        await GlobalTooLongAdoptsStateWithoutHistoryAsync();
        await DecodeFailureFreezesCheckpointAsync();
        await BrokenChannelDoesNotBlockOthersAsync();
        await ChannelDifferenceDeliversMissedUpdatesAsync();
        await ZeroCountDoesNotSkipChannelEventsAsync();
        await ChannelLimitPreservesUnacknowledgedCheckpointAsync();
        await ChannelTooLongRunsTwoStageResetAsync();
        await SubscriptionOverflowRequiresResyncAsync();
        await LiveUpdatesCoalesceAsync();
        await CriticalEventsHaveIndependentCapacityAsync();
        await TypedSubscriptionKeepsPayloadIdentityAsync();
        await SignalGapScopesToTheNamedSequenceAsync();
        await GlobalSignalDuringDifferenceRequiresAnotherFetchAsync();
        await CombinedEnvelopeUsesSeqStartAsync();
        await RestartReconcilesTrackedChannelsAsync();
        await CheckpointRoundTripsThroughJsonAsync();
        await PreStartUpdatesWaitForBaselineAsync();
        await FailedFirstStartKeepsBufferedUpdatesAsync();
        await CheckpointRecordsChannelGapAsync();
        await HandlerSuccessAdvancesCheckpointAsync();
        await HandlerFailureDoesNotConfirmAsync();
        await ManualDeliveryIsNotAutoConfirmedAsync();
        await DifferenceCursorlessPayloadsDoNotConfirmAsync();
        await ChannelTooLongWithoutApplierRequiresResetAsync();
        await RestartBrokenChannelRetriesResolverOnceAsync();
        await AcceptGlobalPtsAndChannelPtsAvoidGapsAsync();
        await GlobalResetAppliedOnlyOnTooLongAsync();
        await PriorityChannelBypassesDifferencePacingAsync();
        await PriorityChannelPreemptsAlreadyQueuedRecoveryAsync();
        await RebaseChannelAdvancesStaleCursorAndDrainsBufferedUpdatesAsync();
        await ReorderGracePeriodAbsorbsSmallJumpsAsync();
        await EnvelopeOrderingPreventsFalseChannelGapAsync();
        await PriorityChannelPollsByTimeoutMsAsync();
        await SignalPriorityChannelGapReconcilesActiveChannelAsync();
        CheckPeerStoreMinAndBounds();
    }

    private static async Task FirstLoginSeedsFromServerStateAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(10, 5, 3, 1000) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        Require(backend.StateCalls == 1, "First login must call updates.getState exactly once.");
        Require(engine.State.Global == new GlobalCursors(10, 5, 3, 1000), "First login must adopt the server state.");
        Require(engine.CaptureCheckpoint().Global == new GlobalCursors(10, 5, 3, 1000),
            "The first-login base point is acknowledged by definition.");
    }

    private static async Task AcknowledgmentAdvancesCheckpointOnlyAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var subscription = engine.Subscribe();

        await engine.AcceptAsync(Envelope(UpdateEventOf("a", UpdateCursor.GlobalPts(1, 1))));
        var delivered = await subscription.ReadAsync();
        Require(ReferenceEquals(delivered.Payload, "a"), "Delivery must preserve payload identity.");

        engine.Acknowledge(delivered);
        Require(engine.CaptureCheckpoint().Global.Pts == 1, "Acknowledgment must move the checkpoint.");

        // The checkpoint can never run ahead of what the engine actually applied.
        engine.Acknowledge(UpdateCursor.GlobalPts(99, 1));
        Require(engine.CaptureCheckpoint().Global.Pts == 1, "Acknowledgment must clamp to the engine point.");

        // An unacknowledged live update stays out of the checkpoint.
        await engine.AcceptAsync(Envelope(UpdateEventOf("b", UpdateCursor.GlobalPts(2, 1))));
        Require(engine.State.Global.Pts == 2, "The engine point advances without an acknowledgment.");
        Require(engine.CaptureCheckpoint().Global.Pts == 1, "The checkpoint stays behind until acknowledged.");
    }

    private static async Task GlobalGapRecoversThroughDifferenceAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        var server = new List<(int Pts, string Payload)> { (1, "x1"), (2, "x2"), (3, "x3") };
        backend.Difference = from =>
        {
            var slice = server.Where(item => item.Pts > from.Pts).Take(1).ToList();
            bool more = server.Any(item => item.Pts > (slice.Count == 0 ? from.Pts : slice[^1].Pts));
            int next = slice.Count == 0 ? from.Pts : slice[^1].Pts;
            return new GlobalDifferenceResult
            {
                Kind = more ? GlobalDifferenceKind.Slice : GlobalDifferenceKind.Final,
                Envelope = Envelope(slice
                    .Select(item => UpdateEventOf(item.Payload, UpdateCursor.GlobalPts(item.Pts, 1)))
                    .ToArray()),
                NextCursors = new GlobalCursors(next, 0, 0, 0),
            };
        };

        var notices = new List<UpdateEngineNotice>();
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Notice += notices.Add;
        engine.Restore(null);
        await engine.StartAsync();
        var subscription = engine.Subscribe();

        // pts 3 arrives first: 1..2 are missing, so it waits behind the difference.
        await engine.AcceptAsync(Envelope(UpdateEventOf("x3", UpdateCursor.GlobalPts(3, 1))));
        await engine.WhenSettledAsync();

        Require(!engine.State.GlobalGap, "The gap must be closed after the difference finishes.");
        Require(engine.State.Global.Pts == 3, "The difference plus the buffered update must reach pts 3.");
        Require(notices.Count(n => n.Kind == UpdateNoticeKind.GapRecovered) == 1,
            "GapRecovered must be reported once per episode.");
        Require(subscription.PendingCount == 3, "Missing and buffered updates must be delivered exactly once.");
        Require((string)(await subscription.ReadAsync()).Payload == "x1", "Delivery must start at the first missing pts.");
        Require(backend.DifferenceCalls == 3, "Slices must be requested until the difference is final.");
        Require(engine.CaptureCheckpoint().Global.Pts == 0, "Recovered updates stay unacknowledged until delivered.");
    }

    private static async Task GlobalTooLongAdoptsStateWithoutHistoryAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(77, 7, 7, 7) };
        backend.Difference = _ => new GlobalDifferenceResult
        {
            Kind = GlobalDifferenceKind.TooLong,
            TooLongPts = 77,
        };

        var notices = new List<UpdateEngineNotice>();
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Notice += notices.Add;
        engine.Restore(new UpdateCheckpoint { Global = new GlobalCursors(1, 1, 1, 1) });
        await engine.StartAsync();

        Require(engine.State.Global.Pts == 77, "A too-long interval must adopt the server pts.");
        Require(engine.CaptureCheckpoint().Global.Pts == 77, "A too-long interval is lost and acknowledged as such.");
        Require(notices.Any(n => n.Kind == UpdateNoticeKind.GapRecovered), "A too-long interval still ends the gap episode.");
    }

    private static async Task DecodeFailureFreezesCheckpointAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => throw new UpdateDifferenceDecodeException("bad slice");
        var notices = new List<UpdateEngineNotice>();

        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Notice += notices.Add;
        engine.Restore(new UpdateCheckpoint { Global = new GlobalCursors(3, 3, 3, 3) });
        await engine.StartAsync();

        Require(engine.State.DifferenceDecodeFailed, "A decode failure must become engine state.");
        Require(engine.CaptureCheckpoint().Global == new GlobalCursors(3, 3, 3, 3),
            "A decode failure must not advance the acknowledged checkpoint.");
        Require(notices.Any(n => n.Kind == UpdateNoticeKind.DifferenceDecodeFailed),
            "A decode failure must be reported.");
        Require(backend.DifferenceCalls == 1, "A decode failure must not be retried automatically.");
        try
        {
            await engine.ResyncFromServerStateAsync();
            throw new Exception("An unconfigured global reset was accepted.");
        }
        catch (InvalidOperationException) { }
        backend.Difference = from => new GlobalDifferenceResult
        {
            Kind = GlobalDifferenceKind.Empty,
            NextCursors = from == new GlobalCursors(3, 3, 3, 3) ? from : throw new Exception("Retry skipped the checkpoint."),
        };
        await engine.RetryGlobalDifferenceAsync();
        Require(backend.DifferenceCalls == 2 && !engine.State.DifferenceDecodeFailed, "Explicit retry did not resume the old checkpoint.");
    }

    private static async Task BrokenChannelDoesNotBlockOthersAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        backend.ChannelDifference = (channelId, _) => channelId == 1
            ? throw new PeerResolutionRequiredException(1, "no access hash")
            : new ChannelDifferenceResult { Kind = ChannelDifferenceKind.Empty, NewPts = 10, Final = true };

        var notices = new List<UpdateEngineNotice>();
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Notice += notices.Add;
        engine.Restore(new UpdateCheckpoint
        {
            Global = new GlobalCursors(0, 0, 0, 0),
            ChannelPts = new Dictionary<long, int> { [1] = 5, [2] = 5 },
            BrokenChannels = new HashSet<long> { 1 },
        });
        await engine.StartAsync();

        Require(engine.State.BrokenChannels.Contains(1), "An unresolvable channel must stay broken.");
        Require(engine.State.ChannelPts[2] == 5, "Healthy channels stay lazy on startup until a live gap.");

        await engine.AcceptAsync(Envelope(UpdateEventOf("gap", UpdateCursor.ChannelPts(2, 7, 1))));
        await engine.WhenSettledAsync();

        Require(engine.State.BrokenChannels.Contains(1), "An unresolvable channel must stay broken.");
        Require(engine.State.ChannelPts[2] == 10, "Other channels must recover independently.");
        Require(notices.Any(n => n.Kind == UpdateNoticeKind.PeerResolutionRequired && n.ChannelId == 1),
            "An unresolvable channel must ask for peer resolution.");
    }

    private static async Task ChannelDifferenceDeliversMissedUpdatesAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        backend.ChannelDifference = (channelId, pts) => new ChannelDifferenceResult
        {
            Kind = ChannelDifferenceKind.Full,
            Final = true,
            NewPts = 11,
            Envelope = Envelope(
                // The first entry is already covered by the local pts and must be dropped.
                UpdateEventOf("old", UpdateCursor.ChannelPts(channelId, 10, 1)),
                UpdateEventOf("new1", UpdateCursor.ChannelPts(channelId, 11, 1))),
        };

        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var subscription = engine.Subscribe();

        // Channel 9 is known at pts 10; a live event jumps to 12, so 11 is missing.
        engine.SeedChannel(9, 10);
        await engine.AcceptAsync(Envelope(UpdateEventOf("live", UpdateCursor.ChannelPts(9, 12, 1))));
        await engine.WhenSettledAsync();

        Require(engine.State.ChannelPts[9] == 12, "The buffered live event must extend the recovered point.");
        Require(!engine.State.GlobalGap, "A channel gap must not open a global gap.");
        Require(subscription.PendingCount == 2, "The missed update and the buffered live one must be delivered.");
        Require((string)(await subscription.ReadAsync()).Payload == "new1",
            "The difference must deliver the missed update before the buffered live one.");
        Require((string)(await subscription.ReadAsync()).Payload == "live",
            "The buffered live update must follow the difference.");
    }

    private static async Task ZeroCountDoesNotSkipChannelEventsAsync()
    {
        int calls = 0;
        var backend = new FakeBackend
        {
            ChannelDifference = (channelId, pts) =>
            {
                Require(++calls == 1 && pts == 10, "Recovery skipped past missing events or fetched a needless second slice.");
                return new ChannelDifferenceResult
                {
                    Kind = ChannelDifferenceKind.Full,
                    Final = true,
                    NewPts = 12,
                    Envelope = Envelope(UpdateEventOf("caught-up", UpdateCursor.ChannelPts(channelId, 11, 1))),
                };
            },
        };
        await using var engine = new UpdateEngine(FastOptions, backend);
        await engine.StartAsync();
        await using var subscription = engine.Subscribe();
        engine.SeedChannel(9, 10);

        await engine.AcceptAsync(Envelope(UpdateEventOf("read", UpdateCursor.ChannelPts(9, 12, 0))));
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await engine.WhenSettledAsync(limit.Token);

        Require(engine.State.ChannelPts[9] == 12 && calls == 1,
            "A future zero-count update must wait for the final difference point.");
        Require((string)(await subscription.ReadAsync(limit.Token)).Payload == "caught-up", "A missing event was dropped.");
        Require((string)(await subscription.ReadAsync(limit.Token)).Payload == "read", "The read event was not replayed after its gap closed.");
    }

    private static async Task ChannelLimitPreservesUnacknowledgedCheckpointAsync()
    {
        await using var engine = new UpdateEngine(new() { MaxTrackedChannels = 1 }, new FakeBackend());
        await engine.StartAsync();
        UpdateEngineNotice? limit = null;
        engine.Notice += notice => limit = notice;
        engine.SeedChannel(7, 10);
        await engine.AcceptAsync(Envelope(UpdateEventOf("pending", UpdateCursor.ChannelPts(7, 11, 1))));
        engine.SeedChannel(7, 50);
        engine.SeedChannel(8, 20);

        Require(engine.State.ChannelPts.TryGetValue(7, out int pts) && pts == 11 && engine.State.TrackedChannels == 1,
            "A dialog read or an unrelated channel displaced an unacknowledged sequence.");
        Require(limit is { Kind: UpdateNoticeKind.ChannelTrackingLimit, ChannelId: 8 }, "The tracking limit was silent.");
        engine.Acknowledge(UpdateCursor.ChannelPts(7, 11, 1));
        engine.SeedChannel(8, 20);
        Require(engine.State.ChannelPts.TryGetValue(8, out pts) && pts == 20 && engine.State.TrackedChannels == 1,
            "A completed channel could not be evicted to make room.");
    }

    private static async Task ChannelTooLongRunsTwoStageResetAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        var order = new List<string>();
        int requestedFrom = -1;
        backend.ChannelDifference = (_, pts) =>
        {
            if (pts == 42)
                order.Add("catch-up");
            requestedFrom = pts;
            return pts < 42
                ? new ChannelDifferenceResult { Kind = ChannelDifferenceKind.TooLong }
                : new ChannelDifferenceResult { Kind = ChannelDifferenceKind.Empty, NewPts = 50, Final = true };
        };
        backend.DialogPts = _ => { order.Add("dialog"); return 42; };
        backend.ChannelHistory = channelId =>
        {
            order.Add("history");
            return new ChannelHistoryWindow { Messages = ["m1"], ChannelId = channelId, Pts = 42 };
        };

        var notices = new List<UpdateEngineNotice>();
        await using var engine = new UpdateEngine(new UpdateEngineOptions
        {
            ApplyChannelHistoryWindowAsync = (window, _) =>
            {
                Require(window.Pts == 42, "Applied history must use the dialog point, not the fetch completion point.");
                order.Add("apply");
                return ValueTask.CompletedTask;
            },
        }, backend);
        engine.Notice += notices.Add;
        engine.Restore(new UpdateCheckpoint
        {
            Global = new GlobalCursors(0, 0, 0, 0),
            ChannelPts = new Dictionary<long, int> { [7] = 10 },
        });
        await engine.StartAsync();
        engine.SignalGap(7);
        await engine.WhenSettledAsync();

        Require(order.SequenceEqual(["dialog", "history", "apply", "catch-up"]), "Catch-up must wait for the replacement window to be applied.");
        Require(requestedFrom == 42, "The difference must restart from the taken dialog pts.");
        var replaced = notices.Single(n => n.Kind == UpdateNoticeKind.HistoryWindowReplaced);
        Require(replaced.ChannelId == 7, "The history replacement must name its channel.");
        var window = (ChannelHistoryWindow)replaced.Payload!;
        Require((string)window.Messages[0] == "m1", "The replacement history window must carry the messages.");
        Require(engine.State.ChannelPts[7] == 50, "The channel must catch up after the reset.");
    }

    private static async Task SubscriptionOverflowRequiresResyncAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var subscription = engine.Subscribe(new UpdateSubscriptionOptions { Capacity = 1 });

        for (int pts = 1; pts <= 3; pts++)
            await engine.AcceptAsync(Envelope(UpdateEventOf("u" + pts, UpdateCursor.GlobalPts(pts, 1))));

        Require(subscription.State == UpdateSubscriptionState.ResyncRequired,
            "A normal overflow must become a persistent subscription state.");
        Require(engine.State.RequiresResync, "The engine must report that resynchronization is required.");
        engine.Acknowledge(UpdateCursor.GlobalPts(3, 1));
        Require(engine.CaptureCheckpoint().Global.Pts == 0, "Dropped updates must never reach the checkpoint.");
    }

    private static async Task CriticalEventsHaveIndependentCapacityAsync()
    {
        var backend = new FakeBackend();
        await using var engine = new UpdateEngine(FastOptions, backend);
        await engine.StartAsync();
        await using var subscription = engine.Subscribe(new UpdateSubscriptionOptions { Capacity = 1, LatencyCriticalCapacity = 1 });
        await engine.AcceptAsync(new UpdatesEnvelope
        {
            Updates =
            [
                new() { Payload = "ordinary" },
                new() { Payload = "priority", Category = UpdateCategory.LatencyCritical },
                new() { Payload = "ordinary overflow" },
                new() { Payload = "critical overflow", Category = UpdateCategory.LatencyCritical },
            ],
        });
        Require(subscription.RequiresResync && subscription.LiveEventsLost, "One overload cleared the other overload state.");
        Require(subscription.TryRead(out var first) && Equals(first.Payload, "priority"), "A regular event blocked a latency-critical event.");
        Require(subscription.TryRead(out var second) && Equals(second.Payload, "ordinary"), "The ordinary queue did not keep its admitted event.");
    }

    private static async Task LiveUpdatesCoalesceAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var subscription = engine.Subscribe();

        await engine.AcceptAsync(Envelope(
            new UpdateEvent { Payload = "typing1", Category = UpdateCategory.Live, CoalesceKey = 1 },
            new UpdateEvent { Payload = "typing2", Category = UpdateCategory.Live, CoalesceKey = 1 }));

        Require(subscription.PendingCount == 1, "Live updates with an equal key must collapse.");
        var delivered = await subscription.ReadAsync();
        Require(ReferenceEquals(delivered.Payload, "typing2"), "Coalescing must keep the newest payload.");
        Require(delivered.CoalescedCount == 1, "Coalescing must report how many were skipped.");
    }

    private static async Task TypedSubscriptionKeepsPayloadIdentityAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();

        var payload = new TypedPayload(42);
        await using var typed = engine.Subscribe<TypedPayload>();
        await using var other = engine.Subscribe<OtherPayload>();

        await engine.AcceptAsync(Envelope(
            new UpdateEvent { Payload = payload },
            new UpdateEvent { Payload = new OtherPayload() }));

        var delivered = await typed.ReadAsync();
        Require(ReferenceEquals(delivered.Payload, payload), "A typed subscription must hand over the decoded DTO itself.");
        Require(typed.PendingCount == 0, "A typed subscription must not see other payload types.");
        Require(other.PendingCount == 1, "A typed subscription must receive exactly its own payload type.");
    }

    private static async Task SignalGapScopesToTheNamedSequenceAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        int globalCalls = 0;
        backend.Difference = _ =>
        {
            globalCalls++;
            return new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        };
        backend.ChannelDifference = (channelId, pts) => new ChannelDifferenceResult
        {
            Kind = ChannelDifferenceKind.Empty,
            NewPts = channelId == 3 ? 9 : pts,
            Final = true,
        };

        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var subscription = engine.Subscribe();

        // updateChannelTooLong for channel 3: only that channel reconciles.
        engine.SignalGap(3);
        await engine.WhenSettledAsync();
        Require(engine.State.ChannelPts[3] == 9, "SignalGap(channel) must reconcile that channel.");
        Require(!engine.State.GlobalGap, "A channel gap must not open a global gap.");
        Require(globalCalls == 0, "A channel gap must not call the global difference.");

        // A global gap must not stop channel delivery.
        engine.SignalGap();
        await engine.AcceptAsync(Envelope(UpdateEventOf("ch", UpdateCursor.ChannelPts(5, 1, 1))));
        Require(subscription.PendingCount == 1, "Channel updates must flow while the global gap is open.");
        Require(engine.State.ChannelPts[5] == 1, "Channel pts must advance during a global gap.");
        await engine.WhenSettledAsync();
        Require(!engine.State.GlobalGap, "The global gap must close.");
        Require(engine.State.ChannelPts[5] == 1, "Global recovery must not disturb channel state.");
    }

    private static async Task GlobalSignalDuringDifferenceRequiresAnotherFetchAsync()
    {
        var initial = new GlobalCursors(1, 2, 3, 4);
        var entered = new TaskCompletionSource<GlobalCursors>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var backend = new FakeBackend { State = initial };
        backend.AsyncDifference = async (from, ct) =>
        {
            if (entered.TrySetResult(from))
                await release.Task.WaitAsync(ct);
            return new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        };

        await using var engine = new UpdateEngine(FastOptions, backend);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        engine.SignalGap();
        var start = engine.StartAsync(stop.Token);
        Require(await entered.Task.WaitAsync(stop.Token) == initial,
            "A gap signaled before startup must reconcile from the established baseline.");

        engine.SignalGap();
        release.SetResult();
        await start;
        Require(backend.DifferenceCalls == 2 && !engine.State.GlobalGap,
            "A response must not clear a gap signaled while its request was in flight.");
    }

    private static async Task CombinedEnvelopeUsesSeqStartAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        var notices = new List<UpdateEngineNotice>();
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Notice += notices.Add;
        engine.Restore(new UpdateCheckpoint { Global = new GlobalCursors(0, 0, 0, 0) });
        await engine.StartAsync();
        var subscription = engine.Subscribe();

        // updatesCombined covering sequence numbers 1..2 is contiguous.
        await engine.AcceptAsync(new UpdatesEnvelope
        {
            SeqStart = 1,
            Seq = 2,
            Updates = [new UpdateEvent { Payload = "a" }, new UpdateEvent { Payload = "b" }],
        });
        Require(engine.State.Global.Seq == 2, "A combined container must advance seq to its last number.");
        Require(subscription.PendingCount == 2, "Unscoped container updates must be delivered.");
        backend.Difference = from => new GlobalDifferenceResult
        {
            Kind = GlobalDifferenceKind.Empty,
            NextCursors = new GlobalCursors(from.Pts, from.Qts, 4, 10),
        };

        // seq_start 5 after seq 2 leaves 3..4 missing.
        await engine.AcceptAsync(new UpdatesEnvelope
        {
            SeqStart = 5,
            Seq = 6,
            Updates = [new UpdateEvent { Payload = "c" }],
        });
        Require(engine.State.GlobalGap, "A gap before seq_start must be detected.");
        await engine.WhenSettledAsync();
        Require(notices.Any(n => n.Kind == UpdateNoticeKind.GapRecovered), "The combined-container gap must recover.");
        Require(subscription.PendingCount == 3 && engine.State.Global.Seq == 6,
            "The buffered container and its outer sequence must be replayed after recovery.");
    }

    private static async Task RestartReconcilesTrackedChannelsAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        backend.ChannelDifference = (_, _) => new ChannelDifferenceResult
        {
            Kind = ChannelDifferenceKind.Empty,
            NewPts = 12,
            Final = true,
        };

        var peers = new PeerStore(null, "authorization");
        peers.Put(new PeerRecord { Kind = PeerKind.Channel, Id = 4, AccessHash = 44 });

        await using var engine = new UpdateEngine(FastOptions, backend, peers);
        engine.Restore(new UpdateCheckpoint
        {
            Global = new GlobalCursors(3, 3, 3, 3),
            ChannelPts = new Dictionary<long, int> { [4] = 2 },
            BrokenChannels = new HashSet<long> { 4 },
        });
        await engine.StartAsync();

        Require(!engine.State.BrokenChannels.Contains(4),
            "A channel must be retried once its access hash is known.");
        Require(engine.State.ChannelPts[4] == 12, "A restored channel must reconcile on restart.");
    }

    private static async Task CheckpointRoundTripsThroughJsonAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var subscription = engine.Subscribe();
        engine.SeedChannel(4, 2);
        await engine.AcceptAsync(new UpdatesEnvelope
        {
            Updates =
            [
                UpdateEventOf("a", UpdateCursor.GlobalPts(1, 1)),
                UpdateEventOf("c", UpdateCursor.ChannelPts(4, 3, 1)),
            ],
        });
        engine.Acknowledge(await subscription.ReadAsync());
        engine.Acknowledge(await subscription.ReadAsync());

        var captured = engine.CaptureCheckpoint();
        byte[] json = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(captured);
        var imported = System.Text.Json.JsonSerializer.Deserialize<UpdateCheckpoint>(json)!;

        Require(imported.Global == captured.Global, "The checkpoint must round-trip its global cursors.");
        Require(imported.ChannelPts[4] == 3, "The checkpoint must round-trip channel points.");

        var replay = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        replay.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        replay.ChannelDifference = (_, _) => new ChannelDifferenceResult
        {
            Kind = ChannelDifferenceKind.Empty,
            NewPts = 3,
            Final = true,
        };
        await using var restored = new UpdateEngine(FastOptions, replay);
        restored.Restore(imported);
        Require(restored.State.Global.Pts == 1 && restored.State.ChannelPts[4] == 3,
            "A checkpoint imported from the snapshot must restore both cursor sets.");
    }

    private static async Task PreStartUpdatesWaitForBaselineAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        var subscription = engine.Subscribe();

        // The baseline is not known yet: nothing may be dropped or compared against zero.
        await engine.AcceptAsync(Envelope(UpdateEventOf("early", UpdateCursor.GlobalPts(1, 1))));
        Require(subscription.PendingCount == 0, "An update accepted before the baseline must wait.");
        Require(engine.State.Global.Pts == 0, "No cursor may move before the baseline exists.");
        Require(!engine.State.GlobalGap, "Waiting for the baseline is not a gap.");

        await engine.StartAsync();
        Require(subscription.PendingCount == 1, "The buffered update must be delivered once the baseline exists.");
        Require(engine.State.Global.Pts == 1, "The buffered update must be applied against the baseline.");
        Require(!engine.State.GlobalGap, "A contiguous buffered update must not open a gap.");
    }

    private static async Task FailedFirstStartKeepsBufferedUpdatesAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        bool fail = true;
        backend.StateFailure = () => fail ? new IOException("transient") : null;

        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        var subscription = engine.Subscribe();
        await engine.AcceptAsync(Envelope(UpdateEventOf("early", UpdateCursor.GlobalPts(1, 1))));

        await ThrowsAsync<IOException>(() => engine.StartAsync());
        Require(subscription.PendingCount == 0, "A failed start must not release buffered updates.");
        Require(engine.State.Global.Pts == 0, "A failed start must not move the cursor.");

        fail = false;
        await engine.StartAsync();
        Require(subscription.PendingCount == 1, "Retrying the start must apply the buffered update.");
        Require(engine.State.Global.Pts == 1, "The retried start must establish the baseline and apply the buffer.");
        Require(backend.StateCalls == 2, "A failed start must be retried against the server.");
    }

    private static async Task CheckpointRecordsChannelGapAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.ChannelDifference = (channelId, _) => throw new PeerResolutionRequiredException(channelId, "no hash");

        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(new UpdateCheckpoint
        {
            Global = new GlobalCursors(0, 0, 0, 0),
            ChannelPts = new Dictionary<long, int> { [6] = 4 },
        });
        await engine.StartAsync();
        engine.SignalGap(6);
        await engine.WhenSettledAsync();

        var checkpoint = engine.CaptureCheckpoint();
        Require(checkpoint.BrokenChannels.Contains(6), "The checkpoint must keep the channel's broken reason.");
        Require(checkpoint.ChannelsInGap.Contains(6), "The checkpoint must keep the channel's gap reason.");

        var replay = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        replay.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        replay.ChannelDifference = (_, _) => new ChannelDifferenceResult
        {
            Kind = ChannelDifferenceKind.Empty,
            NewPts = 9,
            Final = true,
        };
        var peers = new PeerStore(null, "authorization");
        peers.Put(new PeerRecord { Kind = PeerKind.Channel, Id = 6, AccessHash = 66 });
        await using var restored = new UpdateEngine(FastOptions, replay, peers);
        restored.Restore(checkpoint);
        Require(restored.State.ChannelsInGap.Contains(6) && restored.State.BrokenChannels.Contains(6),
            "A restored checkpoint must keep the exact channel recovery reason.");
        await restored.StartAsync();
        Require(restored.State.ChannelPts[6] == 9, "The restored channel must reconcile once its hash is known.");
    }

    private static async Task HandlerSuccessAdvancesCheckpointAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();

        // The cursor-less marker travels behind the sequenced event on the same handler queue, so
        // observing it proves pts 1 was processed. It contributes no ticket of its own.
        var firstSettled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int seen = 0;
        using var handler = engine.On<TypedPayload>(_ =>
        {
            if (Interlocked.Increment(ref seen) == 2)
                firstSettled.TrySetResult();
            return ValueTask.CompletedTask;
        });

        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(1), UpdateCursor.GlobalPts(1, 1))));
        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(0), UpdateCursor.None)));
        await firstSettled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Require(engine.CaptureCheckpoint().Global.Pts == 1,
            "A successful handler must advance the confirmed checkpoint.");

        // A payload type the handler does not accept is filtered out, not processed.
        await engine.AcceptAsync(Envelope(UpdateEventOf(new OtherPayload(), UpdateCursor.GlobalPts(2, 1))));
        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(3), UpdateCursor.GlobalPts(3, 1))));
        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(4), UpdateCursor.GlobalPts(4, 1))));
        using (var drain = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            await engine.WhenSettledAsync(drain.Token);
        Require(engine.CaptureCheckpoint().Global.Pts == 1,
            "A filtered event must stop the automatic point instead of being confirmed.");

        // The application's explicit acknowledgment is what passes the filtered event.
        engine.Acknowledge(UpdateCursor.GlobalPts(4, 1));
        Require(engine.CaptureCheckpoint().Global.Pts == 4,
            "An explicit acknowledgment must resume automatic advancement.");
    }

    private static async Task HandlerFailureDoesNotConfirmAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        var failure = new TaskCompletionSource<UpdateEngineNotice>(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.Notice += notice =>
        {
            if (notice.Kind == UpdateNoticeKind.HandlerFailed)
                failure.TrySetResult(notice);
        };
        engine.Restore(null);
        await engine.StartAsync();

        var thirdStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int seen = 0;
        using var handler = engine.On<TypedPayload>(_ =>
        {
            if (Interlocked.Increment(ref seen) == 1)
                throw new InvalidOperationException("handler failed");
            if (seen == 3)
                thirdStarted.SetResult();
            return ValueTask.CompletedTask;
        });

        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(1), UpdateCursor.GlobalPts(1, 1))));
        var notice = await failure.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Require(notice.Payload is InvalidOperationException,
            "The default typed handler must report its error instead of swallowing it.");
        Require(engine.CaptureCheckpoint().Global.Pts == 0,
            "A failed handler must not confirm its event.");

        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(2), UpdateCursor.GlobalPts(2, 1))));
        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(3), UpdateCursor.GlobalPts(3, 1))));
        await thirdStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Require(engine.CaptureCheckpoint().Global.Pts == 0,
            "A later success must not jump the failed delivery.");

        engine.Acknowledge(UpdateCursor.GlobalPts(3, 1));
        Require(engine.CaptureCheckpoint().Global.Pts == 3,
            "Only the application's explicit acknowledgment may pass a failed delivery.");
    }

    private static async Task ManualDeliveryIsNotAutoConfirmedAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();

        var manual = engine.Subscribe();
        var secondStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int seen = 0;
        using var handler = engine.On<TypedPayload>(_ =>
        {
            if (Interlocked.Increment(ref seen) == 2)
                secondStarted.SetResult();
            return ValueTask.CompletedTask;
        });

        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(1), UpdateCursor.GlobalPts(1, 1))));
        var delivered = await manual.ReadAsync();
        Require(delivered.Cursor == UpdateCursor.GlobalPts(1, 1),
            "The manual subscription must still receive the sequenced event.");
        await manual.DisposeAsync();

        // The second delivery starts only after the first handler settled.
        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(2), UpdateCursor.GlobalPts(2, 1))));
        await secondStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Require(engine.CaptureCheckpoint().Global.Pts == 0,
            "A manual subscription owns the event: neither the handler nor dropping the manual queue may confirm it.");

        engine.Acknowledge(delivered);
        Require(engine.CaptureCheckpoint().Global.Pts == 1,
            "Acknowledging the manually delivered event must move the checkpoint.");
    }

    private static async Task DifferenceCursorlessPayloadsDoNotConfirmAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        backend.Difference = _ => new GlobalDifferenceResult
        {
            Kind = GlobalDifferenceKind.Final,
            Envelope = Envelope(UpdateEventOf("difference-message", UpdateCursor.None)),
            NextCursors = new GlobalCursors(5, 0, 0, 0),
        };

        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(new UpdateCheckpoint { Global = new GlobalCursors(0, 0, 0, 0) });
        using var handler = engine.On<string>(async _ =>
        {
            started.SetResult();
            await release.Task.ConfigureAwait(false);
        });
        await engine.StartAsync();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Require(engine.State.Global.Pts == 5, "The authoritative difference point must move the engine.");
        Require(engine.CaptureCheckpoint().Global.Pts == 0,
            "A difference wrapping cursor-less messages must not auto-cover the checkpoint.");
        release.SetResult();

        // A later live event must not jump the difference's cursor-less payload either.
        var liveStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var live = engine.On<TypedPayload>(_ =>
        {
            liveStarted.TrySetResult();
            return ValueTask.CompletedTask;
        });
        await engine.AcceptAsync(Envelope(UpdateEventOf(new TypedPayload(1), UpdateCursor.GlobalPts(6, 1))));
        await liveStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Require(engine.CaptureCheckpoint().Global.Pts == 0,
            "A hole left by the difference must not be crossed automatically.");
    }

    private static async Task ChannelTooLongWithoutApplierRequiresResetAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        backend.ChannelDifference = (channelId, _) => new ChannelDifferenceResult
        {
            Kind = ChannelDifferenceKind.TooLong,
            DialogPts = 42,
        };

        var notices = new List<UpdateEngineNotice>();
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Notice += notices.Add;
        engine.Restore(new UpdateCheckpoint
        {
            Global = new GlobalCursors(0, 0, 0, 0),
            ChannelPts = new Dictionary<long, int> { [7] = 10 },
        });
        await engine.StartAsync();
        engine.SignalGap(7);
        await engine.WhenSettledAsync();

        Require(engine.State.ChannelsRequiringReset.Contains(7),
            "A too-long channel without an applier must require a reset.");
        Require(notices.Any(n => n.Kind == UpdateNoticeKind.ChannelResetRequired && n.ChannelId == 7),
            "The required reset must be reported.");
        Require(!notices.Any(n => n.Kind == UpdateNoticeKind.HistoryWindowReplaced),
            "No history window was replaced, so success must not be claimed.");
        Require(!notices.Any(n => n.Kind == UpdateNoticeKind.GapRecovered && n.ChannelId == 7),
            "A channel without an applier did not recover.");

        var checkpoint = engine.CaptureCheckpoint();
        Require(checkpoint.ChannelPts[7] == 10, "The checkpoint must not move without an applied window.");
        Require(checkpoint.ChannelsRequiringReset.Contains(7),
            "The checkpoint must keep the reset reason for the next run.");
    }

    private static async Task RestartBrokenChannelRetriesResolverOnceAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(0, 0, 0, 0) };
        backend.Difference = _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };
        backend.ChannelDifference = (channelId, _) =>
            throw new PeerResolutionRequiredException(channelId, "cold cache");

        var notices = new List<UpdateEngineNotice>();
        var peers = new PeerStore(null, "authorization");
        await using var engine = new UpdateEngine(FastOptions, backend, peers);
        engine.Notice += notices.Add;
        engine.Restore(new UpdateCheckpoint
        {
            Global = new GlobalCursors(0, 0, 0, 0),
            ChannelPts = new Dictionary<long, int> { [8] = 4, [9] = 3 },
            BrokenChannels = new HashSet<long> { 8 },
            ChannelsRequiringReset = new HashSet<long> { 9 },
        });
        await engine.StartAsync();

        Require(backend.ChannelDifferenceCalls == 1,
            "A broken channel must run the ordinary resolver exactly once after a restart.");
        Require(engine.State.BrokenChannels.Contains(8),
            "A channel the resolver really cannot resolve must stay broken.");
        Require(notices.Count(n => n.Kind == UpdateNoticeKind.PeerResolutionRequired && n.ChannelId == 8) == 1,
            "Only the genuinely unresolvable channel may be reported.");
        Require(engine.CaptureCheckpoint().ChannelPts[8] == 4,
            "A broken channel must keep its checkpoint.");
        Require(engine.State.ChannelsRequiringReset.Contains(9),
            "A channel awaiting reset must survive the restart.");
        Require(!engine.State.ChannelsInGap.Contains(9),
            "A channel awaiting reset must not be retried as an ordinary gap.");
    }

    private static async Task AcceptGlobalPtsAndChannelPtsAvoidGapsAsync()
    {
        var backend = new FakeBackend { State = new GlobalCursors(10, 0, 0, 0) };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        engine.SeedChannel(9, 20);

        engine.AcceptGlobalPts(11, 1);
        Require(engine.State.Global.Pts == 11 && !engine.State.GlobalGap,
            "AcceptGlobalPts must advance global pts without opening a gap.");
        await engine.AcceptAsync(Envelope(UpdateEventOf("g12", UpdateCursor.GlobalPts(12, 1))));
        Require(engine.State.Global.Pts == 12 && !engine.State.GlobalGap && backend.DifferenceCalls == 0,
            "Next global event after AcceptGlobalPts must apply cleanly without getDifference.");

        engine.AcceptChannelPts(9, 21, 1);
        Require(engine.State.ChannelPts[9] == 21 && !engine.State.ChannelsInGap.Contains(9),
            "AcceptChannelPts must advance channel pts without opening a gap.");
        await engine.AcceptAsync(Envelope(UpdateEventOf("c22", UpdateCursor.ChannelPts(9, 22, 1))));
        Require(engine.State.ChannelPts[9] == 22 && !engine.State.ChannelsInGap.Contains(9) && backend.ChannelDifferenceCalls == 0,
            "Next channel event after AcceptChannelPts must apply cleanly without getChannelDifference.");
    }

    private static async Task GlobalResetAppliedOnlyOnTooLongAsync()
    {
        // Normal difference must emit GapRecovered only, not GlobalResetApplied.
        var normalBackend = new FakeBackend { State = new GlobalCursors(10, 0, 0, 0) };
        normalBackend.Difference = _ => new GlobalDifferenceResult
        {
            Kind = GlobalDifferenceKind.Final,
            Envelope = Envelope(UpdateEventOf("g11", UpdateCursor.GlobalPts(11, 1))),
            NextCursors = new GlobalCursors(11, 0, 0, 0),
        };
        var normalNotices = new List<UpdateEngineNotice>();
        await using (var engine = new UpdateEngine(FastOptions, normalBackend))
        {
            engine.Notice += normalNotices.Add;
            engine.Restore(new UpdateCheckpoint { Global = new GlobalCursors(10, 0, 0, 0) });
            await engine.StartAsync();
        }
        Require(normalNotices.Any(n => n.Kind == UpdateNoticeKind.GapRecovered),
            "Normal difference must emit GapRecovered.");
        Require(!normalNotices.Any(n => n.Kind == UpdateNoticeKind.GlobalResetApplied),
            "Normal difference must not emit GlobalResetApplied.");

        // differenceTooLong must emit GlobalResetApplied.
        var tooLongBackend = new FakeBackend { State = new GlobalCursors(77, 0, 0, 0) };
        tooLongBackend.Difference = _ => new GlobalDifferenceResult
        {
            Kind = GlobalDifferenceKind.TooLong,
            TooLongPts = 77,
        };
        var tooLongNotices = new List<UpdateEngineNotice>();
        await using (var engine = new UpdateEngine(FastOptions, tooLongBackend))
        {
            engine.Notice += tooLongNotices.Add;
            engine.Restore(new UpdateCheckpoint { Global = new GlobalCursors(1, 0, 0, 0) });
            await engine.StartAsync();
        }
        Require(tooLongNotices.Any(n => n.Kind == UpdateNoticeKind.GlobalResetApplied),
            "differenceTooLong must emit GlobalResetApplied.");
        Require(tooLongNotices.Any(n => n.Kind == UpdateNoticeKind.GapRecovered),
            "differenceTooLong must still emit GapRecovered.");
    }

    private static async Task PriorityChannelBypassesDifferencePacingAsync()
    {
        var clock = new ManualClock();
        var priorityCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calledChannels = new List<long>();
        var backend = new FakeBackend
        {
            State = new GlobalCursors(0, 0, 0, 0),
            ChannelDifference = (channelId, _) =>
            {
                lock (calledChannels)
                    calledChannels.Add(channelId);
                if (channelId == 2)
                    priorityCalled.TrySetResult();
                return new ChannelDifferenceResult { Kind = ChannelDifferenceKind.Empty, NewPts = 10, Final = true };
            },
        };

        var options = new UpdateEngineOptions
        {
            RetryDelay = TimeSpan.Zero,
            TimeProvider = clock,
        };
        await using var engine = new UpdateEngine(options, backend);
        engine.Restore(null);
        await engine.StartAsync();
        engine.SeedChannel(1, 1);
        engine.SeedChannel(2, 1);
        engine.SeedChannel(3, 1);

        // First non-priority channel populates _lastChannelDifference at t=0.
        engine.SignalGap(1);
        await engine.WhenSettledAsync();
        Require(engine.State.ChannelPts[1] == 10, "First channel must recover.");

        // Mark channel 2 as priority. Signal gap on non-priority channel 3 (must wait 500ms) and priority channel 2 (must run immediately).
        engine.SetPriorityChannel(2);
        engine.SignalGap(3);
        engine.SignalGap(2);

        await priorityCalled.Task.WaitAsync(TimeSpan.FromSeconds(2));
        // Give channel 2 recovery a moment to apply its result.
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(2);
        while (engine.State.ChannelPts[2] != 10 && DateTime.UtcNow < deadline)
            await Task.Delay(5);

        Require(engine.State.ChannelPts[2] == 10, "Priority channel must recover without waiting 500ms pacing.");
        lock (calledChannels)
            Require(!calledChannels.Contains(3), "Non-priority channel must still be waiting for the 500ms pacing interval.");

        // Advance clock so channel 3 finishes cleanly.
        clock.Advance(TimeSpan.FromMilliseconds(500));
        await engine.WhenSettledAsync();
        Require(engine.State.ChannelPts[3] == 10, "Non-priority channel must recover after the pacing interval elapses.");
    }

    private static async Task PriorityChannelPreemptsAlreadyQueuedRecoveryAsync()
    {
        var clock = new ManualClock();
        var priorityCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calledChannels = new List<long>();
        var backend = new FakeBackend
        {
            State = new GlobalCursors(1, 0, 0, 0),
            ChannelDifference = (channelId, _) =>
            {
                lock (calledChannels) calledChannels.Add(channelId);
                if (channelId == 2) priorityCalled.TrySetResult();
                return new ChannelDifferenceResult
                {
                    Kind = ChannelDifferenceKind.Empty,
                    NewPts = 10,
                    Final = true,
                };
            },
        };
        var options = new UpdateEngineOptions
        {
            RetryDelay = TimeSpan.Zero,
            TimeProvider = clock,
        };
        await using var engine = new UpdateEngine(options, backend);
        engine.Restore(null);
        await engine.StartAsync();
        engine.SeedChannel(1, 1);
        engine.SeedChannel(2, 1);
        engine.SeedChannel(3, 1);

        // Populate _lastChannelDifference at t=0.
        engine.SignalGap(1);
        await engine.WhenSettledAsync();

        // Both channel 3 and channel 2 enter recovery BEFORE channel 2 becomes priority: both wait in the pacing gate.
        engine.SignalGap(3);
        engine.SignalGap(2);
        await Task.Delay(25);
        lock (calledChannels)
            Require(!calledChannels.Contains(2) && !calledChannels.Contains(3),
                "Both non-priority channels must be queued in the pacing gate before promotion.");

        // Promote channel 2 while it is already waiting in the pacing gate.
        engine.SetPriorityChannel(2);
        await priorityCalled.Task.WaitAsync(TimeSpan.FromSeconds(2));
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(2);
        while (engine.State.ChannelPts[2] != 10 && DateTime.UtcNow < deadline)
            await Task.Delay(5);

        Require(engine.State.ChannelPts[2] == 10, "Promoted channel must wake from the pacing gate and recover immediately.");
        lock (calledChannels)
            Require(!calledChannels.Contains(3), "Unpromoted channel must remain paced.");

        clock.Advance(TimeSpan.FromMilliseconds(500));
        await engine.WhenSettledAsync();
        Require(engine.State.ChannelPts[3] == 10, "Remaining background channel must still recover after pacing elapses.");
    }

    private static async Task RebaseChannelAdvancesStaleCursorAndDrainsBufferedUpdatesAsync()
    {
        var clock = new ManualClock();
        var backend = new FakeBackend
        {
            State = new GlobalCursors(1, 0, 0, 0),
            ChannelDifference = (_, _) => new ChannelDifferenceResult
            {
                Kind = ChannelDifferenceKind.Empty,
                NewPts = 10,
                Final = true,
            },
        };
        var options = new UpdateEngineOptions
        {
            RetryDelay = TimeSpan.Zero,
            TimeProvider = clock,
        };
        await using var engine = new UpdateEngine(options, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var sub = engine.Subscribe();

        // Occupy pacing timestamp at t=0 with channel 1 so channel 77 waits in the pacing gate.
        engine.SeedChannel(1, 1);
        engine.SignalGap(1);
        await engine.WhenSettledAsync();

        // Channel 77 starts with a stale checkpoint pts=10; a live event at pts=51 opens a gap and buffers pts=51.
        engine.SeedChannel(77, 10);
        await engine.AcceptAsync(Envelope(UpdateEventOf("c51", UpdateCursor.ChannelPts(77, 51, 1))));
        Require(engine.State.ChannelsInGap.Contains(77), "Stale channel must open a gap on pts jump.");
        Require(sub.PendingCount == 0, "Buffered live event must wait while channel is in gap.");

        // Loading the latest history page reports pts=50: RebaseChannel must advance to 50, drain c51, and clear gap.
        engine.RebaseChannel(77, 50);
        Require(!engine.State.ChannelsInGap.Contains(77), "RebaseChannel must clear gap once buffered updates drain.");
        Require(engine.State.ChannelPts[77] == 51, "RebaseChannel must advance through contiguous buffered events.");
        Require(sub.PendingCount == 1, "Buffered live event c51 must be delivered immediately on rebase.");
        Require((string)(await sub.ReadAsync()).Payload == "c51", "Delivered event must be the buffered c51.");

        // RebaseChannel must never move pts backwards.
        engine.RebaseChannel(77, 40);
        Require(engine.State.ChannelPts[77] == 51, "RebaseChannel must not regress pts.");
    }

    private static async Task ReorderGracePeriodAbsorbsSmallJumpsAsync()
    {
        var clock = new ManualClock();
        var backend = new FakeBackend
        {
            State = new GlobalCursors(100, 0, 0, 0),
            Difference = from => new GlobalDifferenceResult
            {
                Kind = GlobalDifferenceKind.Final,
                Envelope = Envelope(UpdateEventOf("g103", UpdateCursor.GlobalPts(103, 1))),
                NextCursors = new GlobalCursors(103, 0, 0, 0),
            },
        };
        var options = new UpdateEngineOptions
        {
            RetryDelay = TimeSpan.Zero,
            TimeProvider = clock,
            ReorderGracePeriod = TimeSpan.FromMilliseconds(200),
            ReorderMaxPtsDelta = 4,
        };
        await using var engine = new UpdateEngine(options, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var sub = engine.Subscribe();

        // 1. Out-of-order pts=102 then pts=101 within grace window -> 0 getDifference calls, delivered 101 then 102.
        await engine.AcceptAsync(Envelope(UpdateEventOf("g102", UpdateCursor.GlobalPts(102, 1))));
        Require(!engine.State.GlobalGap && backend.DifferenceCalls == 0,
            "Small pts jump must be held in reorder buffer without opening a gap.");
        Require(sub.PendingCount == 0, "Out-of-order event must wait for missing pts.");

        clock.Advance(TimeSpan.FromMilliseconds(50));
        await engine.AcceptAsync(Envelope(UpdateEventOf("g101", UpdateCursor.GlobalPts(101, 1))));
        Require(!engine.State.GlobalGap && backend.DifferenceCalls == 0,
            "Arriving missing pts within grace period must resolve with 0 getDifference calls.");
        Require(engine.State.Global.Pts == 102, "Engine pts must advance through both reordered events.");
        Require(sub.PendingCount == 2, "Both reordered events must be delivered.");
        Require((string)(await sub.ReadAsync()).Payload == "g101", "Missing pts 101 must be delivered first.");
        Require((string)(await sub.ReadAsync()).Payload == "g102", "Buffered pts 102 must be delivered second.");

        // 2. Channel reorder: pts=202 then pts=201 -> 0 getChannelDifference calls.
        engine.SeedChannel(42, 200);
        await engine.AcceptAsync(Envelope(UpdateEventOf("c202", UpdateCursor.ChannelPts(42, 202, 1))));
        Require(!engine.State.ChannelsInGap.Contains(42) && backend.ChannelDifferenceCalls == 0,
            "Small channel pts jump must be held without opening channel gap.");
        await engine.AcceptAsync(Envelope(UpdateEventOf("c201", UpdateCursor.ChannelPts(42, 201, 1))));
        Require(engine.State.ChannelPts[42] == 202 && backend.ChannelDifferenceCalls == 0,
            "Channel reorder must resolve with 0 getChannelDifference calls.");
        Require((string)(await sub.ReadAsync()).Payload == "c201", "Channel pts 201 must be delivered first.");
        Require((string)(await sub.ReadAsync()).Payload == "c202", "Channel pts 202 must be delivered second.");

        // 3. Missing pts never arrives -> advancing clock past ReorderGracePeriod triggers getDifference.
        await engine.AcceptAsync(Envelope(UpdateEventOf("g104", UpdateCursor.GlobalPts(104, 1))));
        Require(!engine.State.GlobalGap && backend.DifferenceCalls == 0,
            "Held event must not trigger getDifference before grace period expires.");
        clock.Advance(TimeSpan.FromMilliseconds(200));
        await engine.WhenSettledAsync();
        Require(backend.DifferenceCalls == 1, "Expired reorder grace period must trigger getDifference.");
        Require(engine.State.Global.Pts == 104 && !engine.State.GlobalGap,
            "Recovery after reorder timeout must deliver missing pts 103 and buffered pts 104.");
        Require((string)(await sub.ReadAsync()).Payload == "g103", "Recovered pts 103 must be delivered first.");
        Require((string)(await sub.ReadAsync()).Payload == "g104", "Held pts 104 must be replayed after recovery.");
    }

    private static async Task EnvelopeOrderingPreventsFalseChannelGapAsync()
    {
        var backend = new FakeBackend
        {
            State = new GlobalCursors(10, 0, 0, 0),
            ChannelDifference = (channelId, fromPts) => new ChannelDifferenceResult
            {
                Kind = ChannelDifferenceKind.Full,
                NewPts = 108,
                Final = true,
                Envelope = Envelope(UpdateEventOf("recovered-104..108", UpdateCursor.None)),
            },
        };
        await using var engine = new UpdateEngine(FastOptions, backend);
        engine.Restore(null);
        await engine.StartAsync();
        var sub = engine.Subscribe();

        engine.SeedChannel(50, 100);

        // 1. Telegram sendMessage response order: UpdateMessageID, UpdateReadChannelInbox(pts=101, count=0), UpdateNewChannelMessage(pts=101, count=1).
        await engine.AcceptAsync(Envelope(
            UpdateEventOf("msgId", UpdateCursor.None),
            UpdateEventOf("readInbox-101", UpdateCursor.ChannelPts(50, 101, 0)),
            UpdateEventOf("newMsg-101", UpdateCursor.ChannelPts(50, 101, 1))));

        Require(backend.ChannelDifferenceCalls == 0 && !engine.State.ChannelsInGap.Contains(50),
            "UpdateReadChannelInbox before UpdateNewChannelMessage in the same envelope must not open a channel gap.");
        Require(engine.State.ChannelPts[50] == 101, "Channel pts must advance to 101.");
        Require(sub.PendingCount == 3, "All three events in the envelope must be delivered.");
        Require((string)(await sub.ReadAsync()).Payload == "msgId", "Cursor-less event must keep its position.");
        Require((string)(await sub.ReadAsync()).Payload == "newMsg-101", "pts_count > 0 event must be applied before pts_count == 0.");
        Require((string)(await sub.ReadAsync()).Payload == "readInbox-101", "UpdateReadChannelInbox must be delivered after UpdateNewChannelMessage.");

        // 2. Two UpdateNewChannelMessage events in reverse pts order within one envelope.
        await engine.AcceptAsync(Envelope(
            UpdateEventOf("newMsg-103", UpdateCursor.ChannelPts(50, 103, 1)),
            UpdateEventOf("newMsg-102", UpdateCursor.ChannelPts(50, 102, 1))));

        Require(backend.ChannelDifferenceCalls == 0 && !engine.State.ChannelsInGap.Contains(50),
            "Reversed channel pts events within one envelope must not open a channel gap.");
        Require(engine.State.ChannelPts[50] == 103, "Channel pts must advance to 103.");
        Require((string)(await sub.ReadAsync()).Payload == "newMsg-102", "pts 102 must be delivered before pts 103.");
        Require((string)(await sub.ReadAsync()).Payload == "newMsg-103", "pts 103 must be delivered second.");

        // 3. Standalone UpdateReadChannelInbox jumping ahead must still open a gap so messages 104..108 are not skipped.
        await engine.AcceptAsync(Envelope(
            UpdateEventOf("readInbox-108", UpdateCursor.ChannelPts(50, 108, 0))));
        await engine.WhenSettledAsync();

        Require(backend.ChannelDifferenceCalls == 1,
            "Standalone UpdateReadChannelInbox jumping ahead must trigger getChannelDifference.");
        Require(engine.State.ChannelPts[50] == 108 && !engine.State.ChannelsInGap.Contains(50),
            "Channel must recover to pts 108 after standalone UpdateReadChannelInbox gap.");
        Require((string)(await sub.ReadAsync()).Payload == "recovered-104..108",
            "Missed messages must be delivered by recovery.");
        Require((string)(await sub.ReadAsync()).Payload == "readInbox-108",
            "Buffered UpdateReadChannelInbox must be delivered after recovery.");
    }

    private static async Task PriorityChannelPollsByTimeoutMsAsync()
    {
        var clock = new ManualClock();
        var calls = new List<(long ChannelId, int Pts)>();
        var notices = new List<UpdateEngineNotice>();
        int pollStep = 0;

        var backend = new FakeBackend
        {
            State = new GlobalCursors(10, 0, 0, 0),
            ChannelDifference = (channelId, fromPts) =>
            {
                lock (calls) calls.Add((channelId, fromPts));
                if (channelId == 10)
                {
                    int step = Interlocked.Increment(ref pollStep);
                    if (step == 1)
                    {
                        return new ChannelDifferenceResult
                        {
                            Kind = ChannelDifferenceKind.Full,
                            NewPts = 101,
                            Final = true,
                            TimeoutMs = 3000,
                            Envelope = Envelope(UpdateEventOf("polled-101", UpdateCursor.None)),
                        };
                    }
                    return new ChannelDifferenceResult
                    {
                        Kind = ChannelDifferenceKind.Empty,
                        NewPts = fromPts,
                        Final = true,
                        TimeoutMs = 1000, // Below min (2s), must clamp to 2s.
                    };
                }
                return new ChannelDifferenceResult
                {
                    Kind = ChannelDifferenceKind.Empty,
                    NewPts = fromPts,
                    Final = true,
                    TimeoutMs = 5000,
                };
            },
        };

        var options = new UpdateEngineOptions
        {
            RetryDelay = TimeSpan.Zero,
            TimeProvider = clock,
            EnablePriorityChannelPolling = true,
            PriorityChannelPollDefaultInterval = TimeSpan.FromSeconds(5),
            PriorityChannelPollMinInterval = TimeSpan.FromSeconds(2),
            PriorityChannelPollMaxInterval = TimeSpan.FromSeconds(30),
        };

        await using var engine = new UpdateEngine(options, backend);
        engine.Notice += n => { lock (notices) notices.Add(n); };
        engine.Restore(null);
        await engine.StartAsync();
        var sub = engine.Subscribe();

        engine.SeedChannel(10, 100);
        engine.SeedChannel(20, 200);
        engine.SetPriorityChannel(10);

        // Before default 5s interval: no poll.
        clock.Advance(TimeSpan.FromSeconds(4));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 0, "Priority poll must not fire before default interval.");

        // At 5s: first poll fires for channel 10, delivers message and learns TimeoutMs=3000.
        clock.Advance(TimeSpan.FromSeconds(1));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 1, "Priority poll must fire once default interval elapses.");
        Require(engine.State.ChannelPts[10] == 101, "Priority poll must advance channel pts.");
        Require((string)(await sub.ReadAsync()).Payload == "polled-101", "Priority poll must deliver new messages.");
        lock (notices)
            Require(!notices.Exists(n => n.Kind == UpdateNoticeKind.GapRecovered),
                "Routine priority polling must not emit GapRecovered notices.");

        // At +2s (before 3s TimeoutMs): a live update arrives for channel 10 and shifts the timer forward by 3s.
        clock.Advance(TimeSpan.FromSeconds(2));
        await engine.AcceptAsync(Envelope(UpdateEventOf("live-102", UpdateCursor.ChannelPts(10, 102, 1))));
        Require((string)(await sub.ReadAsync()).Payload == "live-102", "Live event must be delivered immediately.");

        clock.Advance(TimeSpan.FromSeconds(2));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 1, "Live channel event must reset the priority poll timer.");

        // +1s more (3s after live event): second poll fires, returns Empty with TimeoutMs=1000 (clamped to 2s).
        clock.Advance(TimeSpan.FromSeconds(1));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 2, "Second priority poll must fire after shifted interval.");
        lock (calls)
            Require(calls[1] == (10, 102), "Second poll must use the updated channel pts 102.");
        lock (notices)
            Require(!notices.Exists(n => n.Kind == UpdateNoticeKind.GapRecovered),
                "Empty priority poll must not emit GapRecovered.");

        // Verify min clamp of 2s: 1500ms must not trigger, +500ms must trigger third poll.
        clock.Advance(TimeSpan.FromMilliseconds(1500));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 2, "Poll timeout below minimum must be clamped to PriorityChannelPollMinInterval.");

        clock.Advance(TimeSpan.FromMilliseconds(500));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 3, "Third poll must fire once clamped minimum interval elapses.");

        // Switch priority channel to 20: channel 10 must stop polling, channel 20 must start polling.
        engine.SetPriorityChannel(20);
        clock.Advance(TimeSpan.FromSeconds(5));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 4, "Newly selected priority channel 20 must be polled.");
        lock (calls)
            Require(calls[3] == (20, 200), "Fourth poll must target channel 20, not channel 10.");

        // Clear priority channel: no further polls for any channel.
        engine.SetPriorityChannel(null);
        clock.Advance(TimeSpan.FromSeconds(30));
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 4, "Clearing priority channel must stop polling completely.");
    }

    private static async Task SignalPriorityChannelGapReconcilesActiveChannelAsync()
    {
        var calls = new List<long>();
        bool failChannel10 = false;
        var backend = new FakeBackend
        {
            State = new GlobalCursors(10, 0, 0, 0),
            ChannelDifference = (channelId, fromPts) =>
            {
                lock (calls) calls.Add(channelId);
                if (channelId == 10 && failChannel10)
                    throw new PeerResolutionRequiredException(channelId, "missing access hash");
                return new ChannelDifferenceResult
                {
                    Kind = ChannelDifferenceKind.Empty,
                    NewPts = fromPts + 5,
                    Final = true,
                };
            },
        };
        var options = new UpdateEngineOptions
        {
            RetryDelay = TimeSpan.Zero,
            EnablePriorityChannelPolling = false,
        };
        await using var engine = new UpdateEngine(options, backend);
        engine.Restore(null);
        await engine.StartAsync();

        engine.SeedChannel(10, 50);
        engine.SeedChannel(20, 60);

        // No priority channel set: SignalPriorityChannelGap is a no-op.
        engine.SignalPriorityChannelGap();
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 0, "SignalPriorityChannelGap without an active priority channel must do nothing.");

        // Set priority channel 10: SignalPriorityChannelGap reconciles only channel 10.
        engine.SetPriorityChannel(10);
        engine.SignalPriorityChannelGap();
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == 1 && engine.State.ChannelPts[10] == 55,
            "SignalPriorityChannelGap must reconcile the active priority channel.");
        Require(engine.State.ChannelPts[20] == 60, "Non-priority channel must not be touched.");

        // If priority channel is Broken, SignalPriorityChannelGap must not retry it.
        failChannel10 = true;
        engine.SignalGap(10);
        await engine.WhenSettledAsync();
        Require(engine.State.BrokenChannels.Contains(10), "Channel 10 must be marked Broken.");
        int callsBefore = backend.ChannelDifferenceCalls;
        engine.SignalPriorityChannelGap();
        await engine.WhenSettledAsync();
        Require(backend.ChannelDifferenceCalls == callsBefore,
            "SignalPriorityChannelGap must not reconcile a Broken priority channel.");
    }

    private static void CheckPeerStoreMinAndBounds()
    {
        var store = new PeerStore(new PeerStoreOptions { MaxEntries = 2, MaxMessageContexts = 2 }, "authorization");

        store.Put(new PeerRecord { Kind = PeerKind.User, Id = 1, AccessHash = 111 });
        store.Put(new PeerRecord { Kind = PeerKind.User, Id = 1, Min = true, Username = "u" });
        Require(store.TryGetFull(new PeerKey(PeerKind.User, 1), out long hash) && hash == 111,
            "A min record must not erase a full access hash.");
        Require(store.TryGet(new PeerKey(PeerKind.User, 1), out var merged) && merged.Username == "u",
            "A min record may still refresh a missing username.");

        store.Put(PeerRecord.MinOf(PeerKind.Channel, 5, "minonly"));
        Require(store.TryGet(new PeerKey(PeerKind.Channel, 5), out var minOnly) && minOnly.Min && !minOnly.HasAccessHash,
            "A min-only record keeps no access hash.");
        Require(!store.TryGetFull(new PeerKey(PeerKind.Channel, 5), out _),
            "A min-only record is not resolvable.");

        store.Put(new PeerRecord { Kind = PeerKind.User, Id = 2, AccessHash = 222 });
        store.Put(new PeerRecord { Kind = PeerKind.User, Id = 3, AccessHash = 333 });
        Require(store.Count == 2, "The peer table must stay bounded.");
        Require(!store.TryGet(new PeerKey(PeerKind.User, 1), out _), "The least recently used peer must be evicted.");

        var containing = new PeerKey(PeerKind.Chat, 77);
        store.PutMessageContext(containing, 9, new PeerKey(PeerKind.User, 3));
        Require(store.TryGetMessageContext(containing, 9, out var target) && target.Id == 3,
            "A message context is keyed by the containing peer and the message id.");
        Require(!store.TryGetMessageContext(new PeerKey(PeerKind.Chat, 78), 9, out _),
            "The same message id in another peer is a different context.");
        store.PutMessageContext(new PeerKey(PeerKind.Chat, 78), 10);
        store.PutMessageContext(new PeerKey(PeerKind.Chat, 79), 11);
        Require(store.MessageContextCount == 2, "Message contexts must stay bounded.");
        Require(!store.TryGetMessageContext(containing, 9, out _), "The oldest message context must be evicted.");

        var changed = new PeerKey(PeerKind.User, 3);
        store.Put(new PeerRecord { Kind = changed.Kind, Id = changed.Id, AccessHash = 334 });
        Require(!store.InvalidateAccessHash(changed, 333) && store.TryGetFull(changed, out long fresh) && fresh == 334,
            "Rejecting an older access hash invalidated a newer entity.");
        Require(store.InvalidateAccessHash(changed, 334) && !store.TryGetFull(changed, out _),
            "A rejected access hash remained usable.");

        var targetChannel = new PeerKey(PeerKind.Channel, 91);
        var inaccessible = new PeerKey(PeerKind.Channel, 92);
        store.PutMessageContext(containing, 10, targetChannel);
        store.PutMessageContext(inaccessible, 11, targetChannel);
        Require(store.TryFindMessageContext(targetChannel, out var context) &&
            context == new MessageContextKey(containing, 10),
            "A newer message without a usable peer obscured a valid channel resolution context.");
    }

    private static UpdatesEnvelope Envelope(params UpdateEvent[] updates) => new() { Updates = updates };

    private static UpdateEvent UpdateEventOf(object payload, UpdateCursor cursor) =>
        new() { Payload = payload, Cursor = cursor };

    private static async Task ThrowsAsync<TException>(Func<Task> action)
        where TException : Exception
    {
        try
        {
            await action();
        }
        catch (TException)
        {
            return;
        }
        throw new Exception($"Expected {typeof(TException).Name}.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private sealed record TypedPayload(int Value);

    private sealed record OtherPayload;

    /// <summary>Scripted account adapter: every call is answered from a delegate.</summary>
    private sealed class FakeBackend : IUpdateBackend
    {
        public GlobalCursors State = GlobalCursors.Empty;

        public Func<GlobalCursors, GlobalDifferenceResult> Difference { get; set; } =
            _ => new GlobalDifferenceResult { Kind = GlobalDifferenceKind.Empty };

        public Func<GlobalCursors, CancellationToken, ValueTask<GlobalDifferenceResult>>? AsyncDifference { get; set; }

        public Func<long, int, ChannelDifferenceResult> ChannelDifference { get; set; } =
            (_, pts) => new ChannelDifferenceResult { Kind = ChannelDifferenceKind.Empty, NewPts = pts, Final = true };

        public Func<long, int?> DialogPts { get; set; } = _ => null;

        public Func<long, ChannelHistoryWindow> ChannelHistory { get; set; } =
            channelId => new ChannelHistoryWindow { Messages = [], ChannelId = channelId };

        public Func<Exception?> StateFailure { get; set; } = () => null;

        public int StateCalls { get; private set; }

        public int DifferenceCalls { get; private set; }

        public int ChannelDifferenceCalls { get; private set; }

        public ValueTask<GlobalCursors> GetStateAsync(CancellationToken cancellationToken)
        {
            StateCalls++;
            if (StateFailure() is { } failure)
                return ValueTask.FromException<GlobalCursors>(failure);
            return ValueTask.FromResult(State);
        }

        public ValueTask<GlobalDifferenceResult> GetDifferenceAsync(GlobalCursors from, int limit,
            CancellationToken cancellationToken)
        {
            DifferenceCalls++;
            return AsyncDifference is { } fetch ? fetch(from, cancellationToken) : ValueTask.FromResult(Difference(from));
        }

        public ValueTask<ChannelDifferenceResult> GetChannelDifferenceAsync(long channelId, int pts, int limit,
            CancellationToken cancellationToken)
        {
            ChannelDifferenceCalls++;
            return ValueTask.FromResult(ChannelDifference(channelId, pts));
        }

        public ValueTask<int?> GetChannelDialogPtsAsync(long channelId, CancellationToken cancellationToken) =>
            ValueTask.FromResult(DialogPts(channelId));

        public ValueTask<ChannelHistoryWindow> GetChannelHistoryAsync(long channelId, int limit,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(ChannelHistory(channelId));
    }

    private sealed class ManualClock : TimeProvider
    {
        private readonly object _sync = new();
        private readonly List<ManualTimer> _timers = [];
        private long _timestamp;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Volatile.Read(ref _timestamp);

        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(1_700_000_000)
            .AddTicks(Volatile.Read(ref _timestamp));

        internal void Advance(TimeSpan delta)
        {
            long now = Interlocked.Add(ref _timestamp, delta.Ticks);
            List<ManualTimer> ready = [];
            lock (_sync)
            {
                for (int i = _timers.Count - 1; i >= 0; i--)
                {
                    if (_timers[i].IsDue(now))
                    {
                        ready.Add(_timers[i]);
                        _timers.RemoveAt(i);
                    }
                }
            }
            foreach (var timer in ready)
                timer.Fire();
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            long dueAt = dueTime == Timeout.InfiniteTimeSpan
                ? long.MaxValue
                : Volatile.Read(ref _timestamp) + dueTime.Ticks;
            var timer = new ManualTimer(this, callback, state, dueAt);
            lock (_sync)
            {
                if (dueAt <= Volatile.Read(ref _timestamp))
                    timer.Fire();
                else if (dueAt != long.MaxValue)
                    _timers.Add(timer);
            }
            return timer;
        }

        private void Remove(ManualTimer timer)
        {
            lock (_sync)
                _timers.Remove(timer);
        }

        private sealed class ManualTimer(ManualClock owner, TimerCallback callback, object? state, long dueAt) : ITimer
        {
            private long _dueAt = dueAt;
            private bool _disposed;

            internal bool IsDue(long now) => !_disposed && now >= _dueAt;

            internal void Fire()
            {
                if (!_disposed)
                    callback(state);
            }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (owner._sync)
                {
                    if (_disposed)
                        return false;
                    _dueAt = dueTime == Timeout.InfiniteTimeSpan
                        ? long.MaxValue
                        : Volatile.Read(ref owner._timestamp) + dueTime.Ticks;
                    if (_dueAt == long.MaxValue)
                        owner._timers.Remove(this);
                    else if (!owner._timers.Contains(this))
                        owner._timers.Add(this);
                    return true;
                }
            }

            public void Dispose()
            {
                _disposed = true;
                owner.Remove(this);
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }
}
