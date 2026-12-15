using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using GrapeTD.Crypto;
using GrapeTD.MtProto;
using GrapeTD.Tl;
using GrapeTD.Transport;

namespace GrapeTD.Tests;

/// <summary>
/// Deterministic MTProto session vectors. A scripted in-memory link stands in for TCP; server frames are
/// encrypted independently here with <see cref="AesIge"/> in the server direction, and client frames are
/// decrypted in the client direction, so the session's own cipher is exercised rather than round-tripped.
/// Time comes from a manual provider and every message id derives from the fixed server clock.
/// </summary>
internal static class RpcVectors
{
    private static readonly byte[] AuthKey = Enumerable.Range(0, 256).Select(value => (byte)(value * 7 + 3)).ToArray();
    private const long SessionId = 0x1122334455667788;
    private const long Salt = 0x0102030405060708;
    private const long ClockOffset = 17;
    private const long ServerSeconds = 1_700_000_000;
    private const long LocalUtcSeconds = ServerSeconds - ClockOffset;
    private const long ServerNowSeconds = ServerSeconds + ClockOffset;
    private const uint RpcResultId = 0xF35C6D01;
    private const uint RpcErrorId = 0x2144CA19;
    private const uint AckId = 0x62D6B459;
    private const uint ContainerId = 0x73F1F8DC;
    private const uint GzipPackedId = 0x3072CFA1;
    private const uint BadMsgId = 0xA7EFF811;
    private const uint BadSaltId = 0xEDAB447B;
    private const uint NewSessionId = 0x9EC20908;
    private const uint MsgsStateReqId = 0xDA69FB52;
    private const uint MsgsStateInfoId = 0x04DEB57D;
    private const uint VectorId = 0x1CB5C415;
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(5);

    internal static async Task RunAsync()
    {
        await SuccessAndAckAsync();
        await ErrorCarriesExactTypeAsync();
        await MultiplexedResultsAsync();
        await CancelBeforeWriterIsNotSentAsync();
        await CancelAfterWriterWaitsLateAsync();
        await DeadlineBeforeWriterIsNotSentAsync();
        await DeadlineAfterWriterIsUnknownAsync();
        await BadSaltReenvelopesAsync();
        await ClockAheadRejectionRefreshesIdsAsync();
        await ClockBehindRejectionRefreshesIdsAsync();
        await OuterRejectionCarriesInnerIdAsync();
        await OuterRejectionFailsClosedWhenInnerUnusableAsync();
        await CancelQueuedOuterRetryKeepsLateResultAsync();
        await UncorrelatedClockNotificationKeepsOrdinaryCheckAsync();
        await ControlBacklogClosesLinkAsync();
        await ControlPriorityOverNewCallsAsync();
        await NewSessionCreatedUpdatesAuthAsync();
        await MsgsStateRequestIsAnsweredAsync();
        await GzipResultIsDecodedAsync();
        await DisconnectKeepsRequestAndResendsAsync();
        await UnknownOutcomeFailsClosedAsync();
        await IncomingMessagesAreReportedAsync();
        await LateDecodeFailureIsReportedAsync();
        await ActivityRecordsCorrelationAsync();
        await DisposeSettlesOutstandingCallsAsync();
        await PriorityMethodsOvertakeBackgroundPreservingFifoAsync();
        await PongTimeoutDetachesSilentLinkAsync();
        await AckCoalescingPiggybacksAndBatchesAsync();
        await PongIdMatchesAndUpdatesSmoothedRttAsync();
    }

    // ------------------------------------------------------------------ cases

    private static async Task SuccessAndAckAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        byte[] query = Tl(0x01020304, 7);
        Task<int> call = session.InvokeAsync("test.echo", 11, query, ReadInt, TimeSpan.FromSeconds(30)).AsTask();

        Decoded request = Decode(await harness.Link.NextSentAsync());
        Require(request.SessionId == SessionId, "The session id did not match the configured override.");
        Require(request.Salt == Salt, "The first envelope did not use the configured salt.");
        Require(request.Body.AsSpan().SequenceEqual(query), "The request body was not sent unchanged.");
        Require((request.SeqNo & 1) == 1, "An application request must use an odd content-related seqno.");

        long ackId = ServerId(0x03);
        await harness.Link.DeliverAsync(ServerFrame(ackId, 1, ServiceAck([request.MessageId])));
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(request.MessageId, Tl(0x2A, 42))));
        Require(await call.WaitAsync(Guard) == 42, "The decoded result value was wrong.");

        await harness.WaitForResultsAsync(1);
        MtResult result = harness.Results().Single();
        Require(result.OperationId == 11 && !result.Late && Equals(result.Value, 42),
            "A successful call did not report exactly one non-late MtResult.");

        Decoded acknowledged = Decode(await harness.Link.SentAtAsync(1));
        Require(BinaryPrimitives.ReadUInt32LittleEndian(acknowledged.Body) == AckId,
            "The session did not acknowledge the content-related server message.");
        var ackReader = new TlReader(acknowledged.Body);
        _ = ackReader.ReadUInt32();
        _ = ackReader.ReadUInt32();
        Require(ackReader.ReadCount(8) == 1 && ackReader.ReadInt64() == ackId,
            "The ACK did not name the received server message.");
        Require((acknowledged.SeqNo & 1) == 0, "A service envelope must use an even seqno.");
    }

    private static async Task ErrorCarriesExactTypeAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.flood", 12, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded request = Decode(await harness.Link.NextSentAsync());

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1,
            RpcResult(request.MessageId, RpcErrorBody(420, "FLOOD_WAIT_61"))));
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcErrorException error)
        {
            Require(error.Code == 420 && error.ErrorType == "FLOOD_WAIT_61",
                "The RPC error did not expose the exact server error string.");
            return;
        }

        throw new Exception("An rpc_error did not surface as RpcErrorException.");
    }

    private static async Task MultiplexedResultsAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> first = session.InvokeAsync("test.one", 21, Tl(0x0A, 1), ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Task<int> second = session.InvokeAsync("test.two", 22, Tl(0x0B, 2), ReadInt, TimeSpan.FromSeconds(30)).AsTask();

        Decoded one = Decode(await harness.Link.SentAtAsync(0));
        Decoded two = Decode(await harness.Link.SentAtAsync(1));
        Require(one.MessageId != two.MessageId, "Two concurrent calls reused one message id.");

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, RpcResult(two.MessageId, Tl(0x2, 2))));
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(one.MessageId, Tl(0x1, 1))));
        Require(await first.WaitAsync(Guard) == 1 && await second.WaitAsync(Guard) == 2,
            "Out-of-order results were not matched by req_msg_id.");
    }

    private static async Task CancelBeforeWriterIsNotSentAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { OutboundCapacity = 1, HoldWrites = true });
        await using MtSession session = harness.Session;

        // The writer is blocked inside the first send; the second envelope fills the single outbound slot,
        // so the third request stays retractable inside the actor.
        _ = session.InvokeAsync("test.blocker1", 30, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        await harness.Link.WaitForWriteStartAsync();
        _ = session.InvokeAsync("test.blocker2", 31, Tl(0x02, 1), ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        using var cancel = new CancellationTokenSource();
        Task<int> call = session.InvokeAsync("test.cancel", 32, Tl(0x03, 1), ReadInt, TimeSpan.FromSeconds(60),
            cancel.Token).AsTask();
        await WaitForAsync(() => session.QueuedCountForTest == 1);
        await cancel.CancelAsync();
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcNotSentException error)
        {
            Require(error.OperationId == 32 && error.Method == "test.cancel", "RpcNotSentException lost its correlation.");
            Require(harness.Link.SentCount == 0, "A call canceled before the writer hand-off was still sent.");
            return;
        }

        throw new Exception("A pre-hand-off cancellation did not report a definite not-sent outcome.");
    }

    private static async Task CancelAfterWriterWaitsLateAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        using var cancel = new CancellationTokenSource();
        Task<int> call = session.InvokeAsync("test.late", 41, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(30), cancel.Token)
            .AsTask();
        Decoded request = Decode(await harness.Link.NextSentAsync());
        await cancel.CancelAsync();
        await WaitForAsync(() => call.IsCompleted);
        Require(call.Status == TaskStatus.Canceled, "A post-hand-off cancellation did not cancel the caller's wait.");

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, RpcResult(request.MessageId, Tl(0x2A, 9))));
        await harness.WaitForResultsAsync(1);
        MtResult late = harness.Results().Single();
        Require(late.OperationId == 41 && late.Late && Equals(late.Value, 9),
            "A late result was not reported exactly once and marked late.");
    }

    private static async Task DeadlineBeforeWriterIsNotSentAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { OutboundCapacity = 1, HoldWrites = true });
        await using MtSession session = harness.Session;

        _ = session.InvokeAsync("test.blocker1", 50, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        await harness.Link.WaitForWriteStartAsync();
        _ = session.InvokeAsync("test.blocker2", 51, Tl(0x02, 1), ReadInt, TimeSpan.FromSeconds(60)).AsTask();

        Task<int> call = session.InvokeAsync("test.deadline", 52, Tl(0x03, 1), ReadInt, TimeSpan.FromSeconds(5)).AsTask();
        await WaitForAsync(() => session.QueuedCountForTest == 1);
        harness.Clock.Advance(TimeSpan.FromSeconds(6));
        session.PulseDeadline();
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcNotSentException error)
        {
            Require(error.OperationId == 52, "The deadline not-sent outcome lost its operation id.");
            Require(harness.Link.SentCount == 0, "A call whose deadline expired before the writer was still sent.");
            return;
        }

        throw new Exception("An expired deadline before the hand-off did not fail closed as not sent.");
    }

    private static async Task DeadlineAfterWriterIsUnknownAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.deadline", 61, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(5)).AsTask();
        _ = await harness.Link.NextSentAsync();
        harness.Clock.Advance(TimeSpan.FromSeconds(6));
        session.PulseDeadline();
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcOutcomeUnknownException error)
        {
            Require(error.OperationId == 61 && error.Method == "test.deadline", "The unknown outcome lost its correlation.");
            return;
        }

        throw new Exception("A deadline after the hand-off did not fail closed as an unknown outcome.");
    }

    private static async Task BadSaltReenvelopesAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.salt", 71, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded first = Decode(await harness.Link.NextSentAsync());

        long newSalt = 0x0A0B0C0D0E0F1011;
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, BadSalt(first.MessageId, 48, newSalt)));
        Decoded retry = await WaitForContainerAsync(harness.Link, first.MessageId);
        Require(retry.Salt == newSalt, "A re-envelope after bad_server_salt did not use the new salt.");
        Require(BinaryPrimitives.ReadUInt32LittleEndian(retry.Body) == ContainerId,
            "A salt re-envelope did not wrap the original message in a fresh container.");
        Require(retry.InnerId == first.MessageId, "The salt re-envelope did not keep the original message id.");
        Require(retry.InnerSeqNo == first.SeqNo, "The salt re-envelope did not keep the original seqno.");
        Require((retry.SeqNo & 1) == 0, "A msg_container envelope must use an even seqno.");
        Require((retry.InnerSeqNo & 1) == 1, "The wrapped request must keep its odd content-related seqno.");
        Require(retry.MessageId > first.MessageId, "The container message id must be above the wrapped message id.");
        Require(session.AuthState.ServerSalt == newSalt, "The published auth state did not adopt the new salt.");

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(first.MessageId, Tl(0x05, 5))));
        Require(await call.WaitAsync(Guard) == 5, "The request did not complete after a salt re-envelope.");
    }

    private static async Task ClockAheadRejectionRefreshesIdsAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { ClockOffsetSeconds = ClockOffset + 3600 });
        await using MtSession session = harness.Session;
        Task<int> first = session.InvokeAsync("test.clock.first", 151, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        Task<int> second = session.InvokeAsync("test.clock.second", 152, Tl(0x02, 2), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        Decoded ahead = Decode(await harness.Link.SentAtAsync(0));
        Decoded other = Decode(await harness.Link.SentAtAsync(1));
        Require((ahead.MessageId >> 32) > ServerNowSeconds + 30,
            "The vector did not start with a clock ahead of the server.");

        // The notification itself trails the ordinary -300s window: only the targeted correction
        // may accept it, and it must still land on the call it names.
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, BadNotification(ahead.MessageId, 17)));
        Decoded retry = await WaitForSentAsync(harness.Link,
            frame => frame.InnerId != 0 && frame.InnerId != ahead.MessageId);
        Require(retry.InnerSeqNo == ahead.SeqNo, "The clock correction reset the content-related seqno.");
        Require(retry.MessageId > retry.InnerId, "The fresh container id is not above the refreshed inner id.");
        Require((retry.InnerId >> 32) >= ServerNowSeconds - 300 && (retry.InnerId >> 32) <= ServerNowSeconds + 30,
            "The refreshed request id is outside the accepted server window.");
        Require(retry.Salt == Salt, "A clock correction changed the salt.");
        Require(session.AuthState.ClockOffsetSeconds == ServerNowSeconds - LocalUtcSeconds,
            "The clock was not corrected from the authenticated notification.");

        // Another in-flight call keeps its own correlation and outcome.
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(other.MessageId, Tl(0x2A, 2))));
        Require(await second.WaitAsync(Guard) == 2, "A clock correction changed the outcome of another request.");

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x07), 5, RpcResult(retry.InnerId, Tl(0x2A, 1))));
        Require(await first.WaitAsync(Guard) == 1, "The refreshed request did not settle through its new req_msg_id.");
    }

    private static async Task ClockBehindRejectionRefreshesIdsAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { ClockOffsetSeconds = ClockOffset - 3600 });
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.clock.behind", 153, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        Decoded behind = Decode(await harness.Link.NextSentAsync());
        Require((behind.MessageId >> 32) < ServerNowSeconds - 300,
            "The vector did not start with a clock behind the server.");

        // This notification is newer than the ordinary +30s window; the targeted correction accepts it.
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, BadNotification(behind.MessageId, 16)));
        Decoded retry = await WaitForSentAsync(harness.Link,
            frame => frame.InnerId != 0 && frame.InnerId != behind.MessageId);
        Require(retry.InnerSeqNo == behind.SeqNo, "The clock correction reset the content-related seqno.");
        Require(retry.MessageId > retry.InnerId, "The fresh container id is not above the refreshed inner id.");
        Require((retry.InnerId >> 32) >= ServerNowSeconds - 300 && (retry.InnerId >> 32) <= ServerNowSeconds + 30,
            "The refreshed request id is outside the accepted server window.");
        Require(session.AuthState.ClockOffsetSeconds == ServerNowSeconds - LocalUtcSeconds,
            "The clock was not corrected forward.");

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(retry.InnerId, Tl(0x2A, 3))));
        Require(await call.WaitAsync(Guard) == 3, "The request did not settle after the forward clock correction.");
    }

    private static async Task OuterRejectionCarriesInnerIdAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.clock.outer", 154, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        Decoded sent = Decode(await harness.Link.NextSentAsync());

        // A salt rejection forces the request into a container without moving the clock.
        long newSalt = 0x0A0B0C0D0E0F1011;
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, BadSalt(sent.MessageId, 48, newSalt)));
        Decoded container = await WaitForContainerAsync(harness.Link, sent.MessageId);
        Require(container.MessageId > container.InnerId,
            "The salt re-envelope did not put the container above the inner id.");

        // The notification names the container, not the message: the inner id is still usable and
        // is carried into a fresh container instead of being replaced.
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, BadNotification(container.MessageId, 17)));
        Decoded carried = await WaitForSentAsync(harness.Link,
            frame => frame.InnerId == sent.MessageId && frame.MessageId > container.MessageId);
        Require(carried.InnerId == sent.MessageId, "A rejected container discarded a usable inner message id.");
        Require(carried.InnerSeqNo == sent.SeqNo, "Carrying the inner id changed its seqno.");
        Require(carried.Salt == newSalt, "The carried envelope did not keep the corrected salt.");
        Require((carried.MessageId >> 32) <= ServerNowSeconds + 30,
            "The fresh container id is outside the accepted window.");

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x07), 5, RpcResult(sent.MessageId, Tl(0x2A, 4))));
        Require(await call.WaitAsync(Guard) == 4, "The carried request did not settle.");
    }

    private static async Task CancelQueuedOuterRetryKeepsLateResultAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { OutboundCapacity = 1 });
        await using MtSession session = harness.Session;
        using var cancel = new CancellationTokenSource();
        Task<int> call = session.InvokeAsync("test.clock.cancel", 156, Tl(0x01, 1), ReadInt,
            TimeSpan.FromSeconds(60), cancel.Token).AsTask();
        Decoded sent = Decode(await harness.Link.NextSentAsync());
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1,
            BadSalt(sent.MessageId, 48, 0x0A0B0C0D0E0F1011)));
        Decoded container = await WaitForContainerAsync(harness.Link, sent.MessageId);

        // Stop the writer on a new link, after the request already reached the old one.
        using var second = new ScriptedLink { HoldWrites = true };
        await session.AttachLinkAsync(second);
        await second.WaitForWriteStartAsync();
        await second.DeliverAsync(ServerFrame(ServerId(0x05), 3, BadNotification(container.MessageId, 17)));
        await WaitForAsync(() => session.QueuedCountForTest == 1);
        await cancel.CancelAsync();
        try
        {
            await call.WaitAsync(Guard);
            throw new Exception("Cancellation did not stop the request's wait.");
        }
        catch (OperationCanceledException error) when (error is not RpcNotSentException)
        {
            // Rejecting a container does not prove the application request never ran.
        }

        await second.DeliverAsync(ServerFrame(ServerId(0x07), 5, RpcResult(sent.MessageId, Tl(0x2A, 4))));
        await harness.WaitForResultsAsync(1);
        Require(harness.Results().Single() is { Late: true, Value: 4 },
            "Canceling a queued container retry discarded the original request's late result.");
    }

    private static async Task OuterRejectionFailsClosedWhenInnerUnusableAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { ClockOffsetSeconds = ClockOffset + 3600 });
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.clock.container", 155, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        Decoded sent = Decode(await harness.Link.NextSentAsync());
        Require((sent.MessageId >> 32) > ServerNowSeconds + 30,
            "The vector did not start with a clock ahead of the server.");

        // The container is built while the session clock is still wrong, so both the inner and the
        // outer id are above the window. The salt notification is delivered on that same clock so
        // the vector isolates the container state from the correction itself.
        long localSaltNotification = ((ServerSeconds + 3600) << 32) | 0x03;
        await harness.Link.DeliverAsync(ServerFrame(localSaltNotification, 1,
            BadSalt(sent.MessageId, 48, 0x0A0B0C0D0E0F1011)));
        Decoded container = await WaitForContainerAsync(harness.Link, sent.MessageId);
        Require((container.MessageId >> 32) > ServerNowSeconds + 30,
            "The container was not built on the wrong clock.");

        // After the correction the old inner id lies above the accepted upper bound, but the
        // authenticated rejection names only the container: the inner may already have run while
        // the old link carried it, so no fresh inner id may be invented for it.
        int sentBefore = harness.Link.SentCount;
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, BadNotification(container.MessageId, 17)));
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcOutcomeUnknownException error)
        {
            Require(error.OperationId == 155 && error.Method == "test.clock.container",
                "The unknown outcome lost its correlation.");
            Require(session.AuthState.ClockOffsetSeconds == ServerNowSeconds - LocalUtcSeconds,
                "The clock was not corrected from the authenticated notification.");

            // Only service frames (the ACK for the notification) may follow; the rejected request
            // must not reappear under a new inner id.
            await WaitForAsync(() => harness.Link.SentCount > sentBefore);
            for (int index = sentBefore; index < harness.Link.SentCount; index++)
            {
                Decoded frame = Decode(await harness.Link.SentAtAsync(index));
                Require(frame.InnerId != sent.MessageId,
                    "A rejected container was resent with an invented inner id.");
            }

            return;
        }

        throw new Exception("An unusable inner id after a container rejection was replaced instead of failing closed.");
    }

    private static async Task UncorrelatedClockNotificationKeepsOrdinaryCheckAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { ClockOffsetSeconds = ClockOffset + 3600 });
        await using MtSession session = harness.Session;
        long offset = session.AuthState.ClockOffsetSeconds;

        // A notification about a message this session never sent is not a targeted correction:
        // the ordinary server-time window still applies, and this frame is outside it.
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, BadNotification(0x1122334455667788, 17)));
        await WaitForAsync(() => !session.IsConnected);
        Require(session.AuthState.ClockOffsetSeconds == offset,
            "An uncorrelated notification moved the clock.");
    }

    private static async Task ControlBacklogClosesLinkAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { OutboundCapacity = 1, HoldWrites = true });
        await using MtSession session = harness.Session;
        _ = session.InvokeAsync("test.blocker", 161, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        await harness.Link.WaitForWriteStartAsync();

        // Every content-related frame needs an ACK; the stalled writer cannot take them, so the
        // bounded control reserve fills and the link must close instead of losing service traffic.
        for (int index = 0; index < MtSession.MaxPendingControl + 8 && session.IsConnected; index++)
        {
            long messageId = ServerId(0x03 + 2L * index);
            await harness.Link.DeliverAsync(ServerFrame(messageId, 1, ServiceAck([messageId])));
        }

        await WaitForAsync(() => !session.IsConnected);
        Require(session.PendingControlCountForTest == 0, "A closed link kept buffered service frames.");
    }

    private static async Task ControlPriorityOverNewCallsAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { OutboundCapacity = 1, HoldWrites = true });
        await using MtSession session = harness.Session;
        _ = session.InvokeAsync("test.blocker", 171, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        await harness.Link.WaitForWriteStartAsync();

        long firstId = ServerId(0x03);
        long secondId = ServerId(0x05);
        await harness.Link.DeliverAsync(ServerFrame(firstId, 1, ServiceAck([firstId])));
        await harness.Link.DeliverAsync(ServerFrame(secondId, 1, ServiceAck([secondId])));
        await WaitForAsync(() => session.PendingControlCountForTest == 1);

        byte[] query = Tl(0x0C, 12);
        Task<int> call = session.InvokeAsync("test.after.controls", 172, query, ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        await WaitForAsync(() => session.QueuedCountForTest == 1);

        harness.Link.ReleaseWrites();

        Decoded firstAck = Decode(await harness.Link.SentAtAsync(1));
        Require(BinaryPrimitives.ReadUInt32LittleEndian(firstAck.Body) == AckId, "The first ACK was not written.");
        Decoded bufferedAck = Decode(await harness.Link.SentAtAsync(2));
        Require(BinaryPrimitives.ReadUInt32LittleEndian(bufferedAck.Body) == AckId,
            "A new request overtook a buffered ACK.");
        Decoded application = Decode(await harness.Link.SentAtAsync(3));
        Require(application.OuterBody.AsSpan().SequenceEqual(query),
            "The request was not written after the buffered service frame.");
        Require(!call.IsCompleted, "The control-priority vector completed a request that was never answered.");
    }

    private static async Task NewSessionCreatedUpdatesAuthAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.new", 81, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded request = Decode(await harness.Link.NextSentAsync());

        long newSalt = 0x7777777777777777;
        long firstMessageId = request.MessageId - 2;
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, NewSessionBody(firstMessageId, newSalt)));
        await WaitForAsync(() => session.AuthState.ServerSalt == newSalt);
        await harness.WaitForGapsAsync(1);
        MtSessionGap gap = harness.Gaps().Single();
        Require(gap.Kind == MtSessionGapKind.NewSessionCreated && gap.FirstMessageId == firstMessageId,
            "The new_session_created gap lost its kind or first_msg_id.");

        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(request.MessageId, Tl(0x01, 1))));
        Require(await call.WaitAsync(Guard) == 1, "A call was dropped after new_session_created.");
    }

    private static async Task MsgsStateRequestIsAnsweredAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        long requestId = ServerId(0x21);
        long known = 0x1122334400000021;
        long unknown = 0x1122334400000023;
        await harness.Link.DeliverAsync(ServerFrame(requestId, 0, StateRequest([known, unknown])));

        Decoded reply = Decode(await harness.Link.NextSentAsync());
        Require(BinaryPrimitives.ReadUInt32LittleEndian(reply.Body) == MsgsStateInfoId, "No msgs_state_info was produced.");
        var reader = new TlReader(reply.Body);
        _ = reader.ReadUInt32();
        Require(reader.ReadInt64() == requestId, "msgs_state_info did not quote the request id.");
        byte[] info = reader.ReadBytes();
        Require(info.Length == 2 && info[0] == 1 && info[1] == 1, "Unknown messages were not reported as forgotten.");
    }

    private static async Task GzipResultIsDecodedAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.gzip", 91, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded request = Decode(await harness.Link.NextSentAsync());
        byte[] inner = RpcResult(request.MessageId, Tl(0x2A, 77));
        byte[] packed = Gzip(inner);
        byte[] gzip = new byte[4 + TlWriter.SizeOfBytes(packed.Length)];
        var writer = new TlWriter(gzip);
        writer.WriteUInt32(GzipPackedId);
        writer.WriteBytes(packed);
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, gzip));
        Require(await call.WaitAsync(Guard) == 77, "A gzip_packed rpc_result was not decoded.");
    }

    private static async Task DisconnectKeepsRequestAndResendsAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        byte[] query = Tl(0x01, 1);
        Task<int> call = session.InvokeAsync("test.reconnect", 101, query, ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded sent = Decode(await harness.Link.NextSentAsync());
        long generation = session.LinkGeneration;
        session.SimulateLinkFailure(generation, new IOException("link broke"));
        await WaitForAsync(() => !session.IsConnected);

        using var second = new ScriptedLink();
        await session.AttachLinkAsync(second);
        Require(session.LinkGeneration > generation, "The link generation did not advance.");

        // A reconnect asks the server about the requests that were in flight on the old link.
        Decoded stateRequest = Decode(await second.NextSentAsync());
        Require(BinaryPrimitives.ReadUInt32LittleEndian(stateRequest.Body) == MsgsStateReqId,
            "A reconnect did not send msgs_state_req for the in-flight request.");
        var stateReader = new TlReader(stateRequest.Body);
        _ = stateReader.ReadUInt32();
        _ = stateReader.ReadUInt32();
        Require(stateReader.ReadCount(8) == 1 && stateReader.ReadInt64() == sent.MessageId,
            "msgs_state_req did not name the in-flight message id.");
        Require(stateRequest.SessionId == SessionId, "A reconnected session changed its session id.");

        await second.DeliverAsync(ServerFrame(ServerId(0x03), 1, StateInfo(stateRequest.MessageId, [2])));
        Decoded resent = await WaitForContainerAsync(second, sent.MessageId);
        Require(resent.InnerId == sent.MessageId, "A re-sent request changed its inner message id.");
        Require((resent.SeqNo & 1) == 0, "A re-sent msg_container must use an even seqno.");

        await second.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(resent.InnerId, Tl(0x2A, 8))));
        Require(await call.WaitAsync(Guard) == 8, "A request did not complete on the new link.");
    }

    private static async Task UnknownOutcomeFailsClosedAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        byte[] query = Tl(0x01, 1);
        Task<int> call = session.InvokeAsync("test.unknown", 111, query, ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded request = Decode(await harness.Link.NextSentAsync());
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, BadNotification(request.MessageId, 20)));
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcOutcomeUnknownException error)
        {
            Require(error.OperationId == 111, "The fail-closed exception lost its operation id.");
            await Task.Delay(20);
            Require(await CountSentBodiesAsync(harness.Link, query) == 1,
                "An unknown outcome silently reran the application call.");
            return;
        }

        throw new Exception("Error code 20 did not fail closed with an unknown outcome.");
    }

    private static async Task IncomingMessagesAreReportedAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        byte[] update = Tl(0xC0FFEE, 1234);
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x31), 0, update));
        await harness.WaitForMessagesAsync(1);
        MtIncomingMessage message = harness.Messages().Single();
        Require(message.Body.Span.SequenceEqual(update), "An unsolicited message body was not reported byte-exactly.");
    }

    private static async Task LateDecodeFailureIsReportedAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        using var cancel = new CancellationTokenSource();
        Task<int> call = session.InvokeAsync("test.decode", 121, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(30), cancel.Token)
            .AsTask();
        Decoded request = Decode(await harness.Link.NextSentAsync());
        await cancel.CancelAsync();
        await WaitForAsync(() => call.IsCompleted);

        // A non-service constructor with no argument bytes, so the method decoder fails.
        byte[] malformed = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(malformed, 0x00000001);
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, RpcResult(request.MessageId, malformed)));
        await harness.WaitForResultsAsync(1);
        MtResult result = harness.Results().Single();
        Require(result.Error is InvalidDataException && result.Late,
            "A late decode failure was not reported as a late error result.");
        await harness.WaitForGapsAsync(1);
        Require(harness.Gaps().Single().Kind == MtSessionGapKind.LateResultDecodeFailed,
            "A late decode failure did not produce the documented gap.");
    }

    private static async Task ActivityRecordsCorrelationAsync()
    {
        var stopped = new List<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "GrapeTD.MtProto.MtSession",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                lock (stopped)
                    stopped.Add(activity);
            },
        };
        ActivitySource.AddActivityListener(listener);

        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Task<int> call = session.InvokeAsync("test.activity", 131, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded request = Decode(await harness.Link.NextSentAsync());
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 1, RpcResult(request.MessageId, Tl(0x2A, 42))));
        Require(await call.WaitAsync(Guard) == 42, "The traced call did not complete.");

        await WaitForAsync(() =>
        {
            lock (stopped)
                return stopped.Count == 1;
        });
        Activity activity;
        lock (stopped)
            activity = stopped[0];
        Require((string?)activity.GetTagItem("rpc.method") == "test.activity", "The activity lost rpc.method.");
        Require(Convert.ToInt64(activity.GetTagItem("operation.id")) == 131, "The activity lost operation.id.");
        Require(Convert.ToInt64(activity.GetTagItem("mtproto.req_msg_id")) == request.MessageId,
            "The activity lost the inner request message id.");
        Require(Convert.ToInt64(activity.GetTagItem("mtproto.envelope_msg_id")) == request.MessageId,
            "The activity lost the envelope message id.");
        Require(Convert.ToInt64(activity.GetTagItem("mtproto.link_generation")) == session.LinkGeneration,
            "The activity lost the link generation.");
        Require(Convert.ToInt64(activity.GetTagItem("mtproto.session_id")) == SessionId, "The activity lost the session id.");
        Require((string?)activity.GetTagItem("mtproto.outcome") == "result", "The activity lost the outcome.");
    }

    private static async Task DisposeSettlesOutstandingCallsAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { OutboundCapacity = 1, HoldWrites = true });
        MtSession session = harness.Session;

        // blocker1 sits in the writer, blocker2 fills the outbound slot, queued3 never leaves the actor.
        Task<int> blocker1 = session.InvokeAsync("test.blocker1", 141, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        await harness.Link.WaitForWriteStartAsync();
        Task<int> blocker2 = session.InvokeAsync("test.blocker2", 142, Tl(0x02, 1), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        Task<int> queued3 = session.InvokeAsync("test.queued3", 143, Tl(0x03, 1), ReadInt, TimeSpan.FromSeconds(60))
            .AsTask();
        await WaitForAsync(() => session.QueuedCountForTest == 1);

        await session.DisposeAsync().AsTask().WaitAsync(Guard);
        Require(!session.IsConnected, "A disposed session still reports a connected link.");

        await ExpectUnknownAsync(blocker1, 141);
        await ExpectUnknownAsync(blocker2, 142);
        await ExpectNotSentAsync(queued3, 143);
        await session.DisposeAsync();
    }

    private static async Task PriorityMethodsOvertakeBackgroundPreservingFifoAsync()
    {
        Harness harness = Harness.Start(new HarnessSettings { OutboundCapacity = 1, HoldWrites = true });
        await using MtSession session = harness.Session;

        _ = session.InvokeAsync("test.blocker1", 201, Tl(0x01, 1), ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        await harness.Link.WaitForWriteStartAsync();
        _ = session.InvokeAsync("test.blocker2", 202, Tl(0x02, 2), ReadInt, TimeSpan.FromSeconds(60)).AsTask();

        byte[] bg1 = Tl(0x10, 10);
        byte[] bg2 = Tl(0x11, 11);
        byte[] prio1 = Tl(0x20, 20);
        byte[] prio2 = Tl(0x21, 21);

        _ = session.InvokeAsync("messages.getDialogs", 203, bg1, ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        _ = session.InvokeAsync("messages.getDialogs", 204, bg2, ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        _ = session.InvokeAsync("messages.sendMessage", 205, prio1, ReadInt, TimeSpan.FromSeconds(60)).AsTask();
        _ = session.InvokeAsync("messages.sendMessage", 206, prio2, ReadInt, TimeSpan.FromSeconds(60)).AsTask();

        await WaitForAsync(() => session.QueuedCountForTest == 4);
        harness.Link.ReleaseWrites();

        Decoded sent2 = Decode(await harness.Link.SentAtAsync(2));
        Decoded sent3 = Decode(await harness.Link.SentAtAsync(3));
        Decoded sent4 = Decode(await harness.Link.SentAtAsync(4));
        Decoded sent5 = Decode(await harness.Link.SentAtAsync(5));

        Require(sent2.OuterBody.AsSpan().SequenceEqual(prio1), "First priority method did not overtake background methods.");
        Require(sent3.OuterBody.AsSpan().SequenceEqual(prio2), "Second priority method did not preserve FIFO among priority methods.");
        Require(sent4.OuterBody.AsSpan().SequenceEqual(bg1), "First background method did not follow priority methods.");
        Require(sent5.OuterBody.AsSpan().SequenceEqual(bg2), "Second background method did not preserve FIFO.");
    }

    private static async Task PongTimeoutDetachesSilentLinkAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        int detached = 0;
        session.LinkDetached += () => Interlocked.Increment(ref detached);

        // First tick sends ping_delay_disconnect.
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        session.PulseDeadline();
        Decoded ping = Decode(await harness.Link.NextSentAsync());
        Require(BinaryPrimitives.ReadUInt32LittleEndian(ping.Body) == 0xF3427B8C,
            "Keep-alive tick did not send ping_delay_disconnect.");

        // No pong arrives within PongTimeout (10s) -> link detaches and LinkDetached fires.
        harness.Clock.Advance(TimeSpan.FromSeconds(10));
        session.PulseDeadline();
        await WaitForAsync(() => !session.IsConnected && Volatile.Read(ref detached) == 1);
    }

    private static async Task AckCoalescingPiggybacksAndBatchesAsync()
    {
        // Part 1: Piggyback msgs_ack into msg_container with next RPC.
        Harness harness = Harness.Start(new HarnessSettings
        {
            AckCoalescingDelay = TimeSpan.FromMilliseconds(200),
            AckFlushThreshold = 4,
        });
        await using MtSession session = harness.Session;

        long serverMsg1 = ServerId(0x03);
        await harness.Link.DeliverAsync(ServerFrame(serverMsg1, 1, Tl(0xC0FFEE, 1)));
        await harness.WaitForMessagesAsync(1);
        Require(harness.Link.SentCount == 0, "With AckCoalescingDelay > 0, ACK must not flush immediately below threshold.");

        byte[] query = Tl(0x01020304, 99);
        Task<int> call = session.InvokeAsync("test.piggyback", 210, query, ReadInt, TimeSpan.FromSeconds(30)).AsTask();
        Decoded containerFrame = Decode(await harness.Link.NextSentAsync());
        Require(harness.Link.SentCount == 1, "Piggybacked ACK must travel in the same frame as the RPC.");
        Require(BinaryPrimitives.ReadUInt32LittleEndian(containerFrame.Body) == ContainerId,
            "Piggybacked RPC + ACK must be wrapped in msg_container.");
        Require((containerFrame.SeqNo & 1) == 0, "Outer msg_container must use an even seqno.");

        var reader = new TlReader(containerFrame.Body);
        Require(reader.ReadUInt32() == ContainerId, "Expected msg_container constructor.");
        Require(reader.ReadInt32() == 2, "Expected 2 inner messages (RPC + msgs_ack).");
        long rpcInnerId = reader.ReadInt64();
        int rpcInnerSeq = reader.ReadInt32();
        int rpcLen = reader.ReadInt32();
        byte[] rpcBody = reader.ReadRaw(rpcLen).ToArray();
        Require(rpcBody.AsSpan().SequenceEqual(query) && (rpcInnerSeq & 1) == 1,
            "First container entry must be the RPC with odd seqno.");

        long ackInnerId = reader.ReadInt64();
        int ackInnerSeq = reader.ReadInt32();
        int ackLen = reader.ReadInt32();
        byte[] ackBody = reader.ReadRaw(ackLen).ToArray();
        Require(ackInnerId > rpcInnerId && containerFrame.MessageId > ackInnerId,
            "Container message IDs must be strictly ascending and below outer msg_id.");
        Require((ackInnerSeq & 1) == 0, "Inner msgs_ack must have even seqno.");
        var ackReader = new TlReader(ackBody);
        Require(ackReader.ReadUInt32() == AckId && ackReader.ReadUInt32() == VectorId && ackReader.ReadCount(8) == 1 && ackReader.ReadInt64() == serverMsg1,
            "Piggybacked msgs_ack must contain the buffered server message ID.");

        // Complete the piggybacked RPC.
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 3, RpcResult(rpcInnerId, Tl(0x2A, 77))));
        Require(await call.WaitAsync(Guard) == 77, "Piggybacked RPC did not settle.");

        // Part 2: Without another RPC, ACKs batch and flush after AckCoalescingDelay on tick.
        long serverMsg2 = ServerId(0x05);
        long serverMsg3 = ServerId(0x07);
        await harness.Link.DeliverAsync(ServerFrame(serverMsg3, 5, Tl(0xC0FFEE, 2)));
        await harness.WaitForMessagesAsync(2);
        Require(harness.Link.SentCount == 1, "ACKs must still be held before coalescing window elapses.");

        harness.Clock.Advance(TimeSpan.FromMilliseconds(200));
        session.PulseDeadline();
        Decoded batchAck = Decode(await harness.Link.SentAtAsync(1));
        var batchReader = new TlReader(batchAck.Body);
        Require(batchReader.ReadUInt32() == AckId && batchReader.ReadUInt32() == VectorId && batchReader.ReadCount(8) == 2,
            "Coalesced ACKs must flush as a single batch after AckCoalescingDelay.");
        long idA = batchReader.ReadInt64();
        long idB = batchReader.ReadInt64();
        Require(idA == serverMsg2 && idB == serverMsg3, "Batched msgs_ack must contain both server message IDs.");
    }

    private static async Task PongIdMatchesAndUpdatesSmoothedRttAsync()
    {
        Harness harness = Harness.Start();
        await using MtSession session = harness.Session;
        Require(session.SmoothedRtt is null, "SmoothedRtt must start as null before any pong sample.");

        // Trigger first ping_delay_disconnect.
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        session.PulseDeadline();
        Decoded ping1 = Decode(await harness.Link.NextSentAsync());
        var pingReader1 = new TlReader(ping1.Body);
        Require(pingReader1.ReadUInt32() == 0xF3427B8C, "Expected ping_delay_disconnect.");
        long pingId1 = pingReader1.ReadInt64();

        // Deliver a pong with a foreign ping_id at +50ms -> must NOT update SmoothedRtt.
        harness.Clock.Advance(TimeSpan.FromMilliseconds(50));
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x03), 0, PongBody(ping1.MessageId, pingId1 ^ 0x1234)));
        // Deliver a second frame so we know the actor processed the foreign pong.
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x05), 0, Tl(0xC0FFEE, 1)));
        await harness.WaitForMessagesAsync(1);
        Require(session.SmoothedRtt is null, "A pong with a foreign ping_id must not update SmoothedRtt.");

        // Deliver the matching pong at +120ms total (+70ms more).
        harness.Clock.Advance(TimeSpan.FromMilliseconds(70));
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x07), 0, PongBody(ping1.MessageId, pingId1)));
        await WaitForAsync(() => session.SmoothedRtt is not null);
        Require(session.SmoothedRtt == TimeSpan.FromMilliseconds(120),
            $"First matched pong must set SmoothedRtt to 120ms (got {session.SmoothedRtt}).");

        // Trigger a second ping after PingInterval (45s), respond in 200ms -> EWMA = (120*3 + 200)/4 = 140ms.
        harness.Clock.Advance(TimeSpan.FromSeconds(45));
        session.PulseDeadline();
        Decoded ping2 = Decode(await harness.Link.SentAtAsync(1));
        var pingReader2 = new TlReader(ping2.Body);
        Require(pingReader2.ReadUInt32() == 0xF3427B8C, "Expected second ping_delay_disconnect.");
        long pingId2 = pingReader2.ReadInt64();

        harness.Clock.Advance(TimeSpan.FromMilliseconds(200));
        await harness.Link.DeliverAsync(ServerFrame(ServerId(0x09), 0, PongBody(ping2.MessageId, pingId2)));
        await WaitForAsync(() => session.SmoothedRtt == TimeSpan.FromMilliseconds(140));

        // Verify adaptive PongTimeout: clamp(140ms * 6, 6s, 15s) = 6s (shorter than default 10s).
        harness.Clock.Advance(TimeSpan.FromSeconds(45));
        session.PulseDeadline();
        _ = await harness.Link.SentAtAsync(2);
        harness.Clock.Advance(TimeSpan.FromSeconds(6));
        session.PulseDeadline();
        await WaitForAsync(() => !session.IsConnected);
    }

    private static byte[] PongBody(long msgId, long pingId)
    {
        byte[] buffer = new byte[20];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(0x347773C5);
        writer.WriteInt64(msgId);
        writer.WriteInt64(pingId);
        return buffer;
    }

    private static async Task ExpectUnknownAsync(Task<int> call, long operationId)
    {
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcOutcomeUnknownException error)
        {
            Require(error.OperationId == operationId, "A disposed session lost the operation id of a handed-off call.");
            return;
        }

        throw new Exception("Dispose did not fail a handed-off call closed as an unknown outcome.");
    }

    private static async Task ExpectNotSentAsync(Task<int> call, long operationId)
    {
        try
        {
            await call.WaitAsync(Guard);
        }
        catch (RpcNotSentException error)
        {
            Require(error.OperationId == operationId, "A disposed session lost the operation id of a queued call.");
            return;
        }

        throw new Exception("Dispose did not report a queued call as definitely not sent.");
    }

    // ---------------------------------------------------------------- helpers

    /// <summary>A server message id on the fixed server clock with the given low bits.</summary>
    private static long ServerId(long lowBits) => (ServerNowSeconds << 32) | lowBits;

    private static int ReadInt(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        int value = reader.ReadInt32();
        reader.RequireEnd();
        return value;
    }

    private static byte[] Tl(uint constructor, int value)
    {
        byte[] buffer = new byte[8];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(constructor);
        writer.WriteInt32(value);
        return buffer;
    }

    private static byte[] ServiceAck(long[] ids) => GrapeTD.MtProto.Schema.ServiceCodec.WriteAck(ids);

    private static byte[] RpcResult(long requestId, byte[] body)
    {
        byte[] buffer = new byte[12 + body.Length];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(RpcResultId);
        writer.WriteInt64(requestId);
        writer.WriteRaw(body);
        return buffer;
    }

    /// <summary>An <c>rpc_error</c> body, which always travels inside <c>rpc_result</c>.</summary>
    private static byte[] RpcErrorBody(int code, string errorType)
    {
        byte[] buffer = new byte[8 + TlWriter.SizeOfString(errorType)];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(RpcErrorId);
        writer.WriteInt32(code);
        writer.WriteString(errorType);
        return buffer;
    }

    private static byte[] BadNotification(long messageId, int code)
    {
        byte[] buffer = new byte[20];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(BadMsgId);
        writer.WriteInt64(messageId);
        writer.WriteInt32(1);
        writer.WriteInt32(code);
        return buffer;
    }

    private static byte[] BadSalt(long messageId, int code, long newSalt)
    {
        byte[] buffer = new byte[28];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(BadSaltId);
        writer.WriteInt64(messageId);
        writer.WriteInt32(1);
        writer.WriteInt32(code);
        writer.WriteInt64(newSalt);
        return buffer;
    }

    private static byte[] NewSessionBody(long firstMessageId, long salt)
    {
        byte[] buffer = new byte[28];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(NewSessionId);
        writer.WriteInt64(firstMessageId);
        writer.WriteInt64(0x5555);
        writer.WriteInt64(salt);
        return buffer;
    }

    private static byte[] StateInfo(long requestId, byte[] info)
    {
        byte[] buffer = new byte[12 + TlWriter.SizeOfBytes(info.Length)];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(MsgsStateInfoId);
        writer.WriteInt64(requestId);
        writer.WriteBytes(info);
        return buffer;
    }

    private static byte[] StateRequest(long[] ids)
    {
        byte[] buffer = new byte[12 + ids.Length * 8];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(MsgsStateReqId);
        writer.WriteUInt32(VectorId);
        writer.WriteInt32(ids.Length);
        foreach (long id in ids)
            writer.WriteInt64(id);
        return buffer;
    }

    private static byte[] Gzip(byte[] body)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
            gzip.Write(body);
        return output.ToArray();
    }

    /// <summary>Builds one encrypted server-direction frame with the fixed salt and session id.</summary>
    private static byte[] ServerFrame(long messageId, int seqNo, byte[] body)
    {
        byte[] clear = new byte[32 + body.Length];
        var writer = new TlWriter(clear);
        writer.WriteInt64(Salt);
        writer.WriteInt64(SessionId);
        writer.WriteInt64(messageId);
        writer.WriteInt32(seqNo);
        writer.WriteInt32(body.Length);
        writer.WriteRaw(body);

        int padding = 16 - (clear.Length & 15);
        if (padding < 12)
            padding += 16;
        byte[] plaintext = new byte[clear.Length + padding];
        clear.CopyTo(plaintext, 0);
        for (int index = clear.Length; index < plaintext.Length; index++)
            plaintext[index] = (byte)(index + 1);

        byte[] msgKey = new byte[16];
        using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            hash.AppendData(AuthKey, 96, 32);
            hash.AppendData(plaintext);
            hash.GetHashAndReset().AsSpan(8, 16).CopyTo(msgKey);
        }

        byte[] key = DeriveKey(msgKey, serverDirection: true);
        using var aes = Aes.Create();
        aes.Key = key.AsSpan(0, 32).ToArray();
        byte[] ciphertext = new byte[plaintext.Length];
        AesIge.Encrypt(aes, plaintext, ciphertext, key.AsSpan(32, 32));

        Span<byte> authKeyHash = stackalloc byte[20];
        SHA1.HashData(AuthKey, authKeyHash);
        byte[] frame = new byte[24 + ciphertext.Length];
        authKeyHash[12..].CopyTo(frame.AsSpan(0, 8));
        msgKey.CopyTo(frame.AsSpan(8, 16));
        ciphertext.CopyTo(frame.AsSpan(24));
        return frame;
    }

    /// <summary>
    /// Key and IV for one message key. Client direction uses auth-key offsets 0/40, server direction 8/48,
    /// matching the two key fragments of MTProto 2.0.
    /// </summary>
    private static byte[] DeriveKey(byte[] msgKey, bool serverDirection)
    {
        int offset = serverDirection ? 8 : 0;
        byte[] result = new byte[64];
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        sha.AppendData(msgKey);
        sha.AppendData(AuthKey, offset, 36);
        byte[] a = sha.GetHashAndReset();
        sha.AppendData(AuthKey, 40 + offset, 36);
        sha.AppendData(msgKey);
        byte[] b = sha.GetHashAndReset();

        a.AsSpan(0, 8).CopyTo(result.AsSpan(0, 8));
        b.AsSpan(8, 16).CopyTo(result.AsSpan(8, 16));
        a.AsSpan(24, 8).CopyTo(result.AsSpan(24, 8));
        b.AsSpan(0, 8).CopyTo(result.AsSpan(32, 8));
        a.AsSpan(8, 16).CopyTo(result.AsSpan(40, 16));
        b.AsSpan(24, 8).CopyTo(result.AsSpan(56, 8));
        return result;
    }

    /// <summary>Decrypts one client-direction envelope independently of the session cipher.</summary>
    private static Decoded Decode(ScriptedFrame frame)
    {
        byte[] payload = frame.Payload;
        if (payload.Length < 24)
            throw new Exception($"A scripted frame is only {payload.Length} bytes long.");
        byte[] msgKey = payload.AsSpan(8, 16).ToArray();
        byte[] key = DeriveKey(msgKey, serverDirection: false);
        using var aes = Aes.Create();
        aes.Key = key.AsSpan(0, 32).ToArray();
        byte[] plaintext = new byte[payload.Length - 24];
        AesIge.Decrypt(aes, payload.AsSpan(24), plaintext, key.AsSpan(32, 32));

        var reader = new TlReader(plaintext);
        long salt = reader.ReadInt64();
        long sessionId = reader.ReadInt64();
        long messageId = reader.ReadInt64();
        int seqNo = reader.ReadInt32();
        int length = reader.ReadInt32();
        byte[] body = reader.ReadRaw(length).ToArray();
        long innerId = 0;
        int innerSeqNo = 0;
        byte[] outerBody = body;
        if (body.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(body) == ContainerId)
        {
            var container = new TlReader(body);
            _ = container.ReadUInt32();
            _ = container.ReadInt32();
            innerId = container.ReadInt64();
            innerSeqNo = container.ReadInt32();
            int innerLength = container.ReadInt32();
            outerBody = container.ReadRaw(innerLength).ToArray();
        }

        return new Decoded(salt, sessionId, messageId, seqNo, body, outerBody, innerId, innerSeqNo);
    }

    private static async Task<int> CountSentBodiesAsync(ScriptedLink link, byte[] body)
    {
        int matches = 0;
        int count = link.SentCount;
        for (int index = 0; index < count; index++)
        {
            Decoded decoded = Decode(await link.SentAtAsync(index));
            if (decoded.OuterBody.AsSpan().SequenceEqual(body))
                matches++;
        }

        return matches;
    }

    private static async Task<Decoded> WaitForContainerAsync(ScriptedLink link, long innerId)
    {
        DateTime deadline = DateTime.UtcNow + Guard;
        while (DateTime.UtcNow < deadline)
        {
            int count = link.SentCount;
            for (int index = 0; index < count; index++)
            {
                Decoded decoded = Decode(await link.SentAtAsync(index));
                if (decoded.InnerId == innerId)
                    return decoded;
            }

            await Task.Delay(5);
        }

        throw new Exception("No container carrying the expected message was sent.");
    }

    private static async Task<Decoded> WaitForSentAsync(ScriptedLink link, Func<Decoded, bool> predicate)
    {
        DateTime deadline = DateTime.UtcNow + Guard;
        int scanned = 0;
        while (DateTime.UtcNow < deadline)
        {
            int count = link.SentCount;
            for (; scanned < count; scanned++)
            {
                Decoded decoded = Decode(await link.SentAtAsync(scanned));
                if (predicate(decoded))
                    return decoded;
            }

            await Task.Delay(5);
        }

        throw new Exception("No sent frame matched the expected clock-correction envelope.");
    }

    private static async Task<Decoded> WaitForSentBodyAsync(ScriptedLink link, byte[] body)
    {
        DateTime deadline = DateTime.UtcNow + Guard;
        while (DateTime.UtcNow < deadline)
        {
            int count = link.SentCount;
            for (int index = 0; index < count; index++)
            {
                Decoded decoded = Decode(await link.SentAtAsync(index));
                if (decoded.OuterBody.AsSpan().SequenceEqual(body))
                    return decoded;
            }

            await Task.Delay(5);
        }

        throw new Exception("The expected request was not sent on the new link.");
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        DateTime deadline = DateTime.UtcNow + Guard;
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
                return;
            await Task.Delay(5);
        }

        throw new Exception("A session event did not arrive in time.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private sealed record Decoded(long Salt, long SessionId, long MessageId, int SeqNo, byte[] Body, byte[] OuterBody,
        long InnerId, int InnerSeqNo);

    private sealed record ScriptedFrame(byte[] Payload);

    private sealed class HarnessSettings
    {
        internal int OutboundCapacity { get; init; } = 256;

        internal bool HoldWrites { get; init; }

        /// <summary>Initial server-minus-local clock offset; a large deviation drives codes 16 and 17.</summary>
        internal long ClockOffsetSeconds { get; init; } = ClockOffset;

        internal TimeSpan AckCoalescingDelay { get; init; } = TimeSpan.Zero;

        internal int AckFlushThreshold { get; init; } = 16;
    }

    /// <summary>Session, scripted link, manual clock and a thread-safe capture of handler callbacks.</summary>
    private sealed class Harness
    {
        private readonly object _sync = new();
        private readonly List<MtResult> _results = [];
        private readonly List<MtIncomingMessage> _messages = [];
        private readonly List<MtSessionGap> _gaps = [];

        private Harness(ManualClock clock, ScriptedLink link)
        {
            Clock = clock;
            Link = link;
        }

        internal ManualClock Clock { get; }

        internal ScriptedLink Link { get; }

        internal MtSession Session { get; private set; } = null!;

        internal static Harness Start(HarnessSettings? settings = null)
        {
            settings ??= new HarnessSettings();
            var clock = new ManualClock();
            var link = new ScriptedLink { HoldWrites = settings.HoldWrites };
            var harness = new Harness(clock, link);
            DcAuthContext auth = DcAuthContext.Restore(AuthKey, Salt, settings.ClockOffsetSeconds);
            var options = new MtSessionOptions(auth, TransportRoute.Direct(new IPEndPoint(IPAddress.Loopback, 443)))
            {
                TimeProvider = clock,
                SessionIdOverride = SessionId,
                UsePeriodicDeadlineTimer = false,
                OutboundCapacity = settings.OutboundCapacity,
                AckCoalescingDelay = settings.AckCoalescingDelay,
                AckFlushThreshold = settings.AckFlushThreshold,
                LateResultRetention = TimeSpan.FromSeconds(30),
                ResultHandler = harness.OnResult,
                IncomingMessageHandler = harness.OnMessage,
                GapHandler = harness.OnGap,
            };
            harness.Session = MtSession.AttachInternal(options, link);
            return harness;
        }

        private void OnResult(MtResult result)
        {
            lock (_sync)
                _results.Add(result);
        }

        private void OnMessage(MtIncomingMessage message)
        {
            lock (_sync)
                _messages.Add(message);
        }

        private void OnGap(MtSessionGap gap)
        {
            lock (_sync)
                _gaps.Add(gap);
        }

        internal IReadOnlyList<MtResult> Results()
        {
            lock (_sync)
                return _results.ToArray();
        }

        internal IReadOnlyList<MtIncomingMessage> Messages()
        {
            lock (_sync)
                return _messages.ToArray();
        }

        internal IReadOnlyList<MtSessionGap> Gaps()
        {
            lock (_sync)
                return _gaps.ToArray();
        }

        internal Task WaitForResultsAsync(int count) => WaitForAsync(() =>
        {
            lock (_sync)
                return _results.Count >= count;
        });

        internal Task WaitForMessagesAsync(int count) => WaitForAsync(() =>
        {
            lock (_sync)
                return _messages.Count >= count;
        });

        internal Task WaitForGapsAsync(int count) => WaitForAsync(() =>
        {
            lock (_sync)
                return _gaps.Count >= count;
        });
    }

    /// <summary>In-memory link: the test scripts server frames and reads encrypted client frames.</summary>
    private sealed class ScriptedLink : ISessionLink
    {
        private readonly SemaphoreSlim _sent = new(0);
        private readonly List<ScriptedFrame> _frames = [];
        private readonly SemaphoreSlim _incoming = new(0);
        private readonly Queue<byte[]> _pending = new();
        private readonly object _sync = new();
        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _writeGate = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal int SentCount
        {
            get
            {
                lock (_sync)
                    return _frames.Count;
            }
        }

        internal bool HoldWrites { get; init; }

        public async ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
        {
            _writeStarted.TrySetResult();
            if (HoldWrites)
                await _writeGate.Task.WaitAsync(cancellationToken);
            lock (_sync)
                _frames.Add(new ScriptedFrame(payload.ToArray()));
            _sent.Release();
        }

        public async ValueTask<ISessionFrame> ReceiveAsync(CancellationToken cancellationToken)
        {
            await _incoming.WaitAsync(cancellationToken);
            lock (_sync)
                return new MemoryFrame(_pending.Dequeue());
        }

        internal Task WaitForWriteStartAsync() => _writeStarted.Task.WaitAsync(Guard);

        internal void ReleaseWrites() => _writeGate.TrySetResult();

        internal async Task<ScriptedFrame> NextSentAsync()
        {
            await _sent.WaitAsync(Guard);
            lock (_sync)
                return _frames[^1];
        }

        internal async Task<ScriptedFrame> SentAtAsync(int index)
        {
            await WaitForAsync(() =>
            {
                lock (_sync)
                    return _frames.Count > index;
            });
            lock (_sync)
                return _frames[index];
        }

        internal ValueTask DeliverAsync(byte[] frame)
        {
            lock (_sync)
                _pending.Enqueue(frame);
            _incoming.Release();
            return ValueTask.CompletedTask;
        }

        public void Dispose()
        {
        }

        private sealed class MemoryFrame(byte[] payload) : ISessionFrame
        {
            public ReadOnlyMemory<byte> Memory { get; } = payload;

            public void Dispose()
            {
            }
        }
    }

    /// <summary>Manual clock: fixed timestamp frequency, scripted UTC time and inert timers.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _utc = DateTimeOffset.FromUnixTimeSeconds(LocalUtcSeconds);
        private long _timestamp;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Volatile.Read(ref _timestamp);

        public override DateTimeOffset GetUtcNow() => _utc;

        internal void Advance(TimeSpan delta)
        {
            _utc = _utc.Add(delta);
            Interlocked.Add(ref _timestamp, (long)(delta.TotalSeconds * TimestampFrequency));
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            new InertTimer();
    }

    private sealed class InertTimer : ITimer
    {
        public bool Change(TimeSpan dueTime, TimeSpan period) => true;

        public void Dispose()
        {
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
