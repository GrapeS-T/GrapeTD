using System.Net;
using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.MtProto;
using GrapeTD.Storage;
using GrapeTD.Updates;

namespace GrapeTD.Tests;

/// <summary>
/// Barrier G proofs for <see cref="TelegramClient.CreateOffline"/> and <see cref="IOfflineRpc"/>.
/// Exercises ordinary facade calls, nested Raw wrappers, concurrent reverse-order responses,
/// instance isolation, error/flood/unknown-retry policies, cancellation and late delivery without
/// double observation, unauthorized start + snapshot resume, login DC, media/transfer/CDN paths,
/// affected pts, logout, and held disposal without opening any network socket.
/// </summary>
internal static class OfflineClientVectors
{
    private const long SelfUserId = 1001;
    private const long PeerUserId = 2002;
    private const long PeerUserHash = 0x1122334455L;
    private const long ChannelId = 3003;
    private const long ChannelHash = 0x5566778899L;

    internal static async Task RunAsync()
    {
        await FacadeAndRawWrapperAsync();
        await ConcurrentReverseOrderAsync();
        await IsolatedInstancesAsync();
        await ErrorsAndOnlineRejectionAsync();
        await FloodAndUnknownRetriesAsync();
        await LateResultAndNoDoubleDeliveryAsync();
        await AuthResumeThroughSnapshotAsync();
        await LoginDcAndQrNotificationAsync();
        await MediaTransferMigrationAndCdnAsync();
        await AffectedPtsAsync();
        await LogOutClearsAuthorizationAndStoreAsync();
        await HoldCloseAndPostDisposeRejectionAsync();
    }

    // ------------------------------------------------------------------ cases

    private static async Task FacadeAndRawWrapperAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        rpc.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 10));
        rpc.AutoReply<MessagesGetHistory, MessagesMessagesBase>((_, attempt) =>
        {
            Require(attempt.Role == OfflineRoles.Ordinary, "Unauthorized history call must use ordinary role.");
            return new MessagesMessages
            {
                Messages = [SampleMessage(10, "hi")],
                Users = [SampleUser(PeerUserId, PeerUserHash, "Alice")],
            };
        });
        rpc.AutoReply<InvokeWithTakeout<MessagesMessagesBase>, MessagesMessagesBase>((method, attempt) =>
        {
            Require(attempt.Role == OfflineRoles.Ordinary, "Takeout raw call must use ordinary role.");
            Require(method.TakeoutId == 77, "TakeoutId mismatch.");
            Require(method.Query is InvokeWithMessagesRange<MessagesMessagesBase> range &&
                    range.Range.MinId == 5 && range.Range.MaxId == 15 &&
                    range.Query is MessagesGetHistory { Limit: 25 },
                "Nested InvokeWithTakeout(InvokeWithMessagesRange(MessagesGetHistory)) was not preserved.");
            return new MessagesMessages { Messages = [SampleMessage(12, "takeout")] };
        });

        await using var client = TelegramClient.CreateOffline(rpc, store);
        var history = await client.GetHistoryAsync(new InputPeerUser { UserId = PeerUserId, AccessHash = PeerUserHash }, limit: 10);
        Require(history is MessagesMessages { Messages.Length: 1 }, "Expected one history message.");

        var wrapped = await client.Raw.InvokeAsync(new InvokeWithTakeout<MessagesMessagesBase>
        {
            TakeoutId = 77,
            Query = new InvokeWithMessagesRange<MessagesMessagesBase>
            {
                Range = new MessageRange { MinId = 5, MaxId = 15 },
                Query = new MessagesGetHistory { Peer = new InputPeerSelf(), Limit = 25 },
            },
        });
        Require(wrapped is MessagesMessages { Messages.Length: 1 }, "Expected one wrapped message.");
        Require(rpc.UnhandledCount == 0, "Unexpected unhandled offline RPC.");
    }

    private static async Task ConcurrentReverseOrderAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        var first = new TaskCompletionSource<MessagesMessagesBase>(TaskCreationOptions.RunContinuationsAsynchronously);
        var second = new TaskCompletionSource<MessagesMessagesBase>(TaskCreationOptions.RunContinuationsAsynchronously);
        var captured = new List<OfflineAttempt>();
        rpc.Handle<MessagesGetHistory, MessagesMessagesBase>((method, attempt, _) =>
        {
            lock (captured)
                captured.Add(attempt);
            return method.OffsetId == 1 ? new ValueTask<MessagesMessagesBase>(first.Task)
                : new ValueTask<MessagesMessagesBase>(second.Task);
        });

        await using var client = TelegramClient.CreateOffline(rpc, store);
        var task1 = client.GetHistoryAsync(new InputPeerSelf(), limit: 10, offsetId: 1).AsTask();
        var task2 = client.GetHistoryAsync(new InputPeerSelf(), limit: 10, offsetId: 2).AsTask();

        await WaitUntilAsync(() => { lock (captured) return captured.Count == 2; });
        Require(captured[0].OperationId != captured[1].OperationId, "Concurrent RPCs must receive distinct OperationIds.");

        second.SetResult(new MessagesMessages { Messages = [SampleMessage(2, "second")] });
        var r2 = (MessagesMessages)await task2;
        Require(((Message)r2.Messages[0]).MessageValue == "second", "Second call received wrong response.");

        first.SetResult(new MessagesMessages { Messages = [SampleMessage(1, "first")] });
        var r1 = (MessagesMessages)await task1;
        Require(((Message)r1.Messages[0]).MessageValue == "first", "First call received wrong response.");
    }

    private static async Task IsolatedInstancesAsync()
    {
        var storeA = new InMemorySessionStore();
        var storeB = new InMemorySessionStore();
        var rpcA = new ScriptedRpc();
        var rpcB = new ScriptedRpc();
        rpcA.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 1));
        rpcB.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 1));
        rpcA.AutoReply<AuthSendCode, AuthSentCodeBase>(static (_, _) => SentCode("hash-a"));
        rpcA.AutoReply<AuthSignIn, AuthAuthorizationBase>(static (_, _) => AuthOk(SelfUserId));
        rpcB.AutoReply<UsersGetUsers, UserBase[]>(static (_, _) => [SampleUser(9999, 1, "B")]);

        await using var clientA = TelegramClient.CreateOffline(rpcA, storeA);
        await using var clientB = TelegramClient.CreateOffline(rpcB, storeB);

        _ = await clientA.SendCodeAsync("+10000000001");
        _ = await clientA.SignInAsync("+10000000001", "hash-a", "12345");
        Require(clientA.IsAuthorized, "Instance A must be authorized.");
        Require(!clientB.IsAuthorized, "Instance B must remain unauthorized.");

        var usersB = await clientB.GetUsersAsync([new InputUserSelf()]);
        Require(usersB.Length == 1 && ((User)usersB[0]).Id == 9999, "Instance B received wrong user.");
        Require(rpcA.CountOf<UsersGetUsers>() == 0, "Instance B call leaked to instance A.");
        Require(rpcB.CountOf<AuthSignIn>() == 0, "Instance A call leaked to instance B.");
    }

    private static async Task ErrorsAndOnlineRejectionAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        rpc.Handle<MessagesGetHistory, MessagesMessagesBase>((_, _, _) =>
            throw new RpcErrorException(400, "HISTORY_ERROR"));

        await using var offline = TelegramClient.CreateOffline(rpc, store);
        await ExpectThrowsAsync<RpcErrorException>(
            () => offline.GetHistoryAsync(new InputPeerSelf()).AsTask(),
            "RpcErrorException must propagate from offline RPC.");

        // Unhandled method must fail immediately, never return default(T).
        await ExpectThrowsAsync<InvalidOperationException>(
            () => offline.GetUsersAsync([new InputUserSelf()]).AsTask(),
            "Unhandled offline RPC must fail instead of returning default(T).");

        // Online client must reject DeliverOfflineUpdates and DeliverOfflineResult.
        await using var online = new TelegramClient(new TelegramClientOptions
        {
            Profile = new ClientProfile(1, "hash", "Test", "1", "1", "en", "en"),
            BootstrapEndpoints = new Dictionary<int, IPEndPoint> { [2] = new(IPAddress.Loopback, 443) },
            BootstrapDcId = 2,
        });
        RequireThrows<InvalidOperationException>(
            () => online.DeliverOfflineUpdates(new UpdatesTooLong()),
            "Online client must reject DeliverOfflineUpdates.");
        RequireThrows<InvalidOperationException>(
            () => online.DeliverOfflineResult<MessagesMessagesBase>(
                new MessagesGetHistory { Peer = new InputPeerSelf(), Limit = 1 },
                new MessagesMessages(),
                new OfflineAttempt(2, OfflineRoles.Ordinary, 1, 0, TimeSpan.FromSeconds(5))),
            "Online client must reject DeliverOfflineResult.");
    }

    private static async Task FloodAndUnknownRetriesAsync()
    {
        var time = new ManualTimeProvider();
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        var floodAttempts = new List<OfflineAttempt>();
        rpc.Handle<MessagesGetHistory, MessagesMessagesBase>((method, attempt, _) =>
        {
            if (method.OffsetId == 100)
            {
                floodAttempts.Add(attempt);
                if (attempt.Attempt == 0)
                    throw new RpcErrorException(420, "FLOOD_WAIT_2");
                return ValueTask.FromResult<MessagesMessagesBase>(new MessagesMessages());
            }
            if (method.OffsetId == 200)
                throw new RpcErrorException(420, "FLOOD_WAIT_120");
            throw new RpcOutcomeUnknownException(method.Name, attempt.OperationId, "lost");
        });

        await using var client = TelegramClient.CreateOffline(rpc, store, timeProvider: time,
            maximumFloodWait: TimeSpan.FromSeconds(5));

        var floodTask = client.GetHistoryAsync(new InputPeerSelf(), limit: 10, offsetId: 100).AsTask();
        await WaitUntilAsync(() => floodAttempts.Count == 1);
        time.Advance(TimeSpan.FromSeconds(3));
        _ = await floodTask;
        Require(floodAttempts.Count == 2 && floodAttempts[1].Attempt == 1 &&
                floodAttempts[0].OperationId == floodAttempts[1].OperationId,
            "Short FLOOD_WAIT must retry with incremented Attempt and identical OperationId.");

        await ExpectThrowsAsync<TelegramFloodWaitException>(
            () => client.GetHistoryAsync(new InputPeerSelf(), limit: 10, offsetId: 200).AsTask(),
            "FLOOD_WAIT exceeding maximumFloodWait must throw TelegramFloodWaitException.");

        time.Advance(TimeSpan.FromSeconds(121));

        // Facade GetHistoryAsync has unknownRetries: 1 -> 2 attempts.
        int before = rpc.CountOf<MessagesGetHistory>();
        await ExpectThrowsAsync<RpcOutcomeUnknownException>(
            () => client.GetHistoryAsync(new InputPeerSelf(), limit: 10, offsetId: 300).AsTask(),
            "Repeated unknown outcome must throw.");
        Require(rpc.CountOf<MessagesGetHistory>() - before == 2,
            "Facade unknownRetries: 1 must perform exactly 2 attempts.");

        // Raw.InvokeAsync has unknownRetries: 0 -> 1 attempt.
        before = rpc.CountOf<MessagesGetHistory>();
        await ExpectThrowsAsync<RpcOutcomeUnknownException>(
            () => client.Raw.InvokeAsync(new MessagesGetHistory { Peer = new InputPeerSelf(), Limit = 10, OffsetId = 300 }).AsTask(),
            "Raw unknown outcome must throw without retry.");
        Require(rpc.CountOf<MessagesGetHistory>() - before == 1,
            "Raw.InvokeAsync must perform exactly 1 attempt on unknown outcome.");
    }

    private static async Task LateResultAndNoDoubleDeliveryAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        var stateReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rpc.AutoReply<UpdatesGetState, UpdatesState>((_, _) =>
        {
            stateReady.TrySetResult();
            return DefaultState(pts: 0);
        });
        rpc.AutoReply<AuthSendCode, AuthSentCodeBase>(static (_, _) => SentCode("hash-late"));
        rpc.AutoReply<AuthSignIn, AuthAuthorizationBase>(static (_, _) => AuthOk(SelfUserId));

        var heldAttemptTcs = new TaskCompletionSource<OfflineAttempt>(TaskCreationOptions.RunContinuationsAsynchronously);
        var heldCallTcs = new TaskCompletionSource<PaymentsPaymentResultBase>(TaskCreationOptions.RunContinuationsAsynchronously);
        rpc.Handle<PaymentsSendPaymentForm, PaymentsPaymentResultBase>((_, attempt, _) =>
        {
            heldAttemptTcs.TrySetResult(attempt);
            return new ValueTask<PaymentsPaymentResultBase>(heldCallTcs.Task);
        });
        rpc.AutoReply<MessagesSendMessage, UpdatesBase>(static (_, _) =>
            SingleMessageUpdates(pts: 1, msgId: 50, randomId: 500, text: "normal"));

        await using var client = TelegramClient.CreateOffline(rpc, store);
        int idAssignedCount = 0;
        var seenMessageIds = new List<int>();
        client.Raw.MessageIdAssigned += assigned =>
        {
            Interlocked.Increment(ref idAssignedCount);
            lock (seenMessageIds)
                seenMessageIds.Add(assigned.Id);
        };
        int deliveredNewMessages = 0;
        using var sub = client.On<UpdateNewMessage>(_ => Interlocked.Increment(ref deliveredNewMessages));

        _ = await client.SendCodeAsync("+10000000002");
        _ = await client.SignInAsync("+10000000002", "hash-late", "12345");
        await stateReady.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // 1. Normal (non-late) UpdatesBase return delivers exactly once.
        _ = await client.SendMessageAsync(new InputPeerSelf(), "normal", randomId: 500);
        await WaitUntilAsync(() => Volatile.Read(ref deliveredNewMessages) == 1);
        Require(Volatile.Read(ref idAssignedCount) == 1, "Normal send must fire MessageIdAssigned exactly once.");

        // 2. Cancelled call -> DeliverOfflineResult rejects non-late before cancel, then delivers late once.
        using var cts = new CancellationTokenSource();
        var payMethod = new PaymentsSendPaymentForm
        {
            FormId = 1,
            Invoice = new InputInvoiceMessage { Peer = new InputPeerSelf(), MsgId = 1 },
            Credentials = new InputPaymentCredentialsSaved { Id = "test", TmpPassword = [] },
        };
        var payTask = client.Raw.InvokeAsync(payMethod, cancellationToken: cts.Token).AsTask();
        var attempt = await heldAttemptTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));

        RequireThrows<InvalidOperationException>(
            () => client.DeliverOfflineResult<PaymentsPaymentResultBase>(payMethod,
                new PaymentsPaymentResult { Updates = SingleMessageUpdates(pts: 2, msgId: 51, randomId: 501, text: "too-early") },
                attempt),
            "DeliverOfflineResult must reject non-late attempt.");

        await cts.CancelAsync();
        await ExpectThrowsAsync<OperationCanceledException>(() => payTask, "Cancelled payment must throw OCE.");

        // Mismatch checks must reject without consuming the pending attempt.
        RequireThrows<InvalidOperationException>(
            () => client.DeliverOfflineResult<PaymentsPaymentResultBase>(payMethod,
                new PaymentsPaymentResult { Updates = new UpdatesTooLong() },
                attempt with { DcId = attempt.DcId + 1 }),
            "DeliverOfflineResult must reject mismatched DC.");
        RequireThrows<InvalidOperationException>(
            () => client.DeliverOfflineResult<MessagesMessagesBase>(
                new MessagesGetHistory { Peer = new InputPeerSelf(), Limit = 1 },
                new MessagesMessages(),
                attempt),
            "DeliverOfflineResult must reject mismatched method/type.");

        var latePayment = new PaymentsPaymentResult
        {
            Updates = SingleMessageUpdates(pts: 2, msgId: 51, randomId: 501, text: "late-paid"),
        };
        client.DeliverOfflineResult<PaymentsPaymentResultBase>(payMethod, latePayment, attempt);
        await WaitUntilAsync(() => Volatile.Read(ref deliveredNewMessages) == 2);
        Require(Volatile.Read(ref idAssignedCount) == 2, "Late payment result must fire MessageIdAssigned exactly once.");

        // Duplicate delivery must be rejected.
        RequireThrows<InvalidOperationException>(
            () => client.DeliverOfflineResult<PaymentsPaymentResultBase>(payMethod, latePayment, attempt),
            "Duplicate DeliverOfflineResult must be rejected.");

        // 3. Handler that cancels its own TaskCompletionSource on cancellation still supports late delivery once.
        var selfCancelAttemptTcs = new TaskCompletionSource<OfflineAttempt>(TaskCreationOptions.RunContinuationsAsynchronously);
        rpc.Handle<MessagesSendMessage, UpdatesBase>((_, attempt, ct) =>
        {
            var tcs = new TaskCompletionSource<UpdatesBase>(TaskCreationOptions.RunContinuationsAsynchronously);
            ct.Register(() => tcs.TrySetCanceled(ct));
            selfCancelAttemptTcs.TrySetResult(attempt);
            return new ValueTask<UpdatesBase>(tcs.Task);
        });
        using var selfCancelCts = new CancellationTokenSource();
        var selfCancelMethod = new MessagesSendMessage { Peer = new InputPeerSelf(), Message = "self-cancel", RandomId = 502 };
        var selfCancelTask = client.Raw.InvokeAsync(selfCancelMethod, cancellationToken: selfCancelCts.Token).AsTask();
        var selfCancelAttempt = await selfCancelAttemptTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await selfCancelCts.CancelAsync();
        await ExpectThrowsAsync<OperationCanceledException>(() => selfCancelTask, "Self-canceled RPC must throw OCE.");
        var selfCancelLate = SingleMessageUpdates(pts: 3, msgId: 52, randomId: 502, text: "self-cancel-late");
        client.DeliverOfflineResult<UpdatesBase>(selfCancelMethod, selfCancelLate, selfCancelAttempt);
        await WaitUntilAsync(() => Volatile.Read(ref deliveredNewMessages) == 3);
        Require(Volatile.Read(ref idAssignedCount) == 3, "Self-canceled late result must fire MessageIdAssigned exactly once.");
        RequireThrows<InvalidOperationException>(
            () => client.DeliverOfflineResult<UpdatesBase>(selfCancelMethod, selfCancelLate, selfCancelAttempt),
            "Duplicate DeliverOfflineResult for self-canceled attempt must be rejected.");

        // 4. External unsolicited DeliverOfflineUpdates works.
        client.DeliverOfflineUpdates(SingleMessageUpdates(pts: 4, msgId: 53, randomId: 503, text: "external"));
        await WaitUntilAsync(() => Volatile.Read(ref deliveredNewMessages) == 4);
        Require(Volatile.Read(ref idAssignedCount) == 4, "External update must fire MessageIdAssigned once.");
    }

    private static async Task AuthResumeThroughSnapshotAsync()
    {
        var store = new InMemorySessionStore();
        var rpc1 = new ScriptedRpc();
        rpc1.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 5));
        rpc1.AutoReply<AuthSendCode, AuthSentCodeBase>(static (_, _) => SentCode("hash-resume"));
        rpc1.AutoReply<AuthSignIn, AuthAuthorizationBase>(static (_, _) => AuthOk(SelfUserId));

        await using (var client1 = TelegramClient.CreateOffline(rpc1, store))
        {
            Require(!client1.IsAuthorized, "Offline client must start unauthorized.");
            _ = await client1.SendCodeAsync("+10000000003");
            _ = await client1.SignInAsync("+10000000003", "hash-resume", "11111");
            Require(client1.IsAuthorized, "Sign-in must authorize offline client.");
        }

        var snapshot = await store.LoadAsync();
        Require(snapshot is not null && snapshot.HomeDcId == 2, "Disposing authorized offline client must persist snapshot.");

        var rpc2 = new ScriptedRpc();
        rpc2.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 5));
        rpc2.AutoReply<UsersGetUsers, UserBase[]>(static (_, _) => [SampleUser(SelfUserId, 123, "Self")]);

        await using var client2 = TelegramClient.CreateOffline(rpc2, store);
        var users = await client2.GetUsersAsync([new InputUserSelf()]);
        Require(client2.IsAuthorized, "Second offline client must resume authorization from snapshot.");
        Require(users.Length == 1 && ((User)users[0]).Id == SelfUserId, "Resume self check returned wrong user.");
    }

    private static async Task LoginDcAndQrNotificationAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        string? seenRole = null;
        int seenDc = 0;
        rpc.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 1));
        rpc.Handle<AuthImportLoginToken, AuthLoginTokenBase>((_, attempt, _) =>
        {
            seenRole = attempt.Role;
            seenDc = attempt.DcId;
            return ValueTask.FromResult<AuthLoginTokenBase>(new AuthLoginTokenSuccess { Authorization = AuthOk(SelfUserId) });
        });

        await using var client = TelegramClient.CreateOffline(rpc, store, bootstrapDcId: 2);
        int tokenNotifications = 0;
        client.Raw.AuthorizationUpdateReceived += update =>
        {
            if (update is UpdateLoginToken)
                Interlocked.Increment(ref tokenNotifications);
        };

        client.DeliverOfflineUpdates(new UpdateShort { Update = new UpdateLoginToken(), Date = 1 });
        Require(tokenNotifications == 1, "Pre-auth UpdateLoginToken must fire AuthorizationUpdateReceived.");

        var imported = await client.Raw.InvokeOnLoginDcAsync(
            new AuthImportLoginToken { Token = [1, 2, 3] }, dcId: 4, timeout: null, unknownRetries: 0, CancellationToken.None);
        Require(imported is AuthLoginTokenSuccess, "Expected AuthLoginTokenSuccess.");
        Require(seenRole == OfflineRoles.Login && seenDc == 4, "Login DC call must report login role and target DC.");

        client.Raw.AdoptHomeDc(4);
        Require(client.Raw.HomeDcId == 4 && client.IsAuthorized, "AdoptHomeDc must update HomeDcId and authorization.");
    }

    private static async Task MediaTransferMigrationAndCdnAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        var calls = new List<(string Name, int Dc, string Role)>();
        rpc.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 1));
        rpc.AutoReply<AuthSendCode, AuthSentCodeBase>(static (_, _) => SentCode("hash-media"));
        rpc.AutoReply<AuthSignIn, AuthAuthorizationBase>(static (_, _) => AuthOk(SelfUserId));
        rpc.Handle<AuthExportAuthorization, AuthExportedAuthorization>((m, attempt, _) =>
        {
            calls.Add((m.Name, attempt.DcId, attempt.Role));
            return ValueTask.FromResult(new AuthExportedAuthorization { Id = m.DcId, Bytes = [1, 2, 3, 4] });
        });
        rpc.Handle<AuthImportAuthorization, AuthAuthorizationBase>((m, attempt, _) =>
        {
            calls.Add((m.Name, attempt.DcId, attempt.Role));
            return ValueTask.FromResult<AuthAuthorizationBase>(AuthOk(SelfUserId));
        });
        bool migratedOnce = false;
        rpc.Handle<UploadGetFile, UploadFileBase>((m, attempt, _) =>
        {
            calls.Add((m.Name, attempt.DcId, attempt.Role));
            if (attempt.DcId == 4 && !migratedOnce)
            {
                migratedOnce = true;
                throw new RpcErrorException(303, "FILE_MIGRATE_5");
            }
            return ValueTask.FromResult<UploadFileBase>(new UploadFile
            {
                Type = new StorageFilePartial(),
                Mtime = 1,
                Bytes = [9, 8, 7],
            });
        });
        rpc.Handle<UploadGetCdnFile, UploadCdnFileBase>((m, attempt, _) =>
        {
            calls.Add((m.Name, attempt.DcId, attempt.Role));
            return ValueTask.FromResult<UploadCdnFileBase>(new UploadCdnFile { Bytes = [4, 5, 6] });
        });

        await using var client = TelegramClient.CreateOffline(rpc, store, bootstrapDcId: 2);
        _ = await client.SendCodeAsync("+10000000004");
        _ = await client.SignInAsync("+10000000004", "hash-media", "22222");

        var media = await client.Raw.InvokeMediaAsync(new UploadGetFile
        {
            Location = new InputDocumentFileLocation { Id = 10, AccessHash = 20, FileReference = [1], ThumbSize = "" },
            Offset = 0,
            Limit = 4096,
        }, dcId: 4, timeout: null, CancellationToken.None);
        Require(media.DcId == 5 && media.Result is UploadFile { Bytes.Length: 3 }, "Media migration must serve from DC 5.");
        Require(client.Raw.HomeDcId == 2, "Media FILE_MIGRATE must not move HomeDcId.");
        Require(calls.Any(c => c.Name == "auth.exportAuthorization" && c.Dc == 2 && c.Role == OfflineRoles.Transfer),
            "Cross-DC media call must export authorization with transfer role.");
        Require(calls.Any(c => c.Name == "auth.importAuthorization" && c.Dc == 4 && c.Role == OfflineRoles.Transfer),
            "Cross-DC media call must import authorization with transfer role.");
        Require(calls.Any(c => c.Name == "upload.getFile" && c.Dc == 5 && c.Role == OfflineRoles.Media),
            "Migrated media call must use media role on DC 5.");

        var cdn = await client.Raw.InvokeCdnAsync(new UploadGetCdnFile
        {
            FileToken = [7, 7],
            Offset = 0,
            Limit = 4096,
        }, dcId: 203, timeout: null, CancellationToken.None);
        Require(cdn is UploadCdnFile { Bytes.Length: 3 }, "CDN call returned unexpected result.");
        Require(calls.Any(c => c.Name == "upload.getCdnFile" && c.Dc == 203 && c.Role == OfflineRoles.Cdn),
            "CDN call must use cdn role.");
    }

    private static async Task AffectedPtsAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        var stateReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rpc.AutoReply<UpdatesGetState, UpdatesState>((_, _) =>
        {
            stateReady.TrySetResult();
            return DefaultState(pts: 10);
        });
        rpc.AutoReply<AuthSendCode, AuthSentCodeBase>(static (_, _) => SentCode("hash-pts"));
        rpc.AutoReply<AuthSignIn, AuthAuthorizationBase>(static (_, _) => AuthOk(SelfUserId));
        rpc.AutoReply<MessagesReadHistory, MessagesAffectedMessages>(static (_, _) =>
            new MessagesAffectedMessages { Pts = 11, PtsCount = 1 });
        rpc.AutoReply<ChannelsDeleteMessages, MessagesAffectedMessages>(static (_, _) =>
            new MessagesAffectedMessages { Pts = 5, PtsCount = 1 });

        await using var client = TelegramClient.CreateOffline(rpc, store);
        using var sub = client.On<UpdateNewChannelMessage>(static _ => { });
        _ = await client.SendCodeAsync("+10000000005");
        _ = await client.SignInAsync("+10000000005", "hash-pts", "33333");
        await stateReady.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await WaitUntilAsync(() => client.Updates.State.Global.Pts == 10);

        _ = await client.Raw.InvokeAsync(new MessagesReadHistory { Peer = new InputPeerSelf(), MaxId = 10 });
        Require(client.Updates.State.Global.Pts == 11, "MessagesReadHistory must advance global pts.");
        Require(client.Updates.CaptureCheckpoint().Global.Pts == 11, "MessagesReadHistory must commit global checkpoint pts.");

        client.Updates.SeedChannel(ChannelId, 4);
        _ = await client.Raw.InvokeAsync(new ChannelsDeleteMessages
        {
            Channel = new InputChannel { ChannelId = ChannelId, AccessHash = ChannelHash },
            Id = [1],
        });
        var cp = client.Updates.CaptureCheckpoint();
        Require(cp.ChannelPts.TryGetValue(ChannelId, out int chPts) && chPts == 5,
            "ChannelsDeleteMessages must advance channel pts.");
    }

    private static async Task LogOutClearsAuthorizationAndStoreAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        rpc.AutoReply<UpdatesGetState, UpdatesState>(static (_, _) => DefaultState(pts: 1));
        rpc.AutoReply<AuthSendCode, AuthSentCodeBase>(static (_, _) => SentCode("hash-logout"));
        rpc.AutoReply<AuthSignIn, AuthAuthorizationBase>(static (_, _) => AuthOk(SelfUserId));
        rpc.AutoReply<AuthLogOut, AuthLoggedOut>(static (_, _) => new AuthLoggedOut());

        var client = TelegramClient.CreateOffline(rpc, store);
        _ = await client.SendCodeAsync("+10000000006");
        _ = await client.SignInAsync("+10000000006", "hash-logout", "44444");
        Require(client.IsAuthorized, "Must be authorized before logout.");

        _ = await client.LogOutAsync();
        Require(rpc.CountOf<AuthLogOut>() == 1, "LogOutAsync must invoke AuthLogOut once.");
        Require(!client.IsAuthorized, "LogOutAsync must clear authorization.");
        Require(await store.LoadAsync() is null, "LogOutAsync must clear InMemorySessionStore.");
    }

    private static async Task HoldCloseAndPostDisposeRejectionAsync()
    {
        var store = new InMemorySessionStore();
        var rpc = new ScriptedRpc();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<MessagesMessagesBase>(TaskCreationOptions.RunContinuationsAsynchronously);
        rpc.Handle<MessagesGetHistory, MessagesMessagesBase>((_, _, _) =>
        {
            entered.TrySetResult();
            return new ValueTask<MessagesMessagesBase>(release.Task);
        });

        var client = TelegramClient.CreateOffline(rpc, store, shutdownTimeout: TimeSpan.FromSeconds(5));
        var callTask = client.GetHistoryAsync(new InputPeerSelf(), limit: 5).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var disposeTask = client.DisposeAsync().AsTask();
        await Task.Delay(50);
        Require(!disposeTask.IsCompleted, "DisposeAsync must wait while an active offline call is held.");

        await ExpectThrowsAsync<ObjectDisposedException>(
            () => client.GetHistoryAsync(new InputPeerSelf(), limit: 5).AsTask(),
            "New call during DisposeAsync must throw ObjectDisposedException.");

        release.SetResult(new MessagesMessages());
        _ = await callTask;
        await disposeTask.WaitAsync(TimeSpan.FromSeconds(5));

        RequireThrows<ObjectDisposedException>(
            () => client.DeliverOfflineUpdates(new UpdatesTooLong()),
            "Disposed offline client must reject DeliverOfflineUpdates.");
    }

    // ------------------------------------------------------------------ helpers

    private static UpdatesState DefaultState(int pts) => new() { Pts = pts, Qts = 0, Date = 1, Seq = 0 };

    private static AuthSentCode SentCode(string hash) => new()
    {
        Type = new AuthSentCodeTypeApp { Length = 5 },
        PhoneCodeHash = hash,
    };

    private static AuthAuthorization AuthOk(long userId) => new()
    {
        User = SampleUser(userId, 1, "User"),
    };

    private static User SampleUser(long id, long hash, string firstName) => new()
    {
        Id = id,
        AccessHash = hash,
        FirstName = firstName,
    };

    private static Message SampleMessage(int id, string text) => new()
    {
        Id = id,
        PeerId = new PeerUser { UserId = SelfUserId },
        Date = 1_700_000_000 + id,
        MessageValue = text,
    };

    private static GrapeTD.Api.Schema.Updates SingleMessageUpdates(int pts, int msgId, long randomId, string text) => new()
    {
        UpdatesValue =
        [
            new UpdateMessageID { Id = msgId, RandomId = randomId },
            new UpdateNewMessage { Message = SampleMessage(msgId, text), Pts = pts, PtsCount = 1 },
        ],
        Date = 1_700_000_000 + msgId,
        Seq = 0,
    };

    private static async Task WaitUntilAsync(Func<bool> predicate)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (!predicate())
        {
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException("Timed out waiting for offline condition.");
            await Task.Delay(5);
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private static void RequireThrows<TException>(Action action, string message) where TException : Exception
    {
        try { action(); }
        catch (TException) { return; }
        throw new Exception(message);
    }

    private static async Task ExpectThrowsAsync<TException>(Func<Task> action, string message) where TException : Exception
    {
        try { await action(); }
        catch (TException) { return; }
        throw new Exception(message);
    }

    private sealed class ScriptedRpc : IOfflineRpc
    {
        private readonly Lock _gate = new();
        private readonly List<(Type MethodType, Func<object, OfflineAttempt, CancellationToken, object> Handler)> _handlers = [];
        private readonly Dictionary<Type, int> _counts = [];
        private int _unhandled;

        internal int UnhandledCount => Volatile.Read(ref _unhandled);

        internal void AutoReply<TMethod, TResult>(Func<TMethod, OfflineAttempt, TResult> reply)
            where TMethod : IApiMethod<TResult> =>
            Handle<TMethod, TResult>((method, attempt, _) => ValueTask.FromResult(reply(method, attempt)));

        internal void Handle<TMethod, TResult>(Func<TMethod, OfflineAttempt, CancellationToken, ValueTask<TResult>> handler)
            where TMethod : IApiMethod<TResult>
        {
            lock (_gate)
                _handlers.Add((typeof(TMethod), (m, a, ct) => handler((TMethod)m, a, ct)));
        }

        internal int CountOf<TMethod>()
        {
            lock (_gate)
                return _counts.GetValueOrDefault(typeof(TMethod));
        }

        public ValueTask<T> InvokeAsync<T>(IApiMethod<T> method, OfflineAttempt attempt, CancellationToken cancellationToken)
        {
            Func<object, OfflineAttempt, CancellationToken, object>? handler = null;
            lock (_gate)
            {
                var type = method.GetType();
                _counts[type] = _counts.GetValueOrDefault(type) + 1;
                for (int i = _handlers.Count - 1; i >= 0; --i)
                {
                    if (_handlers[i].MethodType == type)
                    {
                        handler = _handlers[i].Handler;
                        break;
                    }
                }
            }
            if (handler is null)
            {
                Interlocked.Increment(ref _unhandled);
                throw new InvalidOperationException($"Unhandled offline RPC: {method.Name}");
            }
            return (ValueTask<T>)handler(method, attempt, cancellationToken);
        }
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private readonly Lock _gate = new();
        private readonly List<TimerEntry> _timers = [];
        private DateTimeOffset _now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow()
        {
            lock (_gate) return _now;
        }

        public override long GetTimestamp()
        {
            lock (_gate) return _now.UtcTicks;
        }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var entry = new TimerEntry(this, callback, state);
            entry.Change(dueTime, period);
            return entry;
        }

        internal void Advance(TimeSpan delta)
        {
            List<TimerEntry> due;
            lock (_gate)
            {
                _now += delta;
                due = [];
                foreach (var timer in _timers)
                {
                    if (timer.DueAt is { } at && at <= _now)
                    {
                        timer.DueAt = timer.Period > TimeSpan.Zero ? at + timer.Period : null;
                        due.Add(timer);
                    }
                }
            }
            foreach (var timer in due)
                timer.Fire();
        }

        private sealed class TimerEntry(ManualTimeProvider owner, TimerCallback callback, object? state) : ITimer
        {
            internal DateTimeOffset? DueAt;
            internal TimeSpan Period = Timeout.InfiniteTimeSpan;

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (owner._gate)
                {
                    Period = period;
                    if (dueTime == Timeout.InfiniteTimeSpan)
                    {
                        DueAt = null;
                        owner._timers.Remove(this);
                    }
                    else
                    {
                        DueAt = owner._now + (dueTime < TimeSpan.Zero ? TimeSpan.Zero : dueTime);
                        if (!owner._timers.Contains(this))
                            owner._timers.Add(this);
                    }
                    return true;
                }
            }

            internal void Fire() => callback(state);

            public void Dispose()
            {
                lock (owner._gate)
                {
                    DueAt = null;
                    owner._timers.Remove(this);
                }
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }
}
