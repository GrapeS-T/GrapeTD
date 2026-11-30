using GrapeTD.SecretChats;

namespace GrapeTD.Tests;

/// <summary>Vectors for the managed secret chat device: update routing, durable qts, persistence, and restart.</summary>
public static class SecretChatManagerVectors
{
    private const string DhPrime = """
        C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F48198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C3720FD51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F642477FE96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4A4A695811051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754FD17ED950D5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4E418FC15E83EBEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F0D8115F635B105EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B
        """;

    /// <summary>Runs manager vectors.</summary>
    // Run alongside the wire vectors: this checks the durability boundary, not Telegram I/O.
    public static async Task RunAsync()
    {
        byte[] prime = Convert.FromHexString(DhPrime.Replace("\n", "").Replace(" ", ""));
        byte[] protectionKey = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        var store = new InMemorySecretChatStore();
        using var protector = new AesGcmSecretChatKeyProtector(protectionKey);
        var rpc = new FakeSecretChatRpc(prime);
        var parameters = new SecretChatDhParameters(3, prime);

        await using (var manager = new SecretChatManager(store, protector, rpc))
        {
            await manager.InitializeAsync();
            SecretChatSession peer = SecretChatSession.CreateCreator(0, 111, 222, parameters);
            peer.MarkRequestSent();
            var requested = new SecretChatRequestedUpdate(900, 42, 100, 111, 222, peer.PublicValue, null);
            await manager.ApplyChatUpdateAsync(requested);
            Require(manager.Chats.Single().State == SecretChatSessionState.Empty, "Requested chat was not created.");

            SecretChatInfo accepted = await manager.AcceptChatAsync(900);
            Require(accepted.State == SecretChatSessionState.Ready, "The accepted RPC did not make the chat ready.");
            Require(rpc.AcceptedGb is not null, "acceptEncryption did not carry g_b.");

            SecretChatUpdateResult peerAccepted = peer.ApplyUpdate(new SecretChatAcceptedUpdate(
                900, 42, 100, 111, 222, rpc.AcceptedGb!, rpc.AcceptedFingerprint), 1000);
            SecretChatOutboundPacket peerNotify = peerAccepted.Outbound.Single();

            await manager.ApplyChatUpdateAsync(new SecretChatAcceptedUpdate(
                900, 42, 100, 111, 222, [], rpc.AcceptedFingerprint));
            Require(manager.Chats.Single().State == SecretChatSessionState.Ready, "Manager chat did not become ready.");
            Require(rpc.ServicePackets == 1, "A duplicate accept update sent a second layer notification.");

            SecretChatInboundResult notifyResult = await manager.AcceptEncryptedAsync(900, peerNotify.Packet, 1, 1000);
            Require(notifyResult.Delivery == SecretChatDelivery.Delivered, "Peer notify was not delivered.");
            Require(manager.DurableQts == 0, "Durable qts advanced before confirmation.");

            SecretChatOutboundPacket message = peer.SendText("managed", null, 1001);
            SecretChatInboundResult inbound = await manager.AcceptEncryptedAsync(900, message.Packet, 2, 1001);
            Require(inbound.Delivery == SecretChatDelivery.Delivered, "Managed message was not delivered.");
            Require(inbound.Events.OfType<SecretChatTextEvent>().Single().Content.Text == "managed",
                "Managed text mismatch.");
            Require(manager.DurableQts == 0, "Durable qts advanced before the consumer confirmed.");

            Require(await manager.ConfirmProcessedAsync(2) == 2, "Durable qts did not advance.");
            bool rejected = false;
            try
            {
                _ = await manager.ConfirmProcessedAsync(3);
            }
            catch (ArgumentOutOfRangeException)
            {
                rejected = true;
            }
            Require(rejected, "A future qts was confirmed.");

            var retry = peer.SendText("retry after failed commit", null, 1002);
            bool consumerFailed = false;
            try
            {
                await manager.ApplyInboundAsync(900, retry.Packet, 1002, retry.RandomId, null,
                    (_, _) => ValueTask.FromException(new IOException("Simulated consumer failure.")), default);
            }
            catch (IOException) { consumerFailed = true; }
            Require(consumerFailed && manager.DurableQts == 2, "Consumer failure advanced the durable qts.");

            int deliveries = 0;
            ValueTask CommitAsync(SecretChatInboundResult delivery, CancellationToken _)
            {
                Require(delivery.RandomId == retry.RandomId &&
                    delivery.Events.OfType<SecretChatTextEvent>().Single().Content.Text == "retry after failed commit",
                    "Retry did not deliver the original message with its stable identity.");
                ++deliveries;
                return ValueTask.CompletedTask;
            }
            await manager.ApplyInboundAsync(900, retry.Packet, 1002, retry.RandomId, null, CommitAsync, default);
            await manager.CommitDifferenceQtsAsync(3, default);
            await manager.ApplyInboundAsync(900, retry.Packet, 1002, retry.RandomId, null, CommitAsync, default);
            Require(deliveries == 1, "A committed sequence redelivered the same message.");
        }

        await using (var restarted = new SecretChatManager(store, protector, rpc))
        {
            await restarted.InitializeAsync();
            Require(restarted.DurableQts == 3, "Durable qts did not survive restart.");
            Require(restarted.Chats.Single().State == SecretChatSessionState.Ready, "Chat did not survive restart.");

            SecretChatSendResult sent = await restarted.SendTextAsync(900, "after restart");
            Require(sent.Date == 100, "Restarted manager could not send.");
            Require(await restarted.ConfirmProcessedAsync(3) == 3, "Idempotent confirmation failed.");
        }
    }

    private sealed class FakeSecretChatRpc(byte[] prime) : ISecretChatRpc
    {
        public byte[]? AcceptedGb { get; private set; }

        public long AcceptedFingerprint { get; private set; }

        public int ServicePackets { get; private set; }

        public ValueTask<SecretChatDhConfig> GetDhConfigAsync(int version, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(new SecretChatDhConfig(3, prime, 1));

        public ValueTask<SecretChatChatInfo> RequestEncryptionAsync(
            long userId,
            long userAccessHash,
            int randomId,
            byte[] gA,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(new SecretChatChatInfo(900, 42, 100));

        public ValueTask<SecretChatChatInfo> AcceptEncryptionAsync(
            long chatId,
            long accessHash,
            byte[] gB,
            long keyFingerprint,
            CancellationToken cancellationToken = default)
        {
            AcceptedGb = gB;
            AcceptedFingerprint = keyFingerprint;
            return ValueTask.FromResult(new SecretChatChatInfo(chatId, accessHash, 100));
        }

        public ValueTask DiscardEncryptionAsync(
            long chatId,
            bool deleteHistory,
            CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

        public ValueTask<int> SendEncryptedAsync(
            long chatId,
            long accessHash,
            long randomId,
            byte[] data,
            bool silent,
            CancellationToken cancellationToken = default) => ValueTask.FromResult(100);

        public ValueTask<int> SendEncryptedServiceAsync(
            long chatId,
            long accessHash,
            long randomId,
            byte[] data,
            CancellationToken cancellationToken = default)
        {
            ++ServicePackets;
            return ValueTask.FromResult(100);
        }

        public ValueTask<int> SendEncryptedFileAsync(
            long chatId,
            long accessHash,
            long randomId,
            byte[] data,
            SecretChatFileInfo file,
            bool silent,
            CancellationToken cancellationToken = default) => ValueTask.FromResult(100);

        public ValueTask SetTypingAsync(
            long chatId,
            long accessHash,
            bool typing,
            CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

        public ValueTask<IReadOnlyList<long>> ReceivedQueueAsync(
            int maxQts,
            CancellationToken cancellationToken = default) => ValueTask.FromResult<IReadOnlyList<long>>([]);
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }
}
