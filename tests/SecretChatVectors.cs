using System.Security.Cryptography;
using System.Text;
using GrapeTD.SecretChats;

namespace GrapeTD.Tests;

/// <summary>
/// Independent vectors for the pinned secret chat protocol: TL bytes from the schema, MTProto 2.0 packet bytes
/// computed by a separate implementation, Diffie-Hellman arithmetic, sequencing, re-keying, persistence, and media.
/// </summary>
public static class SecretChatVectors
{
    private const string DhPrime = """
        C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F48198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C3720FD51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F642477FE96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4A4A695811051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754FD17ED950D5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4E418FC15E83EBEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F0D8115F635B105EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B
        """;

    private const string DhGa = """
        000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000F3
        """;

    private const string DhGb = """
        0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000088B
        """;

    private const string DhKey = """
        000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000B1BF6CD930979B
        """;

    private const string SimpleLayerPayload =
        "8917E31B04DEADBEEF00000049000000000000000100000060411673887766554433221163DD2FA8";

    private const string CreatorPacket =
        "32D1586EA457DFC8B7840DC98DC7C96612A173C903580093F0827FB425AE5986E872664A28321F4D508B7CB27EE954FB" +
        "951D2DD57C2380DF65F78B1DA58801297B7B12B08EAA65DC656C634D5D9484171040FD772EBDC35B";

    private const string AcceptorPacket =
        "32D1586EA457DFC8AC6F43FD0B60087B23156121824D213645F47C17074C74F9A6E59D720DEB837E53A98D4AD73D90613" +
        "74E481E45AF987D728FD5386B05CCDF73C6E5C00A8CCBFE10A74B03F5E043152F89EAD5293E3D4E";

    private static readonly byte[] AuthKey = Enumerable.Range(0, 256).Select(value => (byte)value).ToArray();

    /// <summary>Runs every secret chat vector.</summary>
    public static void Run()
    {
        CheckDhVector();
        CheckPacketVector();
        CheckTlBytes();
        CheckHandshakeAndMessaging();
        CheckReplayAndGap();
        CheckRekey();
        CheckPersistence();
        CheckFileMedia();
        SecretFileVectors.Run();
        CheckTampering();
        SecretChatManagerVectors.RunAsync().GetAwaiter().GetResult();
    }

    private static void CheckDhVector()
    {
        byte[] prime = Convert.FromHexString(DhPrime.Replace("\n", "").Replace(" ", ""));
        var p = new System.Numerics.BigInteger(prime, isUnsigned: true, isBigEndian: true);
        byte[] ga = SecretChatDh.ComputePublicValue(3, 5, p);
        byte[] gb = SecretChatDh.ComputePublicValue(3, 7, p);
        Require(ga.SequenceEqual(Convert.FromHexString(DhGa.Replace("\n", "").Replace(" ", ""))), "DH g_a mismatch.");
        Require(gb.SequenceEqual(Convert.FromHexString(DhGb.Replace("\n", "").Replace(" ", ""))), "DH g_b mismatch.");
        var (key, fingerprint) = SecretChatDh.ComputeSharedKey(
            new System.Numerics.BigInteger(gb, isUnsigned: true, isBigEndian: true), 5, p);
        Require(key.SequenceEqual(Convert.FromHexString(DhKey.Replace("\n", "").Replace(" ", ""))), "DH key mismatch.");
        Require(fingerprint == unchecked((long)11798307582242199380UL), "DH fingerprint mismatch.");
    }

    private static void CheckPacketVector()
    {
        byte[] payload = Convert.FromHexString(SimpleLayerPayload);
        byte[] padding = Enumerable.Range(0x40, 20).Select(value => (byte)value).ToArray();
        using var creator = new SecretChatCipher(AuthKey);
        using var acceptor = new SecretChatCipher(AuthKey);
        byte[] creatorPacket = creator.Encrypt(payload, SecretChatRole.Creator, SecretChatEncryption.Mtproto2, padding);
        byte[] acceptorPacket = acceptor.Encrypt(payload, SecretChatRole.Acceptor, SecretChatEncryption.Mtproto2, padding);
        Require(creatorPacket.SequenceEqual(Convert.FromHexString(CreatorPacket)), "Creator packet bytes mismatch.");
        Require(acceptorPacket.SequenceEqual(Convert.FromHexString(AcceptorPacket)), "Acceptor packet bytes mismatch.");

        SecretChatDecryptedPacket fromCreator =
            acceptor.Decrypt(creatorPacket, SecretChatRole.Acceptor, allowMtproto1: false);
        SecretChatDecryptedPacket fromAcceptor =
            creator.Decrypt(acceptorPacket, SecretChatRole.Creator, allowMtproto1: false);
        Require(fromCreator.Encryption == SecretChatEncryption.Mtproto2, "Decrypted generation mismatch.");
        Require(fromCreator.Payload.SequenceEqual(payload), "Creator packet plaintext mismatch.");
        Require(fromAcceptor.Payload.SequenceEqual(payload), "Acceptor packet plaintext mismatch.");
    }

    private static void CheckTlBytes()
    {
        var capabilities = new SecretChatCapabilities(SecretChatLayers.Mtproto2);
        var service = new SecretServiceContent
        {
            RandomId = 0x1122334455667788,
            Action = new SecretNoopAction(),
        };
        var layer = new DecryptedMessageLayer([0xDE, 0xAD, 0xBE, 0xEF], 73, 0, 1, service);
        byte[] encoded = SecretChatTlCodec.EncodeLayer(layer, capabilities);
        Require(encoded.SequenceEqual(Convert.FromHexString(SimpleLayerPayload)), "decryptedMessageLayer bytes mismatch.");
        DecryptedMessageLayer decoded = SecretChatTlCodec.DecodeLayer(encoded);
        Require(decoded.Layer == 73 && decoded.InSeqNo == 0 && decoded.OutSeqNo == 1, "Layer fields mismatch.");
        Require(decoded.Message is SecretServiceContent { Action: SecretNoopAction }, "Service message mismatch.");

        var textLayer = new DecryptedMessageLayer([0xDE, 0xAD, 0xBE, 0xEF], 73, 0, 1,
            new SecretTextContent { RandomId = 0x1122334455667788, Text = "hi" });
        byte[] textBytes = SecretChatTlCodec.EncodeLayer(textLayer, capabilities);
        Require(textBytes.SequenceEqual(Convert.FromHexString(
            "8917E31B04DEADBEEF0000004900000000000000010000007446CC910000000088776655443322110000000002686900")),
            "decryptedMessage text bytes mismatch.");
        SecretMessageContent textDecoded = SecretChatTlCodec.DecodeLayer(textBytes).Message;
        Require(textDecoded is SecretTextContent { Text: "hi", TtlSeconds: 0 } decodedText &&
                decodedText.RandomId == 0x1122334455667788, "Text decode mismatch.");

        var photo = new SecretPhotoMedia(
            [1, 2, 3], 10, 20, 100, 200, 160, new byte[32], new byte[32], "caption");
        var mediaLayer = new DecryptedMessageLayer([1, 2, 3, 4], 73, 2, 3,
            new SecretTextContent { RandomId = 7, Text = "", Media = photo });
        DecryptedMessageLayer mediaDecoded = SecretChatTlCodec.DecodeLayer(
            SecretChatTlCodec.EncodeLayer(mediaLayer, capabilities));
        Require(mediaDecoded.Message is SecretTextContent { Media: SecretPhotoMedia photoMedia } mediaText &&
                photoMedia.Key.Length == 32 && photoMedia.Iv.Length == 32 &&
                photoMedia.Caption == "caption", "Photo media roundtrip mismatch.");

        DecryptedMessageLayer newer = SecretChatTlCodec.DecodeLayer(Convert.FromHexString(
            "8917E31B04DEADBEEF000000910000000000000001000000EFBEADDE01020304"));
        Require(newer.Layer == 145 && newer.Message is SecretUnknownContent,
            "Unknown constructor from a newer layer was not tolerated.");
        bool rejectedOldLayer = false;
        try
        {
            _ = SecretChatTlCodec.DecodeLayer(Convert.FromHexString(
                "8917E31B04DEADBEEF000000490000000000000001000000EFBEADDE01020304"));
        }
        catch (InvalidDataException)
        {
            rejectedOldLayer = true;
        }
        Require(rejectedOldLayer, "Unknown constructor from the current layer was accepted.");

        byte[] ttl = SecretChatTlCodec.EncodeAction(new SecretSetMessageTtlAction(3600), capabilities);
        Require(ttl.SequenceEqual(Convert.FromHexString("EC3A73A1100E0000")), "TTL action bytes mismatch.");
        Require(SecretChatTlCodec.DecodeAction(ttl) is SecretSetMessageTtlAction { TtlSeconds: 3600 }, "TTL decode mismatch.");

        byte[] request = SecretChatTlCodec.EncodeAction(
            new SecretRequestKeyAction(0x0102030405060708, new byte[256]), capabilities);
        Require(request.AsSpan(0, 4).SequenceEqual(Convert.FromHexString("1B61C9F3")), "RequestKey constructor mismatch.");
        Require(request.Length == 4 + 8 + 4 + 256, "RequestKey length mismatch.");
    }

    private static void CheckHandshakeAndMessaging()
    {
        (SecretChatSession creator, SecretChatSession acceptor) = CreatePair();
        SecretChatOutboundPacket first = creator.SendText("hello", null, 1000);
        SecretChatReceiveResult received = acceptor.Receive(first.Packet, 1001, 1, 1001);
        Require(received.Delivery == SecretChatDelivery.Delivered, "First message was not delivered.");
        var text = received.Events.OfType<SecretChatTextEvent>().SingleOrDefault();
        Require(text is not null && text.Content.Text == "hello", "First text event mismatch.");
        Require(text!.Content.TtlSeconds == 0 && text.Content.Media is null, "First text options mismatch.");

        SecretChatOutboundPacket reply = acceptor.SendText("world", null, 1002);
        SecretChatReceiveResult replyReceived = creator.Receive(reply.Packet, 1003, 2, 1003);
        Require(replyReceived.Delivery == SecretChatDelivery.Delivered, "Reply was not delivered.");
        Require(replyReceived.Events.OfType<SecretChatTextEvent>().Single().Content.Text == "world", "Reply text mismatch.");
        Require(creator.Sequence.PeerAcknowledged == 2, "Creator did not record the reply acknowledgement.");

        SecretChatOutboundPacket ttl = creator.SendService(new SecretSetMessageTtlAction(60), 1004);
        SecretChatReceiveResult ttlReceived = acceptor.Receive(ttl.Packet, 1005, 3, 1005);
        Require(ttlReceived.Events.OfType<SecretChatTtlChangedEvent>().Single().TtlSeconds == 60, "TTL event mismatch.");
        Require(acceptor.TtlSeconds == 60, "TTL state mismatch.");

        var options = new SecretChatSendOptions { TtlSeconds = 5, Silent = true };
        SecretChatOutboundPacket expiring = creator.SendText("boom", options, 1006);
        SecretChatReceiveResult expiringReceived = acceptor.Receive(expiring.Packet, 1007, 4, 1007);
        SecretChatTextEvent expiringText = expiringReceived.Events.OfType<SecretChatTextEvent>().Single();
        Require(expiringText.Content.TtlSeconds == 5 && expiringText.Content.Silent, "Per-message TTL/silent mismatch.");
    }

    private static void CheckReplayAndGap()
    {
        (SecretChatSession creator, SecretChatSession acceptor) = CreatePair();
        SecretChatOutboundPacket one = creator.SendText("one", null, 2000);
        SecretChatOutboundPacket two = creator.SendText("two", null, 2001);

        SecretChatReceiveResult queued = acceptor.Receive(two.Packet, 2002, 10, 2002);
        Require(queued.Delivery == SecretChatDelivery.Queued, "Out-of-order message was not queued.");
        Require(queued.Events.OfType<SecretChatGapEvent>().Any(), "Gap event missing.");
        Require(queued.Outbound.Count == 1 && queued.Outbound[0].Kind == SecretChatOutboundKind.EncryptedService,
            "Resend request was not produced.");

        SecretChatReceiveResult delivered = acceptor.Receive(one.Packet, 2003, 11, 2003);
        Require(delivered.Delivery == SecretChatDelivery.Delivered, "Gap fill was not delivered.");
        string[] texts = delivered.Events.OfType<SecretChatTextEvent>().Select(item => item.Content.Text).ToArray();
        Require(texts.SequenceEqual(["one", "two"]), "Gap fill order mismatch.");
        Require(!acceptor.Sequence.HasGap, "Gap remained open after fill.");

        SecretChatReceiveResult replay = acceptor.Receive(one.Packet, 2003, 12, 2003);
        Require(replay.Delivery == SecretChatDelivery.Duplicate, "Replay was not rejected as a duplicate.");
        Require(replay.Events.Count == 0, "Replay produced events.");
    }

    private static void CheckRekey()
    {
        (SecretChatSession creator, SecretChatSession acceptor) = CreatePair();
        long originalFingerprint = creator.CurrentFingerprint;
        for (int index = 0; index < SecretChatLimits.RekeyMessageThreshold; ++index)
        {
            SecretChatOutboundPacket packet = creator.SendText($"n{index}", null, 3200 + index);
            Require(acceptor.Receive(packet.Packet, 3200 + index, index, 3200 + index).Delivery ==
                    SecretChatDelivery.Delivered, "Rekey preliminary message was not delivered.");
        }
        SecretChatOutboundPacket? requestKey = creator.MaybeStartRekey(3300);
        Require(requestKey is not null, "Rekey did not start at the message threshold.");

        SecretChatReceiveResult requestResult = acceptor.Receive(requestKey!.Packet, 3301, 100, 3301);
        SecretChatOutboundPacket acceptKey = requestResult.Outbound.Single();
        Require(acceptKey.Kind == SecretChatOutboundKind.EncryptedService, "AcceptKey was not queued.");

        SecretChatReceiveResult acceptResult = creator.Receive(acceptKey.Packet, 3302, 101, 3302);
        Require(acceptResult.Events.OfType<SecretChatKeyChangedEvent>().Any(), "Initiator did not install the rekey.");
        Require(creator.CurrentFingerprint != originalFingerprint, "Initiator fingerprint did not change.");
        SecretChatOutboundPacket commitKey = acceptResult.Outbound.Single();
        Require(commitKey.Kind == SecretChatOutboundKind.EncryptedService, "CommitKey was not queued.");

        SecretChatReceiveResult commitResult = acceptor.Receive(commitKey.Packet, 3303, 102, 3303);
        Require(commitResult.Events.OfType<SecretChatKeyChangedEvent>().Any(), "Responder did not install the rekey.");
        Require(acceptor.CurrentFingerprint == creator.CurrentFingerprint, "Rekey fingerprints diverged.");
        Require(!acceptor.HasOtherKey, "Responder kept the old key after commit.");
        Require(creator.HasOtherKey, "Initiator discarded the old key before proof.");

        SecretChatOutboundPacket newKeyReply = acceptor.SendText("new", null, 3304);
        SecretChatReceiveResult newKeyResult = creator.Receive(newKeyReply.Packet, 3305, 103, 3305);
        Require(newKeyResult.Delivery == SecretChatDelivery.Delivered, "New-key reply was not delivered.");
        Require(newKeyResult.Events.OfType<SecretChatTextEvent>().Single().Content.Text == "new", "New-key text mismatch.");
        Require(!creator.HasOtherKey, "Initiator did not forget the old key after proof.");
    }

    private static void CheckPersistence()
    {
        (SecretChatSession creator, SecretChatSession acceptor) = CreatePair();
        using var protector = new AesGcmSecretChatKeyProtector(Enumerable.Range(0, 32).Select(value => (byte)value).ToArray());
        SecretChatSnapshot snapshot = creator.ToSnapshot(protector);
        SecretChatSession restored = SecretChatSession.Restore(snapshot, protector);
        Require(restored.CurrentFingerprint == creator.CurrentFingerprint, "Restored fingerprint mismatch.");
        Require(restored.State == SecretChatSessionState.Ready, "Restored state mismatch.");
        Require(restored.Unsent.Count == creator.Unsent.Count, "Restored unsent queue mismatch.");

        SecretChatOutboundPacket packet = restored.SendText("restored", null, 4000);
        SecretChatReceiveResult received = acceptor.Receive(packet.Packet, 4001, 1, 4001);
        Require(received.Delivery == SecretChatDelivery.Delivered, "Restored session could not send.");
        Require(received.Events.OfType<SecretChatTextEvent>().Single().Content.Text == "restored", "Restored text mismatch.");

        byte[] encoded = SecretChatStateCodec.EncodeStore(new SecretChatStoreSnapshot
        {
            DurableQts = 7,
            Chats = [snapshot],
        });
        SecretChatStoreSnapshot decoded = SecretChatStateCodec.DecodeStore(encoded);
        Require(decoded.DurableQts == 7 && decoded.Chats.Count == 1, "Store codec mismatch.");
        SecretChatSession fromStore = SecretChatSession.Restore(decoded.Chats[0], protector);
        Require(fromStore.CurrentFingerprint == creator.CurrentFingerprint, "Store-restored fingerprint mismatch.");
    }

    private static void CheckFileMedia()
    {
        byte[] key = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        byte[] iv = Enumerable.Range(32, 32).Select(value => (byte)value).ToArray();
        var fileKey = new SecretFileKey(key, iv);
        byte[] plaintext = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef!");
        byte[] ciphertext = SecretFileCryptor.Encrypt(fileKey, plaintext);
        Require(ciphertext.Length == 48, "Encrypted file length mismatch.");
        Require(SecretFileCryptor.Decrypt(fileKey, ciphertext, plaintext.Length).SequenceEqual(plaintext),
            "Encrypted file roundtrip mismatch.");
        Require(SecretFileCryptor.ComputeFingerprint(key, iv) == -217561997, "File fingerprint mismatch.");

        byte[] chunks = new byte[ciphertext.Length];
        using (SecretFileEncryptor encryptor = SecretFileCryptor.CreateEncryptor(fileKey))
        {
            encryptor.Transform(plaintext.AsSpan(0, 16), chunks);
            encryptor.Transform(plaintext.AsSpan(16, 16), chunks.AsSpan(16));
            encryptor.Finish(plaintext.AsSpan(32)).CopyTo(chunks, 32);
        }
        Require(SecretFileCryptor.Decrypt(fileKey, chunks, plaintext.Length).SequenceEqual(plaintext),
            "Streaming file encryption mismatch.");

        using (SecretFileDecryptor decryptor = SecretFileCryptor.CreateDecryptor(fileKey))
        {
            byte[] output = new byte[ciphertext.Length];
            decryptor.Transform(ciphertext.AsSpan(0, 16), output);
            decryptor.Transform(ciphertext.AsSpan(16, 32), output.AsSpan(16));
            Require(output.AsSpan(0, plaintext.Length).SequenceEqual(plaintext),
                "Streaming file decryption mismatch.");
        }
    }

    private static void CheckTampering()
    {
        (SecretChatSession creator, SecretChatSession acceptor) = CreatePair();
        SecretChatOutboundPacket packet = creator.SendText("secret", null, 5000);
        byte[] tampered = (byte[])packet.Packet.Clone();
        tampered[^1] ^= 0x01;
        SecretChatReceiveResult result = acceptor.Receive(tampered, 5001, 1, 5001);
        Require(result.Delivery == SecretChatDelivery.Fatal, "Tampered packet was accepted.");
        Require(acceptor.State == SecretChatSessionState.Discarded, "Tampered chat was not discarded.");
        Require(result.Events.OfType<SecretChatFatalEvent>().Any(), "Tampered packet produced no fatal event.");
    }

    private static (SecretChatSession Creator, SecretChatSession Acceptor) CreatePair()
    {
        byte[] prime = Convert.FromHexString(DhPrime.Replace("\n", "").Replace(" ", ""));
        var parameters = new SecretChatDhParameters(3, prime);
        SecretChatSession creator = SecretChatSession.CreateCreator(777, 111, 222, parameters);
        creator.MarkRequestSent();
        var requested = new SecretChatRequestedUpdate(
            777, 42, 100, 111, 222, creator.PublicValue, null);
        SecretChatSession acceptor = SecretChatSession.CreateAcceptor(requested, parameters);
        acceptor.MarkAcceptSent();
        SecretChatAcceptedUpdate accepted = new(
            777, 42, 100, 111, 222, acceptor.PublicValue, acceptor.AcceptFingerprint);
        SecretChatUpdateResult creatorUpdate = creator.ApplyUpdate(accepted, 1000);
        SecretChatUpdateResult acceptorUpdate = acceptor.ApplyUpdate(accepted, 1000);
        SecretChatOutboundPacket creatorNotify = creatorUpdate.Outbound.Single();
        SecretChatOutboundPacket acceptorNotify = acceptorUpdate.Outbound.Single();
        Require(acceptor.Receive(creatorNotify.Packet, 1000, 1, 1000).Delivery == SecretChatDelivery.Delivered,
            "Creator notify-layer message was not delivered.");
        Require(creator.Receive(acceptorNotify.Packet, 1000, 1, 1000).Delivery == SecretChatDelivery.Delivered,
            "Acceptor notify-layer message was not delivered.");
        Require(creator.State == SecretChatSessionState.Ready, "Creator did not become ready.");
        Require(acceptor.State == SecretChatSessionState.Ready, "Acceptor did not become ready.");
        Require(creator.CurrentFingerprint == acceptor.CurrentFingerprint, "Handshake fingerprints diverged.");
        return (creator, acceptor);
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }
}
