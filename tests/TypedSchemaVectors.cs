using System.Buffers.Binary;
using GrapeTD.Api.Schema;
using GrapeTD.Tl;

namespace GrapeTD.Tests;

/// <summary>
/// Fixed-wire vectors for the generated typed API codec. Every byte string below was assembled by
/// hand from the pinned api.tl declarations, not produced by the generated code.
/// </summary>
public static class TypedSchemaVectors
{
    public static void Run()
    {
        CheckRequestEncoding();
        CheckSentCodeDecoding();
        CheckPasswordTypes();
        CheckResultVectors();
        CheckUpdatesDecoding();
        CheckInt256Requests();
        CheckDepthAndBounds();
        CheckEnvelope();
        CheckGenericWrappers();
        CheckSharedFlags();
        Console.WriteLine("Typed API schema vectors passed.");
    }

    private static void CheckRequestEncoding()
    {
        var sendCode = new AuthSendCode
        {
            PhoneNumber = "15551234567",
            ApiId = 42,
            ApiHash = "abcdef0123456789abcdef0123456789",
            Settings = new CodeSettings(),
        };
        byte[] expectedSendCode = Convert.FromHexString(
            "4F2477A6" + "0B" + "3135353531323334353637" + "2A000000"
            + "20" + "6162636465663031323334353637383961626364656630313233343536373839" + "000000"
            + "783D25AD" + "00000000");
        Require(sendCode.Name == "auth.sendCode", "Wrong auth.sendCode name.");
        Require(sendCode.ConstructorId == 0xA677244F, "Wrong auth.sendCode constructor.");
        Require(sendCode.Size() == expectedSendCode.Length, "Wrong auth.sendCode size.");
        Require(Encode(sendCode).AsSpan().SequenceEqual(expectedSendCode), "Wrong auth.sendCode bytes.");

        var sendMessage = new MessagesSendMessage
        {
            Peer = new InputPeerUser { UserId = 123456789, AccessHash = -987654321 },
            Message = "hello",
            RandomId = 0x0102030405060708,
        };
        byte[] expectedSendMessage = Convert.FromHexString(
            "628FF4FE" + "00000000" + "4CA5E8DD" + "15CD5B0700000000" + "4F9721C5FFFFFFFF"
            + "05" + "68656C6C6F" + "0000" + "0807060504030201");
        Require(sendMessage.Size() == expectedSendMessage.Length, "Wrong messages.sendMessage size.");
        Require(Encode(sendMessage).AsSpan().SequenceEqual(expectedSendMessage), "Wrong messages.sendMessage bytes.");

        var getHistory = new MessagesGetHistory { Peer = new InputPeerSelf(), Limit = 50 };
        int historySize = getHistory.Size();
        Require(historySize == 40, "Wrong messages.getHistory size.");
        Require(Encode(getHistory).Length == historySize, "messages.getHistory size does not match its encoding.");

        Require(new AccountGetPassword().Size() == 4, "account.getPassword must be a bare constructor.");
        Require(new UpdatesGetState().Size() == 4, "updates.getState must be a bare constructor.");
    }

    private static void CheckSentCodeDecoding()
    {
        byte[] body = Convert.FromHexString("0225005E" + "00000000" + "8659BB3D" + "05000000" + "04" + "68617368" + "000000");
        AuthSentCodeBase sentCode = AuthSendCode.ReadResult(body);
        var concrete = sentCode as AuthSentCode
            ?? throw new Exception("auth.sentCode decoded to the wrong family member.");
        Require(concrete.Type is AuthSentCodeTypeApp { Length: 5 }, "Wrong auth.sentCode type.");
        Require(concrete.PhoneCodeHash == "hash", "Wrong auth.sentCode hash.");
        Require(concrete.NextType is null && concrete.Timeout is null, "Absent auth.sentCode flags were decoded.");

        Require(ThrowsInvalidData(() => AuthSendCode.ReadResult(body.AsSpan(0, body.Length - 4))),
            "Truncated auth.sentCode body was accepted.");
        byte[] padded = [.. body, 0, 0, 0, 0];
        Require(ThrowsInvalidData(() => AuthSendCode.ReadResult(padded)), "Trailing auth.sentCode bytes were accepted.");

        byte[] unknown = [.. body];
        Convert.FromHexString("EFBEADDE").AsSpan().CopyTo(unknown);
        Require(ThrowsInvalidData(() => AuthSendCode.ReadResult(unknown)), "Unknown auth.SentCode constructor was accepted.");

        // A success result carries a full auth.Authorization and a user; build it independently.
        var success = new AuthSentCodeSuccess
        {
            Authorization = new AuthAuthorization { User = new UserEmpty { Id = 7 } },
        };
        AuthSentCodeBase roundTrip = AuthSendCode.ReadResult(Encode(success));
        Require(roundTrip is AuthSentCodeSuccess { Authorization: AuthAuthorization { User: UserEmpty { Id: 7 } } },
            "auth.sentCodeSuccess did not round-trip.");
    }

    private static void CheckPasswordTypes()
    {
        byte[] body = Convert.FromHexString(
            "FB507B95" + "00000000" + "96B05AD4" + "37854A00" + "10" + "000102030405060708090A0B0C0D0E0F" + "000000");
        AccountPassword state = AccountGetPassword.ReadResult(body);
        Require(!state.HasPassword && !state.HasRecovery, "Wrong account.password flags.");
        Require(state.NewAlgo is PasswordKdfAlgoUnknown && state.NewSecureAlgo is SecurePasswordKdfAlgoUnknown,
            "Wrong required account.password algorithms.");
        Require(state.CurrentAlgo is null && state.SrpB is null && state.SrpId is null, "Absent password fields were decoded.");
        Require(state.SecureRandom.Length == 16 && state.SecureRandom[15] == 0x0F, "Wrong account.password secure_random.");

        var srp = new InputCheckPasswordSRP { SrpId = 5, A = [1, 2, 3, 4], M1 = [5, 6, 7, 8] };
        byte[] expected = Convert.FromHexString("82F07FD2" + "0500000000000000" + "04" + "01020304" + "000000" + "04" + "05060708" + "000000");
        Require(srp.EncodedSize() == expected.Length, "Wrong InputCheckPasswordSRP size.");
        Require(Encode(srp).AsSpan().SequenceEqual(expected), "Wrong InputCheckPasswordSRP bytes.");

        InputCheckPasswordSRPBase password = srp;
        Require(password.EncodedSize() == expected.Length, "Wrong polymorphic password size.");
        InputCheckPasswordSRPBase empty = new InputCheckPasswordEmpty();
        Require(empty.EncodedSize() == 4 && Encode(empty).AsSpan().SequenceEqual(Convert.FromHexString("58F68098")),
            "Wrong InputCheckPasswordEmpty encoding.");
    }

    private static void CheckResultVectors()
    {
        byte[] queue = Convert.FromHexString("15C4B51C" + "02000000" + "0100000000000000" + "FEFFFFFFFFFFFFFF");
        long[] ids = MessagesReceivedQueue.ReadResult(queue);
        Require(ids.Length == 2 && ids[0] == 1 && ids[1] == -2, "Wrong messages.receivedQueue result.");

        byte[] contactIds = Convert.FromHexString("15C4B51C" + "01000000" + "2A000000");
        int[] contacts = ContactsGetContactIDs.ReadResult(contactIds);
        Require(contacts.Length == 1 && contacts[0] == 42, "Wrong contacts.getContactIDs result.");

        byte[] transcription = Convert.FromHexString("15C4B51C" + "02000000" + "02656E00" + "02727500");
        string[] languages = MessagesGetTranscriptionLangs.ReadResult(transcription);
        Require(languages.Length == 2 && languages[0] == "en" && languages[1] == "ru",
            "Wrong messages.getTranscriptionLangs result.");

        byte[] badCount = Convert.FromHexString("15C4B51C" + "FFFFFF7F");
        Require(ThrowsInvalidData(() => MessagesReceivedQueue.ReadResult(badCount)), "Huge vector count was accepted.");
        byte[] impossible = Convert.FromHexString("15C4B51C" + "03000000" + "0100000000000000");
        Require(ThrowsInvalidData(() => MessagesReceivedQueue.ReadResult(impossible)),
            "Vector count that cannot fit the frame was accepted.");

        Require(AuthResetAuthorizations.ReadResult(Convert.FromHexString("B5757299")), "boolTrue result was rejected.");
        Require(!AuthResetAuthorizations.ReadResult(Convert.FromHexString("379779BC")), "boolFalse result was rejected.");
        Require(ThrowsInvalidData(() => AuthResetAuthorizations.ReadResult(Convert.FromHexString("EFBEADDE"))),
            "Unknown Bool result constructor was accepted.");
        Require(ThrowsInvalidData(() => AuthResetAuthorizations.ReadResult(Convert.FromHexString("B5757299")[..3])),
            "Truncated Bool result was accepted.");

        // DcOption encoding matches the hand-built config fixture prefix.
        var option = new DcOption
        {
            Ipv6 = true, MediaOnly = true, TcpoOnly = true, Cdn = true, Static = true, ThisPortOnly = true,
            Id = 2, IpAddress = "149.154.167.51", Port = 443, Secret = [.. Enumerable.Range(0, 16).Select(i => (byte)i)],
        };
        byte[] expectedOption = Convert.FromHexString(
            "0DA1B718" + "3F040000" + "02000000" + "0E" + "3134392E3135342E3136372E3531" + "00"
            + "BB010000" + "10" + "000102030405060708090A0B0C0D0E0F" + "000000");
        Require(option.EncodedSize() == expectedOption.Length, "Wrong dcOption size.");
        Require(Encode(option).AsSpan().SequenceEqual(expectedOption), "Wrong dcOption bytes.");
        Require(DcOption.Read(expectedOption).IpAddress == "149.154.167.51", "dcOption did not round-trip.");
    }

    private static void CheckUpdatesDecoding()
    {
        byte[] body = Convert.FromHexString(
            "4042AE74" + "15C4B51C00000000" + "15C4B51C00000000" + "15C4B51C00000000" + "01000000" + "02000000");
        UpdatesBase updates = UpdatesBase.Read(body);
        if (updates is not GrapeTD.Api.Schema.Updates value)
            throw new Exception("updates decoded to the wrong family member.");
        Require(value.UpdatesValue.Length == 0 && value.Users.Length == 0 && value.Chats.Length == 0,
            "Wrong updates vector contents.");
        Require(value.Date == 1 && value.Seq == 2, "Wrong updates date or seq.");
        Require(ThrowsInvalidData(() => UpdatesBase.Read(body.AsSpan(0, body.Length - 1))),
            "Truncated updates body was accepted.");

        var peer = new PeerUser { UserId = 5 };
        Require(PeerIdentityRoundTrip(peer), "peerUser did not decode as PeerUser.");
        byte[] unknownPeer = Convert.FromHexString("EFBEADDE" + "0500000000000000");
        Require(ThrowsInvalidData(() => Peer.Read(unknownPeer)), "Unknown Peer constructor was accepted.");
    }

    private static bool PeerIdentityRoundTrip(Peer peer) => Peer.Read(Encode(peer)) is PeerUser { UserId: 5 };

    private static void CheckInt256Requests()
    {
        byte[] key = [.. Enumerable.Range(0, 32).Select(i => (byte)(i * 7))];
        var join = new PhoneJoinGroupCall
        {
            Call = new InputGroupCall { Id = 1, AccessHash = 2 },
            JoinAs = new InputPeerSelf(),
            PublicKey = key,
            Block = [9, 9],
            Params = new DataJSON { Data = "{}" },
        };
        int size = join.Size();
        byte[] encoded = Encode(join);
        Require(encoded.Length == size, "int256 request size does not match its encoding.");
        int keyOffset = encoded.AsSpan().IndexOf(key);
        Require(keyOffset > 0, "int256 public key was not written verbatim.");
        Require(BinaryPrimitives.ReadUInt32LittleEndian(encoded.AsSpan(keyOffset - 4)) == 0x7DA07EC9,
            "int256 public key was written with a length prefix.");

        var shortKey = new PhoneJoinGroupCall
        {
            Call = new InputGroupCall { Id = 1, AccessHash = 2 },
            JoinAs = new InputPeerSelf(),
            PublicKey = [1, 2, 3],
            Block = [9, 9],
            Params = new DataJSON { Data = "{}" },
        };
        Require(ThrowsInvalidOperation(() => shortKey.Size()), "Short int256 was sized without complaint.");
        Require(ThrowsInvalidOperation(() => Encode(shortKey)), "Short int256 was written without complaint.");
    }

    private static void CheckDepthAndBounds()
    {
        byte[] shallow = NestedArrays(60);
        Require(JSONValueBase.Read(shallow) is JsonArray, "Nested JSONValue arrays did not decode.");

        byte[] deep = NestedArrays(70);
        Require(ThrowsInvalidData(() => JSONValueBase.Read(deep)), "Deep JSONValue nesting was accepted.");

        byte[] truncated = NestedArrays(60);
        Require(ThrowsInvalidData(() => JSONValueBase.Read(truncated.AsSpan(0, truncated.Length - 4))),
            "Truncated JSONValue nesting was accepted.");
    }

    private static byte[] NestedArrays(int depth)
    {
        byte[] current = Convert.FromHexString("687B6D3F");
        for (int level = 0; level < depth; ++level)
        {
            var next = new byte[12 + current.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(next, 0xF7444763);
            BinaryPrimitives.WriteUInt32LittleEndian(next.AsSpan(4), 0x1CB5C415);
            BinaryPrimitives.WriteInt32LittleEndian(next.AsSpan(8), 1);
            current.CopyTo(next.AsSpan(12));
            current = next;
        }
        return current;
    }

    private static void CheckEnvelope()
    {
        var init = new ApiConnectionInit(42, "d", "s", "v", "en", "", "ru");
        byte[] direct = ApiCodec.WriteGetConfig(42, "d", "s", "v", "en", "", "ru");
        byte[] typed = ApiRpc.WriteInitialQuery<HelpGetConfig, Config>(new HelpGetConfig(), init);
        Require(direct.AsSpan().SequenceEqual(typed), "ApiCodec.WriteGetConfig differs from the typed envelope.");
        Require(BinaryPrimitives.ReadUInt32LittleEndian(typed) == 0xDA9B0D0D, "Missing invokeWithLayer wrapper.");
        Require(BinaryPrimitives.ReadInt32LittleEndian(typed.AsSpan(4)) == ApiCodec.Layer, "Wrong API layer.");
        Require(BinaryPrimitives.ReadUInt32LittleEndian(typed.AsSpan(8)) == 0xC1CD5EA9, "Missing initConnection wrapper.");
        Require(BinaryPrimitives.ReadUInt32LittleEndian(typed.AsSpan(typed.Length - 4)) == 0xC4F9186B,
            "Missing nested help.getConfig query.");
        Require(new HelpGetConfig().Size() == 4, "help.getConfig must be a bare constructor.");

        IApiMethod generic = new AuthSendCode { PhoneNumber = "1", ApiHash = "h", Settings = new CodeSettings() };
        Require(generic.Name == "auth.sendCode" && generic.Size() > 4, "IApiMethod bridge lost the request metadata.");
        IApiMethod<MessagesMessagesBase> typedMethod = new MessagesGetHistory { Peer = new InputPeerSelf(), Limit = 1 };
        byte[] messagesBody = Convert.FromHexString(
            "EAE7731D" + "15C4B51C00000000" + "15C4B51C00000000" + "15C4B51C00000000" + "15C4B51C00000000");
        Require(typedMethod.Name == "messages.getHistory" && typedMethod.Decode(messagesBody) is MessagesMessages,
            "IApiMethod<TResult>.Decode is not usable through the interface.");
    }

    private static void CheckGenericWrappers()
    {
        var reset = new AuthResetAuthorizations();
        byte[] boolTrue = Convert.FromHexString("B5757299");
        byte[] boolFalse = Convert.FromHexString("379779BC");

        var takeout = new InvokeWithTakeout<bool> { TakeoutId = 42, Query = reset };
        byte[] expectedTakeout = Convert.FromHexString("2EFDA9AC" + "2A00000000000000" + "1A0DAB9F");
        Require(takeout.Name == "invokeWithTakeout", "Wrong invokeWithTakeout name.");
        Require(takeout.ConstructorId == 0xACA9FD2E, "Wrong invokeWithTakeout constructor.");
        Require(takeout.Size() == expectedTakeout.Length, "Wrong invokeWithTakeout size.");
        Require(Encode(takeout).AsSpan().SequenceEqual(expectedTakeout), "Wrong invokeWithTakeout bytes.");
        Require(takeout.Decode(boolTrue), "invokeWithTakeout did not delegate a true result.");
        Require(!takeout.Decode(boolFalse), "invokeWithTakeout did not delegate a false result.");
        Require(ThrowsInvalidData(() => takeout.Decode(Convert.FromHexString("EFBEADDE"))),
            "invokeWithTakeout accepted an unknown nested result.");
        IApiMethod<bool> typed = takeout;
        Require(typed.Decode(boolTrue), "IApiMethod<TResult> bridge lost the wrapper decoder.");

        var init = new InitConnection<bool>
        {
            ApiId = 42,
            DeviceModel = "d",
            SystemVersion = "s",
            AppVersion = "v",
            SystemLangCode = "en",
            LangPack = "",
            LangCode = "ru",
            Query = new InvokeWithTakeout<bool> { TakeoutId = 42, Query = reset },
        };
        var nested = new InvokeWithLayer<bool> { Layer = 234, Query = init };
        byte[] expectedNested = Convert.FromHexString(
            "0D0D9BDA" + "EA000000"
            + "A95ECDC1" + "00000000" + "2A000000" + "01640000" + "01730000" + "01760000" + "02656E00"
            + "00000000" + "02727500"
            + "2EFDA9AC" + "2A00000000000000" + "1A0DAB9F");
        Require(nested.Size() == expectedNested.Length, "Wrong nested generic wrapper size.");
        Require(Encode(nested).AsSpan().SequenceEqual(expectedNested), "Wrong nested generic wrapper bytes.");
        Require(nested.Decode(boolTrue), "Nested generic wrappers did not delegate the result decoder.");
        IApiMethod bridge = nested;
        Require(bridge.Name == "invokeWithLayer" && bridge.Size() == expectedNested.Length,
            "IApiMethod bridge lost nested wrapper metadata.");

        // All 11 pinned Layer 234 wrappers share one shape: prefix fields, a required nested query,
        // and a decoder delegated to that query at any nesting depth.
        var wrappers = new (IApiMethod<bool> Method, string Name, uint Id)[]
        {
            (new InvokeAfterMsg<bool> { MsgId = 1, Query = reset }, "invokeAfterMsg", 0xCB9F372D),
            (new InvokeAfterMsgs<bool> { MsgIds = [1, 2], Query = reset }, "invokeAfterMsgs", 0x3DC4B4F0),
            (new InitConnection<bool>
            {
                ApiId = 1, DeviceModel = "", SystemVersion = "", AppVersion = "", SystemLangCode = "",
                LangPack = "", LangCode = "", Query = reset,
            }, "initConnection", 0xC1CD5EA9),
            (new InvokeWithLayer<bool> { Layer = 1, Query = reset }, "invokeWithLayer", 0xDA9B0D0D),
            (new InvokeWithoutUpdates<bool> { Query = reset }, "invokeWithoutUpdates", 0xBF9459B7),
            (new InvokeWithMessagesRange<bool>
            {
                Range = new MessageRange { MinId = 1, MaxId = 2 }, Query = reset,
            }, "invokeWithMessagesRange", 0x365275F2),
            (new InvokeWithTakeout<bool> { TakeoutId = 1, Query = reset }, "invokeWithTakeout", 0xACA9FD2E),
            (new InvokeWithBusinessConnection<bool> { ConnectionId = "c", Query = reset },
                "invokeWithBusinessConnection", 0xDD289F8E),
            (new InvokeWithGooglePlayIntegrity<bool> { Nonce = "n", Token = "t", Query = reset },
                "invokeWithGooglePlayIntegrity", 0x1DF92984),
            (new InvokeWithApnsSecret<bool> { Nonce = "n", Secret = "s", Query = reset },
                "invokeWithApnsSecret", 0x0DAE54F8),
            (new InvokeWithReCaptcha<bool> { Token = "t", Query = reset }, "invokeWithReCaptcha", 0xADBB0F94),
        };
        foreach (var (method, name, id) in wrappers)
        {
            Require(method.Name == name, "Wrong wrapper name " + method.Name + ".");
            Require(method.ConstructorId == id, "Wrong wrapper constructor for " + name + ".");
            Require(method.Size() > 4, "Wrapper " + name + " has no nested query size.");
            Require(method.Decode(boolTrue), "Wrapper " + name + " did not delegate its result decoder.");
        }
    }

    private static void CheckSharedFlags()
    {
        var widget = new MessageMediaWidget
        {
            Width = 3,
            Height = 4,
            Payload = [9],
            PublicData = "x",
            PublicDataHash = 7,
        };
        byte[] expectedWidget = Convert.FromHexString(
            "14F23822" + "08000000" + "03000000" + "04000000" + "01090000" + "01780000" + "0700000000000000");
        Require(widget.EncodedSize() == expectedWidget.Length, "Wrong messageMediaWidget size.");
        Require(Encode(widget).AsSpan().SequenceEqual(expectedWidget), "Wrong messageMediaWidget bytes.");
        Require(MessageMediaBase.Read(expectedWidget) is MessageMediaWidget
            { PublicData: "x", PublicDataHash: 7, Width: 3, Height: 4, Payload.Length: 1 },
            "messageMediaWidget did not round-trip its shared flag.");
        Require(ThrowsInvalidOperation(() => new MessageMediaWidget { PublicData = "x" }.EncodedSize()),
            "messageMediaWidget accepted public_data without public_data_hash.");
        Require(ThrowsInvalidOperation(() => Encode(new MessageMediaWidget { PublicDataHash = 1 })),
            "messageMediaWidget accepted public_data_hash without public_data.");

        var plainWidget = new MessageMediaWidget { Width = 1, Height = 1, Payload = [1, 2] };
        byte[] plainBytes = Encode(plainWidget);
        Require(BinaryPrimitives.ReadUInt32LittleEndian(plainBytes.AsSpan(4)) == 0,
            "messageMediaWidget set a shared flag without either payload.");
        Require(MessageMediaBase.Read(plainBytes) is MessageMediaWidget { PublicData: null, PublicDataHash: null },
            "messageMediaWidget invented a shared flag on decode.");

        var stream = new InputGroupCallStream
        {
            Call = new InputGroupCall { Id = 1, AccessHash = 2 },
            TimeMs = 3,
            Scale = 4,
            VideoChannel = 5,
            VideoQuality = 6,
        };
        byte[] expectedStream = Convert.FromHexString(
            "2AA99805" + "01000000" + "0F84AAD8" + "0100000000000000" + "0200000000000000"
            + "0300000000000000" + "04000000" + "05000000" + "06000000");
        Require(stream.EncodedSize() == expectedStream.Length, "Wrong inputGroupCallStream size.");
        Require(Encode(stream).AsSpan().SequenceEqual(expectedStream), "Wrong inputGroupCallStream bytes.");
        Require(InputFileLocationBase.Read(expectedStream) is InputGroupCallStream
            { VideoChannel: 5, VideoQuality: 6, Scale: 4, TimeMs: 3 },
            "inputGroupCallStream did not round-trip its shared flag.");
        Require(ThrowsInvalidOperation(() => new InputGroupCallStream { VideoChannel = 5 }.EncodedSize()),
            "inputGroupCallStream accepted video_channel without video_quality.");
        Require(ThrowsInvalidOperation(() => Encode(new InputGroupCallStream { VideoQuality = 6 })),
            "inputGroupCallStream accepted video_quality without video_channel.");

        var replies = new MessageReplies { Comments = true, Replies = 1, RepliesPts = 2, ChannelId = 5 };
        byte[] expectedReplies = Convert.FromHexString(
            "C20FD683" + "01000000" + "01000000" + "02000000" + "0500000000000000");
        Require(replies.EncodedSize() == expectedReplies.Length, "Wrong messageReplies size.");
        Require(Encode(replies).AsSpan().SequenceEqual(expectedReplies), "Wrong messageReplies bytes.");
        Require(MessageReplies.Read(expectedReplies) is { Comments: true, ChannelId: 5, Replies: 1, RepliesPts: 2 },
            "messageReplies did not round-trip its true marker and payload.");
        Require(ThrowsInvalidOperation(() => new MessageReplies { Comments = true }.EncodedSize()),
            "messageReplies accepted comments without channel_id.");
        Require(ThrowsInvalidOperation(() => Encode(new MessageReplies { ChannelId = 5 })),
            "messageReplies accepted channel_id without the comments marker.");

        var join = new PhoneJoinGroupCall
        {
            Call = new InputGroupCall { Id = 1, AccessHash = 2 },
            JoinAs = new InputPeerSelf(),
            PublicKey = [.. Enumerable.Range(0, 32).Select(index => (byte)index)],
            Params = new DataJSON { Data = "{}" },
        };
        Require(ThrowsInvalidOperation(() => join.Size()),
            "phone.joinGroupCall accepted its shared flag without block.");
        Require(ThrowsInvalidOperation(() => Encode(join)),
            "phone.joinGroupCall wrote its shared flag without block.");
    }

    private static byte[] Encode(IApiMethod method)
    {
        byte[] buffer = new byte[method.Size()];
        var writer = new TlWriter(buffer);
        method.Write(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from Size() for " + method.Name + ".");
        return buffer;
    }

    private static byte[] Encode(Config value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for Config.");
        return buffer;
    }

    private static byte[] Encode(DcOption value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for DcOption.");
        return buffer;
    }

    private static byte[] Encode(MessageMediaWidget value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for MessageMediaWidget.");
        return buffer;
    }

    private static byte[] Encode(InputGroupCallStream value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for InputGroupCallStream.");
        return buffer;
    }

    private static byte[] Encode(MessageReplies value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for MessageReplies.");
        return buffer;
    }

    private static byte[] Encode(InputCheckPasswordSRP value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for InputCheckPasswordSRP.");
        return buffer;
    }

    private static byte[] Encode(InputCheckPasswordSRPBase value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for the password family.");
        return buffer;
    }

    private static byte[] Encode(Peer value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for Peer.");
        return buffer;
    }

    private static byte[] Encode(AuthSentCodeSuccess value)
    {
        byte[] buffer = new byte[value.EncodedSize()];
        var writer = new TlWriter(buffer);
        value.Encode(ref writer);
        Require(writer.Written == buffer.Length, "Writer length differs from EncodedSize() for auth.sentCodeSuccess.");
        return buffer;
    }

    private static bool ThrowsInvalidData(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (InvalidDataException)
        {
            return true;
        }
    }

    private static bool ThrowsInvalidOperation(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }
}
