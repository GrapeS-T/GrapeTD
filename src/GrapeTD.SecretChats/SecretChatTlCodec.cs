using GrapeTD.Tl;

namespace GrapeTD.SecretChats;

/// <summary>
/// Hand-written codec for the pinned end-to-end schema (<c>schemas/secret/secret_api.tl</c>, layer 144).
/// Inbound decoding accepts every constructor declared in that file so old peers keep working; outbound
/// encoding selects the newest constructor the peer's layer allows and never silently drops a field.
/// </summary>
public static class SecretChatTlCodec
{
    private const uint VectorId = 0x1CB5C415;
    private const uint TrueId = 0x997275B5;

    private const uint DecryptedMessageLayerId = 0x1BE31789;
    private const uint DecryptedMessageId = 0x91CC4674;
    private const uint DecryptedMessage46Id = 0x36B091DE;
    private const uint DecryptedMessage23Id = 0x204D3878;
    private const uint DecryptedMessage8Id = 0x1F814F1F;
    private const uint DecryptedMessageServiceId = 0x73164160;
    private const uint DecryptedMessageService8Id = 0xAA48327D;

    private const uint MediaEmptyId = 0x089F5C4A;
    private const uint MediaPhoto8Id = 0x32798A8C;
    private const uint MediaVideo8Id = 0x4CEE6EF3;
    private const uint MediaGeoPointId = 0x35480A59;
    private const uint MediaContactId = 0x588A0A97;
    private const uint MediaDocument8Id = 0xB095434B;
    private const uint MediaAudio8Id = 0x6080758F;
    private const uint MediaVideo23Id = 0x524A415D;
    private const uint MediaAudioId = 0x57E0A9CB;
    private const uint MediaPhotoId = 0xF1FA8D78;
    private const uint MediaVideoId = 0x970C8C0E;
    private const uint MediaDocument46Id = 0x7AFE8AE2;
    private const uint MediaDocumentId = 0x6ABD9782;
    private const uint MediaVenueId = 0x8A0DF56F;
    private const uint MediaWebPageId = 0xE50511D8;
    private const uint MediaExternalDocumentId = 0xFA95B0DD;

    private const uint ActionSetTtlId = 0xA1733AEC;
    private const uint ActionReadMessagesId = 0x0C4F40BE;
    private const uint ActionDeleteMessagesId = 0x65614304;
    private const uint ActionScreenshotMessagesId = 0x8AC1F475;
    private const uint ActionFlushHistoryId = 0x6719E45C;
    private const uint ActionResendId = 0x511110B0;
    private const uint ActionNotifyLayerId = 0xF3048883;
    private const uint ActionTypingId = 0xCCB27641;
    private const uint ActionRequestKeyId = 0xF3C9611B;
    private const uint ActionAcceptKeyId = 0x6FE1735B;
    private const uint ActionAbortKeyId = 0xDD05EC6B;
    private const uint ActionCommitKeyId = 0xEC2E0B9B;
    private const uint ActionNoopId = 0xA82FDD63;

    private const uint AttributeImageSizeId = 0x6C37C15C;
    private const uint AttributeAnimatedId = 0x11B58939;
    private const uint AttributeSticker23Id = 0xFB0A5727;
    private const uint AttributeVideo23Id = 0x5910CCCB;
    private const uint AttributeAudio23Id = 0x051448E5;
    private const uint AttributeFilenameId = 0x15590068;
    private const uint AttributeStickerId = 0x3A556302;
    private const uint AttributeAudioId = 0x9852F9C6;
    private const uint AttributeVideoId = 0x0EF02CE6;
    private const uint AttributeAudio45Id = 0xDED218E0;

    private const uint EntityUnknownId = 0xBB92BA95;
    private const uint EntityMentionId = 0xFA04579D;
    private const uint EntityHashtagId = 0x6F635B0D;
    private const uint EntityBotCommandId = 0x6CEF8AC7;
    private const uint EntityUrlId = 0x6ED02538;
    private const uint EntityEmailId = 0x64E475C2;
    private const uint EntityBoldId = 0xBD610BC9;
    private const uint EntityItalicId = 0x826F8B60;
    private const uint EntityCodeId = 0x28A20571;
    private const uint EntityPreId = 0x73924BE0;
    private const uint EntityTextUrlId = 0x76A6D327;
    private const uint EntityMentionNameId = 0x352DCA58;
    private const uint EntityPhoneId = 0x9B69E34B;
    private const uint EntityCashtagId = 0x4C4E743F;
    private const uint EntityBankCardId = 0x761E6AF4;
    private const uint EntityUnderlineId = 0x9C4E7E8B;
    private const uint EntityStrikeId = 0xBF0693D4;
    private const uint EntityBlockquoteId = 0x020DF5D0;
    private const uint EntitySpoilerId = 0x32CA960F;
    private const uint EntityCustomEmojiId = 0xC8CF05F8;

    private const uint PhotoSizeEmptyId = 0x0E17E23C;
    private const uint PhotoSizeId = 0x77BFB61B;
    private const uint PhotoCachedSizeId = 0xE9A734FA;
    private const uint FileLocationUnavailableId = 0x7C596B46;
    private const uint FileLocationId = 0x53D69076;

    private const uint StickerSetEmptyId = 0xFFB62B95;
    private const uint StickerSetShortNameId = 0x861CC8A0;

    private const uint TypingId = 0x16BF744E;
    private const uint CancelId = 0xFD5EC8F5;
    private const uint RecordVideoId = 0xA187D66F;
    private const uint UploadVideoId = 0x92042FF7;
    private const uint RecordAudioId = 0xD52F73F7;
    private const uint UploadAudioId = 0xE6AC8A6F;
    private const uint UploadPhotoId = 0x990A3C1A;
    private const uint UploadDocumentId = 0x8FAEE98E;
    private const uint GeoLocationId = 0x176F8BA1;
    private const uint ChooseContactId = 0x628CBC6F;
    private const uint RecordRoundId = 0x88F27FBC;
    private const uint UploadRoundId = 0xBB718624;

    private const int TextFlagReplyTo = 1 << 3;
    private const int TextFlagEntities = 1 << 7;
    private const int TextFlagMedia = 1 << 9;
    private const int TextFlagViaBot = 1 << 11;
    private const int TextFlagSilent = 1 << 5;
    private const int TextFlagGrouped = 1 << 17;

    /// <summary>Encodes a complete <c>decryptedMessageLayer</c> with the constructors allowed by <paramref name="capabilities"/>.</summary>
    public static byte[] EncodeLayer(DecryptedMessageLayer layer, SecretChatCapabilities capabilities)
    {
        ArgumentNullException.ThrowIfNull(layer);
        if (layer.Layer != capabilities.OutgoingLayer)
            throw new ArgumentException(
                $"Layer {layer.Layer} does not match the negotiated outgoing layer {capabilities.OutgoingLayer}.",
                nameof(layer));
        if (layer.RandomBytes.Length == 0 || layer.RandomBytes.Length > 256)
            throw new ArgumentException("decryptedMessageLayer random_bytes must contain 1 to 256 bytes.", nameof(layer));
        if (layer.InSeqNo < 0 || layer.OutSeqNo < 0)
            throw new ArgumentException("Sequence numbers must be non-negative.", nameof(layer));

        var writer = new TlBuilder();
        writer.WriteUInt32(DecryptedMessageLayerId);
        writer.WriteBytes(layer.RandomBytes);
        writer.WriteInt32(layer.Layer);
        writer.WriteInt32(layer.InSeqNo);
        writer.WriteInt32(layer.OutSeqNo);
        WriteMessage(writer, layer.Message, capabilities);
        return writer.ToArray();
    }

    /// <summary>Decodes a complete <c>decryptedMessageLayer</c> plaintext.</summary>
    public static DecryptedMessageLayer DecodeLayer(ReadOnlySpan<byte> plaintext)
    {
        var reader = new TlReader(plaintext);
        if (reader.ReadUInt32() != DecryptedMessageLayerId)
            throw new InvalidDataException("Secret chat plaintext is not a decryptedMessageLayer.");
        byte[] randomBytes = reader.ReadBytes();
        int layer = reader.ReadInt32();
        int inSeqNo = reader.ReadInt32();
        int outSeqNo = reader.ReadInt32();
        if (layer is < 1 or > 10_000)
            throw new InvalidDataException($"Secret chat layer {layer} is out of range.");
        if (inSeqNo < 0 || outSeqNo < 0)
            throw new InvalidDataException("Secret chat sequence numbers are negative.");
        SecretMessageContent message;
        try
        {
            message = ReadMessage(ref reader);
            reader.RequireEnd();
        }
        catch (InvalidDataException) when (layer > SecretChatLayers.Current)
        {
            // The peer advertises a newer layer; an unknown constructor must not stall the sequence.
            message = new SecretUnknownContent { RandomId = 0 };
        }
        return new DecryptedMessageLayer(randomBytes, layer, inSeqNo, outSeqNo, message);
    }

    /// <summary>Encodes one boxed service action, for example to test a single action in isolation.</summary>
    public static byte[] EncodeAction(SecretServiceAction action, SecretChatCapabilities capabilities)
    {
        ArgumentNullException.ThrowIfNull(action);
        var writer = new TlBuilder();
        WriteAction(writer, action, capabilities);
        return writer.ToArray();
    }

    /// <summary>Decodes one boxed service action and requires the whole body.</summary>
    public static SecretServiceAction DecodeAction(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        SecretServiceAction action = ReadAction(ref reader, new SecretChatCapabilities(SecretChatLayers.Current));
        reader.RequireEnd();
        return action;
    }

    private static void WriteMessage(TlBuilder writer, SecretMessageContent message, SecretChatCapabilities capabilities)
    {
        switch (message)
        {
            case SecretTextContent text:
                WriteTextMessage(writer, text, capabilities);
                break;
            case SecretServiceContent service:
                writer.WriteUInt32(DecryptedMessageServiceId);
                writer.WriteInt64(service.RandomId);
                WriteAction(writer, service.Action, capabilities);
                break;
            default:
                throw new ArgumentException($"Unsupported secret message type {message.GetType()}.", nameof(message));
        }
    }

    private static void WriteTextMessage(TlBuilder writer, SecretTextContent message, SecretChatCapabilities capabilities)
    {
        if (message.TtlSeconds < 0)
            throw new ArgumentException("Message TTL cannot be negative.", nameof(message));
        if (!capabilities.SupportsEntities && message.Entities is { Count: > 0 })
            throw new SecretChatCapabilityException("The peer does not support message entities.", 46, capabilities.EffectivePeerLayer);
        if (!capabilities.SupportsEntities && (message.ViaBotName is not null || message.ReplyToRandomId is not null))
            throw new SecretChatCapabilityException("The peer does not support replies or via-bot names.", 46, capabilities.EffectivePeerLayer);
        if (message.Silent && capabilities.OutgoingLayer < SecretChatLayers.Mtproto2)
            throw new SecretChatCapabilityException("The peer does not support silent messages.", SecretChatLayers.Mtproto2, capabilities.EffectivePeerLayer);
        if (message.GroupedId is not null && capabilities.OutgoingLayer < SecretChatLayers.Mtproto2)
            throw new SecretChatCapabilityException("The peer does not support albums.", SecretChatLayers.Mtproto2, capabilities.EffectivePeerLayer);

        int flags = 0;
        if (message.Silent)
            flags |= TextFlagSilent;
        if (message.Media is not null)
            flags |= TextFlagMedia;
        if (message.Entities is not null)
            flags |= TextFlagEntities;
        if (message.ViaBotName is not null)
            flags |= TextFlagViaBot;
        if (message.ReplyToRandomId is not null)
            flags |= TextFlagReplyTo;
        if (message.GroupedId is not null)
            flags |= TextFlagGrouped;

        writer.WriteUInt32(DecryptedMessageId);
        writer.WriteInt32(flags);
        writer.WriteInt64(message.RandomId);
        writer.WriteInt32(message.TtlSeconds);
        writer.WriteString(message.Text);
        if (message.Media is not null)
            WriteMedia(writer, message.Media, capabilities);
        if (message.Entities is not null)
            WriteEntityVector(writer, message.Entities, capabilities);
        if (message.ViaBotName is not null)
            writer.WriteString(message.ViaBotName);
        if (message.ReplyToRandomId is not null)
            writer.WriteInt64(message.ReplyToRandomId.Value);
        if (message.GroupedId is not null)
            writer.WriteInt64(message.GroupedId.Value);
    }

    private static SecretMessageContent ReadMessage(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        switch (constructor)
        {
            case DecryptedMessageId:
                return ReadText73(ref reader);
            case DecryptedMessage46Id:
                return ReadText46(ref reader);
            case DecryptedMessage23Id:
                return ReadText23(ref reader);
            case DecryptedMessage8Id:
                return ReadText8(ref reader);
            case DecryptedMessageServiceId:
                return new SecretServiceContent
                {
                    RandomId = reader.ReadInt64(),
                    Action = ReadAction(ref reader, new SecretChatCapabilities(SecretChatLayers.Current)),
                };
            case DecryptedMessageService8Id:
            {
                long randomId = reader.ReadInt64();
                _ = reader.ReadBytes();
                return new SecretServiceContent
                {
                    RandomId = randomId,
                    Action = ReadAction(ref reader, new SecretChatCapabilities(SecretChatLayers.Current)),
                };
            }
            default:
                throw new InvalidDataException($"Unknown secret message constructor 0x{constructor:X8}.");
        }
    }

    private static SecretTextContent ReadText73(ref TlReader reader)
    {
        int flags = reader.ReadInt32();
        long randomId = reader.ReadInt64();
        int ttl = reader.ReadInt32();
        string text = reader.ReadString();
        SecretMedia? media = (flags & TextFlagMedia) != 0 ? ReadMedia(ref reader) : null;
        IReadOnlyList<SecretMessageEntity>? entities = (flags & TextFlagEntities) != 0 ? ReadEntityVector(ref reader) : null;
        string? viaBot = (flags & TextFlagViaBot) != 0 ? reader.ReadString() : null;
        long? replyTo = (flags & TextFlagReplyTo) != 0 ? reader.ReadInt64() : null;
        long? groupedId = (flags & TextFlagGrouped) != 0 ? reader.ReadInt64() : null;
        return new SecretTextContent
        {
            RandomId = randomId,
            TtlSeconds = ttl,
            Text = text,
            Media = media,
            Entities = entities,
            ViaBotName = viaBot,
            ReplyToRandomId = replyTo,
            GroupedId = groupedId,
            Silent = (flags & TextFlagSilent) != 0,
        };
    }

    private static SecretTextContent ReadText46(ref TlReader reader)
    {
        int flags = reader.ReadInt32();
        long randomId = reader.ReadInt64();
        int ttl = reader.ReadInt32();
        string text = reader.ReadString();
        SecretMedia? media = (flags & TextFlagMedia) != 0 ? ReadMedia(ref reader) : null;
        IReadOnlyList<SecretMessageEntity>? entities = (flags & TextFlagEntities) != 0 ? ReadEntityVector(ref reader) : null;
        string? viaBot = (flags & TextFlagViaBot) != 0 ? reader.ReadString() : null;
        long? replyTo = (flags & TextFlagReplyTo) != 0 ? reader.ReadInt64() : null;
        return new SecretTextContent
        {
            RandomId = randomId,
            TtlSeconds = ttl,
            Text = text,
            Media = media,
            Entities = entities,
            ViaBotName = viaBot,
            ReplyToRandomId = replyTo,
        };
    }

    private static SecretTextContent ReadText23(ref TlReader reader)
    {
        long randomId = reader.ReadInt64();
        int ttl = reader.ReadInt32();
        string text = reader.ReadString();
        SecretMedia media = ReadMedia(ref reader);
        return new SecretTextContent { RandomId = randomId, TtlSeconds = ttl, Text = text, Media = media };
    }

    private static SecretTextContent ReadText8(ref TlReader reader)
    {
        long randomId = reader.ReadInt64();
        _ = reader.ReadBytes();
        string text = reader.ReadString();
        SecretMedia media = ReadMedia(ref reader);
        return new SecretTextContent { RandomId = randomId, Text = text, Media = media };
    }

    private static void WriteMedia(TlBuilder writer, SecretMedia media, SecretChatCapabilities capabilities)
    {
        int peer = capabilities.EffectivePeerLayer;
        switch (media)
        {
            case SecretEmptyMedia:
                writer.WriteUInt32(MediaEmptyId);
                return;
            case SecretGeoPointMedia geo:
                writer.WriteUInt32(MediaGeoPointId);
                writer.WriteDouble(geo.Latitude);
                writer.WriteDouble(geo.Longitude);
                return;
            case SecretContactMedia contact:
                writer.WriteUInt32(MediaContactId);
                writer.WriteString(contact.PhoneNumber);
                writer.WriteString(contact.FirstName);
                writer.WriteString(contact.LastName);
                writer.WriteInt32(contact.UserId);
                return;
            case SecretVenueMedia venue:
                writer.WriteUInt32(MediaVenueId);
                writer.WriteDouble(venue.Latitude);
                writer.WriteDouble(venue.Longitude);
                writer.WriteString(venue.Title);
                writer.WriteString(venue.Address);
                writer.WriteString(venue.Provider);
                writer.WriteString(venue.VenueId);
                return;
            case SecretWebPageMedia webPage:
                writer.WriteUInt32(MediaWebPageId);
                writer.WriteString(webPage.Url);
                return;
            case SecretExternalDocumentMedia external:
                writer.WriteUInt32(MediaExternalDocumentId);
                writer.WriteInt64(external.Id);
                writer.WriteInt64(external.AccessHash);
                writer.WriteInt32(external.Date);
                writer.WriteString(external.MimeType);
                writer.WriteInt32(external.Size);
                WritePhotoSize(writer, external.Thumb);
                writer.WriteInt32(external.DcId);
                WriteAttributeVector(writer, external.Attributes, capabilities);
                return;
            case SecretPhotoMedia photo:
                RequirePeer(peer, 46, "Photo media");
                RequireKey(photo.Key, photo.Iv, "photo");
                writer.WriteUInt32(MediaPhotoId);
                writer.WriteBytes(photo.Thumb);
                writer.WriteInt32(photo.ThumbWidth);
                writer.WriteInt32(photo.ThumbHeight);
                writer.WriteInt32(photo.Width);
                writer.WriteInt32(photo.Height);
                writer.WriteInt32(photo.Size);
                writer.WriteBytes(photo.Key);
                writer.WriteBytes(photo.Iv);
                writer.WriteString(photo.Caption);
                return;
            case SecretVideoMedia video:
                RequirePeer(peer, 46, "Video media");
                RequireKey(video.Key, video.Iv, "video");
                writer.WriteUInt32(MediaVideoId);
                writer.WriteBytes(video.Thumb);
                writer.WriteInt32(video.ThumbWidth);
                writer.WriteInt32(video.ThumbHeight);
                writer.WriteInt32(video.Duration);
                writer.WriteString(video.MimeType);
                writer.WriteInt32(video.Width);
                writer.WriteInt32(video.Height);
                writer.WriteInt32(video.Size);
                writer.WriteBytes(video.Key);
                writer.WriteBytes(video.Iv);
                writer.WriteString(video.Caption);
                return;
            case SecretAudioMedia audio:
                RequirePeer(peer, 23, "Audio media");
                RequireKey(audio.Key, audio.Iv, "audio");
                writer.WriteUInt32(MediaAudioId);
                writer.WriteInt32(audio.Duration);
                writer.WriteString(audio.MimeType);
                writer.WriteInt32(audio.Size);
                writer.WriteBytes(audio.Key);
                writer.WriteBytes(audio.Iv);
                return;
            case SecretDocumentMedia document:
                RequirePeer(peer, 46, "Document media");
                RequireKey(document.Key, document.Iv, "document");
                if (peer >= SecretChatLayers.BigFiles)
                {
                    writer.WriteUInt32(MediaDocumentId);
                    writer.WriteBytes(document.Thumb);
                    writer.WriteInt32(document.ThumbWidth);
                    writer.WriteInt32(document.ThumbHeight);
                    writer.WriteString(document.MimeType);
                    writer.WriteInt64(document.Size);
                    writer.WriteBytes(document.Key);
                    writer.WriteBytes(document.Iv);
                    WriteAttributeVector(writer, document.Attributes, capabilities);
                    writer.WriteString(document.Caption);
                }
                else
                {
                    if (document.Size is < int.MinValue or > int.MaxValue)
                        throw new SecretChatCapabilityException(
                            "The peer cannot receive a document larger than 2 GiB.", SecretChatLayers.BigFiles, peer);
                    writer.WriteUInt32(MediaDocument46Id);
                    writer.WriteBytes(document.Thumb);
                    writer.WriteInt32(document.ThumbWidth);
                    writer.WriteInt32(document.ThumbHeight);
                    writer.WriteString(document.MimeType);
                    writer.WriteInt32((int)document.Size);
                    writer.WriteBytes(document.Key);
                    writer.WriteBytes(document.Iv);
                    WriteAttributeVector(writer, document.Attributes, capabilities);
                    writer.WriteString(document.Caption);
                }
                return;
            default:
                throw new ArgumentException($"Unsupported secret media type {media.GetType()}.", nameof(media));
        }
    }

    private static SecretMedia ReadMedia(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        switch (constructor)
        {
            case MediaEmptyId:
                return new SecretEmptyMedia();
            case MediaGeoPointId:
                return new SecretGeoPointMedia(reader.ReadDouble(), reader.ReadDouble());
            case MediaContactId:
                return new SecretContactMedia(
                    reader.ReadString(), reader.ReadString(), reader.ReadString(), reader.ReadInt32());
            case MediaVenueId:
                return new SecretVenueMedia(
                    reader.ReadDouble(), reader.ReadDouble(), reader.ReadString(), reader.ReadString(),
                    reader.ReadString(), reader.ReadString());
            case MediaWebPageId:
                return new SecretWebPageMedia(reader.ReadString());
            case MediaExternalDocumentId:
                return new SecretExternalDocumentMedia(
                    reader.ReadInt64(), reader.ReadInt64(), reader.ReadInt32(), reader.ReadString(), reader.ReadInt32(),
                    ReadPhotoSize(ref reader), reader.ReadInt32(),
                    ReadAttributeVector(ref reader));
            case MediaPhotoId:
                return new SecretPhotoMedia(
                    reader.ReadBytes(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(),
                    reader.ReadInt32(), reader.ReadBytes(), reader.ReadBytes(), reader.ReadString());
            case MediaPhoto8Id:
                return new SecretPhotoMedia(
                    reader.ReadBytes(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(),
                    reader.ReadInt32(), reader.ReadBytes(), reader.ReadBytes(), string.Empty);
            case MediaVideoId:
                return new SecretVideoMedia(
                    reader.ReadBytes(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadString(),
                    reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadBytes(), reader.ReadBytes(),
                    reader.ReadString());
            case MediaVideo23Id:
                return new SecretVideoMedia(
                    reader.ReadBytes(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadString(),
                    reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadBytes(), reader.ReadBytes(),
                    string.Empty);
            case MediaVideo8Id:
                return new SecretVideoMedia(
                    reader.ReadBytes(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), string.Empty,
                    reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadBytes(), reader.ReadBytes(),
                    string.Empty);
            case MediaAudioId:
                return new SecretAudioMedia(
                    reader.ReadInt32(), reader.ReadString(), reader.ReadInt32(), reader.ReadBytes(), reader.ReadBytes());
            case MediaAudio8Id:
                return new SecretAudioMedia(
                    reader.ReadInt32(), string.Empty, reader.ReadInt32(), reader.ReadBytes(), reader.ReadBytes());
            case MediaDocumentId:
                return new SecretDocumentMedia(
                    reader.ReadBytes(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadString(), reader.ReadInt64(),
                    reader.ReadBytes(), reader.ReadBytes(), ReadAttributeVector(ref reader), reader.ReadString());
            case MediaDocument46Id:
                return new SecretDocumentMedia(
                    reader.ReadBytes(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadString(), reader.ReadInt32(),
                    reader.ReadBytes(), reader.ReadBytes(), ReadAttributeVector(ref reader), reader.ReadString());
            case MediaDocument8Id:
            {
                byte[] thumb = reader.ReadBytes();
                int thumbWidth = reader.ReadInt32();
                int thumbHeight = reader.ReadInt32();
                string fileName = reader.ReadString();
                string mimeType = reader.ReadString();
                int size = reader.ReadInt32();
                byte[] key = reader.ReadBytes();
                byte[] iv = reader.ReadBytes();
                return new SecretDocumentMedia(
                    thumb, thumbWidth, thumbHeight, mimeType, size, key, iv,
                    [new DocumentFilenameAttribute(fileName)], string.Empty);
            }
            default:
                throw new InvalidDataException($"Unknown secret media constructor 0x{constructor:X8}.");
        }
    }

    private static void WriteAction(TlBuilder writer, SecretServiceAction action, SecretChatCapabilities capabilities)
    {
        switch (action)
        {
            case SecretSetMessageTtlAction ttl:
                writer.WriteUInt32(ActionSetTtlId);
                writer.WriteInt32(ttl.TtlSeconds);
                return;
            case SecretReadMessagesAction read:
                writer.WriteUInt32(ActionReadMessagesId);
                WriteLongVector(writer, read.RandomIds);
                return;
            case SecretDeleteMessagesAction delete:
                writer.WriteUInt32(ActionDeleteMessagesId);
                WriteLongVector(writer, delete.RandomIds);
                return;
            case SecretScreenshotMessagesAction screenshot:
                writer.WriteUInt32(ActionScreenshotMessagesId);
                WriteLongVector(writer, screenshot.RandomIds);
                return;
            case SecretFlushHistoryAction:
                writer.WriteUInt32(ActionFlushHistoryId);
                return;
            case SecretResendAction resend:
                if (resend.StartSeqNo < 0 || resend.EndSeqNo < resend.StartSeqNo)
                    throw new ArgumentException("Resend range is invalid.", nameof(action));
                writer.WriteUInt32(ActionResendId);
                writer.WriteInt32(resend.StartSeqNo);
                writer.WriteInt32(resend.EndSeqNo);
                return;
            case SecretNotifyLayerAction notify:
                writer.WriteUInt32(ActionNotifyLayerId);
                writer.WriteInt32(notify.Layer);
                return;
            case SecretTypingAction typing:
                writer.WriteUInt32(ActionTypingId);
                WriteSendAction(writer, typing.Action, capabilities);
                return;
            case SecretRequestKeyAction request:
                writer.WriteUInt32(ActionRequestKeyId);
                writer.WriteInt64(request.ExchangeId);
                writer.WriteBytes(request.GA);
                return;
            case SecretAcceptKeyAction accept:
                writer.WriteUInt32(ActionAcceptKeyId);
                writer.WriteInt64(accept.ExchangeId);
                writer.WriteBytes(accept.GB);
                writer.WriteInt64(accept.KeyFingerprint);
                return;
            case SecretAbortKeyAction abort:
                writer.WriteUInt32(ActionAbortKeyId);
                writer.WriteInt64(abort.ExchangeId);
                return;
            case SecretCommitKeyAction commit:
                writer.WriteUInt32(ActionCommitKeyId);
                writer.WriteInt64(commit.ExchangeId);
                writer.WriteInt64(commit.KeyFingerprint);
                return;
            case SecretNoopAction:
                writer.WriteUInt32(ActionNoopId);
                return;
            default:
                throw new ArgumentException($"Unsupported service action {action.GetType()}.", nameof(action));
        }
    }

    private static SecretServiceAction ReadAction(ref TlReader reader, SecretChatCapabilities capabilities)
    {
        uint constructor = reader.ReadUInt32();
        switch (constructor)
        {
            case ActionSetTtlId:
                return new SecretSetMessageTtlAction(reader.ReadInt32());
            case ActionReadMessagesId:
                return new SecretReadMessagesAction(ReadLongVector(ref reader));
            case ActionDeleteMessagesId:
                return new SecretDeleteMessagesAction(ReadLongVector(ref reader));
            case ActionScreenshotMessagesId:
                return new SecretScreenshotMessagesAction(ReadLongVector(ref reader));
            case ActionFlushHistoryId:
                return new SecretFlushHistoryAction();
            case ActionResendId:
                return new SecretResendAction(reader.ReadInt32(), reader.ReadInt32());
            case ActionNotifyLayerId:
                return new SecretNotifyLayerAction(reader.ReadInt32());
            case ActionTypingId:
                return new SecretTypingAction(ReadSendAction(ref reader));
            case ActionRequestKeyId:
                return new SecretRequestKeyAction(reader.ReadInt64(), reader.ReadBytes());
            case ActionAcceptKeyId:
                return new SecretAcceptKeyAction(reader.ReadInt64(), reader.ReadBytes(), reader.ReadInt64());
            case ActionAbortKeyId:
                return new SecretAbortKeyAction(reader.ReadInt64());
            case ActionCommitKeyId:
                return new SecretCommitKeyAction(reader.ReadInt64(), reader.ReadInt64());
            case ActionNoopId:
                return new SecretNoopAction();
            default:
                throw new InvalidDataException($"Unknown secret action constructor 0x{constructor:X8}.");
        }
    }

    private static void WriteEntityVector(
        TlBuilder writer,
        IReadOnlyList<SecretMessageEntity> entities,
        SecretChatCapabilities capabilities)
    {
        writer.WriteUInt32(VectorId);
        writer.WriteInt32(entities.Count);
        foreach (SecretMessageEntity entity in entities)
            WriteEntity(writer, entity, capabilities);
    }

    private static IReadOnlyList<SecretMessageEntity> ReadEntityVector(ref TlReader reader)
    {
        if (reader.ReadUInt32() != VectorId)
            throw new InvalidDataException("Secret entities are not a TL vector.");
        int count = reader.ReadCount(8);
        var entities = new SecretMessageEntity[count];
        for (int index = 0; index < count; ++index)
            entities[index] = ReadEntity(ref reader);
        return entities;
    }

    private static void WriteEntity(TlBuilder writer, SecretMessageEntity entity, SecretChatCapabilities capabilities)
    {
        int peer = capabilities.EffectivePeerLayer;
        switch (entity)
        {
            case SecretUnknownEntity e:
                writer.WriteUInt32(EntityUnknownId);
                break;
            case SecretMentionEntity e:
                writer.WriteUInt32(EntityMentionId);
                break;
            case SecretHashtagEntity e:
                writer.WriteUInt32(EntityHashtagId);
                break;
            case SecretBotCommandEntity e:
                writer.WriteUInt32(EntityBotCommandId);
                break;
            case SecretUrlEntity e:
                writer.WriteUInt32(EntityUrlId);
                break;
            case SecretEmailEntity e:
                writer.WriteUInt32(EntityEmailId);
                break;
            case SecretBoldEntity e:
                writer.WriteUInt32(EntityBoldId);
                break;
            case SecretItalicEntity e:
                writer.WriteUInt32(EntityItalicId);
                break;
            case SecretCodeEntity e:
                writer.WriteUInt32(EntityCodeId);
                break;
            case SecretPreEntity e:
                writer.WriteUInt32(EntityPreId);
                WriteEntityRange(writer, e);
                writer.WriteString(e.Language);
                return;
            case SecretTextUrlEntity e:
                writer.WriteUInt32(EntityTextUrlId);
                WriteEntityRange(writer, e);
                writer.WriteString(e.Url);
                return;
            case SecretMentionNameEntity e:
                writer.WriteUInt32(EntityMentionNameId);
                WriteEntityRange(writer, e);
                writer.WriteInt64(e.UserId);
                return;
            case SecretPhoneEntity e:
                writer.WriteUInt32(EntityPhoneId);
                break;
            case SecretCashtagEntity e:
                writer.WriteUInt32(EntityCashtagId);
                break;
            case SecretBankCardEntity e:
                writer.WriteUInt32(EntityBankCardId);
                break;
            case SecretUnderlineEntity e:
                RequirePeer(peer, SecretChatLayers.NewEntities, "Underline entities");
                writer.WriteUInt32(EntityUnderlineId);
                break;
            case SecretStrikeEntity e:
                RequirePeer(peer, SecretChatLayers.NewEntities, "Strike-through entities");
                writer.WriteUInt32(EntityStrikeId);
                break;
            case SecretBlockquoteEntity e:
                RequirePeer(peer, SecretChatLayers.NewEntities, "Block quote entities");
                writer.WriteUInt32(EntityBlockquoteId);
                break;
            case SecretSpoilerEntity e:
                RequirePeer(peer, SecretChatLayers.Current, "Spoiler entities");
                writer.WriteUInt32(EntitySpoilerId);
                break;
            case SecretCustomEmojiEntity e:
                RequirePeer(peer, SecretChatLayers.Current, "Custom emoji entities");
                writer.WriteUInt32(EntityCustomEmojiId);
                WriteEntityRange(writer, e);
                writer.WriteInt64(e.DocumentId);
                return;
            default:
                throw new ArgumentException($"Unsupported message entity {entity.GetType()}.", nameof(entity));
        }
        WriteEntityRange(writer, entity);
    }

    private static void WriteEntityRange(TlBuilder writer, SecretMessageEntity entity)
    {
        if (entity.Offset < 0 || entity.Length < 0)
            throw new ArgumentException("Entity offsets and lengths must be non-negative.", nameof(entity));
        writer.WriteInt32(entity.Offset);
        writer.WriteInt32(entity.Length);
    }

    private static SecretMessageEntity ReadEntity(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        int offset = reader.ReadInt32();
        int length = reader.ReadInt32();
        if (offset < 0 || length < 0)
            throw new InvalidDataException("Secret entity range is negative.");
        return constructor switch
        {
            EntityUnknownId => new SecretUnknownEntity(offset, length),
            EntityMentionId => new SecretMentionEntity(offset, length),
            EntityHashtagId => new SecretHashtagEntity(offset, length),
            EntityBotCommandId => new SecretBotCommandEntity(offset, length),
            EntityUrlId => new SecretUrlEntity(offset, length),
            EntityEmailId => new SecretEmailEntity(offset, length),
            EntityBoldId => new SecretBoldEntity(offset, length),
            EntityItalicId => new SecretItalicEntity(offset, length),
            EntityCodeId => new SecretCodeEntity(offset, length),
            EntityPreId => new SecretPreEntity(offset, length, reader.ReadString()),
            EntityTextUrlId => new SecretTextUrlEntity(offset, length, reader.ReadString()),
            EntityMentionNameId => new SecretMentionNameEntity(offset, length, reader.ReadInt64()),
            EntityPhoneId => new SecretPhoneEntity(offset, length),
            EntityCashtagId => new SecretCashtagEntity(offset, length),
            EntityBankCardId => new SecretBankCardEntity(offset, length),
            EntityUnderlineId => new SecretUnderlineEntity(offset, length),
            EntityStrikeId => new SecretStrikeEntity(offset, length),
            EntityBlockquoteId => new SecretBlockquoteEntity(offset, length),
            EntitySpoilerId => new SecretSpoilerEntity(offset, length),
            EntityCustomEmojiId => new SecretCustomEmojiEntity(offset, length, reader.ReadInt64()),
            _ => throw new InvalidDataException($"Unknown message entity constructor 0x{constructor:X8}."),
        };
    }

    private static void WriteAttributeVector(
        TlBuilder writer,
        IReadOnlyList<DocumentAttribute> attributes,
        SecretChatCapabilities capabilities)
    {
        writer.WriteUInt32(VectorId);
        writer.WriteInt32(attributes.Count);
        foreach (DocumentAttribute attribute in attributes)
            WriteAttribute(writer, attribute, capabilities);
    }

    private static IReadOnlyList<DocumentAttribute> ReadAttributeVector(ref TlReader reader)
    {
        if (reader.ReadUInt32() != VectorId)
            throw new InvalidDataException("Document attributes are not a TL vector.");
        int count = reader.ReadCount(4);
        var attributes = new DocumentAttribute[count];
        for (int index = 0; index < count; ++index)
            attributes[index] = ReadAttribute(ref reader);
        return attributes;
    }

    private static void WriteAttribute(TlBuilder writer, DocumentAttribute attribute, SecretChatCapabilities capabilities)
    {
        int peer = capabilities.EffectivePeerLayer;
        switch (attribute)
        {
            case DocumentImageSizeAttribute image:
                writer.WriteUInt32(AttributeImageSizeId);
                writer.WriteInt32(image.Width);
                writer.WriteInt32(image.Height);
                return;
            case DocumentAnimatedAttribute:
                writer.WriteUInt32(AttributeAnimatedId);
                return;
            case DocumentFilenameAttribute filename:
                writer.WriteUInt32(AttributeFilenameId);
                writer.WriteString(filename.FileName);
                return;
            case DocumentLegacyStickerAttribute:
                writer.WriteUInt32(AttributeSticker23Id);
                return;
            case DocumentStickerAttribute sticker:
                RequirePeer(peer, 46, "Sticker attributes");
                writer.WriteUInt32(AttributeStickerId);
                writer.WriteString(sticker.AlternativeText);
                WriteInputStickerSet(writer, sticker.StickerSet);
                return;
            case DocumentLegacyVideoAttribute video:
                writer.WriteUInt32(AttributeVideo23Id);
                writer.WriteInt32(video.Duration);
                writer.WriteInt32(video.Width);
                writer.WriteInt32(video.Height);
                return;
            case DocumentVideoAttribute video:
                if (video.RoundMessage)
                    RequirePeer(peer, SecretChatLayers.RoundVideo, "Round video attributes");
                writer.WriteUInt32(AttributeVideoId);
                writer.WriteInt32(video.RoundMessage ? 1 : 0);
                writer.WriteInt32(video.Duration);
                writer.WriteInt32(video.Width);
                writer.WriteInt32(video.Height);
                return;
            case DocumentLegacyAudioAttribute audio:
                writer.WriteUInt32(AttributeAudio45Id);
                writer.WriteInt32(audio.Duration);
                writer.WriteString(audio.Title);
                writer.WriteString(audio.Performer);
                return;
            case DocumentAudioAttribute audio:
                if ((audio.Voice || audio.Waveform is not null) && peer < 46)
                    throw new SecretChatCapabilityException(
                        "The peer does not support voice flags or waveforms.", 46, peer);
                int flags = 0;
                if (audio.Voice)
                    flags |= 1 << 10;
                if (audio.Title is not null)
                    flags |= 1;
                if (audio.Performer is not null)
                    flags |= 1 << 1;
                if (audio.Waveform is not null)
                    flags |= 1 << 2;
                writer.WriteUInt32(AttributeAudioId);
                writer.WriteInt32(flags);
                writer.WriteInt32(audio.Duration);
                if (audio.Title is not null)
                    writer.WriteString(audio.Title);
                if (audio.Performer is not null)
                    writer.WriteString(audio.Performer);
                if (audio.Waveform is not null)
                    writer.WriteBytes(audio.Waveform);
                return;
            default:
                throw new ArgumentException($"Unsupported document attribute {attribute.GetType()}.", nameof(attribute));
        }
    }

    private static DocumentAttribute ReadAttribute(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        return constructor switch
        {
            AttributeImageSizeId => new DocumentImageSizeAttribute(reader.ReadInt32(), reader.ReadInt32()),
            AttributeAnimatedId => new DocumentAnimatedAttribute(),
            AttributeFilenameId => new DocumentFilenameAttribute(reader.ReadString()),
            AttributeSticker23Id => new DocumentLegacyStickerAttribute(),
            AttributeStickerId => new DocumentStickerAttribute(reader.ReadString(), ReadInputStickerSet(ref reader)),
            AttributeVideo23Id => new DocumentLegacyVideoAttribute(
                reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32()),
            AttributeVideoId => ReadVideoAttribute(ref reader),
            AttributeAudio45Id => new DocumentLegacyAudioAttribute(
                reader.ReadInt32(), reader.ReadString(), reader.ReadString()),
            AttributeAudioId => ReadAudioAttribute(ref reader),
            _ => throw new InvalidDataException($"Unknown document attribute constructor 0x{constructor:X8}."),
        };
    }

    private static DocumentVideoAttribute ReadVideoAttribute(ref TlReader reader)
    {
        int flags = reader.ReadInt32();
        int duration = reader.ReadInt32();
        int width = reader.ReadInt32();
        int height = reader.ReadInt32();
        return new DocumentVideoAttribute((flags & 1) != 0, duration, width, height);
    }

    private static DocumentAudioAttribute ReadAudioAttribute(ref TlReader reader)
    {
        int flags = reader.ReadInt32();
        int duration = reader.ReadInt32();
        string? title = (flags & 1) != 0 ? reader.ReadString() : null;
        string? performer = (flags & (1 << 1)) != 0 ? reader.ReadString() : null;
        byte[]? waveform = (flags & (1 << 2)) != 0 ? reader.ReadBytes() : null;
        return new DocumentAudioAttribute((flags & (1 << 10)) != 0, duration, title, performer, waveform);
    }

    private static void WriteInputStickerSet(TlBuilder writer, InputStickerSet set)
    {
        switch (set)
        {
            case InputStickerSetEmpty:
                writer.WriteUInt32(StickerSetEmptyId);
                return;
            case InputStickerSetShortName shortName:
                writer.WriteUInt32(StickerSetShortNameId);
                writer.WriteString(shortName.ShortName);
                return;
            default:
                throw new ArgumentException($"Unsupported sticker set {set.GetType()}.", nameof(set));
        }
    }

    private static InputStickerSet ReadInputStickerSet(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        return constructor switch
        {
            StickerSetEmptyId => new InputStickerSetEmpty(),
            StickerSetShortNameId => new InputStickerSetShortName(reader.ReadString()),
            _ => throw new InvalidDataException($"Unknown input sticker set constructor 0x{constructor:X8}."),
        };
    }

    private static void WritePhotoSize(TlBuilder writer, PhotoSize size)
    {
        switch (size)
        {
            case PhotoSizeEmpty empty:
                writer.WriteUInt32(PhotoSizeEmptyId);
                writer.WriteString(empty.Type);
                return;
            case PhotoSizeRemote remote:
                writer.WriteUInt32(PhotoSizeId);
                writer.WriteString(remote.Type);
                WriteFileLocation(writer, remote.Location);
                writer.WriteInt32(remote.Width);
                writer.WriteInt32(remote.Height);
                writer.WriteInt32(remote.Size);
                return;
            case PhotoSizeCached cached:
                writer.WriteUInt32(PhotoCachedSizeId);
                writer.WriteString(cached.Type);
                WriteFileLocation(writer, cached.Location);
                writer.WriteInt32(cached.Width);
                writer.WriteInt32(cached.Height);
                writer.WriteBytes(cached.Bytes);
                return;
            default:
                throw new ArgumentException($"Unsupported photo size {size.GetType()}.", nameof(size));
        }
    }

    private static PhotoSize ReadPhotoSize(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        return constructor switch
        {
            PhotoSizeEmptyId => new PhotoSizeEmpty(reader.ReadString()),
            PhotoSizeId => new PhotoSizeRemote(
                reader.ReadString(), ReadFileLocation(ref reader), reader.ReadInt32(), reader.ReadInt32(),
                reader.ReadInt32()),
            PhotoCachedSizeId => new PhotoSizeCached(
                reader.ReadString(), ReadFileLocation(ref reader), reader.ReadInt32(), reader.ReadInt32(),
                reader.ReadBytes()),
            _ => throw new InvalidDataException($"Unknown photo size constructor 0x{constructor:X8}."),
        };
    }

    private static void WriteFileLocation(TlBuilder writer, FileLocation location)
    {
        switch (location)
        {
            case FileLocationUnavailable unavailable:
                writer.WriteUInt32(FileLocationUnavailableId);
                writer.WriteInt64(unavailable.VolumeId);
                writer.WriteInt32(unavailable.LocalId);
                writer.WriteInt64(unavailable.Secret);
                return;
            case FileLocationDc dc:
                writer.WriteUInt32(FileLocationId);
                writer.WriteInt32(dc.DcId);
                writer.WriteInt64(dc.VolumeId);
                writer.WriteInt32(dc.LocalId);
                writer.WriteInt64(dc.Secret);
                return;
            default:
                throw new ArgumentException($"Unsupported file location {location.GetType()}.", nameof(location));
        }
    }

    private static FileLocation ReadFileLocation(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        return constructor switch
        {
            FileLocationUnavailableId => new FileLocationUnavailable(
                reader.ReadInt64(), reader.ReadInt32(), reader.ReadInt64()),
            FileLocationId => new FileLocationDc(
                reader.ReadInt32(), reader.ReadInt64(), reader.ReadInt32(), reader.ReadInt64()),
            _ => throw new InvalidDataException($"Unknown file location constructor 0x{constructor:X8}."),
        };
    }

    private static void WriteSendAction(TlBuilder writer, SendMessageAction action, SecretChatCapabilities capabilities)
    {
        uint id = action switch
        {
            SendTypingAction => TypingId,
            SendCancelAction => CancelId,
            SendRecordVideoAction => RecordVideoId,
            SendUploadVideoAction => UploadVideoId,
            SendRecordAudioAction => RecordAudioId,
            SendUploadAudioAction => UploadAudioId,
            SendUploadPhotoAction => UploadPhotoId,
            SendUploadDocumentAction => UploadDocumentId,
            SendGeoLocationAction => GeoLocationId,
            SendChooseContactAction => ChooseContactId,
            SendRecordRoundAction when capabilities.SupportsRoundVideo => RecordRoundId,
            SendUploadRoundAction when capabilities.SupportsRoundVideo => UploadRoundId,
            SendRecordRoundAction or SendUploadRoundAction => throw new SecretChatCapabilityException(
                "The peer does not support round video actions.", SecretChatLayers.RoundVideo,
                capabilities.EffectivePeerLayer),
            _ => throw new ArgumentException($"Unsupported send action {action.GetType()}.", nameof(action)),
        };
        writer.WriteUInt32(id);
    }

    private static SendMessageAction ReadSendAction(ref TlReader reader)
    {
        uint constructor = reader.ReadUInt32();
        return constructor switch
        {
            TypingId => new SendTypingAction(),
            CancelId => new SendCancelAction(),
            RecordVideoId => new SendRecordVideoAction(),
            UploadVideoId => new SendUploadVideoAction(),
            RecordAudioId => new SendRecordAudioAction(),
            UploadAudioId => new SendUploadAudioAction(),
            UploadPhotoId => new SendUploadPhotoAction(),
            UploadDocumentId => new SendUploadDocumentAction(),
            GeoLocationId => new SendGeoLocationAction(),
            ChooseContactId => new SendChooseContactAction(),
            RecordRoundId => new SendRecordRoundAction(),
            UploadRoundId => new SendUploadRoundAction(),
            _ => throw new InvalidDataException($"Unknown send action constructor 0x{constructor:X8}."),
        };
    }

    private static void WriteLongVector(TlBuilder writer, IReadOnlyList<long> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        writer.WriteUInt32(VectorId);
        writer.WriteInt32(values.Count);
        foreach (long value in values)
            writer.WriteInt64(value);
    }

    private static long[] ReadLongVector(ref TlReader reader)
    {
        if (reader.ReadUInt32() != VectorId)
            throw new InvalidDataException("Secret action payload is not a TL vector.");
        int count = reader.ReadCount(8);
        var values = new long[count];
        for (int index = 0; index < count; ++index)
            values[index] = reader.ReadInt64();
        return values;
    }

    private static void RequirePeer(int peer, int required, string what)
    {
        if (peer < required)
            throw new SecretChatCapabilityException($"{what} are not supported by the peer.", required, peer);
    }

    private static void RequireKey(byte[] key, byte[] iv, string kind)
    {
        if (key.Length != 32 || iv.Length != 32)
            throw new ArgumentException($"Encrypted {kind} key and IV must each be 32 bytes.");
    }
}

/// <summary>Double helpers missing from the minimal TL reader.</summary>
internal static class SecretChatTlReaderExtensions
{
    /// <summary>Reads a little-endian IEEE-754 double.</summary>
    public static double ReadDouble(this ref TlReader reader) =>
        BitConverter.Int64BitsToDouble(reader.ReadInt64());
}
