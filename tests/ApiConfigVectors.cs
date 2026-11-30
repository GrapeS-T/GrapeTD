using GrapeTD.Api.Schema;

namespace GrapeTD.Tests;

/// <summary>
/// Independent fixed-wire vectors for the generated API codec. The 352-byte config body was
/// assembled by hand from config#cc1a241e and dcOption#18b7a10d in the pinned schemas; it is
/// not produced by ApiCodec. Every config field, including flags-conditional ones, is exercised.
/// </summary>
public static class ApiConfigVectors
{
    private const string ConfigHex =
        "1E241ACCDDDF030000F1536510FF5365B57572990200000015C4B51C020000000DA1B7183F040000020000000E3134392E3135342E3136372E353100BB01000010000102030405060708090A0B0C0D0E0F0000000DA1B71800000000040000000D39312E3130382E35362E3133300000BB0100000D617076332E7374656C2E636F6D0000C8000000A08601006400000060EA000088130000307500003075000030750000DC05000060EA00000200000000A3020000A3020000A3020000EA2400C8000000803A090008000000204E0000905F010030750000102700000D68747470733A2F2F742E6D652F00001D68747470733A2F2F757064617465732E746465736B746F702E636F6D2F0000036769660A666F7572737175617265000462696E670000000874656C656772616D00000000040000001000000400000002656E000403020101000000B886221B04F09F918D00000009746F6B656E2D6162630000";

    public static void Run()
    {
        byte[] body = Convert.FromHexString(ConfigHex);
        Config config = ApiCodec.ReadConfig(body);

        Require(config.DefaultP2pContacts && config.PreloadFeaturedStickers && config.RevokePmInbox
            && config.BlockedMode && config.ForceTryIpv6 && config.FpnvAllowed, "Missing config flag fields.");
        Require(config.Date == 1700000000 && config.Expires == 1700003600, "Wrong config dates.");
        Require(config.TestMode && config.ThisDc == 2, "Wrong config mode or this_dc.");
        Require(config.DcTxtDomainName == "apv3.stel.com", "Wrong dc_txt_domain_name.");
        Require(config.ChatSizeMax == 200 && config.MegagroupSizeMax == 100000, "Wrong chat limits.");
        Require(config.ForwardedCountMax == 100 && config.OnlineUpdatePeriodMs == 60000, "Wrong forwarding limits.");
        Require(config.OfflineBlurTimeoutMs == 5000 && config.OfflineIdleTimeoutMs == 30000, "Wrong offline timeouts.");
        Require(config.OnlineCloudTimeoutMs == 30000 && config.NotifyCloudDelayMs == 30000, "Wrong cloud timeouts.");
        Require(config.NotifyDefaultDelayMs == 1500 && config.PushChatPeriodMs == 60000, "Wrong notification delays.");
        Require(config.PushChatLimit == 2 && config.EditTimeLimit == 172800, "Wrong edit limits.");
        Require(config.RevokeTimeLimit == 172800 && config.RevokePmTimeLimit == 172800, "Wrong revoke limits.");
        Require(config.RatingEDecay == 2419200 && config.StickersRecentLimit == 200, "Wrong rating or sticker limits.");
        Require(config.ChannelsReadMediaPeriod == 604800 && config.TmpSessions == 8, "Wrong media period or tmp_sessions.");
        Require(config.CallReceiveTimeoutMs == 20000 && config.CallRingTimeoutMs == 90000, "Wrong call timeouts.");
        Require(config.CallConnectTimeoutMs == 30000 && config.CallPacketTimeoutMs == 10000, "Wrong call packet timeout.");
        Require(config.MeUrlPrefix == "https://t.me/", "Wrong me_url_prefix.");
        Require(config.AutoupdateUrlPrefix == "https://updates.tdesktop.com/", "Wrong autoupdate_url_prefix.");
        Require(config.GifSearchUsername == "gif" && config.VenueSearchUsername == "foursquare", "Wrong search usernames.");
        Require(config.ImgSearchUsername == "bing" && config.StaticMapsProvider == "telegram", "Wrong search providers.");
        Require(config.CaptionLengthMax == 1024 && config.MessageLengthMax == 4096, "Wrong message limits.");
        Require(config.WebfileDcId == 4, "Wrong webfile_dc_id.");
        Require(config.SuggestedLangCode == "en" && config.LangPackVersion == 16909060, "Wrong language pack.");
        Require(config.BaseLangPackVersion == 1, "Wrong base_lang_pack_version.");
        Require(config.ReactionsDefault is ReactionEmoji { Emoticon: "\U0001F44D" }, "Wrong reactions_default.");
        Require(config.AutologinToken == "token-abc", "Wrong autologin_token.");

        Require(config.DcOptions.Length == 2, "Wrong dc_options count.");
        DcOption first = config.DcOptions[0];
        Require(first.Ipv6 && first.MediaOnly && first.TcpoOnly && first.Cdn && first.Static && first.ThisPortOnly,
            "Missing dcOption flags.");
        Require(first.Id == 2 && first.IpAddress == "149.154.167.51" && first.Port == 443, "Wrong first dcOption.");
        byte[]? firstSecret = first.Secret;
        Require(firstSecret is not null && firstSecret.AsSpan().SequenceEqual(Convert.FromHexString("000102030405060708090A0B0C0D0E0F")),
            "Wrong dcOption secret.");
        DcOption second = config.DcOptions[1];
        Require(!second.Ipv6 && !second.MediaOnly && !second.TcpoOnly && !second.Cdn && !second.Static && !second.ThisPortOnly,
            "Unexpected second dcOption flags.");
        Require(second.Id == 4 && second.IpAddress == "91.108.56.130" && second.Port == 443, "Wrong second dcOption.");
        Require(second.Secret is null, "Second dcOption should have no secret.");

        byte[] unknownReaction = Convert.FromHexString(ConfigHex);
        int reactionOffset = unknownReaction.AsSpan().IndexOf(Convert.FromHexString("B886221B"));
        Require(reactionOffset >= 0, "Reaction fixture marker is missing.");
        Convert.FromHexString("EFBEADDE").AsSpan().CopyTo(unknownReaction.AsSpan(reactionOffset));
        Require(ThrowsInvalidData(() => ApiCodec.ReadConfig(unknownReaction)), "Unknown Reaction constructor was accepted.");

        byte[] truncated = Convert.FromHexString(ConfigHex);
        Require(ThrowsInvalidData(() => ApiCodec.ReadConfig(truncated.AsSpan(0, truncated.Length - 4))),
            "Truncated config body was accepted.");
        byte[] wrongConstructor = Convert.FromHexString(ConfigHex);
        Convert.FromHexString("00000000").AsSpan().CopyTo(wrongConstructor);
        Require(ThrowsInvalidData(() => ApiCodec.ReadConfig(wrongConstructor)), "Wrong config constructor was accepted.");

        Array.Clear(body);
        Require(config.DcOptions[0].IpAddress == "149.154.167.51", "DcOption string aliases the input frame.");
        byte[]? secretAfterClear = config.DcOptions[0].Secret;
        Require(secretAfterClear is not null && secretAfterClear[15] == 0x0F,
            "DcOption secret aliases the input frame.");
        Require(config.MeUrlPrefix == "https://t.me/" && config.ReactionsDefault is ReactionEmoji { Emoticon: "\U0001F44D" },
            "Config values aliased the input frame.");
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

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }
}
