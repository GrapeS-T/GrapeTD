namespace GrapeTD.SecretChats;

/// <summary>Which side of a secret chat this client is. The role fixes the MTProto <c>x</c> offset.</summary>
public enum SecretChatRole
{
    /// <summary>This client sent <c>messages.requestEncryption</c>; <c>x = 0</c> for outgoing messages.</summary>
    Creator = 0,

    /// <summary>This client accepted the request; <c>x = 1</c> for outgoing messages.</summary>
    Acceptor = 1,
}

/// <summary>Secret chat plaintext layers known to this implementation.</summary>
public static class SecretChatLayers
{
    /// <summary>First layer that requires MTProto 2.0 and carries the current message constructors.</summary>
    public const int Mtproto2 = 73;

    /// <summary>Smallest layer this implementation emits. TDLib also floors the negotiated layer here.</summary>
    public const int Minimum = 73;

    /// <summary>Layer pinned in <c>schemas/secret/secret_api.tl</c>.</summary>
    public const int Current = 144;

    /// <summary>Remote layer assumed until a message or <c>decryptedMessageActionNotifyLayer</c> arrives.</summary>
    public const int InitialPeerLayer = 46;

    /// <summary>Layer that introduced long document sizes (big files).</summary>
    public const int BigFiles = 143;

    /// <summary>Layer that introduced spoiler, underline, strike, blockquote and custom emoji entities.</summary>
    public const int NewEntities = 101;

    /// <summary>Layer that introduced delete-history-on-close.</summary>
    public const int DeleteHistoryOnClose = 123;

    /// <summary>Layer that introduced round video attributes and actions.</summary>
    public const int RoundVideo = 66;
}

/// <summary>Encryption generation used for an end-to-end packet.</summary>
public enum SecretChatEncryption
{
    /// <summary>Obsolete MTProto 1.0 encryption. Only valid for peer layers below 73.</summary>
    Mtproto1 = 1,

    /// <summary>MTProto 2.0 encryption; mandatory from layer 73 onward.</summary>
    Mtproto2 = 2,
}

/// <summary>Protocol limits and thresholds from the published specification.</summary>
public static class SecretChatLimits
{
    /// <summary>Size of the Diffie-Hellman shared key and every secret chat authorization key.</summary>
    public const int AuthKeySize = 256;

    /// <summary>Minimum MTProto 2.0 end-to-end padding.</summary>
    public const int MinPadding = 12;

    /// <summary>Maximum MTProto 2.0 end-to-end padding.</summary>
    public const int MaxPadding = 1024;

    /// <summary>Largest number of sequence numbers one <c>decryptedMessageActionResend</c> may request.</summary>
    public const int MaxResendCount = 1000;

    /// <summary>Maximum number of inbound messages held while a sequence gap is open.</summary>
    public const int MaxPendingInbound = 1000;

    /// <summary>Maximum number of unacknowledged outbound messages retained for resend.</summary>
    public const int MaxUnacknowledgedOutbound = 1000;

    /// <summary>Official clients re-key after this many messages under one key.</summary>
    public const int RekeyMessageThreshold = 100;

    /// <summary>Official clients re-key after this long under one key, provided it encrypted a message.</summary>
    public static readonly TimeSpan RekeyAge = TimeSpan.FromDays(7);

    /// <summary>Length of the random prefix inside <c>decryptedMessageLayer</c> used by TDLib.</summary>
    public const int LayerRandomBytes = 31;
}

/// <summary>Negotiated secret chat layer and the constructors that may be used with the peer.</summary>
public readonly record struct SecretChatCapabilities(int PeerLayer)
{
    /// <summary>Peer layer with the specification's initial value applied.</summary>
    public int EffectivePeerLayer => PeerLayer <= 0 ? SecretChatLayers.InitialPeerLayer : PeerLayer;

    /// <summary>Layer written into outgoing <c>decryptedMessageLayer</c> packets.</summary>
    public int OutgoingLayer => Math.Clamp(EffectivePeerLayer, SecretChatLayers.Minimum, SecretChatLayers.Current);

    /// <summary>Whether the peer understands MTProto 2.0 and the layer 73 message constructor.</summary>
    public bool SupportsMtproto2 => EffectivePeerLayer >= SecretChatLayers.Mtproto2;

    /// <summary>Whether message entities may be attached.</summary>
    public bool SupportsEntities => EffectivePeerLayer >= 46;

    /// <summary>Whether long document sizes may be used.</summary>
    public bool SupportsBigFiles => EffectivePeerLayer >= SecretChatLayers.BigFiles;

    /// <summary>Whether spoiler and custom emoji entities are understood.</summary>
    public bool SupportsNewEntities => EffectivePeerLayer >= SecretChatLayers.NewEntities;

    /// <summary>Whether round video actions and attributes are understood.</summary>
    public bool SupportsRoundVideo => EffectivePeerLayer >= SecretChatLayers.RoundVideo;
}

/// <summary>Thrown when a requested constructor is not supported by the peer's negotiated layer.</summary>
public sealed class SecretChatCapabilityException : NotSupportedException
{
    /// <summary>Creates the exception with the required and negotiated layers.</summary>
    public SecretChatCapabilityException(string message, int requiredLayer, int peerLayer)
        : base($"{message} Requires layer {requiredLayer}, peer negotiated {peerLayer}.")
    {
        RequiredLayer = requiredLayer;
        PeerLayer = peerLayer;
    }

    /// <summary>Layer needed for the requested constructor.</summary>
    public int RequiredLayer { get; }

    /// <summary>Layer the peer reported.</summary>
    public int PeerLayer { get; }
}

/// <summary>Thrown when secret chat state is inconsistent with the protocol or cannot be persisted.</summary>
public sealed class SecretChatProtocolException : Exception
{
    /// <summary>Creates the exception with a protocol reason.</summary>
    public SecretChatProtocolException(string message) : base(message)
    {
    }

    /// <summary>Creates the exception with a protocol reason and inner exception.</summary>
    public SecretChatProtocolException(string message, Exception inner) : base(message, inner)
    {
    }
}
