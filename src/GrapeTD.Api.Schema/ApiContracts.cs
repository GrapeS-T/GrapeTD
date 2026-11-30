using GrapeTD.Tl;

namespace GrapeTD.Api.Schema;

/// <summary>A typed Telegram API request that can be sized and written into a caller-provided frame.</summary>
public interface IApiMethod
{
    /// <summary>TL method name, for example <c>help.getConfig</c>.</summary>
    string Name { get; }

    /// <summary>TL constructor identifier of the method body.</summary>
    uint ConstructorId { get; }

    /// <summary>Encoded request size in bytes, including the constructor identifier.</summary>
    int Size();

    /// <summary>Writes the request body into <paramref name="writer"/>.</summary>
    void Write(ref TlWriter writer);
}

/// <summary>A typed Telegram API request with a statically known result type.</summary>
/// <typeparam name="TResult">Decoded result type.</typeparam>
public interface IApiMethod<TResult> : IApiMethod
{
    /// <summary>Decodes a complete result body.</summary>
    TResult Decode(ReadOnlySpan<byte> body);
}

/// <summary>A typed Telegram API request whose result decoder is also available statically.</summary>
/// <typeparam name="TResult">Decoded result type.</typeparam>
public interface IStaticApiMethod<TResult> : IApiMethod<TResult>
{
    /// <summary>Decodes a complete result body.</summary>
    static abstract TResult ReadResult(ReadOnlySpan<byte> body);
}

/// <summary>Authorization-scoped entities carried directly by a decoded API value.</summary>
internal interface IApiResultPeers
{
    ReadOnlySpan<UserBase> Users { get; }
    ReadOnlySpan<ChatBase> Chats { get; }
}

/// <summary>The initConnection payload shared by every account session.</summary>
public sealed class ApiConnectionInit
{
    public ApiConnectionInit(int apiId, string deviceModel, string systemVersion, string appVersion,
        string systemLanguageCode, string languagePack, string languageCode)
    {
        ArgumentNullException.ThrowIfNull(deviceModel);
        ArgumentNullException.ThrowIfNull(systemVersion);
        ArgumentNullException.ThrowIfNull(appVersion);
        ArgumentNullException.ThrowIfNull(systemLanguageCode);
        ArgumentNullException.ThrowIfNull(languagePack);
        ArgumentNullException.ThrowIfNull(languageCode);
        ApiId = apiId;
        DeviceModel = deviceModel;
        SystemVersion = systemVersion;
        AppVersion = appVersion;
        SystemLanguageCode = systemLanguageCode;
        LanguagePack = languagePack;
        LanguageCode = languageCode;
    }

    public int ApiId { get; }
    public string DeviceModel { get; }
    public string SystemVersion { get; }
    public string AppVersion { get; }
    public string SystemLanguageCode { get; }
    public string LanguagePack { get; }
    public string LanguageCode { get; }
}

/// <summary>Wraps typed requests in the invokeWithLayer(initConnection(...)) envelope.</summary>
public static class ApiRpc
{
    private const uint InvokeWithLayerId = 0xDA9B0D0D;
    private const uint InitConnectionId = 0xC1CD5EA9;

    /// <summary>Encodes invokeWithLayer(initConnection(method)) without a proxy or extra parameters.</summary>
    public static byte[] WriteInitialQuery<TMethod, TResult>(TMethod method, ApiConnectionInit init)
        where TMethod : IApiMethod<TResult>
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(init);
        int size = checked(20
            + TlWriter.SizeOfString(init.DeviceModel)
            + TlWriter.SizeOfString(init.SystemVersion)
            + TlWriter.SizeOfString(init.AppVersion)
            + TlWriter.SizeOfString(init.SystemLanguageCode)
            + TlWriter.SizeOfString(init.LanguagePack)
            + TlWriter.SizeOfString(init.LanguageCode)
            + method.Size());
        var buffer = new byte[size];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(InvokeWithLayerId);
        writer.WriteInt32(ApiCodec.Layer);
        writer.WriteUInt32(InitConnectionId);
        writer.WriteInt32(0);
        writer.WriteInt32(init.ApiId);
        writer.WriteString(init.DeviceModel);
        writer.WriteString(init.SystemVersion);
        writer.WriteString(init.AppVersion);
        writer.WriteString(init.SystemLanguageCode);
        writer.WriteString(init.LanguagePack);
        writer.WriteString(init.LanguageCode);
        method.Write(ref writer);
        if (writer.Written != size)
            throw new InvalidOperationException("TL writer size mismatch for an initial API query.");
        return buffer;
    }
}

/// <summary>Shared TL constants and scalar helpers for generated API code.</summary>
public static class ApiWire
{
    public const uint VectorId = 0x1CB5C415;
    public const uint BoolTrueId = 0x997275B5;
    public const uint BoolFalseId = 0xBC799737;

    /// <summary>Maximum constructor nesting accepted by generated readers.</summary>
    public const int MaxDepth = 64;

    /// <summary>Reads a TL bool constructor, leaving the reader after it.</summary>
    internal static bool ReadBoolValue(ref TlReader reader)
    {
        uint id = reader.ReadUInt32();
        return id switch
        {
            BoolTrueId => true,
            BoolFalseId => false,
            _ => throw new InvalidDataException("Unknown Bool constructor 0x" + id.ToString("X8") + "."),
        };
    }

    /// <summary>Reads one complete TL bool body.</summary>
    public static bool ReadBool(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        bool value = ReadBoolValue(ref reader);
        reader.RequireEnd();
        return value;
    }

    internal static void WriteBool(ref TlWriter writer, bool value) =>
        writer.WriteUInt32(value ? BoolTrueId : BoolFalseId);
}
