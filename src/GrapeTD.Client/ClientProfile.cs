namespace GrapeTD.Client;

/// <summary>Application identity sent to Telegram on every DC. Use your own registered application.</summary>
public sealed class ClientProfile
{
    public ClientProfile(int apiId, string apiHash, string deviceModel, string systemVersion, string appVersion,
        string systemLanguageCode, string languageCode, string languagePack = "")
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(apiId);
        ArgumentException.ThrowIfNullOrWhiteSpace(apiHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceModel);
        ArgumentException.ThrowIfNullOrWhiteSpace(systemVersion);
        ArgumentException.ThrowIfNullOrWhiteSpace(appVersion);
        ArgumentException.ThrowIfNullOrWhiteSpace(systemLanguageCode);
        ArgumentException.ThrowIfNullOrWhiteSpace(languageCode);
        ArgumentNullException.ThrowIfNull(languagePack);
        ApiId = apiId;
        ApiHash = apiHash;
        DeviceModel = deviceModel;
        SystemVersion = systemVersion;
        AppVersion = appVersion;
        SystemLanguageCode = systemLanguageCode;
        LanguageCode = languageCode;
        LanguagePack = languagePack;
    }

    public int ApiId { get; }
    internal string ApiHash { get; }
    public string DeviceModel { get; }
    public string SystemVersion { get; }
    public string AppVersion { get; }
    public string SystemLanguageCode { get; }
    public string LanguageCode { get; }
    public string LanguagePack { get; }
}
