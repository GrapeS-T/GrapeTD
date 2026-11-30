using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>
    /// Reads the rule set of a privacy key. Keys and rules are generated types
    /// (for example <c>InputPrivacyKeyPhoneNumber</c> and <c>InputPrivacyValueAllowContacts</c>).
    /// A retry re-reads the snapshot.
    /// </summary>
    public ValueTask<AccountPrivacyRules> GetPrivacyAsync(InputPrivacyKeyBase key, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Raw.InvokeFacadeAsync(new AccountGetPrivacy { Key = key },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Replaces the rule set of a privacy key. An unknown outcome is not replayed.</summary>
    public ValueTask<AccountPrivacyRules> SetPrivacyAsync(InputPrivacyKeyBase key, InputPrivacyRuleBase[] rules,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(rules);
        return Raw.InvokeFacadeAsync(new AccountSetPrivacy { Key = key, Rules = rules },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads global privacy switches (archive, gifts, premium contact rules). A retry re-reads them.</summary>
    public ValueTask<GlobalPrivacySettings> GetGlobalPrivacySettingsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetGlobalPrivacySettings(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Replaces global privacy switches. An unknown outcome is not replayed.</summary>
    public ValueTask<GlobalPrivacySettings> SetGlobalPrivacySettingsAsync(GlobalPrivacySettings settings,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return Raw.InvokeFacadeAsync(new AccountSetGlobalPrivacySettings { Settings = settings },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads the account self-destruct period. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountDaysTTL> GetAccountTtlAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetAccountTTL(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Sets the account self-destruct period. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SetAccountTtlAsync(int days, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(days);
        return Raw.InvokeFacadeAsync(new AccountSetAccountTTL { Ttl = new AccountDaysTTL { Days = days } },
            timeout, unknownRetries: 0, cancellationToken);
    }
}
