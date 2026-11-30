namespace GrapeTD.Storage;

/// <summary>
/// DC authorization-key material as it is kept in a snapshot. Exactly one representation is used:
/// either an application-protected (wrapped) key with its own salt, or a reference to an external
/// protected store. The raw authorization key never appears in an <see cref="AccountSnapshot"/>.
/// </summary>
public sealed class DcKeyData
{
    private readonly byte[]? _protectedKey;
    private readonly byte[]? _keySalt;
    private readonly string? _externalReference;

    private DcKeyData(byte[]? protectedKey, byte[]? keySalt, string? externalReference)
    {
        _protectedKey = protectedKey;
        _keySalt = keySalt;
        _externalReference = externalReference;
    }

    /// <summary>True when this is a wrapped key; false when it is an external reference.</summary>
    public bool IsProtected => _protectedKey is not null;

    /// <summary>
    /// The wrapped DC authorization key, or an empty span for a referenced key. The bytes are
    /// already protected by the application; the store encrypts the snapshot as a whole as well.
    /// </summary>
    public ReadOnlySpan<byte> ProtectedKey => _protectedKey;

    /// <summary>Salt (nonce) used by the application when wrapping <see cref="ProtectedKey"/>.</summary>
    public ReadOnlySpan<byte> KeySalt => _keySalt;

    /// <summary>External protected-store reference, or <see langword="null"/> for a wrapped key.</summary>
    public string? ExternalReference => _externalReference;

    /// <summary>Creates DC key data backed by a wrapped key and a distinct wrapping salt.</summary>
    public static DcKeyData Protected(ReadOnlySpan<byte> protectedKey, ReadOnlySpan<byte> keySalt)
    {
        if (protectedKey.IsEmpty || protectedKey.Length > AccountSnapshot.MaxProtectedKeyBytes)
            throw new ArgumentException("The wrapped DC key must be non-empty and within the size limit.", nameof(protectedKey));
        if (keySalt.IsEmpty || keySalt.Length > AccountSnapshot.MaxKeySaltBytes)
            throw new ArgumentException("The wrapping salt must be non-empty and within the size limit.", nameof(keySalt));

        return new DcKeyData(protectedKey.ToArray(), keySalt.ToArray(), null);
    }

    /// <summary>Creates DC key data that refers to an external protected store.</summary>
    public static DcKeyData Referenced(string externalReference)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(externalReference);
        if (externalReference.Length > AccountSnapshot.MaxExternalReferenceLength)
            throw new ArgumentException("The external key reference is too long.", nameof(externalReference));
        if (externalReference.Any(char.IsControl))
            throw new ArgumentException("The external key reference must not contain control characters.", nameof(externalReference));

        return new DcKeyData(null, null, externalReference);
    }
}
