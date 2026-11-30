namespace GrapeTD.Storage;

/// <summary>A protected, authorized ordinary DC key and its last known protocol parameters.</summary>
public readonly record struct StoredDcAuthorization(int DcId, DcKeyData Key, long ServerSalt, long ClockOffsetSeconds);
