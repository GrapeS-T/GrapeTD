namespace GrapeTD.Storage;

/// <summary>
/// Consumer-confirmed cursor of one channel sequence. <paramref name="HasGap"/> records that the
/// sequence must be reconciled before the cursor may move forward; the snapshot never stores a
/// queued channel payload.
/// </summary>
public readonly record struct ChannelCheckpoint(long ChannelId, int Pts, bool HasGap, bool PeerResolutionRequired = false, bool ResetRequired = false);
