namespace GrapeTD.Updates;

/// <summary>Engine policy and bounds.</summary>
public sealed class UpdateEngineOptions
{
    /// <summary>Maximum buffered global events while the global sequence is in a gap.</summary>
    public int GlobalLiveBufferCapacity { get; init; } = 256;

    /// <summary>Maximum buffered events per channel while that channel is in a gap.</summary>
    public int ChannelLiveBufferCapacity { get; init; } = 128;

    /// <summary>Default queue bound for a subscription created without explicit options.</summary>
    public int DefaultSubscriptionCapacity { get; init; } = 256;

    /// <summary>Maximum channel sequences tracked at once; the oldest caught-up, acknowledged one is evicted.</summary>
    public int MaxTrackedChannels { get; init; } = 1_024;

    /// <summary><c>limit</c> passed to <c>updates.getDifference</c>.</summary>
    public int DifferenceSliceLimit { get; init; } = 100;

    /// <summary>Number of newest messages requested when a channel history window is replaced.</summary>
    public int ChannelHistoryLimit { get; init; } = 50;

    /// <summary>Adopt a fresh <c>updates.getState</c> after a global <c>differenceTooLong</c>.</summary>
    public bool AllowGlobalResetOnTooLong { get; init; } = true;

    /// <summary>Allow explicitly abandoning a checkpoint after a fatal difference decode failure.</summary>
    public bool AllowGlobalResetAfterDecodeFailure { get; init; }

    /// <summary>Skip a channel whose difference cannot be applied, instead of blocking it forever.</summary>
    public bool AllowChannelResetOnTooLong { get; init; } = true;

    /// <summary>
    /// Applies a replacement window before catch-up. A failure leaves the channel requiring reset.
    /// Without this consumer the engine cannot install the window, so a <c>channelDifferenceTooLong</c>
    /// marks the channel <see cref="UpdateNoticeKind.ChannelResetRequired"/> instead of claiming a reset.
    /// </summary>
    public Func<ChannelHistoryWindow, CancellationToken, ValueTask>? ApplyChannelHistoryWindowAsync { get; init; }

    /// <summary>Pause before retrying a transient backend failure.</summary>
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Maximum peers kept in <see cref="UpdateEngine.CaptureCheckpoint"/>.</summary>
    public int CheckpointPeerLimit { get; init; } = 10_000;

    /// <summary>Clock for retry delays; defaults to <see cref="TimeProvider.System"/>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// Optional grace window to hold small out-of-order <c>pts</c> jumps before opening a gap and
    /// requesting <c>updates.getDifference</c> / <c>updates.getChannelDifference</c>.
    /// Defaults to <see cref="TimeSpan.Zero"/> (immediate gap).
    /// </summary>
    public TimeSpan ReorderGracePeriod { get; init; } = TimeSpan.Zero;

    /// <summary>
    /// Maximum <c>pts - expected</c> delta eligible for <see cref="ReorderGracePeriod"/> buffering.
    /// </summary>
    public int ReorderMaxPtsDelta { get; init; } = 4;

    /// <summary>
    /// Periodically polls the active priority channel (set via <see cref="UpdateEngine.SetPriorityChannel"/>)
    /// using <see cref="ChannelDifferenceResult.TimeoutMs"/> so messages not pushed immediately by
    /// Telegram in active supergroups/channels are still delivered promptly.
    /// </summary>
    public bool EnablePriorityChannelPolling { get; init; } = true;

    /// <summary>
    /// Fallback poll interval for the priority channel when no <see cref="ChannelDifferenceResult.TimeoutMs"/>
    /// has been observed yet or the server returned zero.
    /// </summary>
    public TimeSpan PriorityChannelPollDefaultInterval { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Lower bound for clamping the priority channel poll interval.</summary>
    public TimeSpan PriorityChannelPollMinInterval { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Upper bound for clamping the priority channel poll interval.</summary>
    public TimeSpan PriorityChannelPollMaxInterval { get; init; } = TimeSpan.FromSeconds(30);
}
