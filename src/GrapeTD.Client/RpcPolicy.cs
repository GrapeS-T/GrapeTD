namespace GrapeTD.Client;

/// <summary>The server has paused application RPCs for this account on the specified DC.</summary>
public sealed class TelegramFloodWaitException(int dcId, TimeSpan retryAfter)
    : Exception($"Telegram DC {dcId} is paused for {retryAfter.TotalSeconds:F1} seconds.")
{
    public int DcId { get; } = dcId;
    public TimeSpan RetryAfter { get; } = retryAfter;
}

internal readonly struct RpcBudget
{
    private readonly TimeProvider _time;
    private readonly long _started;
    private readonly TimeSpan _timeout;

    internal RpcBudget(TimeProvider time, TimeSpan timeout)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(timeout, TimeSpan.FromMilliseconds(uint.MaxValue - 1));
        _time = time;
        _started = time.GetTimestamp();
        _timeout = timeout;
    }

    internal TimeSpan Remaining()
    {
        var remaining = _timeout - _time.GetElapsedTime(_started);
        if (remaining <= TimeSpan.Zero)
            throw new TimeoutException("The Telegram RPC deadline expired.");
        return remaining;
    }
}

internal sealed class FloodWaitGate(TimeProvider time)
{
    private readonly Lock _sync = new();
    private readonly Dictionary<(int DcId, string Method), Pause> _pauses = [];

    private readonly record struct Pause(long Started, TimeSpan Duration);

    internal TimeSpan Extend(int dcId, TimeSpan duration, string method = "")
    {
        lock (_sync)
        {
            var key = (dcId, method);
            long now = time.GetTimestamp();
            var remaining = RemainingAt(key, now);
            if (duration <= remaining)
                return remaining;
            _pauses[key] = new Pause(now, duration);
            return duration;
        }
    }

    private TimeSpan RemainingAt((int DcId, string Method) key, long now)
    {
        if (!_pauses.TryGetValue(key, out var pause))
            return TimeSpan.Zero;
        var remaining = pause.Duration - time.GetElapsedTime(pause.Started, now);
        if (remaining > TimeSpan.Zero)
            return remaining;
        _pauses.Remove(key);
        return TimeSpan.Zero;
    }

    internal TimeSpan Remaining(int dcId, string method = "")
    {
        lock (_sync)
            return RemainingAt((dcId, method), time.GetTimestamp());
    }

    internal async ValueTask WaitAsync(int dcId, TimeSpan maximumWait, RpcBudget budget, CancellationToken ct, string method = "")
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var pause = Remaining(dcId, method);
            if (pause <= TimeSpan.Zero)
                return;
            if (pause > maximumWait || pause >= budget.Remaining())
                throw new TelegramFloodWaitException(dcId, pause);
            await Task.Delay(pause, time, ct).ConfigureAwait(false);
        }
    }
}

internal static class RpcErrorNames
{
    internal static bool TryFloodWait(string name, out int seconds) => TrySuffix(name, "FLOOD_WAIT_", out seconds);

    internal static bool TryMigration(string name, out int dcId, out bool moveHome)
    {
        if (TrySuffix(name, "PHONE_MIGRATE_", out dcId) || TrySuffix(name, "USER_MIGRATE_", out dcId))
        {
            moveHome = true;
            return true;
        }
        moveHome = false;
        return TrySuffix(name, "NETWORK_MIGRATE_", out dcId) || TrySuffix(name, "FILE_MIGRATE_", out dcId);
    }

    private static bool TrySuffix(string value, string prefix, out int number)
    {
        number = 0;
        if (!value.StartsWith(prefix, StringComparison.Ordinal))
            return false;
        return int.TryParse(value.AsSpan(prefix.Length), System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out number) && number > 0;
    }
}
