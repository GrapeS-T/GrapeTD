using System.Net;
using GrapeTD.Api.Schema;
using GrapeTD.Client;

namespace GrapeTD.Tests;

internal static class ClientPolicyVectors
{
    internal static void Run()
    {
        var clock = new ManualClock();
        var gate = new FloodWaitGate(clock);
        var budget = new RpcBudget(clock, TimeSpan.FromSeconds(70));
        gate.Extend(2, TimeSpan.FromSeconds(65));
        clock.Advance(4);
        Require(gate.Extend(2, TimeSpan.FromSeconds(5)) == TimeSpan.FromSeconds(61), "Shorter flood wait shortened a DC pause.");
        Require(gate.Remaining(3) == TimeSpan.Zero, "A pause leaked to another DC.");
        var wait = gate.WaitAsync(2, TimeSpan.FromSeconds(60), budget, CancellationToken.None);
        try
        {
            wait.GetAwaiter().GetResult();
            throw new Exception("Wait exceeded the facade threshold.");
        }
        catch (TelegramFloodWaitException error)
        {
            Require(error.DcId == 2 && error.RetryAfter == TimeSpan.FromSeconds(61), "Incorrect retry deadline.");
        }
        clock.Advance(61);
        Require(gate.Remaining(2) == TimeSpan.Zero, "Expired flood wait still blocks calls.");
        Require(budget.Remaining() == TimeSpan.FromSeconds(5), "FloodWait renewed the overall budget.");
        Require(RpcErrorNames.TryMigration("PHONE_MIGRATE_2", out int dc, out bool home) && dc == 2 && home, "Phone migration did not move home.");
        Require(RpcErrorNames.TryMigration("FILE_MIGRATE_3", out dc, out home) && dc == 3 && !home, "File migration moved home.");
        Require(!RpcErrorNames.TryFloodWait("FLOOD_WAIT_61_extra", out _), "Invalid flood error was treated as a wait.");
        CheckDcDirectory();
    }

    private static void CheckDcDirectory()
    {
        var seed = IPEndPoint.Parse("192.0.2.1:123");
        var routes = new DcDirectory(new Dictionary<int, IPEndPoint> { [1] = seed });
        seed.Port = 999;
        Require(routes.Resolve(1).Port == 123, "Modifying caller endpoint changed the bootstrap route.");
        routes.Apply(new Config
        {
            ForceTryIpv6 = true,
            DcOptions =
            [
                new() { Id = 1, Port = 443, IpAddress = "192.0.2.2" },
                new() { Id = 1, Port = 443, IpAddress = "2001:db8::1", Ipv6 = true, MediaOnly = true },
                new() { Id = 1, Port = 443, IpAddress = "2001:db8::2", Ipv6 = true, Secret = [1] },
                new() { Id = 1, Port = 443, IpAddress = "2001:db8::3", Ipv6 = true },
            ],
        }, testMode: false, preferIpv6: false);
        Require(routes.Resolve(1).Address.Equals(IPAddress.Parse("2001:db8::3")), "Incompatible or lower-priority endpoint won DC selection.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private sealed class ManualClock : TimeProvider
    {
        private long _timestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _timestamp;
        internal void Advance(int seconds) => _timestamp += TimeSpan.FromSeconds(seconds).Ticks;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            throw new InvalidOperationException("The facade tried to wait beyond its threshold.");
    }
}
