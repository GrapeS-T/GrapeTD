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
        Require(DcDirectory.HandshakeDcId(2, testMode: false) == 2 &&
            DcDirectory.HandshakeDcId(2, testMode: true) == 10002, "Handshake DC id ignored the test-mode offset.");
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
                new() { Id = 2, Port = 443, IpAddress = "192.0.2.3" },
            ],
        }, testMode: false, preferIpv6: false);
        Require(routes.Resolve(1).Address.Equals(IPAddress.Parse("2001:db8::3")), "Incompatible or lower-priority endpoint won DC selection.");
        Require(routes.ResolveMedia(1).Address.Equals(IPAddress.Parse("2001:db8::1")), "A media-only endpoint did not win the media route.");
        Require(routes.ResolveMedia(2).Address.Equals(IPAddress.Parse("192.0.2.3")), "A DC without a media-only endpoint did not fall back to its ordinary route.");
        try
        {
            _ = routes.ResolveCdn(1);
            throw new Exception("A CDN route fell back to an ordinary endpoint.");
        }
        catch (InvalidOperationException)
        {
        }
        routes.ApplyOptions([new() { Id = 1, Port = 443, IpAddress = "198.51.100.7", Cdn = true }], preferIpv6: false);
        Require(routes.ResolveCdn(1).Address.Equals(IPAddress.Parse("198.51.100.7")), "An incremental CDN option was not applied.");
        Require(routes.Resolve(1).Address.Equals(IPAddress.Parse("2001:db8::3")), "A CDN option replaced the ordinary route.");
        routes.ApplyOptions([new() { Id = 2, Port = 443, IpAddress = "2001:db8::9", Ipv6 = true }], preferIpv6: true);
        Require(routes.Resolve(2).Address.Equals(IPAddress.Parse("2001:db8::9")), "An incremental IPv6 option did not replace the IPv4 route.");
        routes.ApplyOptions([new() { Id = 2, Port = 443, IpAddress = "2001:db8::10", Ipv6 = true }], preferIpv6: false);
        Require(routes.Resolve(2).Address.Equals(IPAddress.Parse("2001:db8::10")), "A newer option of the same family did not win.");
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
