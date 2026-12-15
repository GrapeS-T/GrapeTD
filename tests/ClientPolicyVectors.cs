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
        // Per-method isolation: a flood wait on users.getFullUser must not pause messages.sendMessage on the same DC.
        gate.Extend(2, TimeSpan.FromSeconds(30), "users.getFullUser");
        Require(gate.Remaining(2, "users.getFullUser") == TimeSpan.FromSeconds(30), "Method flood wait was not recorded.");
        Require(gate.Remaining(2, "messages.sendMessage") == TimeSpan.Zero, "Flood wait leaked across RPC methods on the same DC.");
        Require(budget.Remaining() == TimeSpan.FromSeconds(5), "FloodWait renewed the overall budget.");
        Require(RpcErrorNames.TryMigration("PHONE_MIGRATE_2", out int dc, out bool home) && dc == 2 && home, "Phone migration did not move home.");
        Require(RpcErrorNames.TryMigration("FILE_MIGRATE_3", out dc, out home) && dc == 3 && !home, "File migration moved home.");
        Require(!RpcErrorNames.TryFloodWait("FLOOD_WAIT_61_extra", out _), "Invalid flood error was treated as a wait.");
        Require(DcDirectory.HandshakeDcId(2, testMode: false) == 2 &&
            DcDirectory.HandshakeDcId(2, testMode: true) == 10002, "Handshake DC id ignored the test-mode offset.");
        CheckDcDirectory();
        CheckBackgroundTrafficIsolation();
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
        var allDc1 = routes.ResolveAll(1);
        Require(allDc1.Count == 2 && allDc1[0].Address.Equals(IPAddress.Parse("2001:db8::3")) && allDc1[1].Address.Equals(IPAddress.Parse("192.0.2.2")),
            "DcDirectory.ResolveAll must return preferred and alternate family endpoints for Happy Eyeballs.");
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

    private static void CheckBackgroundTrafficIsolation()
    {
        // Heavy read-only queries route to DcRole.Background when enabled and authorized.
        Require(RawAccountClient.SelectRoleForMethod("messages.getDialogs", isolateBackgroundTraffic: true, authorized: true) == DcRole.Background,
            "messages.getDialogs must route to DcRole.Background.");
        Require(RawAccountClient.SelectRoleForMethod("messages.getHistory", isolateBackgroundTraffic: true, authorized: true) == DcRole.Background,
            "messages.getHistory must route to DcRole.Background.");
        Require(RawAccountClient.SelectRoleForMethod("channels.getFullChannel", isolateBackgroundTraffic: true, authorized: true) == DcRole.Background,
            "channels.getFullChannel must route to DcRole.Background.");
        Require(RawAccountClient.SelectRoleForMethod("messages.search", isolateBackgroundTraffic: true, authorized: true) == DcRole.Background,
            "messages.search must route to DcRole.Background.");

        // Interactive methods and updates stay on DcRole.Ordinary.
        Require(RawAccountClient.SelectRoleForMethod("messages.sendMessage", isolateBackgroundTraffic: true, authorized: true) == DcRole.Ordinary,
            "messages.sendMessage must stay on DcRole.Ordinary.");
        Require(RawAccountClient.SelectRoleForMethod("messages.editMessage", isolateBackgroundTraffic: true, authorized: true) == DcRole.Ordinary,
            "messages.editMessage must stay on DcRole.Ordinary.");
        Require(RawAccountClient.SelectRoleForMethod("messages.readHistory", isolateBackgroundTraffic: true, authorized: true) == DcRole.Ordinary,
            "messages.readHistory must stay on DcRole.Ordinary.");
        Require(RawAccountClient.SelectRoleForMethod("updates.getDifference", isolateBackgroundTraffic: true, authorized: true) == DcRole.Ordinary,
            "updates.getDifference must stay on DcRole.Ordinary.");

        // Unauthorized or disabled isolation keeps all calls on DcRole.Ordinary.
        Require(RawAccountClient.SelectRoleForMethod("messages.getDialogs", isolateBackgroundTraffic: false, authorized: true) == DcRole.Ordinary,
            "Disabled isolation must keep background calls on DcRole.Ordinary.");
        Require(RawAccountClient.SelectRoleForMethod("messages.getDialogs", isolateBackgroundTraffic: true, authorized: false) == DcRole.Ordinary,
            "Unauthorized calls must stay on DcRole.Ordinary.");

        // AccountSessions isolates Ordinary and Background slots independently on the same DC.
        var bgGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sessions = new AccountSessions<DummySession>(async (key, ct) =>
        {
            if (key.Role == DcRole.Background)
                await bgGate.Task.WaitAsync(ct);
            return new DummySession(key);
        });
        var bgTask = sessions.GetAsync(new SessionKey(2, DcRole.Background), CancellationToken.None).AsTask();
        var ordSession = sessions.GetAsync(new SessionKey(2, DcRole.Ordinary), CancellationToken.None).AsTask().GetAwaiter().GetResult();
        Require(ordSession.Key == new SessionKey(2, DcRole.Ordinary) && !bgTask.IsCompleted,
            "A slow Background session must not block the Ordinary session on the same DC.");
        bgGate.SetResult();
        var bgSession = bgTask.GetAwaiter().GetResult();
        Require(bgSession.Key == new SessionKey(2, DcRole.Background) && !ReferenceEquals(ordSession, bgSession),
            "Background and Ordinary sessions on the same DC must be distinct instances.");
        sessions.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }

    private sealed class DummySession(SessionKey key) : IAsyncDisposable
    {
        public SessionKey Key { get; } = key;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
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
