using System.Net;
using GrapeTD.Transport;
using GrapeTD.Storage;
using GrapeTD.Client.Calls;

namespace GrapeTD.Client;

/// <summary>Settings for one Telegram account and one production or test environment.</summary>
public sealed class TelegramClientOptions
{
    public required ClientProfile Profile { get; init; }
    public required IReadOnlyDictionary<int, IPEndPoint> BootstrapEndpoints { get; init; }
    public required int BootstrapDcId { get; init; }
    /// <summary>Optional mandatory proxy policy. The returned route must target the supplied endpoint.</summary>
    public Func<IPEndPoint, TransportRoute>? RouteFactory { get; init; }
    public ISessionStore SessionStore { get; init; } = new InMemorySessionStore();
    /// <summary>Required for durable storage. Use a distinct, externally held wrapping key.</summary>
    public ISessionKeyProtector? SessionKeyProtector { get; init; }
    public TimeSpan SnapshotInterval { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public bool AllowGlobalUpdateReset { get; init; }
    public Func<GrapeTD.Updates.ChannelHistoryWindow, CancellationToken, ValueTask>? ApplyChannelHistoryWindowAsync { get; init; }
    public bool TestMode { get; init; }
    public bool PreferIpv6 { get; init; }
    public TimeSpan DefaultTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan MaximumFloodWait { get; init; } = TimeSpan.FromSeconds(60);
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public int PeerCapacity { get; init; } = 100_000;
    /// <summary>Optional signaling and media settings for the account's call manager.</summary>
    public CallManagerOptions? Calls { get; init; }
    /// <summary>Enables managed Secret Chats with a device-local store and durable event consumer.</summary>
    public SecretChatOptions? SecretChats { get; init; }
    /// <summary>
    /// Routes heavy read-only background queries (dialogs, history, search, full profiles) onto a
    /// dedicated <c>DcRole.Background</c> connection on the home DC so large responses do not
    /// head-of-line block interactive sends and updates.
    /// </summary>
    public bool IsolateBackgroundTraffic { get; init; } = true;
    /// <summary>
    /// Grace window to absorb small out-of-order <c>pts</c> arrivals across consecutive frames
    /// before opening a gap and requesting <c>updates.getDifference</c> / <c>updates.getChannelDifference</c>.
    /// </summary>
    public TimeSpan ReorderGracePeriod { get; init; } = TimeSpan.FromMilliseconds(200);
}
