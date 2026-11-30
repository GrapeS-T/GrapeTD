using System.Net;
using System.Net.Sockets;
using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>
/// Chooses one TCP Intermediate endpoint per Telegram DC and connection role (ordinary, media or
/// CDN). Bootstrap endpoints are ordinary routes; configuration replaces the discovered set.
/// </summary>
internal sealed class DcDirectory
{
    private readonly Lock _sync = new();
    private readonly Dictionary<int, IPEndPoint> _bootstrap;
    private Dictionary<int, IPEndPoint> _ordinary = [];
    private Dictionary<int, IPEndPoint> _media = [];
    private Dictionary<int, IPEndPoint> _cdn = [];

    internal DcDirectory(IReadOnlyDictionary<int, IPEndPoint> bootstrap)
    {
        _bootstrap = new Dictionary<int, IPEndPoint>(bootstrap.Count);
        foreach (var (id, endpoint) in bootstrap)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(id);
            ArgumentNullException.ThrowIfNull(endpoint);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(endpoint.Port);
            _bootstrap.Add(id, Copy(endpoint));
        }
    }

    /// <summary>Resolves the ordinary (non-media, non-CDN) endpoint of a DC.</summary>
    internal IPEndPoint Resolve(int id)
    {
        lock (_sync)
        {
            if (_ordinary.TryGetValue(id, out var ordinary))
                return Copy(ordinary);
            if (_bootstrap.TryGetValue(id, out var bootstrap))
                return Copy(bootstrap);
        }
        throw new InvalidOperationException($"No TCP Intermediate endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Whether an ordinary (or bootstrap) endpoint is known for a DC without throwing.</summary>
    internal bool HasOrdinaryRoute(int id)
    {
        lock (_sync)
            return _ordinary.ContainsKey(id) || _bootstrap.ContainsKey(id);
    }

    /// <summary>
    /// Resolves the endpoint a media-role session should use. A media-only option wins; when the DC
    /// has none, the ordinary endpoint is used. There is no CDN fallback.
    /// </summary>
    internal IPEndPoint ResolveMedia(int id)
    {
        lock (_sync)
        {
            if (_media.TryGetValue(id, out var media))
                return Copy(media);
            if (_ordinary.TryGetValue(id, out var ordinary))
                return Copy(ordinary);
            if (_bootstrap.TryGetValue(id, out var bootstrap))
                return Copy(bootstrap);
        }
        throw new InvalidOperationException($"No TCP Intermediate endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Resolves a CDN-flagged endpoint. A CDN DC never falls back to ordinary or media routes.</summary>
    internal IPEndPoint ResolveCdn(int id)
    {
        lock (_sync)
        {
            if (_cdn.TryGetValue(id, out var endpoint))
                return Copy(endpoint);
        }
        throw new InvalidOperationException($"No CDN endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Replaces the discovered endpoints with one full <c>help.getConfig</c> result.</summary>
    internal void Apply(Config config, bool testMode, bool preferIpv6)
    {
        if (config.TestMode != testMode)
            throw new InvalidDataException("Telegram configuration belongs to a different environment.");

        preferIpv6 = config.ForceTryIpv6 || preferIpv6;
        var preferred = preferredFamily(preferIpv6: preferIpv6);
        var ordinary = Select(config.DcOptions, media: false, preferred);
        var media = Select(config.DcOptions, media: true, preferred);
        var cdn = SelectCdn(config.DcOptions, preferred);
        lock (_sync)
        {
            _ordinary = ordinary;
            _media = media;
            _cdn = cdn;
        }
    }

    /// <summary>
    /// Merges incremental <c>updateDcOptions</c> entries into the discovered set. Absent DCs and roles
    /// keep their current endpoint; nothing is removed, so a partial update never erases a route.
    /// </summary>
    /// <param name="options">Options from one incremental update.</param>
    /// <param name="preferIpv6">Whether an IPv6 address should replace a current IPv4 route.</param>
    internal void ApplyOptions(DcOption[] options, bool preferIpv6)
    {
        ArgumentNullException.ThrowIfNull(options);
        var preferred = preferredFamily(preferIpv6);
        lock (_sync)
        {
            foreach (var option in options)
            {
                if (TryRead(option, out var endpoint, out bool mediaOnly))
                {
                    var routes = mediaOnly ? _media : _ordinary;
                    if (!routes.TryGetValue(option.Id, out var old) ||
                        ShouldReplace(old.AddressFamily, endpoint.AddressFamily, preferred))
                        routes[option.Id] = endpoint;
                    continue;
                }
                if (TryReadCdn(option, out var cdn))
                {
                    if (!_cdn.TryGetValue(option.Id, out var old) ||
                        ShouldReplace(old.AddressFamily, cdn.AddressFamily, preferred))
                        _cdn[option.Id] = cdn;
                }
            }
        }
    }

    /// <summary>
    /// The DC identifier written to <c>p_q_inner_data_dc</c> when this client creates an
    /// authorization key. Test servers add 10000. The identifier is negated only for a media (not
    /// CDN) DC that generates its own key; this client never does that: a media connection reuses
    /// the key its DC's ordinary session created, and a CDN is never negated, so the sign is always
    /// positive here. A future media-cluster key must negate it.
    /// </summary>
    internal static int HandshakeDcId(int dcId, bool testMode)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dcId);
        return testMode ? checked(dcId + 10000) : dcId;
    }

    private static AddressFamily preferredFamily(bool preferIpv6) =>
        preferIpv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;

    /// <summary>
    /// A fresh server option replaces the current one unless it drops the preferred family. Options of
    /// the same family carry newer server data, so the latest entry wins.
    /// </summary>
    private static bool ShouldReplace(AddressFamily old, AddressFamily next, AddressFamily preferred) =>
        next == preferred || old != preferred;

    private static Dictionary<int, IPEndPoint> Select(DcOption[] options, bool media, AddressFamily preferred)
    {
        var next = new Dictionary<int, IPEndPoint>();
        foreach (var option in options)
        {
            if (!TryRead(option, out var endpoint, out bool mediaOnly) || mediaOnly != media)
                continue;
            if (!next.TryGetValue(option.Id, out var old) ||
                (old.AddressFamily != preferred && endpoint.AddressFamily == preferred))
                next[option.Id] = endpoint;
        }
        return next;
    }

    private static Dictionary<int, IPEndPoint> SelectCdn(DcOption[] options, AddressFamily preferred)
    {
        var next = new Dictionary<int, IPEndPoint>();
        foreach (var option in options)
        {
            if (!TryReadCdn(option, out var endpoint))
                continue;
            if (!next.TryGetValue(option.Id, out var old) ||
                (old.AddressFamily != preferred && endpoint.AddressFamily == preferred))
                next[option.Id] = endpoint;
        }
        return next;
    }

    private static bool TryRead(DcOption option, out IPEndPoint endpoint, out bool mediaOnly)
    {
        endpoint = null!;
        mediaOnly = false;
        if (option.Id <= 0 || option.Port is < 1 or > 65535 || option.Cdn || option.TcpoOnly ||
            option.Secret is not null || !IPAddress.TryParse(option.IpAddress, out var address) ||
            option.Ipv6 != (address.AddressFamily == AddressFamily.InterNetworkV6))
            return false;
        endpoint = new IPEndPoint(address, option.Port);
        mediaOnly = option.MediaOnly;
        return true;
    }

    private static bool TryReadCdn(DcOption option, out IPEndPoint endpoint)
    {
        endpoint = null!;
        if (option.Id <= 0 || option.Port is < 1 or > 65535 || !option.Cdn || option.TcpoOnly ||
            option.Secret is not null || !IPAddress.TryParse(option.IpAddress, out var address) ||
            option.Ipv6 != (address.AddressFamily == AddressFamily.InterNetworkV6))
            return false;
        endpoint = new IPEndPoint(address, option.Port);
        return true;
    }

    private static IPEndPoint Copy(IPEndPoint endpoint) => (IPEndPoint)endpoint.Create(endpoint.Serialize());
}
