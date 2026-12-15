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
    private Dictionary<int, List<IPEndPoint>> _ordinary = [];
    private Dictionary<int, List<IPEndPoint>> _media = [];
    private Dictionary<int, List<IPEndPoint>> _cdn = [];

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
            if (_ordinary.TryGetValue(id, out var ordinary) && ordinary.Count > 0)
                return Copy(ordinary[0]);
            if (_bootstrap.TryGetValue(id, out var bootstrap))
                return Copy(bootstrap);
        }
        throw new InvalidOperationException($"No TCP Intermediate endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Resolves all ordinary endpoints of a DC ordered for RFC 8305 Happy Eyeballs.</summary>
    internal IReadOnlyList<IPEndPoint> ResolveAll(int id)
    {
        lock (_sync)
        {
            if (_ordinary.TryGetValue(id, out var ordinary) && ordinary.Count > 0)
                return CopyAll(ordinary);
            if (_bootstrap.TryGetValue(id, out var bootstrap))
                return [Copy(bootstrap)];
        }
        throw new InvalidOperationException($"No TCP Intermediate endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Whether an ordinary (or bootstrap) endpoint is known for a DC without throwing.</summary>
    internal bool HasOrdinaryRoute(int id)
    {
        lock (_sync)
            return (_ordinary.TryGetValue(id, out var ordinary) && ordinary.Count > 0) || _bootstrap.ContainsKey(id);
    }

    /// <summary>
    /// Resolves the endpoint a media-role session should use. A media-only option wins; when the DC
    /// has none, the ordinary endpoint is used. There is no CDN fallback.
    /// </summary>
    internal IPEndPoint ResolveMedia(int id)
    {
        lock (_sync)
        {
            if (_media.TryGetValue(id, out var media) && media.Count > 0)
                return Copy(media[0]);
            if (_ordinary.TryGetValue(id, out var ordinary) && ordinary.Count > 0)
                return Copy(ordinary[0]);
            if (_bootstrap.TryGetValue(id, out var bootstrap))
                return Copy(bootstrap);
        }
        throw new InvalidOperationException($"No TCP Intermediate endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Resolves all media endpoints of a DC ordered for RFC 8305 Happy Eyeballs.</summary>
    internal IReadOnlyList<IPEndPoint> ResolveMediaAll(int id)
    {
        lock (_sync)
        {
            if (_media.TryGetValue(id, out var media) && media.Count > 0)
                return CopyAll(media);
            if (_ordinary.TryGetValue(id, out var ordinary) && ordinary.Count > 0)
                return CopyAll(ordinary);
            if (_bootstrap.TryGetValue(id, out var bootstrap))
                return [Copy(bootstrap)];
        }
        throw new InvalidOperationException($"No TCP Intermediate endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Resolves a CDN-flagged endpoint. A CDN DC never falls back to ordinary or media routes.</summary>
    internal IPEndPoint ResolveCdn(int id)
    {
        lock (_sync)
        {
            if (_cdn.TryGetValue(id, out var endpoints) && endpoints.Count > 0)
                return Copy(endpoints[0]);
        }
        throw new InvalidOperationException($"No CDN endpoint is configured for Telegram DC {id}.");
    }

    /// <summary>Resolves all CDN-flagged endpoints ordered for RFC 8305 Happy Eyeballs.</summary>
    internal IReadOnlyList<IPEndPoint> ResolveCdnAll(int id)
    {
        lock (_sync)
        {
            if (_cdn.TryGetValue(id, out var endpoints) && endpoints.Count > 0)
                return CopyAll(endpoints);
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
                    MergeEndpoint(routes, option.Id, endpoint, preferred);
                    continue;
                }
                if (TryReadCdn(option, out var cdn))
                {
                    MergeEndpoint(_cdn, option.Id, cdn, preferred);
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
    /// A fresh server option replaces the current primary unless it drops the preferred family,
    /// while keeping alternate-family endpoints for Happy Eyeballs.
    /// </summary>
    private static void MergeEndpoint(
        Dictionary<int, List<IPEndPoint>> routes, int dcId, IPEndPoint endpoint, AddressFamily preferred)
    {
        if (!routes.TryGetValue(dcId, out var list) || list.Count == 0)
        {
            routes[dcId] = [endpoint];
            return;
        }

        // Remove duplicate if already present.
        for (int i = list.Count - 1; i >= 0; i--)
        {
            if (list[i].Equals(endpoint))
                list.RemoveAt(i);
        }

        if (list.Count == 0 || endpoint.AddressFamily == preferred || list[0].AddressFamily != preferred)
            list.Insert(0, endpoint);
        else
            list.Add(endpoint);

        routes[dcId] = InterleaveByFamily(list, list[0].AddressFamily);
    }

    private static Dictionary<int, List<IPEndPoint>> Select(DcOption[] options, bool media, AddressFamily preferred)
    {
        var grouped = new Dictionary<int, List<IPEndPoint>>();
        foreach (var option in options)
        {
            if (!TryRead(option, out var endpoint, out bool mediaOnly) || mediaOnly != media)
                continue;
            if (!grouped.TryGetValue(option.Id, out var list))
                grouped[option.Id] = list = [];
            if (!list.Contains(endpoint))
                list.Add(endpoint);
        }

        foreach (int id in grouped.Keys.ToArray())
            grouped[id] = InterleaveByFamily(grouped[id], preferred);
        return grouped;
    }

    private static Dictionary<int, List<IPEndPoint>> SelectCdn(DcOption[] options, AddressFamily preferred)
    {
        var grouped = new Dictionary<int, List<IPEndPoint>>();
        foreach (var option in options)
        {
            if (!TryReadCdn(option, out var endpoint))
                continue;
            if (!grouped.TryGetValue(option.Id, out var list))
                grouped[option.Id] = list = [];
            if (!list.Contains(endpoint))
                list.Add(endpoint);
        }

        foreach (int id in grouped.Keys.ToArray())
            grouped[id] = InterleaveByFamily(grouped[id], preferred);
        return grouped;
    }

    /// <summary>Interleaves preferred and alternate address families per RFC 8305 §4.</summary>
    private static List<IPEndPoint> InterleaveByFamily(List<IPEndPoint> endpoints, AddressFamily preferred)
    {
        var primary = new List<IPEndPoint>();
        var secondary = new List<IPEndPoint>();
        foreach (var ep in endpoints)
        {
            if (ep.AddressFamily == preferred)
                primary.Add(ep);
            else
                secondary.Add(ep);
        }

        var result = new List<IPEndPoint>(endpoints.Count);
        int max = Math.Max(primary.Count, secondary.Count);
        for (int i = 0; i < max; i++)
        {
            if (i < primary.Count)
                result.Add(primary[i]);
            if (i < secondary.Count)
                result.Add(secondary[i]);
        }
        return result;
    }

    private static IPEndPoint[] CopyAll(List<IPEndPoint> endpoints)
    {
        var copy = new IPEndPoint[endpoints.Count];
        for (int i = 0; i < endpoints.Count; i++)
            copy[i] = Copy(endpoints[i]);
        return copy;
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
