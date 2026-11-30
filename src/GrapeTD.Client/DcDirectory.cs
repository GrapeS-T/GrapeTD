using System.Net;
using System.Net.Sockets;
using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

internal sealed class DcDirectory
{
    private readonly Lock _sync = new();
    private readonly Dictionary<int, IPEndPoint> _bootstrap;
    private Dictionary<int, IPEndPoint> _configured = [];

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

    internal IPEndPoint Resolve(int id)
    {
        lock (_sync)
        {
            if (_configured.TryGetValue(id, out var endpoint) || _bootstrap.TryGetValue(id, out endpoint))
                return Copy(endpoint);
        }
        throw new InvalidOperationException($"No TCP Intermediate endpoint is configured for Telegram DC {id}.");
    }

    internal void Apply(Config config, bool testMode, bool preferIpv6)
    {
        if (config.TestMode != testMode)
            throw new InvalidDataException("Telegram configuration belongs to a different environment.");

        preferIpv6 = config.ForceTryIpv6 || preferIpv6;
        var preferredFamily = preferIpv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        var next = new Dictionary<int, IPEndPoint>();
        foreach (var option in config.DcOptions)
        {
            if (option.Id <= 0 || option.Port is < 1 or > 65535 || option.MediaOnly || option.Cdn ||
                option.TcpoOnly || option.Secret is not null || !IPAddress.TryParse(option.IpAddress, out var address) ||
                option.Ipv6 != (address.AddressFamily == AddressFamily.InterNetworkV6))
                continue;

            if (!next.TryGetValue(option.Id, out var old) ||
                (old.AddressFamily != preferredFamily && address.AddressFamily == preferredFamily))
                next[option.Id] = new IPEndPoint(address, option.Port);
        }
        lock (_sync)
            _configured = next;
    }

    private static IPEndPoint Copy(IPEndPoint endpoint) => (IPEndPoint)endpoint.Create(endpoint.Serialize());
}
