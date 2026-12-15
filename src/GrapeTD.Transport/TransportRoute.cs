using System.Net;
using System.Net.Sockets;
using System.Text;

namespace GrapeTD.Transport;

/// <summary>
/// An immutable description of how a <see cref="TransportLink"/> reaches one DC endpoint: directly,
/// or through a mandatory SOCKS5 proxy.
/// </summary>
/// <remarks>
/// A route with a proxy never opens a direct connection to <see cref="Destination"/>; when the proxy
/// fails, the connect fails. SOCKS5 credentials are stored as encoded bytes, are not readable through
/// the public API, and are never part of <see cref="ToString"/> or error messages.
/// </remarks>
public sealed class TransportRoute
{
    private readonly byte[]? _username;
    private readonly byte[]? _password;
    private readonly IPEndPoint[] _alternates;

    /// <summary>Creates a direct route, or a SOCKS5 route when <paramref name="proxy"/> is given.</summary>
    /// <param name="destination">The DC endpoint that must be reached.</param>
    /// <param name="proxy">
    /// The SOCKS5 proxy endpoint. When it is <see langword="null"/> the route is direct; when it is
    /// present every connection goes through it and a proxy failure is final.
    /// </param>
    /// <param name="username">
    /// Optional SOCKS5 username (RFC 1929), 1 through 255 UTF-8 bytes. It must be supplied together
    /// with a proxy and a non-null <paramref name="password"/>.
    /// </param>
    /// <param name="password">Optional SOCKS5 password, 0 through 255 UTF-8 bytes.</param>
    /// <exception cref="ArgumentException">The endpoint or credentials are not a usable route.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A credential is longer than SOCKS5 permits.</exception>
    public TransportRoute(
        IPEndPoint destination,
        IPEndPoint? proxy = null,
        string? username = null,
        string? password = null)
    {
        ArgumentNullException.ThrowIfNull(destination);
        // Endpoints are mutable, so the route keeps its own copies and stays fixed for the connection.
        Destination = new IPEndPoint(destination.Address, destination.Port);
        Proxy = proxy is null ? null : new IPEndPoint(proxy.Address, proxy.Port);
        _alternates = [];

        if ((username is null) != (password is null))
        {
            throw new ArgumentException(
                "SOCKS5 authentication requires both a username and a password.", nameof(username));
        }

        if (username is not null)
        {
            if (proxy is null)
            {
                throw new ArgumentException(
                    "SOCKS5 credentials require a proxy endpoint.", nameof(proxy));
            }

            if (username.Length == 0)
            {
                throw new ArgumentException("A SOCKS5 username cannot be empty.", nameof(username));
            }

            _username = Encoding.UTF8.GetBytes(username);
            _password = Encoding.UTF8.GetBytes(password!);
            if (_username.Length > byte.MaxValue)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(username), _username.Length, "A SOCKS5 username is at most 255 UTF-8 bytes.");
            }

            if (_password.Length > byte.MaxValue)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(password), _password.Length, "A SOCKS5 password is at most 255 UTF-8 bytes.");
            }
        }

        Validate();
    }

    private TransportRoute(IPEndPoint destination, IReadOnlyList<IPEndPoint> alternates)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(alternates);
        Destination = new IPEndPoint(destination.Address, destination.Port);
        Proxy = null;
        if (alternates.Count == 0)
        {
            _alternates = [];
        }
        else
        {
            var list = new List<IPEndPoint>(alternates.Count);
            foreach (var alt in alternates)
            {
                ArgumentNullException.ThrowIfNull(alt);
                var copy = new IPEndPoint(alt.Address, alt.Port);
                if (!copy.Equals(Destination) && !list.Contains(copy))
                    list.Add(copy);
            }
            _alternates = [.. list];
        }
        Validate();
    }

    /// <summary>The DC endpoint this route must reach.</summary>
    public IPEndPoint Destination { get; }

    /// <summary>
    /// Additional direct endpoints for RFC 8305 Happy Eyeballs racing. Always empty when
    /// <see cref="HasProxy"/> is <see langword="true"/>.
    /// </summary>
    public IReadOnlyList<IPEndPoint> AlternateDestinations => _alternates;

    /// <summary>The mandatory SOCKS5 proxy, or <see langword="null"/> for a direct route.</summary>
    public IPEndPoint? Proxy { get; }

    /// <summary>Creates the route that connects to <paramref name="destination"/> without a proxy.</summary>
    public static TransportRoute Direct(IPEndPoint destination) => new(destination);

    /// <summary>
    /// Creates a direct route with optional fallback endpoints for Happy Eyeballs (RFC 8305).
    /// </summary>
    public static TransportRoute Direct(IPEndPoint destination, IReadOnlyList<IPEndPoint>? alternates) =>
        alternates is null or { Count: 0 } ? new(destination) : new(destination, alternates);

    /// <summary>Creates a route whose every connection goes through <paramref name="proxy"/>.</summary>
    /// <remarks>The proxy is mandatory: a proxy failure never opens a direct connection.</remarks>
    public static TransportRoute Socks5(
        IPEndPoint destination, IPEndPoint proxy, string? username = null, string? password = null) =>
        new(destination, proxy, username, password);

    /// <summary>True when the route goes through a SOCKS5 proxy; direct fallback is never allowed.</summary>
    public bool HasProxy => Proxy is not null;

    /// <summary>True when the route carries SOCKS5 username/password credentials.</summary>
    public bool HasCredentials => _username is not null;

    internal ReadOnlyMemory<byte> Username => _username ?? ReadOnlyMemory<byte>.Empty;

    internal ReadOnlyMemory<byte> Password => _password ?? ReadOnlyMemory<byte>.Empty;

    /// <summary>Checks that both endpoints can be connected to. Runs before a socket is opened.</summary>
    internal void Validate()
    {
        ValidateEndpoint(Destination, nameof(Destination));
        if (Proxy is not null)
        {
            ValidateEndpoint(Proxy, nameof(Proxy));
        }
        foreach (var alt in _alternates)
        {
            ValidateEndpoint(alt, nameof(AlternateDestinations));
        }
    }

    /// <summary>A description that never contains proxy credentials.</summary>
    public override string ToString() =>
        Proxy is null
            ? $"direct {Destination}"
            : $"socks5 via {Proxy} to {Destination} (authentication: {(HasCredentials ? "username/password" : "none")})";

    private static void ValidateEndpoint(IPEndPoint endpoint, string name)
    {
        if (endpoint.Port is < IPEndPoint.MinPort + 1 or > IPEndPoint.MaxPort)
        {
            throw new ArgumentException("A route endpoint must carry a connectable port.", name);
        }

        if (endpoint.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException("A route endpoint must be IPv4 or IPv6.", name);
        }

        IPAddress address = endpoint.Address;
        bool unicast = !address.Equals(IPAddress.Any) &&
                       !address.Equals(IPAddress.IPv6Any) &&
                       !address.Equals(IPAddress.IPv6None) &&
                       !address.Equals(IPAddress.Broadcast) &&
                       !address.Equals(IPAddress.None) &&
                       !address.IsIPv6Multicast &&
                       !(address.AddressFamily == AddressFamily.InterNetwork &&
                         (address.GetAddressBytes()[0] & 0xF0) == 0xE0);
        if (!unicast)
        {
            throw new ArgumentException("A route endpoint must be a unicast address.", name);
        }
    }
}
