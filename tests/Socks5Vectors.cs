using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using GrapeTD.Transport;

namespace GrapeTD.Tests;

/// <summary>
/// SOCKS5 route vectors: route validation, mandatory proxy rejection without direct fallback,
/// cancellation during the handshake, and TCP Intermediate strictly inside a completed tunnel.
/// </summary>
internal static class Socks5Vectors
{
    private const int MaxFrameBytes = 64;
    private const int FrameBudget = 64;
    private static readonly byte[] IntermediateMarker = [0xEE, 0xEE, 0xEE, 0xEE];

    internal static async Task RunAsync()
    {
        RouteRejectsInvalidCombinations();
        RouteTextHidesCredentials();
        await FactoryRoutesMatchConstructorAsync();
        await InvalidArgumentsFailBeforeConnectingAsync();
        await DirectRouteCarriesIntermediateAsync();
        await ProxyRejectionNeverFallsBackAsync();
        await ConnectRefusalFailsAsync();
        await CredentialsRejectedWithoutLeakingAsync();
        await CancellationDuringHandshakeAsync();
        await TunnelCarriesIntermediateOnlyAfterHandshakeAsync();
        await Ipv6RouteConnectsDirectlyWhenAvailableAsync();
    }

    private static void RouteRejectsInvalidCombinations()
    {
        var endpoint = new IPEndPoint(IPAddress.Loopback, 443);
        var proxy = new IPEndPoint(IPAddress.Loopback, 1080);

        Throws<ArgumentNullException>(() => new TransportRoute(null!));
        Throws<ArgumentException>(() => new TransportRoute(new IPEndPoint(IPAddress.Any, 443)));
        Throws<ArgumentException>(() => new TransportRoute(new IPEndPoint(IPAddress.IPv6Any, 443)));
        Throws<ArgumentException>(() => new TransportRoute(new IPEndPoint(IPAddress.Broadcast, 443)));
        Throws<ArgumentException>(() => new TransportRoute(new IPEndPoint(IPAddress.Parse("239.1.1.1"), 443)));
        Throws<ArgumentException>(() => new TransportRoute(new IPEndPoint(IPAddress.Loopback, 0)));
        Throws<ArgumentException>(() => new TransportRoute(endpoint, new IPEndPoint(IPAddress.Loopback, 0)));
        Throws<ArgumentException>(() => new TransportRoute(new IPEndPoint(IPAddress.Loopback, 0), proxy));
        Throws<ArgumentException>(() => new TransportRoute(endpoint, null, "user", "pass"));
        Throws<ArgumentException>(() => new TransportRoute(endpoint, proxy, "user"));
        Throws<ArgumentException>(() => new TransportRoute(endpoint, proxy, null, "pass"));
        Throws<ArgumentException>(() => new TransportRoute(endpoint, proxy, string.Empty, "pass"));
        Throws<ArgumentOutOfRangeException>(() => new TransportRoute(endpoint, proxy, new string('u', 256), "pass"));
        Throws<ArgumentOutOfRangeException>(() => new TransportRoute(endpoint, proxy, "user", new string('p', 256)));
        Throws<ArgumentOutOfRangeException>(
            () => new TransportRoute(endpoint, proxy, new string('é', 200), "pass"));

        // Valid shapes, all validated without opening a socket.
        var direct = new TransportRoute(endpoint);
        Require(!direct.HasProxy && !direct.HasCredentials, "A direct route reported a proxy or credentials.");
        var plainProxy = new TransportRoute(endpoint, proxy);
        Require(plainProxy.HasProxy && !plainProxy.HasCredentials, "A credential-free proxy route is wrong.");
        var authenticated = new TransportRoute(endpoint, proxy, "user", string.Empty);
        Require(authenticated.HasProxy && authenticated.HasCredentials,
            "A route with an empty password must still carry credentials.");
    }

    private static void RouteTextHidesCredentials()
    {
        const string Username = "route-user-secret";
        const string Password = "route-password-secret";
        var route = new TransportRoute(
            new IPEndPoint(IPAddress.Loopback, 443),
            new IPEndPoint(IPAddress.Loopback, 1080),
            Username,
            Password);

        string text = route.ToString();
        Require(!text.Contains(Username, StringComparison.Ordinal) &&
                !text.Contains(Password, StringComparison.Ordinal),
            "TransportRoute.ToString exposed proxy credentials.");
        Require(text.Contains("127.0.0.1", StringComparison.Ordinal),
            "TransportRoute.ToString omitted the route endpoints.");
    }

    private static async Task FactoryRoutesMatchConstructorAsync()
    {
        var endpoint = new IPEndPoint(IPAddress.Loopback, 443);
        var proxy = new IPEndPoint(IPAddress.Loopback, 1080);

        TransportRoute direct = TransportRoute.Direct(endpoint);
        Require(!direct.HasProxy && direct.Destination.Equals(endpoint) && direct.Proxy is null,
            "TransportRoute.Direct did not produce a proxy-free route.");
        TransportRoute viaProxy = TransportRoute.Socks5(endpoint, proxy);
        Require(viaProxy.HasProxy && viaProxy.Proxy!.Equals(proxy) && viaProxy.Destination.Equals(endpoint),
            "TransportRoute.Socks5 did not produce a mandatory proxy route.");
        TransportRoute authenticated = TransportRoute.Socks5(endpoint, proxy, "name", "word");
        Require(authenticated.HasCredentials, "TransportRoute.Socks5 dropped credentials.");

        // The route must not observe later mutation of the caller's mutable endpoints.
        var mutableDestination = new IPEndPoint(IPAddress.Loopback, 443);
        var mutableProxy = new IPEndPoint(IPAddress.Loopback, 1080);
        var fixedRoute = new TransportRoute(mutableDestination, mutableProxy, "name", "word");
        mutableDestination.Port = 1;
        mutableProxy.Port = 2;
        Require(fixedRoute.Destination.Port == 443 && fixedRoute.Proxy!.Port == 1080,
            "TransportRoute observed mutation of its endpoint arguments.");
        Throws<ArgumentException>(() => TransportRoute.Socks5(endpoint, new IPEndPoint(IPAddress.Any, 1080)));
    }

    private static async Task InvalidArgumentsFailBeforeConnectingAsync()
    {
        using var guard = Timeout();
        var (destination, destinationEndpoint) = Listen();
        var (proxy, proxyEndpoint) = Listen();
        try
        {
            var route = new TransportRoute(destinationEndpoint, proxyEndpoint);
            await ThrowsAsync<ArgumentNullException>(
                () => TransportLink.ConnectAsync((TransportRoute)null!, MaxFrameBytes, FrameBudget, guard.Token).AsTask());

            // Limits are checked before the route is used, and an invalid budget never reaches the proxy.
            await ThrowsAsync<ArgumentOutOfRangeException>(
                () => TransportLink.ConnectAsync(route, 0, FrameBudget, guard.Token).AsTask());
            await ThrowsAsync<ArgumentOutOfRangeException>(
                () => TransportLink.ConnectAsync(route, MaxFrameBytes, 1, guard.Token).AsTask());

            using var cancel = new CancellationTokenSource();
            cancel.Cancel();
            await ThrowsAsync<OperationCanceledException>(
                () => TransportLink.ConnectAsync(route, MaxFrameBytes, FrameBudget, cancel.Token).AsTask());

            await Task.Delay(150, guard.Token);
            Require(!proxy.Pending() && !destination.Pending(),
                "An invalid connect argument opened a proxy or direct connection.");
        }
        finally
        {
            destination.Stop();
            proxy.Stop();
        }
    }

    private static async Task DirectRouteCarriesIntermediateAsync()
    {
        using var guard = Timeout();
        var (listener, endpoint) = Listen();
        try
        {
            Task<Socket> accept = listener.AcceptSocketAsync(guard.Token).AsTask();
            using var link = await TransportLink.ConnectAsync(
                new TransportRoute(endpoint), MaxFrameBytes, FrameBudget, guard.Token);
            using var peer = await accept;

            await ExpectMarkerAsync(peer, guard.Token);
            await ExchangeFrameAsync(link, peer, guard.Token);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task ProxyRejectionNeverFallsBackAsync()
    {
        using var guard = Timeout();
        var (destination, destinationEndpoint) = Listen();
        var (proxy, proxyEndpoint) = Listen();
        try
        {
            var greetingRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serve = Task.Run(async () =>
            {
                using Socket client = await proxy.AcceptSocketAsync(guard.Token);
                byte[] two = new byte[2];
                await ReadExactlyAsync(client, two, guard.Token);
                Require(two[0] == 0x05, "The client did not start with SOCKS5 version 5.");
                byte[] methods = new byte[two[1]];
                await ReadExactlyAsync(client, methods, guard.Token);
                Require(methods.AsSpan().SequenceEqual(new byte[] { 0x00 }),
                    "A credential-free route offered an unexpected authentication method.");
                greetingRead.TrySetResult();

                // No acceptable method: this must be the last thing the client ever receives.
                await client.SendAsync(new byte[] { 0x05, 0xFF }, SocketFlags.None, guard.Token);
                int trailing = await DrainAsync(client, guard.Token);
                Require(trailing == 0, "The client sent bytes after the proxy rejected all methods.");
            }, guard.Token);

            var route = new TransportRoute(destinationEndpoint, proxyEndpoint);
            Task<TransportLink> connect =
                TransportLink.ConnectAsync(route, MaxFrameBytes, FrameBudget, guard.Token).AsTask();
            await greetingRead.Task;
            await ThrowsAsync<IOException>(() => connect);
            await serve;

            await Task.Delay(150, guard.Token);
            Require(!destination.Pending(), "A rejected mandatory proxy fell back to a direct connection.");
        }
        finally
        {
            destination.Stop();
            proxy.Stop();
        }
    }

    private static async Task ConnectRefusalFailsAsync()
    {
        using var guard = Timeout();
        var (destination, destinationEndpoint) = Listen();
        var (proxy, proxyEndpoint) = Listen();
        try
        {
            var requestRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serve = Task.Run(async () =>
            {
                using Socket client = await proxy.AcceptSocketAsync(guard.Token);
                await ReadGreetingAsync(client, withCredentials: false, guard.Token);
                await client.SendAsync(new byte[] { 0x05, 0x00 }, SocketFlags.None, guard.Token);
                await ReadConnectRequestAsync(client, guard.Token);
                requestRead.TrySetResult();

                // HTTP-like SOCKS5 reply: granted=0x05 (connection refused), IPv4 bound address.
                await client.SendAsync(
                    new byte[] { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, SocketFlags.None, guard.Token);
                int trailing = await DrainAsync(client, guard.Token);
                Require(trailing == 0, "The client sent bytes before receiving a successful CONNECT reply.");
            }, guard.Token);

            var route = new TransportRoute(destinationEndpoint, proxyEndpoint);
            Task<TransportLink> connect =
                TransportLink.ConnectAsync(route, MaxFrameBytes, FrameBudget, guard.Token).AsTask();
            await requestRead.Task;
            var error = await ThrowsAsync<IOException>(() => connect);
            Require(error.Message.Contains("refused", StringComparison.OrdinalIgnoreCase),
                "A refused CONNECT reply did not report the refusal.");
            await serve;

            await Task.Delay(150, guard.Token);
            Require(!destination.Pending(), "A refused SOCKS5 CONNECT fell back to a direct connection.");
        }
        finally
        {
            destination.Stop();
            proxy.Stop();
        }
    }

    private static async Task CredentialsRejectedWithoutLeakingAsync()
    {
        using var guard = Timeout();
        const string Username = "proxy-user-secret";
        const string Password = "proxy-password-secret";
        var (destination, destinationEndpoint) = Listen();
        var (proxy, proxyEndpoint) = Listen();
        try
        {
            var authenticationRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serve = Task.Run(async () =>
            {
                using Socket client = await proxy.AcceptSocketAsync(guard.Token);
                byte[] two = new byte[2];
                await ReadExactlyAsync(client, two, guard.Token);
                byte[] methods = new byte[two[1]];
                await ReadExactlyAsync(client, methods, guard.Token);
                Require(methods.AsSpan().SequenceEqual(new byte[] { 0x00, 0x02 }),
                    "A route with credentials did not offer SOCKS5 username/password.");
                await client.SendAsync(new byte[] { 0x05, 0x02 }, SocketFlags.None, guard.Token);

                byte[] head = new byte[2];
                await ReadExactlyAsync(client, head, guard.Token);
                Require(head[0] == 0x01, "RFC 1929 authentication did not start with version 1.");
                byte[] user = new byte[head[1]];
                await ReadExactlyAsync(client, user, guard.Token);
                Require(System.Text.Encoding.UTF8.GetString(user) == Username,
                    "The SOCKS5 username on the wire is wrong.");
                await ReadExactlyAsync(client, head.AsMemory(0, 1), guard.Token);
                byte[] pass = new byte[head[0]];
                await ReadExactlyAsync(client, pass, guard.Token);
                Require(System.Text.Encoding.UTF8.GetString(pass) == Password,
                    "The SOCKS5 password on the wire is wrong.");
                authenticationRead.TrySetResult();

                await client.SendAsync(new byte[] { 0x01, 0x01 }, SocketFlags.None, guard.Token);
                int trailing = await DrainAsync(client, guard.Token);
                Require(trailing == 0, "The client continued after failed SOCKS5 authentication.");
            }, guard.Token);

            var route = new TransportRoute(destinationEndpoint, proxyEndpoint, Username, Password);
            Task<TransportLink> connect =
                TransportLink.ConnectAsync(route, MaxFrameBytes, FrameBudget, guard.Token).AsTask();
            await authenticationRead.Task;
            var error = await ThrowsAsync<IOException>(() => connect);
            Require(!error.Message.Contains(Username, StringComparison.Ordinal) &&
                    !error.Message.Contains(Password, StringComparison.Ordinal),
                "The SOCKS5 authentication error leaked credentials.");
            await serve;

            await Task.Delay(150, guard.Token);
            Require(!destination.Pending(), "Failed proxy authentication fell back to a direct connection.");
        }
        finally
        {
            destination.Stop();
            proxy.Stop();
        }
    }

    private static async Task CancellationDuringHandshakeAsync()
    {
        using var guard = Timeout();
        var (destination, destinationEndpoint) = Listen();
        var (proxy, proxyEndpoint) = Listen();
        try
        {
            var greetingRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serve = Task.Run(async () =>
            {
                using Socket client = await proxy.AcceptSocketAsync(guard.Token);
                await ReadGreetingAsync(client, withCredentials: false, guard.Token);
                greetingRead.TrySetResult();

                // Hold the handshake open until the client cancels.
                int trailing = await DrainAsync(client, guard.Token);
                Require(trailing == 0, "A canceled handshake still sent the Intermediate marker.");
            }, guard.Token);

            using var cancel = new CancellationTokenSource();
            var route = new TransportRoute(destinationEndpoint, proxyEndpoint);
            Task<TransportLink> connect =
                TransportLink.ConnectAsync(route, MaxFrameBytes, FrameBudget, cancel.Token).AsTask();
            await greetingRead.Task;

            Require(!connect.IsCompleted, "The proxy handshake completed without a reply.");
            cancel.Cancel();
            await ThrowsAsync<OperationCanceledException>(() => connect);
            await serve;

            await Task.Delay(150, guard.Token);
            Require(!destination.Pending(), "A canceled mandatory proxy fell back to a direct connection.");
        }
        finally
        {
            destination.Stop();
            proxy.Stop();
        }
    }

    private static async Task Ipv6RouteConnectsDirectlyWhenAvailableAsync()
    {
        using var guard = Timeout();
        TcpListener listener;
        try
        {
            listener = new TcpListener(IPAddress.IPv6Loopback, 0);
            listener.Start();
        }
        catch (SocketException)
        {
            return; // The machine has no usable IPv6 loopback; the IPv4 vectors cover the route logic.
        }

        try
        {
            var endpoint = (IPEndPoint)listener.LocalEndpoint;
            Task<Socket> accept = listener.AcceptSocketAsync(guard.Token).AsTask();
            using var link = await TransportLink.ConnectAsync(
                TransportRoute.Direct(endpoint), MaxFrameBytes, FrameBudget, guard.Token);
            using var peer = await accept;

            await ExpectMarkerAsync(peer, guard.Token);
            await ExchangeFrameAsync(link, peer, guard.Token);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task TunnelCarriesIntermediateOnlyAfterHandshakeAsync()
    {
        using var guard = Timeout();
        const string Username = "tunnel-user";
        const string Password = "tunnel-password";
        var (destination, destinationEndpoint) = Listen();
        var (proxy, proxyEndpoint) = Listen();
        try
        {
            var requestRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serve = Task.Run(async () =>
            {
                using Socket client = await proxy.AcceptSocketAsync(guard.Token);
                await ReadGreetingAsync(client, withCredentials: true, guard.Token);
                await client.SendAsync(new byte[] { 0x05, 0x02 }, SocketFlags.None, guard.Token);

                byte[] head = new byte[2];
                await ReadExactlyAsync(client, head, guard.Token);
                Require(head[0] == 0x01, "RFC 1929 authentication did not start with version 1.");
                byte[] user = new byte[head[1]];
                await ReadExactlyAsync(client, user, guard.Token);
                Require(System.Text.Encoding.UTF8.GetString(user) == Username, "The SOCKS5 username is wrong.");
                await ReadExactlyAsync(client, head.AsMemory(0, 1), guard.Token);
                byte[] pass = new byte[head[0]];
                await ReadExactlyAsync(client, pass, guard.Token);
                Require(System.Text.Encoding.UTF8.GetString(pass) == Password, "The SOCKS5 password is wrong.");
                await client.SendAsync(new byte[] { 0x01, 0x00 }, SocketFlags.None, guard.Token);

                byte[] header = new byte[4];
                await ReadExactlyAsync(client, header, guard.Token);
                Require(header[0] == 0x05 && header[1] == 0x01 && header[2] == 0x00,
                    "The CONNECT request prefix is wrong.");
                byte[] address = new byte[header[3] == 0x01 ? 4 : header[3] == 0x04 ? 16 : 0];
                if (address.Length == 0)
                {
                    throw new Exception("The CONNECT request did not use an IP address.");
                }

                await ReadExactlyAsync(client, address, guard.Token);
                byte[] portBytes = new byte[2];
                await ReadExactlyAsync(client, portBytes, guard.Token);
                Require(address.AsSpan().SequenceEqual(destinationEndpoint.Address.GetAddressBytes()),
                    "The CONNECT request targeted the wrong DC address.");
                Require(BinaryPrimitives.ReadUInt16BigEndian(portBytes) == destinationEndpoint.Port,
                    "The CONNECT request targeted the wrong DC port.");
                requestRead.TrySetResult();

                // The Intermediate marker must not exist before the proxy grants the tunnel.
                Require(!client.Poll(100_000, SelectMode.SelectRead),
                    "The client sent data before the SOCKS5 tunnel was established.");

                using Socket upstream = new(destinationEndpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                await upstream.ConnectAsync(destinationEndpoint, guard.Token);
                // A successful reply may carry a domain-name bound address; the client must consume it.
                byte[] success = [0x05, 0x00, 0x00, 0x03, 0x09, .. "localhost"u8, 0x1F, 0x90];
                await client.SendAsync(success, SocketFlags.None, guard.Token);

                Task up = RelayAsync(client, upstream, guard.Token);
                Task down = RelayAsync(upstream, client, guard.Token);
                await Task.WhenAll(up, down);
            }, guard.Token);

            var route = new TransportRoute(destinationEndpoint, proxyEndpoint, Username, Password);
            using var link = await TransportLink.ConnectAsync(route, MaxFrameBytes, FrameBudget, guard.Token);
            using Socket peer = await destination.AcceptSocketAsync(guard.Token);

            await ExpectMarkerAsync(peer, guard.Token);
            await ExchangeFrameAsync(link, peer, guard.Token);

            link.Dispose();
            peer.Shutdown(SocketShutdown.Both);
            peer.Dispose();
            await serve;
        }
        finally
        {
            destination.Stop();
            proxy.Stop();
        }
    }

    private static async Task ExchangeFrameAsync(TransportLink link, Socket peer, CancellationToken ct)
    {
        byte[] payload = Convert.FromHexString("78563412F0DEBC9A");
        await peer.SendAsync(FrameBytes(payload), SocketFlags.None, ct);
        using (var lease = await link.ReceiveAsync(ct))
        {
            Require(lease.Memory.Span.SequenceEqual(payload),
                "The frame received through the tunnel is wrong.");
        }

        byte[] reply = Convert.FromHexString("0102030405060708");
        await link.SendAsync(reply, ct);
        byte[] expected = FrameBytes(reply);
        byte[] received = new byte[expected.Length];
        await ReadExactlyAsync(peer, received, ct);
        Require(received.AsSpan().SequenceEqual(expected),
            "The frame sent through the tunnel is wrong.");
    }

    private static async Task ExpectMarkerAsync(Socket peer, CancellationToken ct)
    {
        byte[] marker = new byte[IntermediateMarker.Length];
        await ReadExactlyAsync(peer, marker, ct);
        Require(marker.AsSpan().SequenceEqual(IntermediateMarker),
            "The Intermediate transport identifier did not arrive first inside the tunnel.");
    }

    private static async Task ReadGreetingAsync(Socket client, bool withCredentials, CancellationToken ct)
    {
        byte[] two = new byte[2];
        await ReadExactlyAsync(client, two, ct);
        Require(two[0] == 0x05, "The client did not start with SOCKS5 version 5.");
        byte[] methods = new byte[two[1]];
        await ReadExactlyAsync(client, methods, ct);
        byte[] expected = withCredentials ? [0x00, 0x02] : [0x00];
        Require(methods.AsSpan().SequenceEqual(expected),
            "The SOCKS5 greeting offered the wrong authentication methods.");
    }

    private static async Task ReadConnectRequestAsync(Socket client, CancellationToken ct)
    {
        byte[] header = new byte[4];
        await ReadExactlyAsync(client, header, ct);
        Require(header[0] == 0x05 && header[1] == 0x01 && header[2] == 0x00,
            "The CONNECT request prefix is wrong.");
        int addressLength = header[3] switch
        {
            0x01 => 4,
            0x04 => 16,
            _ => throw new Exception("The CONNECT request did not use an IP address."),
        };
        byte[] tail = new byte[addressLength + 2];
        await ReadExactlyAsync(client, tail, ct);
    }

    private static async Task ReadExactlyAsync(Socket socket, Memory<byte> buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int received = await socket.ReceiveAsync(buffer[read..], SocketFlags.None, ct);
            Require(received > 0, "The peer closed the connection unexpectedly.");
            read += received;
        }
    }

    private static async Task<int> DrainAsync(Socket socket, CancellationToken ct)
    {
        byte[] buffer = new byte[256];
        int total = 0;
        try
        {
            while (true)
            {
                int received = await socket.ReceiveAsync(buffer, SocketFlags.None, ct);
                if (received == 0)
                {
                    return total;
                }

                total += received;
            }
        }
        catch (Exception error) when (error is SocketException or ObjectDisposedException)
        {
            return total;
        }
    }

    private static async Task RelayAsync(Socket from, Socket to, CancellationToken ct)
    {
        byte[] buffer = new byte[4096];
        try
        {
            while (true)
            {
                int received = await from.ReceiveAsync(buffer, SocketFlags.None, ct);
                if (received == 0)
                {
                    return;
                }

                int sent = 0;
                while (sent < received)
                {
                    sent += await to.SendAsync(buffer.AsMemory(sent, received - sent), SocketFlags.None, ct);
                }
            }
        }
        catch (Exception error) when (error is SocketException or ObjectDisposedException)
        {
            // One side of the tunnel closed; the other side observes EOF separately.
        }
    }

    private static byte[] FrameBytes(ReadOnlySpan<byte> payload)
    {
        byte[] frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, payload.Length);
        payload.CopyTo(frame.AsSpan(4));
        return frame;
    }

    private static (TcpListener Listener, IPEndPoint Endpoint) Listen()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return (listener, (IPEndPoint)listener.LocalEndpoint);
    }

    private static void Throws<TException>(Action action)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }

        throw new Exception($"Expected {typeof(TException).Name}.");
    }

    private static async Task<TException> ThrowsAsync<TException>(Func<Task> action)
        where TException : Exception
    {
        try
        {
            await action();
        }
        catch (TException error)
        {
            return error;
        }

        throw new Exception($"Expected {typeof(TException).Name}.");
    }

    private static CancellationTokenSource Timeout() => new(TimeSpan.FromSeconds(10));

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new Exception(message);
        }
    }
}
