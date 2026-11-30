using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace GrapeTD.Transport;

/// <summary>
/// Client side of a SOCKS5 (RFC 1928) CONNECT on an established proxy socket, with optional
/// username/password authentication (RFC 1929). The tunnel is usable only after the reply has been
/// read completely.
/// </summary>
internal static class Socks5
{
    private const byte Version = 0x05;
    private const byte MethodNoAuthentication = 0x00;
    private const byte MethodUsernamePassword = 0x02;
    private const byte MethodNoneAcceptable = 0xFF;
    private const byte CommandConnect = 0x01;
    private const byte AddressIpv4 = 0x01;
    private const byte AddressDomainName = 0x03;
    private const byte AddressIpv6 = 0x04;
    private const byte AuthenticationVersion = 0x01;
    private const byte AuthenticationSucceeded = 0x00;

    private static readonly byte[] GreetingWithoutCredentials = [Version, 0x01, MethodNoAuthentication];
    private static readonly byte[] GreetingWithCredentials = [Version, 0x02, MethodNoAuthentication, MethodUsernamePassword];

    internal static async ValueTask ConnectAsync(Socket socket, TransportRoute route, CancellationToken ct)
    {
        byte[]? authentication = null;
        try
        {
            await SendAllAsync(
                socket,
                route.HasCredentials ? GreetingWithCredentials : GreetingWithoutCredentials,
                ct).ConfigureAwait(false);

            byte[] method = new byte[2];
            await ReceiveExactlyAsync(socket, method, ct).ConfigureAwait(false);
            if (method[0] != Version)
            {
                throw new IOException("The SOCKS5 proxy returned an invalid protocol version.");
            }

            if (method[1] == MethodNoneAcceptable)
            {
                throw new IOException("The SOCKS5 proxy rejected all offered authentication methods.");
            }

            if (method[1] == MethodUsernamePassword && route.HasCredentials)
            {
                authentication = BuildAuthentication(route);
                await SendAllAsync(socket, authentication, ct).ConfigureAwait(false);

                byte[] authenticationReply = new byte[2];
                await ReceiveExactlyAsync(socket, authenticationReply, ct).ConfigureAwait(false);
                if (authenticationReply[0] != AuthenticationVersion)
                {
                    throw new IOException("The SOCKS5 proxy returned an invalid authentication reply.");
                }

                if (authenticationReply[1] != AuthenticationSucceeded)
                {
                    throw new IOException("The SOCKS5 proxy rejected the username/password.");
                }
            }
            else if (method[1] != MethodNoAuthentication)
            {
                throw new IOException("The SOCKS5 proxy selected an authentication method that was not offered.");
            }

            await SendAllAsync(socket, BuildConnectRequest(route.Destination), ct).ConfigureAwait(false);
            await ReadConnectReplyAsync(socket, ct).ConfigureAwait(false);
        }
        finally
        {
            if (authentication is not null)
            {
                CryptographicOperations.ZeroMemory(authentication);
            }
        }
    }

    private static byte[] BuildAuthentication(TransportRoute route)
    {
        ReadOnlySpan<byte> username = route.Username.Span;
        ReadOnlySpan<byte> password = route.Password.Span;
        byte[] request = new byte[3 + username.Length + password.Length];
        request[0] = AuthenticationVersion;
        request[1] = (byte)username.Length;
        username.CopyTo(request.AsSpan(2));
        request[2 + username.Length] = (byte)password.Length;
        password.CopyTo(request.AsSpan(3 + username.Length));
        return request;
    }

    private static byte[] BuildConnectRequest(IPEndPoint destination)
    {
        byte[] address = destination.Address.GetAddressBytes();
        byte[] request = new byte[4 + address.Length + 2];
        request[0] = Version;
        request[1] = CommandConnect;
        request[2] = 0;
        request[3] = destination.AddressFamily == AddressFamily.InterNetwork ? AddressIpv4 : AddressIpv6;
        address.CopyTo(request, 4);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4 + address.Length), (ushort)destination.Port);
        return request;
    }

    private static async ValueTask ReadConnectReplyAsync(Socket socket, CancellationToken ct)
    {
        byte[] header = new byte[4];
        await ReceiveExactlyAsync(socket, header, ct).ConfigureAwait(false);

        if (header[0] != Version)
        {
            throw new IOException("The SOCKS5 proxy returned an invalid connect reply.");
        }

        if (header[2] != 0)
        {
            throw new IOException("The SOCKS5 proxy returned a malformed connect reply.");
        }

        if (header[1] != 0)
        {
            throw new IOException(DescribeReply(header[1]));
        }

        byte[] discard = new byte[16 + 2];
        switch (header[3])
        {
            case AddressIpv4:
                await ReceiveExactlyAsync(socket, discard.AsMemory(0, 4 + 2), ct).ConfigureAwait(false);
                break;

            case AddressIpv6:
                await ReceiveExactlyAsync(socket, discard.AsMemory(0, 16 + 2), ct).ConfigureAwait(false);
                break;

            case AddressDomainName:
                await ReceiveExactlyAsync(socket, discard.AsMemory(0, 1), ct).ConfigureAwait(false);
                int length = discard[0];
                if (length == 0)
                {
                    throw new IOException("The SOCKS5 proxy returned an invalid connect reply.");
                }

                byte[] domain = new byte[length + 2];
                await ReceiveExactlyAsync(socket, domain, ct).ConfigureAwait(false);
                break;

            default:
                throw new IOException("The SOCKS5 proxy returned an unsupported address type.");
        }
    }

    private static string DescribeReply(byte reply) => reply switch
    {
        0x01 => "The SOCKS5 proxy reported a general failure.",
        0x02 => "The SOCKS5 proxy reported that the connection is not allowed.",
        0x03 => "The SOCKS5 proxy reported that the network is unreachable.",
        0x04 => "The SOCKS5 proxy reported that the host is unreachable.",
        0x05 => "The SOCKS5 proxy reported that the connection was refused.",
        0x06 => "The SOCKS5 proxy reported that the connection timed out.",
        0x07 => "The SOCKS5 proxy does not support the connect command.",
        0x08 => "The SOCKS5 proxy does not support the requested address type.",
        _ => "The SOCKS5 proxy returned an unknown connect error.",
    };

    private static async ValueTask ReceiveExactlyAsync(Socket socket, Memory<byte> buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int received;
            try
            {
                received = await socket.ReceiveAsync(buffer[read..], SocketFlags.None, ct).ConfigureAwait(false);
            }
            catch (Exception error) when (error is SocketException or ObjectDisposedException)
            {
                throw new IOException("The SOCKS5 proxy connection failed during the handshake.", error);
            }

            if (received == 0)
            {
                throw new IOException("The SOCKS5 proxy closed the connection during the handshake.");
            }

            read += received;
        }
    }

    private static async ValueTask SendAllAsync(Socket socket, ReadOnlyMemory<byte> buffer, CancellationToken ct)
    {
        while (!buffer.IsEmpty)
        {
            int sent = await socket.SendAsync(buffer, SocketFlags.None, ct).ConfigureAwait(false);
            if (sent <= 0)
            {
                throw new IOException("The SOCKS5 proxy connection closed during the handshake.");
            }

            buffer = buffer[sent..];
        }
    }
}
