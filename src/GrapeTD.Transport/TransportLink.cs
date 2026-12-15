using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace GrapeTD.Transport;

/// <summary>
/// One TCP Intermediate connection: a four-byte little-endian body length followed by the body.
/// </summary>
/// <remarks>
/// A link permits one outstanding <see cref="ReceiveAsync"/> and one outstanding <see cref="SendAsync"/>.
/// Received bodies come from <see cref="ArrayPool{T}.Shared"/> and stay owned by the link until the
/// returned <see cref="FrameLease"/> is disposed. Any framing error, end of stream, failed or canceled
/// write, or <see cref="Dispose"/> closes the link; a new socket gets a new link.
/// </remarks>
public sealed class TransportLink : IDisposable
{
    private const int HeaderSize = 4;

    // The Intermediate transport sends a 32-bit little-endian body length whose most significant bit
    // requests a quick ack. This link does not request quick acks, so it rejects a length with that
    // bit set (a quick ack token arrives as a bare four-byte packet) instead of treating it as a frame.
    private const uint QuickAckFlag = 1u << 31;

    // A body length is a positive signed 32-bit value that is a multiple of four; the quick-ack bit is
    // never part of a frame length.
    private const int MaxFrameBody = int.MaxValue & ~3;

    // Sent once before any frame, as the Intermediate transport requires.
    private static readonly byte[] TransportIdentifier = [0xEE, 0xEE, 0xEE, 0xEE];

    // RFC 8305 connection attempt delay between staggered Happy Eyeballs candidates.
    private static readonly TimeSpan HappyEyeballsDelay = TimeSpan.FromMilliseconds(200);

    private readonly Socket _socket;
    private readonly ArrayPool<byte> _pool;
    private readonly int _maxFrameBytes;
    private readonly ByteQuota _quota;
    private readonly byte[] _receiveHeader = new byte[HeaderSize];
    private readonly byte[] _sendBuffer = new byte[4096];
    private readonly byte[] _recvBuffer = new byte[8192];
    private int _recvOffset;
    private int _recvCount;

    private int _receiveActive;
    private int _sendActive;
    private int _closed;

    private TransportLink(Socket socket, ArrayPool<byte> pool, int maxFrameBytes, int maxInFlightBytes)
    {
        _socket = socket;
        _pool = pool;
        _maxFrameBytes = maxFrameBytes;
        _quota = new ByteQuota(maxInFlightBytes);
    }

    /// <summary>Connects a TCP Intermediate link to <paramref name="endpoint"/>.</summary>
    /// <param name="endpoint">
    /// The DC endpoint to connect to directly; use <see cref="ConnectAsync(TransportRoute, int, int, CancellationToken)"/>
    /// when a route, including a SOCKS5 proxy, must be honored.
    /// </param>
    /// <param name="maxFrameBytes">
    /// Largest frame body accepted or sent, excluding the four-byte length prefix. Valid range is
    /// four bytes through <see cref="int.MaxValue"/> rounded down to a multiple of four.
    /// </param>
    /// <param name="maxInFlightBytes">
    /// Byte budget for received frames that have not yet been disposed. Before renting, a frame
    /// reserves the capacity of its pool size class: the next power of two from 16 bytes up to 1 GiB,
    /// and the exact body length above 1 GiB, matching the shared pool's buckets rather than the body
    /// length. <see cref="ReceiveAsync"/> waits for the class to fit, so the budget must be able to
    /// hold the class of <paramref name="maxFrameBytes"/>.
    /// </param>
    /// <param name="ct">Cancels the connection attempt.</param>
    public static ValueTask<TransportLink> ConnectAsync(
        IPEndPoint endpoint, int maxFrameBytes, int maxInFlightBytes, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ValidateLimits(maxFrameBytes, maxInFlightBytes);
        return ConnectCoreAsync(
            new TransportRoute(endpoint), maxFrameBytes, maxInFlightBytes, ArrayPool<byte>.Shared, dialer: null, ct);
    }

    internal static ValueTask<TransportLink> ConnectAsync(
        IPEndPoint endpoint, int maxFrameBytes, int maxInFlightBytes, ArrayPool<byte> pool, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(pool);
        ValidateLimits(maxFrameBytes, maxInFlightBytes);
        return ConnectCoreAsync(
            new TransportRoute(endpoint), maxFrameBytes, maxInFlightBytes, pool, dialer: null, ct);
    }

    /// <summary>Connects a TCP Intermediate link over <paramref name="route"/>.</summary>
    /// <remarks>
    /// The route is validated before any socket is opened. A direct route connects to
    /// <see cref="TransportRoute.Destination"/>. A route with a mandatory SOCKS5 proxy first completes
    /// the proxy handshake and CONNECT tunnel, and only then writes the Intermediate identifier through
    /// that tunnel. A proxy or credential failure throws and is never retried as a direct connection.
    /// </remarks>
    /// <param name="route">The validated destination and optional mandatory proxy.</param>
    /// <param name="maxFrameBytes">
    /// Largest frame body accepted or sent, excluding the four-byte length prefix. Valid range is
    /// four bytes through <see cref="int.MaxValue"/> rounded down to a multiple of four.
    /// </param>
    /// <param name="maxInFlightBytes">Byte budget for received frames; see the direct overload.</param>
    /// <param name="ct">Cancels the connection attempt, including the proxy handshake.</param>
    /// <exception cref="ArgumentException">The route is not a usable destination or proxy.</exception>
    /// <exception cref="IOException">The proxy refused, rejected credentials, or broke the handshake.</exception>
    public static ValueTask<TransportLink> ConnectAsync(
        TransportRoute route, int maxFrameBytes, int maxInFlightBytes, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(route);
        ValidateLimits(maxFrameBytes, maxInFlightBytes);
        return ConnectCoreAsync(route, maxFrameBytes, maxInFlightBytes, ArrayPool<byte>.Shared, dialer: null, ct);
    }

    internal static ValueTask<TransportLink> ConnectAsync(
        TransportRoute route, int maxFrameBytes, int maxInFlightBytes, ArrayPool<byte> pool,
        Func<IPEndPoint, CancellationToken, ValueTask<Socket>>? dialer, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(route);
        ArgumentNullException.ThrowIfNull(pool);
        ValidateLimits(maxFrameBytes, maxInFlightBytes);
        return ConnectCoreAsync(route, maxFrameBytes, maxInFlightBytes, pool, dialer, ct);
    }

    /// <summary>Sends one frame body, prefixing it with the little-endian length.</summary>
    /// <remarks>
    /// The link writes its transport identifier before the first frame; callers may send as soon as
    /// <see cref="ConnectAsync(IPEndPoint, int, int, CancellationToken)"/> completes.
    /// </remarks>
    /// <param name="payload">The frame body; its length must be a permitted multiple of four.</param>
    /// <param name="ct">Cancels the write. Cancellation after the first byte is written closes the link.</param>
    /// <exception cref="ObjectDisposedException">The link is already closed.</exception>
    /// <exception cref="IOException">The socket failed; the link is then closed.</exception>
    public async ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        if (payload.Length is < HeaderSize or > MaxFrameBody ||
            payload.Length > _maxFrameBytes ||
            payload.Length % 4 != 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payload), payload.Length, "A TCP Intermediate frame body must be a permitted multiple of four bytes.");
        }

        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
        ct.ThrowIfCancellationRequested();

        if (Interlocked.CompareExchange(ref _sendActive, 1, 0) != 0)
        {
            throw new InvalidOperationException("Only one send may be in flight on a TransportLink.");
        }

        try
        {
            int total = HeaderSize + payload.Length;
            if (total <= _sendBuffer.Length)
            {
                BinaryPrimitives.WriteInt32LittleEndian(_sendBuffer, payload.Length);
                payload.Span.CopyTo(_sendBuffer.AsSpan(HeaderSize));
                await SendAllAsync(_sendBuffer.AsMemory(0, total), ct).ConfigureAwait(false);
            }
            else
            {
                byte[] rented = _pool.Rent(total);
                try
                {
                    BinaryPrimitives.WriteInt32LittleEndian(rented, payload.Length);
                    payload.Span.CopyTo(rented.AsSpan(HeaderSize));
                    await SendAllAsync(rented.AsMemory(0, total), ct).ConfigureAwait(false);
                }
                finally
                {
                    _pool.Return(rented);
                }
            }
        }
        catch
        {
            Close();
            throw;
        }
        finally
        {
            Volatile.Write(ref _sendActive, 0);
        }
    }

    /// <summary>Receives one complete frame body.</summary>
    /// <remarks>
    /// A partial header or body, an invalid length, a socket error, or cancellation after reading
    /// began closes the link. A clean end of stream between frames also closes it and throws
    /// <see cref="TransportEofException"/> with <see cref="TransportEofException.PartialFrame"/> false.
    /// </remarks>
    /// <exception cref="TransportEofException">The peer closed the connection.</exception>
    /// <exception cref="InvalidDataException">The length prefix violates TCP Intermediate or the configured limit.</exception>
    /// <exception cref="ObjectDisposedException">The link is already closed.</exception>
    public async ValueTask<FrameLease> ReceiveAsync(CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
        ct.ThrowIfCancellationRequested();

        if (Interlocked.CompareExchange(ref _receiveActive, 1, 0) != 0)
        {
            throw new InvalidOperationException("Only one receive may be in flight on a TransportLink.");
        }

        try
        {
            await ReadExactlyAsync(_receiveHeader, 0, ct).ConfigureAwait(false);

            uint rawLength = BinaryPrimitives.ReadUInt32LittleEndian(_receiveHeader);
            if (rawLength == 0 || (rawLength & QuickAckFlag) != 0 || rawLength % 4 != 0 ||
                rawLength > (uint)_maxFrameBytes)
            {
                // A quick ack token has the most significant bit set and is not a frame; this link never
                // requests quick acks, so such a value is a protocol violation here too.
                throw new InvalidDataException($"Invalid TCP Intermediate frame length {rawLength}.");
            }

            int length = (int)rawLength;
            if (length == HeaderSize)
            {
                await ReadExactlyAsync(_receiveHeader, HeaderSize, ct).ConfigureAwait(false);
                int wireCode = BinaryPrimitives.ReadInt32LittleEndian(_receiveHeader);
                if (wireCode >= 0)
                    throw new InvalidDataException("Invalid four-byte MTProto transport error.");
                throw new TransportErrorException(wireCode);
            }

            int reservation = FrameSizeClass.Capacity(length);
            await _quota.ReserveAsync(reservation, ct).ConfigureAwait(false);

            byte[]? rented = null;
            bool transferred = false;
            try
            {
                rented = _pool.Rent(length);
                if (rented.Length > reservation)
                {
                    throw new InvalidOperationException("The array pool returned a buffer above its documented size class.");
                }

                await ReadExactlyAsync(rented.AsMemory(0, length), HeaderSize, ct).ConfigureAwait(false);

                var lease = new FrameLease(_quota, _pool, rented, length, reservation);
                rented = null;
                transferred = true;
                return lease;
            }
            finally
            {
                if (!transferred)
                {
                    if (rented is not null)
                    {
                        _pool.Return(rented);
                    }

                    _quota.Release(reservation);
                }
            }
        }
        catch
        {
            Close();
            throw;
        }
        finally
        {
            Volatile.Write(ref _receiveActive, 0);
        }
    }

    /// <summary>Closes the link and releases any reader waiting for budget.</summary>
    public void Dispose() => Close();

    private static void ValidateLimits(int maxFrameBytes, int maxInFlightBytes)
    {
        if (maxFrameBytes is < HeaderSize or > MaxFrameBody)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxFrameBytes), maxFrameBytes,
                $"TCP Intermediate frame bodies carry between {HeaderSize} and {MaxFrameBody} bytes.");
        }

        int frameClass = FrameSizeClass.Capacity(maxFrameBytes);
        if (maxInFlightBytes < frameClass)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxInFlightBytes), maxInFlightBytes,
                $"The receive budget must hold one frame of the largest permitted size class ({frameClass} bytes).");
        }
    }

    private static async ValueTask<TransportLink> ConnectCoreAsync(
        TransportRoute route, int maxFrameBytes, int maxInFlightBytes, ArrayPool<byte> pool,
        Func<IPEndPoint, CancellationToken, ValueTask<Socket>>? dialer, CancellationToken ct)
    {
        // Route problems surface before a socket exists; a failed mandatory proxy never degrades to direct.
        route.Validate();
        Socket socket;
        if (!route.HasProxy && route.AlternateDestinations.Count > 0)
        {
            var candidates = new IPEndPoint[1 + route.AlternateDestinations.Count];
            candidates[0] = route.Destination;
            for (int i = 0; i < route.AlternateDestinations.Count; i++)
                candidates[1 + i] = route.AlternateDestinations[i];
            socket = await ConnectHappyEyeballsAsync(candidates, dialer, ct).ConfigureAwait(false);
        }
        else
        {
            // Hard invariant: when HasProxy is true, Happy Eyeballs is completely disabled and we
            // connect exclusively to route.Proxy.
            IPEndPoint contact = route.Proxy ?? route.Destination;
            socket = await DialAsync(contact, dialer, ct).ConfigureAwait(false);
        }

        try
        {
            if (route.HasProxy)
            {
                await Socks5.ConnectAsync(socket, route, ct).ConfigureAwait(false);
            }

            // Only after the tunnel is established is the Intermediate identifier sent inside it.
            await SendAllAsync(socket, TransportIdentifier, ct).ConfigureAwait(false);
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        return new TransportLink(socket, pool, maxFrameBytes, maxInFlightBytes);
    }

    private static async ValueTask<Socket> DialAsync(
        IPEndPoint contact, Func<IPEndPoint, CancellationToken, ValueTask<Socket>>? dialer, CancellationToken ct)
    {
        if (dialer is not null)
            return await dialer(contact, ct).ConfigureAwait(false);

        var socket = new Socket(contact.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        ConfigureKeepAlive(socket);
        try
        {
            await socket.ConnectAsync(contact, ct).ConfigureAwait(false);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async ValueTask<Socket> ConnectHappyEyeballsAsync(
        IPEndPoint[] candidates, Func<IPEndPoint, CancellationToken, ValueTask<Socket>>? dialer, CancellationToken ct)
    {
        using var winnerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var inFlight = new List<Task<Socket>>(candidates.Length);
        Exception? lastError = null;
        int nextIndex = 0;

        static async Task<Socket> AttemptAsync(
            IPEndPoint endpoint, Func<IPEndPoint, CancellationToken, ValueTask<Socket>>? dial, CancellationToken token)
        {
            Socket s = await DialAsync(endpoint, dial, token).ConfigureAwait(false);
            if (token.IsCancellationRequested)
            {
                s.Dispose();
                throw new OperationCanceledException(token);
            }
            return s;
        }

        try
        {
            while (nextIndex < candidates.Length || inFlight.Count > 0)
            {
                if (nextIndex < candidates.Length)
                    inFlight.Add(AttemptAsync(candidates[nextIndex++], dialer, winnerCts.Token));

                while (inFlight.Count > 0)
                {
                    Task completed;
                    if (nextIndex < candidates.Length)
                    {
                        using var staggerCts = CancellationTokenSource.CreateLinkedTokenSource(winnerCts.Token);
                        Task delayTask = Task.Delay(HappyEyeballsDelay, staggerCts.Token);
                        var waitTasks = new Task[inFlight.Count + 1];
                        for (int i = 0; i < inFlight.Count; i++)
                            waitTasks[i] = inFlight[i];
                        waitTasks[inFlight.Count] = delayTask;
                        completed = await Task.WhenAny(waitTasks).ConfigureAwait(false);
                        staggerCts.Cancel();
                        if (ReferenceEquals(completed, delayTask))
                            break; // stagger elapsed: launch next candidate
                    }
                    else
                    {
                        completed = await Task.WhenAny(inFlight).ConfigureAwait(false);
                    }

                    var finished = (Task<Socket>)completed;
                    inFlight.Remove(finished);
                    if (finished.IsCompletedSuccessfully)
                    {
                        Socket winner = finished.Result;
                        winnerCts.Cancel();
                        DisposeLosers(inFlight);
                        return winner;
                    }

                    if (finished.IsFaulted)
                        lastError = finished.Exception?.InnerException ?? finished.Exception;

                    // Fast failure: if more candidates remain, launch the next immediately without waiting.
                    if (nextIndex < candidates.Length)
                        break;
                }
            }
        }
        catch
        {
            winnerCts.Cancel();
            DisposeLosers(inFlight);
            throw;
        }

        ct.ThrowIfCancellationRequested();
        throw lastError ?? new SocketException((int)SocketError.HostUnreachable);
    }

    private static void DisposeLosers(List<Task<Socket>> inFlight)
    {
        foreach (var task in inFlight)
        {
            _ = task.ContinueWith(static t =>
            {
                if (t.IsCompletedSuccessfully)
                    t.Result.Dispose();
                else
                    _ = t.Exception;
            }, TaskScheduler.Default);
        }
    }

    private static void ConfigureKeepAlive(Socket socket)
    {
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
        }
        catch (Exception error) when (error is SocketException or PlatformNotSupportedException) { }
    }

    private ValueTask SendAllAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct) =>
        SendAllAsync(_socket, buffer, ct);

    private static async ValueTask SendAllAsync(Socket socket, ReadOnlyMemory<byte> buffer, CancellationToken ct)
    {
        while (!buffer.IsEmpty)
        {
            int sent = await socket.SendAsync(buffer, SocketFlags.None, ct).ConfigureAwait(false);
            if (sent <= 0)
            {
                throw new IOException("The connection closed while a TCP Intermediate frame was being sent.");
            }

            buffer = buffer[sent..];
        }
    }

    /// <param name="frameBytesReceived">
    /// Bytes already received for the current frame before this read, so a partial frame can be
    /// distinguished from a clean end of stream.
    /// </param>
    private async ValueTask ReadExactlyAsync(Memory<byte> destination, int frameBytesReceived, CancellationToken ct)
    {
        int read = 0;
        while (read < destination.Length)
        {
            if (_recvCount > 0)
            {
                int take = Math.Min(_recvCount, destination.Length - read);
                _recvBuffer.AsSpan(_recvOffset, take).CopyTo(destination.Span[read..]);
                _recvOffset += take;
                _recvCount -= take;
                read += take;
                continue;
            }

            int remaining = destination.Length - read;
            int received;
            try
            {
                if (remaining >= _recvBuffer.Length)
                {
                    received = await _socket.ReceiveAsync(destination[read..], SocketFlags.None, ct).ConfigureAwait(false);
                }
                else
                {
                    received = await _socket.ReceiveAsync(_recvBuffer, SocketFlags.None, ct).ConfigureAwait(false);
                    if (received > 0)
                    {
                        int take = Math.Min(received, remaining);
                        _recvBuffer.AsSpan(0, take).CopyTo(destination.Span[read..]);
                        _recvOffset = take;
                        _recvCount = received - take;
                        read += take;
                        continue;
                    }
                }
            }
            catch (Exception error) when (error is SocketException or ObjectDisposedException)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
                throw;
            }

            if (received == 0)
            {
                // A concurrent Dispose wakes the socket this way on some platforms; report the closure,
                // not a peer EOF.
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
                throw new TransportEofException(frameBytesReceived + read > 0);
            }

            read += received;
        }
    }

    private void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }

        _socket.Dispose();
        _quota.Complete();
    }
}
