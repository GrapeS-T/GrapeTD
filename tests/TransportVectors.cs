using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using GrapeTD.Transport;

namespace GrapeTD.Tests;

internal static class TransportVectors
{
    private const int MaxFrameBytes = 64;
    private const int FrameBudget = 64;

    internal static async Task RunAsync()
    {
        await FragmentedFrameIsDeliveredWholeAsync();
        await EofInsideBodyIsPartialAsync();
        await EofInsideHeaderIsPartialAsync();
        await EofAtBoundaryIsCleanAsync();
        await InvalidLengthFailsBeforeRentAsync();
        await TransportErrorClosesLinkAsync();
        await InvalidSendLengthIsRejectedAsync();
        await LeaseReuseReturnsArrayAndQuotaAsync();
        await QuotaWaitsForLeaseReleaseAsync();
        await PartialSendClosesLinkAsync();
        await DisposeClosesLinkAsync();
        await HappyEyeballsFallsBackOnBlackholeAsync();
        await ProxyRouteDisablesHappyEyeballsAndDirectFallbackAsync();
    }

    private static async Task FragmentedFrameIsDeliveredWholeAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            byte[] frame = FrameBytes(Convert.FromHexString("78563412F0DEBC9A"));
            await peer.SendAsync(frame.AsMemory(0, 2), SocketFlags.None, guard.Token);
            await peer.SendAsync(frame.AsMemory(2, 4), SocketFlags.None, guard.Token);
            await Task.Delay(20, guard.Token);
            await peer.SendAsync(frame.AsMemory(6), SocketFlags.None, guard.Token);

            using var lease = await link.ReceiveAsync(guard.Token);
            Require(lease.Memory.Span.SequenceEqual(Convert.FromHexString("78563412F0DEBC9A")),
                "A fragmented TCP Intermediate frame was not delivered whole.");
        }

        Require(pool.ReturnCount == 1 && pool.Outstanding == 0,
            "A delivered frame did not return its pooled array.");
    }

    private static async Task EofInsideBodyIsPartialAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            await peer.SendAsync(FrameBytes(new byte[12]).AsMemory(0, 9), SocketFlags.None, guard.Token);
            peer.Shutdown(SocketShutdown.Send);

            var error = await ThrowsAsync<TransportEofException>(() => link.ReceiveAsync(guard.Token));
            Require(error.PartialFrame, "EOF inside a frame body was reported as a clean end of stream.");
            Require(pool.Outstanding == 0, "EOF inside a frame body retained its pooled array or quota.");
            await ThrowsAsync<ObjectDisposedException>(() => link.ReceiveAsync(guard.Token));
        }
    }

    private static async Task EofInsideHeaderIsPartialAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            await peer.SendAsync(FrameBytes(new byte[8]).AsMemory(0, 2), SocketFlags.None, guard.Token);
            peer.Shutdown(SocketShutdown.Send);

            var error = await ThrowsAsync<TransportEofException>(() => link.ReceiveAsync(guard.Token));
            Require(error.PartialFrame, "EOF inside the length header was reported as a clean end of stream.");
            Require(pool.RentCount == 0 && pool.Outstanding == 0,
                "EOF inside the length header reached the array pool.");
        }
    }

    private static async Task EofAtBoundaryIsCleanAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            peer.Shutdown(SocketShutdown.Send);

            var error = await ThrowsAsync<TransportEofException>(() => link.ReceiveAsync(guard.Token));
            Require(!error.PartialFrame, "EOF between frames was reported as a partial frame.");
            Require(pool.RentCount == 0 && pool.Outstanding == 0, "Clean EOF rented a frame buffer.");
        }
    }

    private static async Task InvalidLengthFailsBeforeRentAsync()
    {
        using var guard = Timeout();

        foreach (int length in new[] { 0, 6, MaxFrameBytes + 4, unchecked((int)0x80000008) })
        {
            var pool = new TrackingPool();
            var (link, peer) = await OpenAsync(pool, guard.Token);
            using (link)
            using (peer)
            {
                byte[] header = new byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(header, length);
                await peer.SendAsync(header, SocketFlags.None, guard.Token);
                await Task.Delay(20, guard.Token);

                await ThrowsAsync<InvalidDataException>(() => link.ReceiveAsync(guard.Token));
                Require(pool.RentCount == 0 && pool.Outstanding == 0,
                    $"Frame length {length} reached the array pool before validation.");
                await ThrowsAsync<ObjectDisposedException>(() => link.ReceiveAsync(guard.Token));
            }
        }
    }

    private static async Task TransportErrorClosesLinkAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            await peer.SendAsync(Convert.FromHexString("040000006CFEFFFF"), SocketFlags.None, guard.Token);
            var error = await ThrowsAsync<TransportErrorException>(() => link.ReceiveAsync(guard.Token));
            Require(error.WireCode == -404 && pool.RentCount == 0, "Transport error was mistaken for a protocol frame.");
            await ThrowsAsync<ObjectDisposedException>(() => link.ReceiveAsync(guard.Token));
        }
    }

    private static async Task LeaseReuseReturnsArrayAndQuotaAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            byte[] payload = Convert.FromHexString("0102030405060708");
            byte[] frame = FrameBytes(payload);

            await peer.SendAsync(frame, SocketFlags.None, guard.Token);
            var first = await link.ReceiveAsync(guard.Token);
            Array firstArray;
            try
            {
                Require(first.Memory.Span.SequenceEqual(payload), "The first frame body is wrong.");
                firstArray = GetArray(first);
            }
            finally
            {
                first.Dispose();
            }

            first.Dispose();
            Require(ThrowsDisposed(first), "A disposed lease still exposed its pooled memory.");

            await peer.SendAsync(frame, SocketFlags.None, guard.Token);
            using (var second = await link.ReceiveAsync(guard.Token))
            {
                Require(second.Memory.Span.SequenceEqual(payload), "The second frame body is wrong.");
                Require(ReferenceEquals(firstArray, GetArray(second)),
                    "A released lease was not reused from the pool.");
            }

            Require(pool.ReturnCount == 2 && pool.Outstanding == 0,
                "Leases did not return their arrays exactly once.");
        }
    }

    private static async Task QuotaWaitsForLeaseReleaseAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            byte[] payload = new byte[FrameBudget];
            payload.AsSpan().Fill(0x5A);
            byte[] frame = FrameBytes(payload);

            await peer.SendAsync(frame, SocketFlags.None, guard.Token);
            var held = await link.ReceiveAsync(guard.Token);
            Require(held.Memory.Length == FrameBudget, "The first frame body length is wrong.");

            Task<FrameLease> waiting = link.ReceiveAsync(guard.Token).AsTask();
            await peer.SendAsync(frame, SocketFlags.None, guard.Token);
            await Task.Delay(100, guard.Token);

            Require(pool.RentCount == 1, "The reader rented a frame before the byte quota allowed it.");
            Require(!waiting.IsCompleted, "A second frame was delivered while the quota was exhausted.");

            held.Dispose();
            using (var received = await waiting)
            {
                Require(received.Memory.Span.SequenceEqual(payload),
                    "The frame delivered after quota release is wrong.");
                Require(pool.RentCount == 2, "Quota release did not permit exactly one more frame.");
            }

            Require(pool.Outstanding == 0, "The second frame lease did not return its array.");
        }
    }

    private static async Task InvalidSendLengthIsRejectedAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (link)
        using (peer)
        {
            foreach (int length in new[] { 0, 3, 6, MaxFrameBytes + 4 })
            {
                try
                {
                    await link.SendAsync(new byte[length], guard.Token);
                }
                catch (ArgumentOutOfRangeException)
                {
                    continue;
                }

                throw new Exception($"SendAsync accepted an invalid frame body length {length}.");
            }

            // Invalid payloads never write a header, so the peer sees exactly one valid frame next.
            byte[] payload = new byte[8];
            await link.SendAsync(payload, guard.Token);
            byte[] expected = FrameBytes(payload);
            byte[] received = new byte[expected.Length];
            int read = 0;
            while (read < received.Length)
            {
                int chunk = await peer.ReceiveAsync(received.AsMemory(read), SocketFlags.None, guard.Token);
                Require(chunk > 0, "The peer socket closed during the valid frame.");
                read += chunk;
            }

            Require(received.AsSpan().SequenceEqual(expected),
                "Invalid payloads left bytes on the wire, or the valid frame header is wrong.");
        }
    }

    private static async Task PartialSendClosesLinkAsync()
    {
        using var guard = Timeout();
        const int LargeFrame = 8 * 1024 * 1024;
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token, LargeFrame, LargeFrame);
        using (link)
        using (peer)
        {
            // A tiny receive window keeps the peer from draining a large frame, so the write is still
            // in progress when the token fires below.
            peer.ReceiveBufferSize = 1024;
            var payload = new byte[LargeFrame];
            payload.AsSpan(0, 1024).Fill(0x33);
            using var sendTimeout = new CancellationTokenSource();
            Task send = link.SendAsync(payload, sendTimeout.Token).AsTask();

            // The first byte of the length header proves the write started inside the frame.
            byte[] probe = new byte[1];
            int got = await peer.ReceiveAsync(probe, SocketFlags.None, guard.Token);
            Require(got == 1, "The peer closed before the frame header was written.");

            sendTimeout.Cancel();
            try
            {
                await send;
            }
            catch (Exception error) when (sendTimeout.IsCancellationRequested &&
                error is OperationCanceledException or IOException or SocketException)
            {
                // Expected: the frame body was only partly written, or the canceled socket failed.
            }

            // A canceled or failed write closes the link; the frame tail is never retried elsewhere.
            await ThrowsAsync<ObjectDisposedException>(() => link.SendAsync(new byte[8], guard.Token));
            await ThrowsAsync<ObjectDisposedException>(() => link.ReceiveAsync(guard.Token));
        }
    }

    private static async Task DisposeClosesLinkAsync()
    {
        using var guard = Timeout();
        var pool = new TrackingPool();
        var (link, peer) = await OpenAsync(pool, guard.Token);
        using (peer)
        {
            link.Dispose();
            link.Dispose();

            await ThrowsAsync<ObjectDisposedException>(() => link.ReceiveAsync(guard.Token));
            await ThrowsAsync<ObjectDisposedException>(() => link.SendAsync(new byte[8], guard.Token));
            Require(pool.Outstanding == 0, "Disposing a link retained pooled receive memory.");
        }
    }

    private static byte[] FrameBytes(ReadOnlySpan<byte> payload)
    {
        byte[] frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, payload.Length);
        payload.CopyTo(frame.AsSpan(4));
        return frame;
    }

    private static bool ThrowsDisposed(FrameLease lease)
    {
        try
        {
            _ = lease.Memory;
            return false;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
    }

    private static Array GetArray(FrameLease lease)
    {
        Require(MemoryMarshal.TryGetArray(lease.Memory, out var segment) && segment.Array is not null,
            "A frame lease did not expose its pooled array.");
        return segment.Array!;
    }

    private static Task<(TransportLink Link, Socket Peer)> OpenAsync(ArrayPool<byte> pool, CancellationToken ct) =>
        OpenAsync(pool, ct, MaxFrameBytes, FrameBudget);

    private static async Task<(TransportLink Link, Socket Peer)> OpenAsync(
        ArrayPool<byte> pool, CancellationToken ct, int maxFrameBytes, int budget)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var endpoint = (IPEndPoint)listener.LocalEndpoint;
            Task<Socket> accept = listener.AcceptSocketAsync(ct).AsTask();
            ValueTask<TransportLink> connect = TransportLink.ConnectAsync(
                endpoint, maxFrameBytes, budget, pool, ct);
            Socket peer = await accept;
            TransportLink link = await connect;

            // The link writes the 0xEEEEEEEE Intermediate identifier before any frame.
            byte[] identifier = new byte[4];
            int got = 0;
            while (got < identifier.Length)
            {
                int chunk = await peer.ReceiveAsync(identifier.AsMemory(got), SocketFlags.None, ct);
                Require(chunk > 0, "The peer closed before the transport identifier.");
                got += chunk;
            }

            Require(identifier.AsSpan().SequenceEqual(new byte[] { 0xEE, 0xEE, 0xEE, 0xEE }),
                "The link did not send the Intermediate transport identifier first.");
            return (link, peer);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task<TException> ThrowsAsync<TException>(Func<ValueTask> action)
        where TException : Exception
    {
        return await ThrowsCoreAsync<TException>(action);
    }

    private static async Task<TException> ThrowsAsync<TException>(Func<ValueTask<FrameLease>> action)
        where TException : Exception
    {
        return await ThrowsCoreAsync<TException>(async () => { using var lease = await action(); });
    }

    private static async Task<TException> ThrowsCoreAsync<TException>(Func<ValueTask> action)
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

    private static async Task HappyEyeballsFallsBackOnBlackholeAsync()
    {
        using var guard = Timeout();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var working = (IPEndPoint)listener.LocalEndpoint;
        var blackhole = new IPEndPoint(IPAddress.Parse("198.51.100.1"), 443);
        var blackholeCanceled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var route = TransportRoute.Direct(blackhole, [working]);
        var acceptTask = listener.AcceptSocketAsync(guard.Token);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        using var link = await TransportLink.ConnectAsync(
            route,
            MaxFrameBytes,
            FrameBudget,
            ArrayPool<byte>.Shared,
            async (ep, ct) =>
            {
                if (ep.Equals(blackhole))
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        blackholeCanceled.TrySetResult();
                        throw;
                    }
                }
                var sock = new Socket(ep.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await sock.ConnectAsync(ep, ct).ConfigureAwait(false);
                return sock;
            },
            guard.Token);
        sw.Stop();

        Require(sw.Elapsed < TimeSpan.FromMilliseconds(500),
            $"Happy Eyeballs took {sw.ElapsedMilliseconds} ms (expected ~200ms stagger + loopback RTT).");
        await blackholeCanceled.Task.WaitAsync(TimeSpan.FromSeconds(1));

        using Socket peer = await acceptTask;
        byte[] id = new byte[4];
        int read = 0;
        while (read < 4)
            read += await peer.ReceiveAsync(id.AsMemory(read), SocketFlags.None, guard.Token);
        Require(id.AsSpan().SequenceEqual(new byte[] { 0xEE, 0xEE, 0xEE, 0xEE }),
            "Happy Eyeballs winner did not send TCP Intermediate identifier.");
    }

    private static async Task ProxyRouteDisablesHappyEyeballsAndDirectFallbackAsync()
    {
        using var guard = Timeout();
        using var directListener = new TcpListener(IPAddress.Loopback, 0);
        directListener.Start();
        var workingDirect = (IPEndPoint)directListener.LocalEndpoint;

        // Grab an unused local port for an unreachable proxy.
        int deadPort;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            deadPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        var deadProxy = new IPEndPoint(IPAddress.Loopback, deadPort);

        var dialed = new List<IPEndPoint>();
        var route = TransportRoute.Socks5(workingDirect, deadProxy);
        Require(route.HasProxy && route.AlternateDestinations.Count == 0,
            "Proxied route must not carry alternate direct endpoints.");

        bool failed = false;
        try
        {
            using var _ = await TransportLink.ConnectAsync(
                route,
                MaxFrameBytes,
                FrameBudget,
                ArrayPool<byte>.Shared,
                async (ep, ct) =>
                {
                    lock (dialed)
                        dialed.Add(ep);
                    var sock = new Socket(ep.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        await sock.ConnectAsync(ep, ct).ConfigureAwait(false);
                        return sock;
                    }
                    catch
                    {
                        sock.Dispose();
                        throw;
                    }
                },
                guard.Token);
        }
        catch (SocketException)
        {
            failed = true;
        }

        Require(failed, "Connecting through a dead mandatory proxy must fail.");
        Require(dialed.Count == 1 && dialed[0].Equals(deadProxy),
            "Mandatory proxy route must only attempt the proxy endpoint and never dial the destination directly.");
    }

    private sealed class TrackingPool : ArrayPool<byte>
    {
        private readonly object _sync = new();
        private readonly Dictionary<int, Stack<byte[]>> _free = [];
        private int _rentCount;
        private int _returnCount;
        private int _outstanding;

        internal int RentCount { get { lock (_sync) { return _rentCount; } } }

        internal int ReturnCount { get { lock (_sync) { return _returnCount; } } }

        internal int Outstanding { get { lock (_sync) { return _outstanding; } } }

        public override byte[] Rent(int minimumLength)
        {
            lock (_sync)
            {
                _rentCount++;
                _outstanding++;
                if (_free.TryGetValue(minimumLength, out var stack) && stack.TryPop(out var reused))
                {
                    return reused;
                }

                return new byte[minimumLength];
            }
        }

        public override void Return(byte[] array, bool clearArray = false)
        {
            ArgumentNullException.ThrowIfNull(array);
            lock (_sync)
            {
                _returnCount++;
                _outstanding--;
                if (clearArray)
                {
                    Array.Clear(array);
                }

                if (!_free.TryGetValue(array.Length, out var stack))
                {
                    _free[array.Length] = stack = new Stack<byte[]>();
                }

                stack.Push(array);
            }
        }
    }
}
