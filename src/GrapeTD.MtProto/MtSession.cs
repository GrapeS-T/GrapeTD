using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Threading.Channels;
using GrapeTD.Crypto;
using GrapeTD.MtProto.Schema;
using GrapeTD.Tl;
using GrapeTD.Transport;

namespace GrapeTD.MtProto;

public delegate TResult RpcDecoder<TResult>(ReadOnlySpan<byte> body);

public sealed class RpcErrorException(int code) : Exception($"Telegram RPC error {code}.")
{
    public int Code { get; } = code;
}

/// <summary>Single-operation MTProto session for the direct bootstrap slice.</summary>
public static class MtSession
{
    private const int MaxFrameBytes = 1024 * 1024;
    private const uint RpcErrorId = 0x2144ca19;
    private const uint NewSessionId = 0x9ec20908;
    private const uint GzipPackedId = 0x3072cfa1;
    private const int MaxMessagesPerFrame = 1024;

    public static async Task<TResult> InvokeBootstrapAsync<TResult>(int dcId, IPEndPoint endpoint,
        ReadOnlyMemory<byte> query, RpcDecoder<TResult> decode, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(decode);
        if (query.Length < 4 || (query.Length & 3) != 0 || query.Length > MaxFrameBytes - 32 - 24 - 32)
            throw new ArgumentException("Invalid bootstrap query size.", nameof(query));
        using var link = await TransportLink.ConnectAsync(endpoint, MaxFrameBytes, 2 * MaxFrameBytes, cancellationToken);
        var auth = await AuthHandshake.CreateAsync(dcId, link.SendAsync, async ct =>
        {
            using var frame = await link.ReceiveAsync(ct);
            return frame.Memory.ToArray();
        }, cancellationToken);

        try
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            using var cipher = new MessageCipher(auth.AuthKey);
            var state = new State<TResult>(auth.ServerSalt, auth.ClockOffsetSeconds, cipher, decode);
            var inbox = Channel.CreateBounded<SessionCommand>(new BoundedChannelOptions(8) { SingleReader = true });
            var outbox = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(8) { SingleReader = true, SingleWriter = true });
            if (!inbox.Writer.TryWrite(new Invoke(query)))
                throw new InvalidOperationException("Could not start bootstrap session.");
            var reader = ReadFramesAsync(link, inbox.Writer, stop.Token);
            var writer = WriteFramesAsync(link, outbox.Reader, inbox.Writer, stop.Token);
            try
            {
                while (!state.HasResult)
                {
                    SessionCommand command;
                    try { command = await inbox.Reader.ReadAsync(stop.Token); }
                    catch (ChannelClosedException error) when (error.InnerException is not null)
                    {
                        System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(error.InnerException);
                        throw;
                    }
                    byte[]? packet = command switch
                    {
                        Invoke invoke => state.Start(invoke.Query.Span),
                        Receive receive => ProcessReceived(state, receive.Frame),
                        LinkFailed failure => throw failure.Error,
                    };
                    if (packet is not null && !outbox.Writer.TryWrite(packet))
                        throw new IOException("Bootstrap writer backlog exceeded.");
                }
                outbox.Writer.TryComplete();
                await writer;
                return state.Result!;
            }
            finally
            {
                inbox.Writer.TryComplete();
                outbox.Writer.TryComplete();
                await stop.CancelAsync();
                await Task.WhenAll(reader, writer);
                while (inbox.Reader.TryRead(out var remaining))
                    if (remaining is Receive receive)
                        receive.Frame.Dispose();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(auth.AuthKey);
        }
    }

    private static byte[]? ProcessReceived<TResult>(State<TResult> state, FrameLease frame)
    {
        using (frame)
            return state.Process(frame.Memory.Span);
    }

    private static async Task ReadFramesAsync(TransportLink link, ChannelWriter<SessionCommand> inbox, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                var frame = await link.ReceiveAsync(ct);
                try { await inbox.WriteAsync(new Receive(frame), ct); }
                catch { frame.Dispose(); throw; }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (ChannelClosedException) { }
        catch (Exception error)
        {
            // Read failures follow previously received frames, including a possible RPC result.
            try { await inbox.WriteAsync(new LinkFailed(error), ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            catch (ChannelClosedException) { }
        }
    }

    private static async Task WriteFramesAsync(TransportLink link, ChannelReader<byte[]> outbox,
        ChannelWriter<SessionCommand> inbox, CancellationToken ct)
    {
        try
        {
            await foreach (byte[] packet in outbox.ReadAllAsync(ct))
                await link.SendAsync(packet, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception error)
        {
            // Do not wait for a slot after the actor stops reading to drain the writer.
            inbox.TryComplete(error);
        }
    }

    private closed record class SessionCommand;
    private sealed record class Invoke(ReadOnlyMemory<byte> Query) : SessionCommand;
    private sealed record class Receive(FrameLease Frame) : SessionCommand;
    private sealed record class LinkFailed(Exception Error) : SessionCommand;

    private sealed class State<TResult>(long salt, long clockOffsetSeconds, MessageCipher cipher, RpcDecoder<TResult> decode)
    {
        private readonly long _sessionId = BinaryPrimitives.ReadInt64LittleEndian(RandomNumberGenerator.GetBytes(8));
        private readonly HashSet<long> _seen = [];
        private long _lastSent;
        private long _requestId;
        private int _contentCount;
        public bool HasResult { get; private set; }
        public TResult? Result { get; private set; }

        public byte[] Start(ReadOnlySpan<byte> query)
        {
            var packet = Encrypt(query, true);
            _requestId = _lastSent;
            return packet;
        }

        public byte[]? Process(ReadOnlySpan<byte> payload)
        {
            var clear = new TlReader(cipher.Decrypt(payload));
            _ = clear.ReadInt64(); // Salt changes are accepted only from authenticated service messages.
            if (clear.ReadInt64() != _sessionId)
                throw new InvalidDataException("Unexpected MTProto session.");
            long msgId = clear.ReadInt64();
            int seq = clear.ReadInt32();
            int length = clear.ReadInt32();
            var body = clear.ReadRaw(length);
            if (length < 4 || (length & 3) != 0 || clear.Remaining is < 12 or > 1024)
                throw new InvalidDataException("Invalid MTProto message length or padding.");

            Span<long> acknowledgements = stackalloc long[MaxMessagesPerFrame + 1];
            int ackCount = 0;
            ProcessBody(msgId, seq, body, acknowledgements, ref ackCount, allowContainer: true);
            return ackCount == 0 ? null : Encrypt(ServiceCodec.WriteAck(acknowledgements[..ackCount]), false);
        }

        private void ProcessBody(long msgId, int seq, ReadOnlySpan<byte> body, Span<long> ack, ref int ackCount, bool allowContainer)
        {
            long seconds = (long)((ulong)msgId >> 32);
            long delta = seconds - (DateTimeOffset.UtcNow.ToUnixTimeSeconds() + clockOffsetSeconds);
            if ((msgId & 1) == 0 || delta is < -300 or > 30 || seq < 0)
                throw new InvalidDataException("Invalid server message ID or sequence number.");
            if ((seq & 1) != 0)
                ack[ackCount++] = msgId;
            if (!_seen.Add(msgId))
                return;
            if (_seen.Count > 2 * MaxMessagesPerFrame)
                throw new InvalidDataException("Too many messages during bootstrap.");

            var reader = new TlReader(body);
            switch (reader.ReadUInt32())
            {
                case ServiceCodec.ContainerId when allowContainer:
                    int count = reader.ReadCount(16);
                    if (count > MaxMessagesPerFrame)
                        throw new InvalidDataException("Bootstrap container exceeds message limit.");
                    for (int i = 0; i < count; ++i)
                    {
                        var inner = ServiceCodec.ReadContainerMessage(ref reader, out long innerId, out int innerSeq);
                        if (innerId >= msgId)
                            throw new InvalidDataException("Container ID must exceed its message IDs.");
                        ProcessBody(innerId, innerSeq, inner, ack, ref ackCount, allowContainer: false);
                    }
                    reader.RequireEnd();
                    break;
                case ServiceCodec.RpcResultId:
                    if (reader.ReadInt64() == _requestId && !HasResult)
                    {
                        Result = DecodeResult(reader.ReadRaw(reader.Remaining), decode);
                        HasResult = true;
                    }
                    break;
                case NewSessionId:
                    long firstMessage = reader.ReadInt64();
                    _ = reader.ReadInt64(); // unique_id
                    long newSalt = reader.ReadInt64();
                    reader.RequireEnd();
                    if (firstMessage != _requestId)
                        throw new InvalidDataException("Unexpected first message in bootstrap session.");
                    salt = newSalt;
                    break;
                case ServiceCodec.AckId:
                    if (reader.ReadUInt32() != 0x1cb5c415)
                        throw new InvalidDataException("Invalid ACK vector.");
                    int ackMessages = reader.ReadCount(8);
                    _ = reader.ReadRaw(ackMessages * 8);
                    reader.RequireEnd();
                    break;
                default:
                    throw new InvalidDataException("Unexpected MTProto message during bootstrap.");
            }
        }

        private byte[] Encrypt(ReadOnlySpan<byte> body, bool content)
        {
            long ticks = DateTimeOffset.UtcNow.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
            long seconds = ticks / TimeSpan.TicksPerSecond + clockOffsetSeconds;
            long fraction = (ticks % TimeSpan.TicksPerSecond << 32) / TimeSpan.TicksPerSecond;
            _lastSent = Math.Max(_lastSent + 4, (seconds << 32) | Math.Max(4, fraction & ~3L));
            var clear = new byte[32 + body.Length];
            var writer = new TlWriter(clear);
            writer.WriteInt64(salt);
            writer.WriteInt64(_sessionId);
            writer.WriteInt64(_lastSent);
            writer.WriteInt32(content ? 2 * _contentCount++ + 1 : 2 * _contentCount);
            writer.WriteInt32(body.Length);
            writer.WriteRaw(body);
            return cipher.Encrypt(clear);
        }
    }

    private static TResult DecodeResult<TResult>(ReadOnlySpan<byte> body, RpcDecoder<TResult> decode, bool allowGzip = true)
    {
        if (body.Length >= 4)
        {
            var reader = new TlReader(body);
            switch (reader.ReadUInt32())
            {
                case RpcErrorId:
                    int code = reader.ReadInt32();
                    _ = reader.ReadString();
                    reader.RequireEnd();
                    throw new RpcErrorException(code);
                case GzipPackedId when allowGzip:
                    byte[] packed = reader.ReadBytes();
                    reader.RequireEnd();
                    using (var input = new MemoryStream(packed, writable: false))
                    using (var gzip = new GZipStream(input, CompressionMode.Decompress))
                    using (var output = new MemoryStream())
                    {
                        Span<byte> chunk = stackalloc byte[4096];
                        int count;
                        while ((count = gzip.Read(chunk)) != 0)
                        {
                            if (output.Length + count > MaxFrameBytes)
                                throw new InvalidDataException("Decompressed TL body exceeds bootstrap limit.");
                            output.Write(chunk[..count]);
                        }
                        return DecodeResult(output.GetBuffer().AsSpan(0, (int)output.Length), decode, allowGzip: false);
                    }
            }
        }
        return decode(body);
    }
}
