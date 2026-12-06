using System.Buffers.Binary;
using System.IO.Compression;
using GrapeTD.MtProto.Schema;
using GrapeTD.Tl;

namespace GrapeTD.MtProto;

/// <summary>Bare service-message codecs and the bounded <c>rpc_result</c> unwrapper.</summary>
internal static class SessionService
{
    public const uint VectorId = 0x1CB5C415;
    public const uint RpcResultId = ServiceCodec.RpcResultId;
    public const uint ContainerId = ServiceCodec.ContainerId;
    public const uint AckId = ServiceCodec.AckId;
    public const uint GzipPackedId = 0x3072CFA1;
    public const uint RpcErrorId = 0x2144CA19;
    public const uint BadMsgNotificationId = 0xA7EFF811;
    public const uint BadServerSaltId = 0xEDAB447B;
    public const uint MsgsStateReqId = 0xDA69FB52;
    public const uint MsgsStateInfoId = 0x04DEB57D;
    public const uint MsgsAllInfoId = 0x8CC0D131;
    public const uint MsgResendReqId = 0x7D861A08;
    public const uint MsgDetailedInfoId = 0x276D3EC6;
    public const uint MsgNewDetailedInfoId = 0x809DB6DF;
    public const uint NewSessionCreatedId = 0x9EC20908;
    public const uint PongId = 0x347773C5;
    public const uint FutureSaltsId = 0xAE500895;
    public const uint RpcAnswerUnknownId = 0x5E2AD36E;
    public const uint RpcAnswerDroppedRunningId = 0xCD78E586;
    public const uint RpcAnswerDroppedId = 0xA43AD8B7;
    public const uint DestroySessionOkId = 0xE22045FC;
    public const uint DestroySessionNoneId = 0x62D350C9;
    public const uint HttpWaitId = 0x9299359F;
    public const uint PingDelayDisconnectId = 0xF3427B8C;

    public const int MaxGzipDepth = 2;

    public static byte[] WriteMsgsStateReq(ReadOnlySpan<long> msgIds)
    {
        int size = checked(12 + msgIds.Length * 8);
        var buffer = new byte[size];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(MsgsStateReqId);
        writer.WriteUInt32(VectorId);
        writer.WriteInt32(msgIds.Length);
        foreach (long id in msgIds)
            writer.WriteInt64(id);
        if (writer.Written != buffer.Length)
            throw new InvalidOperationException("TL writer size mismatch for msgs_state_req.");
        return buffer;
    }

    /// <summary>
    /// <c>ping_delay_disconnect#f3427b8c</c>: the keepalive that also tells the server how long it
    /// may keep this link after the client stops sending. Without it the server closes an idle link.
    /// </summary>
    public static byte[] WritePingDelayDisconnect(long pingId, int disconnectDelay)
    {
        var buffer = new byte[16];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(PingDelayDisconnectId);
        writer.WriteInt64(pingId);
        writer.WriteInt32(disconnectDelay);
        if (writer.Written != buffer.Length)
            throw new InvalidOperationException("TL writer size mismatch for ping_delay_disconnect.");
        return buffer;
    }

    public static byte[] WriteMsgsStateInfo(long reqMsgId, ReadOnlySpan<byte> info)
    {
        int infoSize = TlWriter.SizeOfBytes(info.Length);
        var buffer = new byte[checked(12 + infoSize)];
        var writer = new TlWriter(buffer);
        writer.WriteUInt32(MsgsStateInfoId);
        writer.WriteInt64(reqMsgId);
        writer.WriteBytes(info);
        if (writer.Written != buffer.Length)
            throw new InvalidOperationException("TL writer size mismatch for msgs_state_info.");
        return buffer;
    }

    /// <summary>
    /// Removes an <c>rpc_error</c> or up to two layers of <c>gzip_packed</c> and invokes the method decoder.
    /// Decompression is bounded by <paramref name="maxBytes"/>.
    /// </summary>
    public static object? DecodeRpcResult(ReadOnlySpan<byte> body, RpcCallDecoder decoder, int maxBytes) =>
        DecodeRpcResult(body, decoder, maxBytes, 0);

    private static object? DecodeRpcResult(ReadOnlySpan<byte> body, RpcCallDecoder decoder, int maxBytes, int depth)
    {
        if (body.Length >= 4)
        {
            uint id = BinaryPrimitives.ReadUInt32LittleEndian(body);
            if (id == RpcErrorId)
            {
                var reader = new TlReader(body);
                _ = reader.ReadUInt32();
                int code = reader.ReadInt32();
                string errorType = reader.ReadString();
                reader.RequireEnd();
                if (errorType.Length == 0)
                    throw new InvalidDataException("rpc_error carries an empty error string.");
                throw new RpcErrorException(code, errorType);
            }

            if (id == GzipPackedId)
            {
                if (depth >= MaxGzipDepth)
                    throw new InvalidDataException("gzip_packed is nested too deeply.");
                var reader = new TlReader(body);
                _ = reader.ReadUInt32();
                byte[] packed = reader.ReadBytes();
                reader.RequireEnd();
                byte[] unpacked = Inflate(packed, maxBytes);
                try
                {
                    return DecodeRpcResult(unpacked, decoder, maxBytes, depth + 1);
                }
                finally
                {
                    Array.Clear(unpacked);
                }
            }
        }

        return decoder(body);
    }

    public static byte[] Inflate(ReadOnlySpan<byte> packed, int maxBytes)
    {
        try
        {
            using var input = new MemoryStream(packed.ToArray(), writable: false);
            using var gzip = new GZipStream(input, CompressionMode.Decompress);
            using var output = new MemoryStream();
            Span<byte> chunk = stackalloc byte[4096];
            int count;
            while ((count = gzip.Read(chunk)) != 0)
            {
                if (output.Length + count > maxBytes)
                    throw new InvalidDataException("A decompressed TL body exceeds the configured frame budget.");
                output.Write(chunk[..count]);
            }
            return output.ToArray();
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch (Exception error) when (error is IOException or InvalidOperationException)
        {
            throw new InvalidDataException("gzip_packed did not decompress.", error);
        }
    }
}

/// <summary>Non-generic call into a method-specific result decoder.</summary>
internal delegate object? RpcCallDecoder(ReadOnlySpan<byte> body);
