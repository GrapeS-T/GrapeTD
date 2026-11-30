using System.Globalization;
using System.Text;

namespace GrapeTD.SchemaGen;

internal static class MtProtoEmitter
{
    public static string Emit(Manifest manifest, TlSchema mtproto, uint vectorId)
    {
        var ack = mtproto.Require("msgs_ack");
        var rpcResult = mtproto.Require("rpc_result");
        var container = mtproto.Require("msg_container");
        var message = mtproto.Require("message");

        RequireResult(ack, "MsgsAck");
        RequireResult(rpcResult, "RpcResult");
        RequireResult(container, "MessageContainer");
        RequireResult(message, "Message");
        if (!rpcResult.Manual || !container.Manual || !message.Manual)
            throw new SchemaException("rpc_result, msg_container and message must be the pinned manual declarations.");
        if (ack.Id == rpcResult.Id || ack.Id == container.Id || rpcResult.Id == container.Id)
            throw new SchemaException("Service-message constructor IDs must be distinct.");

        RequireField(ack, "msg_ids", TlKind.Vector, element: TlKind.Long);
        RequireField(rpcResult, "req_msg_id", TlKind.Long);
        RequireField(rpcResult, "result", TlKind.Named, namedType: "Object");
        RequireField(container, "messages", TlKind.Vector, element: TlKind.Named, namedType: "message");
        RequireField(message, "msg_id", TlKind.Long);
        RequireField(message, "seqno", TlKind.Int);
        RequireField(message, "bytes", TlKind.Int);
        RequireField(message, "body", TlKind.Named, namedType: "Object");

        var sb = new StringBuilder();
        CodeText.Header(sb, manifest);
        CodeText.Line(sb, "using GrapeTD.Tl;");
        CodeText.Blank(sb);
        CodeText.Line(sb, "namespace GrapeTD.MtProto.Schema;");
        CodeText.Blank(sb);
        CodeText.Line(sb, "/// <summary>MTProto service-message codec for the bootstrap slice.</summary>");
        CodeText.Line(sb, "public static class ServiceCodec");
        CodeText.Line(sb, "{");
        CodeText.Line(sb, $"    /// <summary>rpc_result#f35c6d01 from the pinned manual declaration.</summary>");
        CodeText.Line(sb, $"    public const uint RpcResultId = {Manifest.FormatId(rpcResult.Id)};");
        CodeText.Line(sb, $"    /// <summary>msgs_ack#62d6b459.</summary>");
        CodeText.Line(sb, $"    public const uint AckId = {Manifest.FormatId(ack.Id)};");
        CodeText.Line(sb, $"    /// <summary>msg_container#73f1f8dc from the pinned manual declaration.</summary>");
        CodeText.Line(sb, $"    public const uint ContainerId = {Manifest.FormatId(container.Id)};");
        CodeText.Line(sb, $"    private const uint VectorId = {Manifest.FormatId(vectorId)};");
        CodeText.Blank(sb);
        EmitWriteAck(sb);
        EmitReadContainerMessage(sb);
        CodeText.Line(sb, "}");
        return sb.ToString();
    }

    private static void EmitWriteAck(StringBuilder sb)
    {
        CodeText.Line(sb, "    /// <summary>Writes a bare msgs_ack with a boxed vector of message IDs.</summary>");
        CodeText.Line(sb, "    public static byte[] WriteAck(ReadOnlySpan<long> msgIds)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        int size = checked(12 + msgIds.Length * 8);");
        CodeText.Line(sb, "        var buffer = new byte[size];");
        CodeText.Line(sb, "        var writer = new TlWriter(buffer);");
        CodeText.Line(sb, "        writer.WriteUInt32(AckId);");
        CodeText.Line(sb, "        writer.WriteUInt32(VectorId);");
        CodeText.Line(sb, "        writer.WriteInt32(msgIds.Length);");
        CodeText.Line(sb, "        foreach (long msgId in msgIds)");
        CodeText.Line(sb, "            writer.WriteInt64(msgId);");
        CodeText.Line(sb, "        if (writer.Written != buffer.Length)");
        CodeText.Line(sb, "            throw new InvalidOperationException(\"TL writer size mismatch for msgs_ack.\");");
        CodeText.Line(sb, "        return buffer;");
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
    }

    private static void EmitReadContainerMessage(StringBuilder sb)
    {
        CodeText.Line(sb, "    /// <summary>Reads one msg_container element: msg_id, seqno and a bounded message body.</summary>");
        CodeText.Line(sb, "    public static ReadOnlySpan<byte> ReadContainerMessage(ref TlReader reader, out long msgId, out int seqNo)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        msgId = reader.ReadInt64();");
        CodeText.Line(sb, "        seqNo = reader.ReadInt32();");
        CodeText.Line(sb, "        int length = reader.ReadInt32();");
        CodeText.Line(sb, "        if (length < 4 || (length & 3) != 0 || length > reader.Remaining)");
        CodeText.Line(sb, "            throw new InvalidDataException(\"Invalid container message body length \" + length.ToString(System.Globalization.CultureInfo.InvariantCulture) + \".\");");
        CodeText.Line(sb, "        return reader.ReadRaw(length);");
        CodeText.Line(sb, "    }");
    }

    private static void RequireResult(TlConstructor constructor, string expected)
    {
        if (!string.Equals(constructor.Result, expected, StringComparison.Ordinal))
            throw new SchemaException(
                $"{constructor.Name}: expected result {expected}, found {constructor.Result}.");
    }

    private static void RequireField(TlConstructor constructor, string name, TlKind kind,
        TlKind? element = null, string? namedType = null)
    {
        var field = constructor.Find(name)
            ?? throw new SchemaException($"{constructor.Name}: missing field '{name}'.");
        bool matches = field.Type.Kind == kind && field.FlagBit is null;
        if (matches && kind == TlKind.Vector)
            matches = element is not null && field.Type.Element!.Kind == element;
        if (matches && namedType is not null)
        {
            var actual = kind == TlKind.Vector ? field.Type.Element! : field.Type;
            matches = string.Equals(actual.Name, namedType, StringComparison.Ordinal);
        }
        if (!matches)
            throw new SchemaException($"{constructor.Name}.{name}: unexpected field type {field.Type}.");
    }
}
