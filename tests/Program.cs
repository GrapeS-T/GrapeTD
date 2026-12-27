using GrapeTD.Api.Schema;
using GrapeTD.MtProto.Schema;
using GrapeTD.Tests;
using GrapeTD.Tl;

if (args.Length != 0)
{
    foreach (string suite in args)
    {
        switch (suite)
        {
            case "schema":
                CheckServiceCodecs();
                CheckApiCodecs();
                ApiConfigVectors.Run();
                TypedSchemaVectors.Run();
                break;
            case "routing": ClientPolicyVectors.Run(); break;
            case "storage": await StorageVectors.RunAsync(); break;
            case "updates": await UpdateVectors.RunAsync(); break;
            case "rpc": await RpcVectors.RunAsync(); break;
            case "media": await MediaVectors.RunAsync(); break;
            case "auth": AuthorizationVectors.Run(); break;
            case "workflows": ClientWorkflowVectors.Run(); break;
            case "offline": await OfflineClientVectors.RunAsync(); break;
            case "secret": SecretChatVectors.Run(); break;
            case "calls":
                CallVectors.Run();
                await CallVectors.CheckMediaStartupAsync(overflow: false);
                await CallVectors.CheckMediaStartupAsync(overflow: true);
                await GroupCallVectors.RunAsync();
                break;
            default:
                Console.Error.WriteLine($"Unknown vector group: {suite}");
                return 2;
        }
    }
    Console.WriteLine("Selected vector groups passed.");
    return 0;
}

TlVectors.Run();
CryptoVectors.Run();
SrpVectors.Run();
CheckServiceCodecs();
CheckApiCodecs();
ApiConfigVectors.Run();
TypedSchemaVectors.Run();
ClientPolicyVectors.Run();
await TransportVectors.RunAsync();
await Socks5Vectors.RunAsync();
await StorageVectors.RunAsync();
await UpdateVectors.RunAsync();
await RpcVectors.RunAsync();
await MediaVectors.RunAsync();
AuthorizationVectors.Run();
ClientWorkflowVectors.Run();
SecretChatVectors.Run();
CallVectors.Run();
await CallVectors.CheckMediaStartupAsync(overflow: false);
await CallVectors.CheckMediaStartupAsync(overflow: true);
await GroupCallVectors.RunAsync();
await OfflineClientVectors.RunAsync();
Console.WriteLine("TL, service, API, crypto, RPC, client policy, transport, storage, Updates, media, authorization, workflow, offline, secret chat and call vectors passed.");
return 0;

static void CheckServiceCodecs()
{
    Require(ServiceCodec.WriteAck([0x0102030405060708L]).AsSpan().SequenceEqual(
        Convert.FromHexString("59B4D66215C4B51C010000000807060504030201")), "Invalid msgs_ack encoding.");

    var frame = Convert.FromHexString("DCF8F17302000000030000000000000001000000040000007856341205000000000000000200000004000000F0DEBC9A");
    var reader = new TlReader(frame);
    Require(reader.ReadUInt32() == ServiceCodec.ContainerId && reader.ReadCount(16) == 2, "Invalid bare msg_container prefix.");
    var first = ServiceCodec.ReadContainerMessage(ref reader, out long firstId, out int firstSeq);
    var second = ServiceCodec.ReadContainerMessage(ref reader, out long secondId, out int secondSeq);
    Require(firstId == 3 && firstSeq == 1 && first.SequenceEqual(Convert.FromHexString("78563412")), "Invalid first message boundary.");
    Require(secondId == 5 && secondSeq == 2 && second.SequenceEqual(Convert.FromHexString("F0DEBC9A")), "Invalid second message boundary.");
    reader.RequireEnd();

    reader = new TlReader(frame.AsSpan(8, 18));
    try { _ = ServiceCodec.ReadContainerMessage(ref reader, out _, out _); }
    catch (InvalidDataException) { return; }
    throw new Exception("Truncated container message was accepted.");
}

static void CheckApiCodecs()
{
    byte[] query = ApiCodec.WriteGetConfig(42, "d", "s", "v", "en", "", "ru");
    // Layer is checked against the schema manifest by the generator. Other bytes are from the wire declarations.
    Require(query.AsSpan(0, 4).SequenceEqual(Convert.FromHexString("0D0D9BDA")), "Missing invokeWithLayer wrapper.");
    Require(System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(query.AsSpan(4, 4)) == ApiCodec.Layer, "Wrong API Layer.");
    Require(query.AsSpan(8).SequenceEqual(Convert.FromHexString("A95ECDC1000000002A00000001640000017300000176000002656E0000000000027275006B18F9C4")),
        "Wrong initConnection arguments or nested help.getConfig query.");
}

static void Require(bool condition, string message)
{
    if (!condition)
        throw new Exception(message);
}
