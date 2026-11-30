using System.Globalization;
using System.Net;
using GrapeTD.Api.Schema;
using GrapeTD.MtProto;
using GrapeTD.Transport;

if (args is ["--version"])
{
    Console.WriteLine($"GrapeTD bootstrap; API layer {ApiCodec.Layer}");
    return 0;
}

if (args.Length != 8 || !IPEndPoint.TryParse(args[0], out var endpoint) || endpoint.Port == 0 ||
    !int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out int dcId) || dcId is < 1 or > 10000 ||
    !int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out int apiId) || apiId <= 0 ||
    args.AsSpan(3).Contains(string.Empty))
{
    Console.Error.WriteLine("Usage: GrapeTD.Bootstrap <ip:port> <dc_id> <api_id> <device_model> <system_version> <app_version> <system_lang_code> <lang_code>");
    return 2;
}

using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
try
{
    var query = ApiCodec.WriteGetConfig(apiId, args[3], args[4], args[5], args[6], "", args[7]);
    var config = await MtSession.InvokeBootstrapAsync<Config>(dcId, endpoint, query, ApiCodec.ReadConfig, deadline.Token);
    Console.WriteLine($"API layer {ApiCodec.Layer}: Config with {config.DcOptions.Length} DC options");
    return 0;
}
catch (OperationCanceledException) when (deadline.IsCancellationRequested)
{
    Console.Error.WriteLine("Telegram bootstrap timed out.");
    return 1;
}
catch (Exception error) when (error is IOException or InvalidDataException or System.Net.Sockets.SocketException or
    System.Security.Cryptography.CryptographicException or RpcErrorException or RpcOutcomeUnknownException or
    RpcNotSentException or TimeoutException)
{
    Console.Error.WriteLine(error switch
    {
        RpcErrorException rpc => $"Telegram rejected getConfig (RPC code {rpc.Code}).",
        RpcOutcomeUnknownException unknown => $"Telegram bootstrap outcome is unknown ({unknown.Reason}).",
        TransportErrorException transport => $"Telegram transport error ({transport.WireCode}).",
        _ => $"Telegram bootstrap failed ({error.GetType().Name}).",
    });
    return 1;
}
