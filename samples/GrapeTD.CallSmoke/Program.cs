using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Calls.NTgCalls;
using GrapeTD.Client;
using GrapeTD.Client.Calls;
using GrapeTD.Storage;

if (args is ["--version"])
{
    Console.WriteLine($"GrapeTD call smoke; API layer {ApiCodec.Layer}");
    return 0;
}

if (args is not ["dial" or "answer" or "group-receive" or "group-present", _, _])
{
    Console.Error.WriteLine("Usage: GrapeTD.CallSmoke <dial|answer|group-receive|group-present> <snapshot-file> <peer-or-channel-username>");
    return 2;
}

using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(3));
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    stop.Cancel();
};

try
{
    string mode = args[0];
    bool personal = mode is "dial" or "answer";
    bool present = mode == "group-present";
    string library = RequiredEnvironment("GRAPETD_NTGCALLS_LIBRARY");
    int apiId = int.Parse(RequiredEnvironment("GRAPETD_API_ID"), CultureInfo.InvariantCulture);
    int dc = int.Parse(RequiredEnvironment("GRAPETD_DC_ID"), CultureInfo.InvariantCulture);
    var endpoint = IPEndPoint.Parse(RequiredEnvironment("GRAPETD_ENDPOINT"));
    var profile = new ClientProfile(apiId, RequiredEnvironment("GRAPETD_API_HASH"),
        RequiredEnvironment("GRAPETD_DEVICE_MODEL"), RuntimeInformation.OSDescription, "0.1-call-smoke", "en", "en");
    byte[] snapshotKey = Convert.FromHexString(RequiredEnvironment("GRAPETD_SNAPSHOT_KEY"));
    var (store, protector) = OpenStore(args[1], snapshotKey);
    using var keyProtector = protector;
    if (await store.LoadAsync(stop.Token) is null)
        throw new InvalidOperationException("No account snapshot. Run AccountSmoke first with this account.");

    await using var engine = new NTgCallsEngine(new NTgCallsEngineOptions
    {
        LibraryPath = Path.GetFullPath(library),
        Media = new NTgCallsMediaOptions
        {
            Camera = mode == "dial" || present ? new NTgCallsVideoSource() : null,
            Screen = present ? new NTgCallsVideoSource { Kind = NTgCallsMediaSourceKind.Desktop } : null,
            ReceiveVideo = mode is "answer" or "group-receive",
        },
    });
    await using var client = new TelegramClient(new TelegramClientOptions
    {
        Profile = profile,
        BootstrapDcId = dc,
        BootstrapEndpoints = new Dictionary<int, IPEndPoint> { [dc] = endpoint },
        SessionStore = store,
        SessionKeyProtector = protector,
        Calls = new CallManagerOptions { MediaEngine = engine },
    });
    var calls = client.Calls;
    var peer = await client.ResolveUsernameAsync(args[2], cancellationToken: stop.Token);
    if (personal)
    {
        if (peer is not InputPeerUser user)
            throw new InvalidOperationException("Specify the username of the consenting test user.");
        var call = mode == "dial"
            ? await calls.StartCallAsync(new InputUser { UserId = user.UserId, AccessHash = user.AccessHash },
                video: true, cancellationToken: stop.Token)
            : await WaitForIncomingAsync(calls, user.UserId, stop.Token);
        try
        {
            if (mode == "answer")
                await calls.AcceptCallAsync(call.Id, cancellationToken: stop.Token);
            await WaitForPersonalMediaAsync(calls, call.Id, stop.Token);
            if (mode == "answer")
                await ReadFramesAsync(engine, call.Id, screen: false, stop.Token);
            else
                Console.WriteLine("Personal media connected. Check decoded video on the answering client.");
            await HoldUntilStoppedAsync(calls, call.Id, stop.Token);
        }
        finally
        {
            if (calls.TryGetPersonalCall(call.Id, out var current) && current is { IsTerminal: false })
                await calls.EndCallAsync(call.Id, timeout: TimeSpan.FromSeconds(5));
        }
    }
    else
    {
        if (peer is not InputPeerChannel channel)
            throw new InvalidOperationException("Specify a test supergroup username with an active RTC call.");
        var full = await client.Raw.InvokeAsync(new ChannelsGetFullChannel
        {
            Channel = new InputChannel { ChannelId = channel.ChannelId, AccessHash = channel.AccessHash },
        }, cancellationToken: stop.Token);
        if (full.FullChat is not ChannelFull { Call: { } input })
            throw new InvalidOperationException("The test group has no active call.");
        var call = await calls.GetGroupCallAsync(input, cancellationToken: stop.Token);
        try
        {
            await calls.JoinGroupCallAsync(call.Id, new InputPeerSelf(), videoStopped: !present, cancellationToken: stop.Token);
            await WaitForGroupMediaAsync(calls, call.Id, presentation: false, stop.Token);
            if (present)
            {
                await calls.JoinPresentationAsync(call.Id, cancellationToken: stop.Token);
                await WaitForGroupMediaAsync(calls, call.Id, presentation: true, stop.Token);
                Console.WriteLine("Presentation connected. Check decoded camera and screen frames on the receiving client.");
            }
            else
            {
                Console.WriteLine("Group media connected. Waiting for camera and screen frames.");
                await ReadFramesAsync(engine, call.Id, screen: true, stop.Token);
            }
            await HoldUntilStoppedAsync(calls, call.Id, stop.Token);
        }
        finally
        {
            if (calls.TryGetGroupCall(call.Id, out var current) && current is { Joined: true })
            {
                try
                {
                    if (current.PresentationMediaState is CallMediaState.Starting or CallMediaState.Connected or
                        CallMediaState.Interrupted or CallMediaState.Failed)
                        await calls.LeavePresentationAsync(call.Id, timeout: TimeSpan.FromSeconds(5));
                }
                finally
                {
                    await calls.LeaveGroupCallAsync(call.Id, timeout: TimeSpan.FromSeconds(5));
                }
            }
        }
    }
    return 0;
}
catch (OperationCanceledException) when (stop.IsCancellationRequested)
{
    Console.Error.WriteLine("Call smoke stopped before the media check passed.");
    return 1;
}
catch (Exception error)
{
    Console.Error.WriteLine($"Call smoke failed ({error.GetType().Name}).");
    return 1;
}

static string RequiredEnvironment(string name)
{
    if (Environment.GetEnvironmentVariable(name) is { Length: > 0 } value)
        return value;
    Console.Error.WriteLine($"Set {name} before running the call check.");
    throw new InvalidOperationException();
}

static (EncryptedFileSessionStore, AesSessionKeyProtector) OpenStore(string path, byte[] snapshotKey)
{
    try
    {
        var store = EncryptedFileSessionStore.Create(path, snapshotKey);
        // Match AccountSmoke: the same protected account is used in both executables.
        Span<byte> wrappingKey = stackalloc byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, snapshotKey, wrappingKey, salt: default, info: "grapetd/smoke/dc-key"u8);
        try { return (store, new AesSessionKeyProtector(wrappingKey)); }
        finally { CryptographicOperations.ZeroMemory(wrappingKey); }
    }
    finally { CryptographicOperations.ZeroMemory(snapshotKey); }
}

static async ValueTask<PersonalCallInfo> WaitForIncomingAsync(CallManager calls, long peerUserId, CancellationToken token)
{
    Console.WriteLine("Waiting for the specified test peer to call.");
    while (true)
    {
        foreach (var call in calls.ActivePersonalCalls)
            if (call is { Direction: PersonalCallDirection.Incoming, State: PersonalCallState.Ringing } &&
                call.PeerUserId == peerUserId)
                return call;
        await calls.ReadEventAsync(token);
    }
}

static async Task WaitForPersonalMediaAsync(CallManager calls, long id, CancellationToken token)
{
    while (calls.TryGetPersonalCall(id, out var call) && call is not null)
    {
        if (call is { KeyVerified: true, MediaState: CallMediaState.Connected })
            return;
        if (call.IsTerminal || call.MediaState is CallMediaState.Failed or CallMediaState.Unavailable)
            break;
        await calls.ReadEventAsync(token);
    }
    Console.Error.WriteLine("Personal media did not connect with a verified key.");
    throw new InvalidOperationException();
}

static async Task WaitForGroupMediaAsync(CallManager calls, long id, bool presentation, CancellationToken token)
{
    while (calls.TryGetGroupCall(id, out var call) && call is { Joined: true, Ended: false })
    {
        var state = presentation ? call.PresentationMediaState : call.MediaState;
        if (state == CallMediaState.Connected)
            return;
        if (state is CallMediaState.Failed or CallMediaState.Closed)
            break;
        await calls.ReadEventAsync(token);
    }
    Console.Error.WriteLine(presentation ? "Group presentation did not connect." : "Group media did not connect.");
    throw new InvalidOperationException();
}

static async Task ReadFramesAsync(NTgCallsEngine engine, long callId, bool screen, CancellationToken token)
{
    bool needsCamera = true;
    bool needsScreen = screen;
    while (needsCamera || needsScreen)
    {
        var frame = await engine.ReadVideoFrameAsync(token);
        if (frame.CallId != callId || !(frame.Presentation ? needsScreen : needsCamera))
            continue;
        Console.WriteLine($"Decoded {(frame.Presentation ? "screen" : "camera")} frame: {frame.Width}×{frame.Height}, {frame.Data.Length} I420 bytes.");
        if (frame.Presentation)
            needsScreen = false;
        else
            needsCamera = false;
    }
}

static async Task HoldUntilStoppedAsync(CallManager calls, long callId, CancellationToken token)
{
    Console.WriteLine("Check audio with the test peer, then press Ctrl+C to leave.");
    try
    {
        while (true)
        {
            var next = await calls.ReadEventAsync(token);
            if (next.CallId != callId)
                continue;
            if (next is PersonalCallChanged { Call.State: PersonalCallState.Ended } or GroupCallChanged { Call.Ended: true })
                return;
            if (next is PersonalCallChanged { Call.MediaState: CallMediaState.Failed } or
                GroupCallChanged { Call.MediaState: CallMediaState.Failed } or
                GroupCallChanged { Call.PresentationMediaState: CallMediaState.Failed })
            {
                Console.Error.WriteLine("Media failed while the call was active.");
                throw new InvalidOperationException();
            }
        }
    }
    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
}
