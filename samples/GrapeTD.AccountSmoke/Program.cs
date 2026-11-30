using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.Storage;

if (args is ["--version"])
{
    Console.WriteLine($"GrapeTD account smoke; API layer {ApiCodec.Layer}");
    return 0;
}

if (args is not ["first", _, _, _] and not ["resume", _, _, _] ||
    !Guid.TryParseExact(args[3], "N", out Guid runId) || runId == Guid.Empty)
{
    Console.Error.WriteLine("Usage: GrapeTD.AccountSmoke <first|resume> <snapshot-file> <peer-username> <run-id:32-hex>");
    return 2;
}

try
{
    int apiId = int.Parse(RequiredEnvironment("GRAPETD_API_ID"), CultureInfo.InvariantCulture);
    int dc = int.Parse(RequiredEnvironment("GRAPETD_DC_ID"), CultureInfo.InvariantCulture);
    var endpoint = IPEndPoint.Parse(RequiredEnvironment("GRAPETD_ENDPOINT"));
    var profile = new ClientProfile(apiId, RequiredEnvironment("GRAPETD_API_HASH"),
        RequiredEnvironment("GRAPETD_DEVICE_MODEL"), RuntimeInformation.OSDescription, "0.1-smoke", "en", "en");
    byte[] snapshotKey = Convert.FromHexString(RequiredEnvironment("GRAPETD_SNAPSHOT_KEY"));
    byte[] keyWrappingKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, snapshotKey, 32, info: "grapetd/smoke/dc-key"u8.ToArray());
    var store = EncryptedFileSessionStore.Create(args[1], snapshotKey);
    using var protector = new AesSessionKeyProtector(keyWrappingKey);
    CryptographicOperations.ZeroMemory(snapshotKey);
    CryptographicOperations.ZeroMemory(keyWrappingKey);

    using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(5));
    await using var client = new TelegramClient(new TelegramClientOptions
    {
        Profile = profile,
        BootstrapDcId = dc,
        BootstrapEndpoints = new Dictionary<int, IPEndPoint> { [dc] = endpoint },
        SessionStore = store,
        SessionKeyProtector = protector,
    });
    client.Raw.SnapshotSaveFailed += error => Console.Error.WriteLine($"Snapshot rejected ({error.GetType().Name}).");
    string text = $"GrapeTD MTProto smoke check {runId:N}";
    if (args[0] == "first")
    {
        Console.Write("Phone number: ");
        string phone = Console.ReadLine() ?? throw new InvalidOperationException("Phone input closed.");
        if (await client.SendCodeAsync(phone, cancellationToken: stop.Token) is not AuthSentCode sent)
            throw new InvalidOperationException("The smoke program needs a Telegram login code.");
        Console.Write("Login code: ");
        char[] code = ReadHidden();
        SignInResult result;
        try { result = await client.SignInAsync(phone, sent.PhoneCodeHash, new string(code), cancellationToken: stop.Token); }
        finally { Array.Clear(code); }
        if (result is not CloudPasswordRequired)
            throw new InvalidOperationException("Use a smoke account with a cloud password.");
        Console.Write("Cloud password: ");
        char[] password = ReadHidden();
        try { result = await client.SignInWithPasswordAsync(password, cancellationToken: stop.Token); }
        finally { Array.Clear(password); }
        if (result is not SignedIn)
            throw new InvalidOperationException("Telegram did not authorize the smoke account.");
        var recipient = await client.ResolveUsernameAsync(args[2], cancellationToken: stop.Token);
        var confirmed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void ObserveMessage(MessageBase payload)
        {
            if (payload is Message { Out: true } message && message.MessageValue == text)
                confirmed.TrySetResult();
        }
        using var messageSubscription = client.On<UpdateNewMessage>(update => ObserveMessage(update.Message));
        using var channelSubscription = client.On<UpdateNewChannelMessage>(update => ObserveMessage(update.Message));
        using var shortSubscription = client.On<UpdateShortMessage>(update =>
        {
            if (update.Out && update.Message == text)
                confirmed.TrySetResult();
        });
        await using var sentSubscription = client.Updates.Subscribe<UpdateShortSentMessage>();
        var reply = await client.SendMessageAsync(recipient, text, cancellationToken: stop.Token);
        using var updateDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        updateDeadline.CancelAfter(TimeSpan.FromSeconds(30));
        if (reply is UpdateShortSentMessage sentReply)
        {
            while (true)
            {
                var update = await sentSubscription.ReadAsync(updateDeadline.Token);
                if (update.Payload.Id != sentReply.Id)
                    continue;
                client.Updates.Acknowledge(update);
                break;
            }
        }
        else
        {
            await confirmed.Task.WaitAsync(updateDeadline.Token);
        }
        Console.WriteLine("Signed in with 2FA and observed the update for the smoke message.");
    }
    else
    {
        if (await store.LoadAsync(stop.Token) is null)
            throw new InvalidOperationException("No existing account snapshot was found.");
        var peer = await client.ResolveUsernameAsync(args[2], cancellationToken: stop.Token);
        var history = await client.GetHistoryAsync(peer, limit: 100, cancellationToken: stop.Token);
        MessageBase[] messages = history switch
        {
            MessagesMessages page => page.Messages,
            MessagesMessagesSlice page => page.Messages,
            MessagesChannelMessages page => page.Messages,
            _ => throw new InvalidOperationException("Telegram returned no history page."),
        };
        int count = messages.Count(payload => payload is Message { Out: true } message && message.MessageValue == text);
        if (count != 1)
        {
            Console.Error.WriteLine($"Expected one smoke message in recent history; found {count}.");
            return 1;
        }
        Console.WriteLine("Found exactly one smoke message in history using the saved authorization.");
    }
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"Account smoke check failed ({error.GetType().Name}).");
    return 1;
}

static string RequiredEnvironment(string key) => Environment.GetEnvironmentVariable(key) is { Length: > 0 } value
    ? value : throw new InvalidOperationException($"Set {key} before running the account check.");

static char[] ReadHidden()
{
    var buffer = new char[256];
    try
    {
        int length = 0;
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return buffer.AsSpan(0, length).ToArray();
            }
            if (key.Key == ConsoleKey.Backspace && length != 0)
                buffer[--length] = '\0';
            if (!char.IsControl(key.KeyChar))
            {
                if (length == buffer.Length)
                    throw new InvalidOperationException("Input is too long.");
                buffer[length++] = key.KeyChar;
            }
        }
    }
    finally
    {
        Array.Clear(buffer);
    }
}
