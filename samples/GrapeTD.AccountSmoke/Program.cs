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

if (args is not ["first", _, _] and not ["resume", _, _])
{
    Console.Error.WriteLine("Usage: GrapeTD.AccountSmoke <first|resume> <snapshot-file> <peer-username>");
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
    var confirmedUpdate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    using var messageSubscription = client.On<UpdateNewMessage>(_ => confirmedUpdate.TrySetResult());
    using var shortSubscription = client.On<UpdateShortMessage>(_ => confirmedUpdate.TrySetResult());
    using var sentSubscription = client.On<UpdateShortSentMessage>(_ => confirmedUpdate.TrySetResult());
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
        await client.SendMessageAsync(recipient, "GrapeTD MTProto smoke check", cancellationToken: stop.Token);
        await confirmedUpdate.Task.WaitAsync(TimeSpan.FromSeconds(30), stop.Token);
        Console.WriteLine("Signed in with 2FA, sent text and received an update.");
    }
    else
    {
        if (await store.LoadAsync(stop.Token) is null)
            throw new InvalidOperationException("No existing account snapshot was found.");
        var peer = await client.ResolveUsernameAsync(args[2], cancellationToken: stop.Token);
        _ = await client.GetHistoryAsync(peer, limit: 10, cancellationToken: stop.Token);
        Console.WriteLine("History opened from the saved authorization without signing in again.");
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
