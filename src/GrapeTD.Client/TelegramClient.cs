using System.Buffers.Binary;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Typed Telegram User API operations and method-specific retry policies.</summary>
public sealed partial class TelegramClient : IAsyncDisposable
{
    public TelegramClient(TelegramClientOptions options)
    {
        Raw = new RawAccountClient(options);
        _callOptions = options.Calls;
    }

    public RawAccountClient Raw { get; }

    /// <summary>Sends text. Pass the original random ID again only when resuming the same business operation.</summary>
    public ValueTask<UpdatesBase> SendMessageAsync(InputPeerBase peer, string text, long? randomId = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrEmpty(text);
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId));
        return Raw.InvokeFacadeAsync(new MessagesSendMessage
        {
            Peer = peer,
            Message = text,
            RandomId = randomId ?? CreateRandomId(),
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads one history page. A retry reads a new server snapshot.</summary>
    public ValueTask<MessagesMessagesBase> GetHistoryAsync(InputPeerBase peer, int limit = 50, int offsetId = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentOutOfRangeException.ThrowIfNegative(offsetId);
        return Raw.InvokeFacadeAsync(new MessagesGetHistory { Peer = peer, OffsetId = offsetId, Limit = limit },
            timeout, unknownRetries: 1, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (CloseCalls() is { } calls)
                await calls.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            await Raw.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static long CreateRandomId()
    {
        Span<byte> random = stackalloc byte[8];
        long value;
        do
        {
            RandomNumberGenerator.Fill(random);
            value = BinaryPrimitives.ReadInt64LittleEndian(random);
        } while (value == 0);
        return value;
    }
}
