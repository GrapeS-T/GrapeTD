using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

/// <summary>Retry intent for facade calls: reads and idempotent state writes may repeat, mutations may not.</summary>
internal static class WorkflowRetry
{
    internal const int Read = 1;
    internal const int Idempotent = 1;
    internal const int NonIdempotent = 0;
}

public sealed partial class TelegramClient
{
    private async ValueTask<InputPeerBase> ResolveTargetAsync(PeerTarget target, CancellationToken cancellationToken)
    {
        if (target.ResolvedPeer is { } resolved)
            return resolved;
        if (target.Key is not { } key)
            throw new ArgumentException("The peer target is empty.", nameof(target));
        if (Raw.TryResolvePeer(key, out var peer))
            return peer;
        await Raw.RefreshDialogPeersAsync(cancellationToken).ConfigureAwait(false);
        if (Raw.TryResolvePeer(key, out peer))
            return peer;
        throw new PeerResolutionRequiredException(key);
    }

    private async ValueTask<InputChannelBase> ResolveChannelTargetAsync(PeerTarget target, CancellationToken cancellationToken)
    {
        if (target.ResolvedPeer is { } resolved)
            return ToInputChannel(resolved);
        if (target.Key is not { } key)
            throw new ArgumentException("The peer target is empty.", nameof(target));
        if (key.Kind != PeerKind.Channel)
            throw new ArgumentException($"Telegram {key.Kind} peer {key.Id} has no channel methods.", nameof(target));
        if (!Raw.TryResolvePeer(key, out var peer))
        {
            await Raw.RefreshDialogPeersAsync(cancellationToken).ConfigureAwait(false);
            if (!Raw.TryResolvePeer(key, out peer))
                throw new PeerResolutionRequiredException(key);
        }
        return ToInputChannel(peer);
    }

    private async ValueTask<InputUserBase> ResolveUserTargetAsync(PeerTarget target, CancellationToken cancellationToken) =>
        ToInputUser(await ResolveTargetAsync(target, cancellationToken).ConfigureAwait(false));

    internal static InputChannelBase ToInputChannel(InputPeerBase peer) => peer switch
    {
        InputPeerChannel channel => new InputChannel { ChannelId = channel.ChannelId, AccessHash = channel.AccessHash },
        InputPeerChannelFromMessage from => new InputChannelFromMessage
        {
            ChannelId = from.ChannelId,
            Peer = from.Peer,
            MsgId = from.MsgId,
        },
        _ => throw new ArgumentException("A channel input peer is required.", nameof(peer)),
    };

    internal static InputUserBase ToInputUser(InputPeerBase peer) => peer switch
    {
        InputPeerUser user => new InputUser { UserId = user.UserId, AccessHash = user.AccessHash },
        InputPeerUserFromMessage from => new InputUserFromMessage
        {
            UserId = from.UserId,
            Peer = from.Peer,
            MsgId = from.MsgId,
        },
        InputPeerSelf => new InputUserSelf(),
        _ => throw new ArgumentException("A user input peer is required.", nameof(peer)),
    };

    internal static InputReplyToBase? BuildReply(int? replyToMessageId, int? topMessageId)
    {
        if (replyToMessageId is null && topMessageId is null)
            return null;
        if (replyToMessageId is < 0)
            throw new ArgumentOutOfRangeException(nameof(replyToMessageId));
        if (topMessageId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(topMessageId));
        return new InputReplyToMessage
        {
            ReplyToMsgId = replyToMessageId ?? 0,
            TopMsgId = topMessageId,
        };
    }

    internal static int? ScheduleSeconds(DateTimeOffset? value, string parameterName)
    {
        if (value is not { } instant)
            return null;
        long seconds = instant.ToUnixTimeSeconds();
        if (seconds is <= 0 or > int.MaxValue)
            throw new ArgumentOutOfRangeException(parameterName, "The date is outside the Telegram date range.");
        return (int)seconds;
    }

    internal static int UnixSeconds(DateTimeOffset? value, string parameterName)
    {
        if (value is not { } instant)
            return 0;
        long seconds = instant.ToUnixTimeSeconds();
        if (seconds is < 0 or > int.MaxValue)
            throw new ArgumentOutOfRangeException(parameterName, "The date is outside the Telegram date range.");
        return (int)seconds;
    }

    internal static InputMediaPoll BuildPollMedia(PollDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        ArgumentException.ThrowIfNullOrWhiteSpace(draft.Question);
        if (draft.Answers is not { Count: >= 2 and <= 10 })
            throw new ArgumentException("A poll needs between 2 and 10 answers.", nameof(draft));
        var answers = draft.Answers;

        var usedOptions = new bool[256];
        var pollAnswers = new PollAnswerBase[answers.Count];
        Span<byte> optionBuffer = stackalloc byte[1];
        for (int i = 0; i < answers.Count; ++i)
        {
            string text = answers[i];
            if (string.IsNullOrWhiteSpace(text))
                throw new ArgumentException($"Poll answer {i} is empty.", nameof(draft));
            byte option;
            do
            {
                RandomNumberGenerator.Fill(optionBuffer);
                option = optionBuffer[0];
            } while (usedOptions[option]);
            usedOptions[option] = true;
            pollAnswers[i] = new PollAnswer
            {
                Text = new TextWithEntities { Text = text, Entities = [] },
                Option = [option],
            };
        }

        if (draft.Quiz && draft.MultipleChoice)
            throw new ArgumentException("A quiz cannot allow multiple answers.", nameof(draft));
        int[]? correctAnswers = null;
        if (draft.CorrectAnswers is { } correct)
        {
            if (!draft.Quiz)
                throw new ArgumentException("Correct answers are only valid for a quiz.", nameof(draft));
            if (correct.Count != 1)
                throw new ArgumentException("A quiz needs exactly one correct answer.", nameof(draft));
            correctAnswers = new int[correct.Count];
            for (int i = 0; i < correct.Count; ++i)
            {
                int index = correct[i];
                if (index < 0 || index >= answers.Count)
                    throw new ArgumentOutOfRangeException(nameof(draft), "A correct answer index is outside the answer list.");
                for (int previous = 0; previous < i; ++previous)
                {
                    if (correctAnswers[previous] == index)
                        throw new ArgumentException("A correct answer is listed twice.", nameof(draft));
                }
                correctAnswers[i] = index;
            }
        }
        else if (draft.Quiz)
        {
            throw new ArgumentException("A quiz needs a correct answer.", nameof(draft));
        }

        if (draft.SolutionEntities is { Length: > 0 } && string.IsNullOrEmpty(draft.Solution))
            throw new ArgumentException("Solution entities need solution text.", nameof(draft));
        if (!string.IsNullOrEmpty(draft.Solution) && !draft.Quiz)
            throw new ArgumentException("A poll solution is only valid for a quiz.", nameof(draft));

        int? closePeriod = null;
        int? closeDate = null;
        if (draft.CloseAfter is { } closeAfter)
        {
            double seconds = closeAfter.TotalSeconds;
            if (seconds is < 1 or > int.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(draft), "The poll close period must be positive.");
            closePeriod = (int)seconds;
        }
        if (draft.CloseAt is { } closeAt)
        {
            if (draft.CloseAfter is not null)
                throw new ArgumentException("A poll closes either after a period or at a time, not both.", nameof(draft));
            int seconds = UnixSeconds(closeAt, nameof(draft));
            if (seconds == 0)
                throw new ArgumentOutOfRangeException(nameof(draft), "The poll close time must be positive.");
            closeDate = seconds;
        }

        long pollId = draft.Id ?? CreateRandomId();
        if (pollId == 0)
            throw new ArgumentOutOfRangeException(nameof(draft), "A poll ID must be non-zero.");
        string? solution = string.IsNullOrEmpty(draft.Solution) ? null : draft.Solution;

        return new InputMediaPoll
        {
            Poll = new Poll
            {
                Id = pollId,
                Question = new TextWithEntities { Text = draft.Question, Entities = draft.QuestionEntities ?? [] },
                Answers = pollAnswers,
                PublicVoters = !draft.Anonymous,
                MultipleChoice = draft.MultipleChoice,
                Quiz = draft.Quiz,
                ShuffleAnswers = draft.ShuffleAnswers,
                HideResultsUntilClose = draft.HideResultsUntilClose,
                RevotingDisabled = draft.RevotingDisabled,
                ClosePeriod = closePeriod,
                CloseDate = closeDate,
            },
            CorrectAnswers = correctAnswers,
            Solution = solution,
            SolutionEntities = solution is null ? null : draft.SolutionEntities ?? [],
        };
    }

    private static int[] CopyIds(IReadOnlyList<int> ids, string parameterName, int maximum = 100)
    {
        ArgumentNullException.ThrowIfNull(ids);
        if (ids.Count < 1 || ids.Count > maximum)
            throw new ArgumentException($"Between 1 and {maximum} IDs are required.", parameterName);
        var copy = new int[ids.Count];
        for (int i = 0; i < copy.Length; ++i)
        {
            int id = ids[i];
            if (id <= 0)
                throw new ArgumentOutOfRangeException(parameterName, $"ID at index {i} must be positive.");
            copy[i] = id;
        }
        return copy;
    }

    private static byte[][] CopyOptions(IReadOnlyList<byte[]> options, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Count == 0)
            throw new ArgumentException("At least one poll option is required.", parameterName);
        var copy = new byte[options.Count][];
        for (int i = 0; i < copy.Length; ++i)
        {
            byte[] option = options[i];
            if (option is not { Length: > 0 })
                throw new ArgumentException($"Poll option at index {i} is empty.", parameterName);
            copy[i] = (byte[])option.Clone();
        }
        return copy;
    }
}
