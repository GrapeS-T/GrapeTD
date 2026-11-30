using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.Updates;

namespace GrapeTD.Tests;

internal static class ClientWorkflowVectors
{
    internal static void Run()
    {
        CheckPeerTarget();
        CheckReplyAndSchedule();
        CheckPollDraft();
        CheckMessageIdProjection();
        CheckCreatedPeerProjection();
        CheckDialogProjection();
        CheckParticipantAndJoinProjection();
    }

    private static void CheckPeerTarget()
    {
        var key = new PeerKey(PeerKind.Channel, 42);
        PeerTarget fromKey = key;
        Require(fromKey.Key == key, "A peer key was not retained.");
        Require(fromKey.ResolvedPeer is null, "A key target reported a resolved peer.");
        Require(fromKey.Kind == PeerKind.Channel, "A key target reported the wrong kind.");

        PeerTarget? optional = key;
        Require(optional is { } value && value.Key == key, "A key did not convert to a nullable target.");

        var channel = new InputPeerChannel { ChannelId = 42, AccessHash = 7 };
        PeerTarget fromPeer = channel;
        Require(ReferenceEquals(fromPeer.ResolvedPeer, channel), "An input peer was not retained.");
        Require(fromPeer.Key is null, "A resolved target reported a key.");
        Require(fromPeer.Kind == PeerKind.Channel, "A resolved target reported the wrong kind.");

        PeerTarget self = new InputPeerSelf();
        Require(self.Kind == PeerKind.User && self.ResolvedPeer is InputPeerSelf,
            "An inputPeerSelf target did not report a user.");

        OutgoingMessage message = new() { Text = "hi", SendAs = new InputPeerSelf() };
        Require(message.SendAs is { } sendAs && sendAs.ResolvedPeer is InputPeerSelf,
            "An input peer did not convert to an optional send-as target.");

        Require(Throws<ArgumentException>(() => _ = new PeerTarget(new InputPeerEmpty())),
            "An empty input peer was accepted.");
        Require(Throws<ArgumentOutOfRangeException>(() => _ = new PeerTarget(new PeerKey(PeerKind.User, 0))),
            "A zero peer ID was accepted.");
        Require(Throws<InvalidOperationException>(() => _ = default(PeerTarget).Kind),
            "An empty target reported a kind.");

        Require(TelegramClient.ToInputChannel(channel) is InputChannel { ChannelId: 42, AccessHash: 7 },
            "An input peer channel was not converted to inputChannel.");
        Require(TelegramClient.ToInputUser(new InputPeerUser { UserId = 3, AccessHash = 4 })
            is InputUser { UserId: 3, AccessHash: 4 }, "An input peer user was not converted to inputUser.");
        Require(Throws<ArgumentException>(() => TelegramClient.ToInputChannel(new InputPeerChat { ChatId = 1 })),
            "A basic chat was accepted as a channel.");
    }

    private static void CheckReplyAndSchedule()
    {
        Require(TelegramClient.BuildReply(null, null) is null, "An absent reply was created.");

        var reply = (InputReplyToMessage)TelegramClient.BuildReply(5, null)!;
        Require(reply.ReplyToMsgId == 5 && reply.TopMsgId is null, "A plain reply was built incorrectly.");

        var topic = (InputReplyToMessage)TelegramClient.BuildReply(null, 9)!;
        Require(topic.ReplyToMsgId == 0 && topic.TopMsgId == 9, "A forum topic send was built incorrectly.");

        Require(Throws<ArgumentOutOfRangeException>(() => TelegramClient.BuildReply(-1, null)),
            "A negative reply ID was accepted.");
        Require(Throws<ArgumentOutOfRangeException>(() => TelegramClient.BuildReply(null, 0)),
            "A zero topic ID was accepted.");

        Require(TelegramClient.ScheduleSeconds(null, "schedule") is null, "An absent schedule was created.");
        var epoch = DateTimeOffset.FromUnixTimeSeconds(0);
        Require(TelegramClient.ScheduleSeconds(epoch.AddMinutes(1), "schedule") == 60,
            "A scheduled time was converted incorrectly.");
        Require(Throws<ArgumentOutOfRangeException>(() => TelegramClient.ScheduleSeconds(epoch, "schedule")),
            "The Unix epoch was accepted as a schedule.");
    }

    private static void CheckPollDraft()
    {
        var media = TelegramClient.BuildPollMedia(new PollDraft
        {
            Question = "Pick one",
            Answers = ["A", "B"],
            Quiz = true,
            CorrectAnswers = [1],
            Solution = "B is correct",
        });
        Require(media.Poll.Quiz && media.Poll.Answers.Length == 2, "A quiz was not encoded.");
        Require(media.Poll.PublicVoters == false, "An anonymous poll became public.");
        Require(media.CorrectAnswers is [1], "Quiz correct answers were not preserved.");
        Require(media.Solution == "B is correct", "The quiz solution was dropped.");
        var wire = new byte[media.EncodedSize()];
        var writer = new GrapeTD.Tl.TlWriter(wire);
        media.Encode(ref writer);
        Require(InputMediaBase.Read(wire) is InputMediaPoll { Solution: "B is correct", SolutionEntities.Length: 0 },
            "A plain quiz explanation must be sent with its required empty entity vector.");
        var first = (PollAnswer)media.Poll.Answers[0];
        var second = (PollAnswer)media.Poll.Answers[1];
        Require(first.Option.Length == 1 && second.Option.Length == 1,
            "A poll answer option is not one byte.");
        Require(!first.Option.AsSpan().SequenceEqual(second.Option), "Poll answer options were not unique.");

        Require(Throws<ArgumentException>(() => TelegramClient.BuildPollMedia(new PollDraft
        {
            Question = "Q",
            Answers = ["A"],
        })), "A one-answer poll was accepted.");
        Require(Throws<ArgumentException>(() => TelegramClient.BuildPollMedia(new PollDraft
        {
            Question = "Q",
            Answers = ["A", "B"],
            Quiz = true,
        })), "A quiz without a correct answer was accepted.");
        Require(Throws<ArgumentException>(() => TelegramClient.BuildPollMedia(new PollDraft
        {
            Question = "Q",
            Answers = ["A", "B"],
            CorrectAnswers = [0],
        })), "Correct answers were accepted outside a quiz.");
        Require(Throws<ArgumentOutOfRangeException>(() => TelegramClient.BuildPollMedia(new PollDraft
        {
            Question = "Q",
            Answers = ["A", "B"],
            Quiz = true,
            CorrectAnswers = [2],
        })), "An out-of-range correct answer was accepted.");
    }

    private static void CheckMessageIdProjection()
    {
        Require(WorkflowProjection.FindMessageId(new UpdateShortSentMessage { Id = 7 }, 1) == 7,
            "A short sent message lost its ID.");
        var batch = new GrapeTD.Api.Schema.Updates
        {
            UpdatesValue = [new UpdateMessageID { RandomId = 5, Id = 9 }],
        };
        Require(WorkflowProjection.FindMessageId(batch, 5) == 9, "A random ID was not matched to a message ID.");
        Require(WorkflowProjection.FindMessageId(batch, 6) is null,
            "An unrelated random ID produced a message ID.");
        var shortUpdate = new UpdateShort { Update = new UpdateMessageID { RandomId = 3, Id = 4 } };
        Require(WorkflowProjection.FindMessageId(shortUpdate, 3) == 4,
            "A short update did not expose its message ID.");
    }

    private static void CheckCreatedPeerProjection()
    {
        var message = new Message
        {
            Id = 3,
            PeerId = new PeerChannel { ChannelId = 42 },
            Date = 7,
        };
        var updates = new GrapeTD.Api.Schema.Updates
        {
            UpdatesValue = [new UpdateNewChannelMessage { Message = message, Pts = 1, PtsCount = 1 }],
        };
        Require(WorkflowProjection.FindCreatedPeer(updates, PeerKind.Channel)
            == new PeerKey(PeerKind.Channel, 42), "A created channel was not found in the updates.");

        var chats = new GrapeTD.Api.Schema.Updates
        {
            Chats = [new Chat { Id = 55, Title = "Group", Photo = new ChatPhotoEmpty() }],
        };
        Require(WorkflowProjection.FindCreatedPeer(chats, PeerKind.Chat)
            == new PeerKey(PeerKind.Chat, 55), "A created basic group was not found in the entity table.");
        Require(WorkflowProjection.FindCreatedPeer(chats, PeerKind.Channel) is null,
            "A basic group matched a channel lookup.");
    }

    private static void CheckDialogProjection()
    {
        var user = new PeerKey(PeerKind.User, 1);
        var top = new Message { Id = 10, PeerId = new PeerUser { UserId = 1 }, Date = 1000 };
        var slice = new MessagesDialogsSlice
        {
            Count = 1,
            Dialogs = [new Dialog { Peer = new PeerUser { UserId = 1 }, TopMessage = 10 }],
            Messages = [top],
            Chats = [],
            Users = [new User { Id = 1 }],
        };
        var page = WorkflowProjection.Dialogs(slice);
        Require(page.Entries.Count == 1, "A dialog entry was dropped.");
        var entry = page.Entries[0];
        Require(entry.Peer == user && ReferenceEquals(entry.TopMessage, top),
            "A dialog peer or top message was projected incorrectly.");
        Require(entry.Target is null, "A dialog resolved a peer without a resolver.");
        Require(page.TotalCount == 1 && page.Next == new DialogOffset(1000, 10, user),
            "Dialog paging metadata was projected incorrectly.");

        var resolved = new InputPeerUser { UserId = 1, AccessHash = 9 };
        var resolvedPage = WorkflowProjection.Dialogs(slice, _ => resolved);
        Require(ReferenceEquals(resolvedPage.Entries[0].Target, resolved),
            "A dialog resolver did not populate the target.");

        var folder = new DialogFolder
        {
            Folder = new Folder { Id = 2, Title = "Work" },
            Peer = new PeerChannel { ChannelId = 2 },
            TopMessage = 0,
            UnreadMutedMessagesCount = 2,
            UnreadUnmutedMessagesCount = 3,
        };
        var folderPage = WorkflowProjection.Dialogs(new MessagesDialogs
        {
            Dialogs = [folder],
            Messages = [],
            Chats = [],
            Users = [],
        });
        Require(folderPage.Entries[0].Peer is null && folderPage.Entries[0].FolderId == 2,
            "A folder entry was exposed as a channel peer.");
        Require(folderPage.Entries[0].UnreadCount == 5, "Folder unread messages were not summed.");
        Require(folderPage.Next is null, "A complete dialog list offered a next page.");
        Require(Throws<InvalidDataException>(() => WorkflowProjection.Dialogs(
            new MessagesDialogsNotModified { Count = 1 })), "A not-modified dialog answer was accepted.");
        Require(Throws<InvalidDataException>(() => WorkflowProjection.MessagesOf(
            new MessagesMessagesNotModified { Count = 1 })), "A not-modified message answer was accepted.");
    }

    private static void CheckParticipantAndJoinProjection()
    {
        var participants = new ChannelsChannelParticipants
        {
            Count = 3,
            Participants = [new ChannelParticipant { UserId = 5, Date = 0 }],
            Chats = [],
            Users = [],
        };
        var page = WorkflowProjection.Participants(participants, 0, 1);
        Require(page.TotalCount == 3 && page.NextOffset == 1,
            "A participant page did not report its continuation.");
        var last = WorkflowProjection.Participants(participants, 2, 1);
        Require(last.NextOffset is null, "The last participant page offered a continuation.");

        var joined = WorkflowProjection.Join(new MessagesChatInviteJoinResultOk
        {
            Updates = new UpdateShort { Update = new UpdateMessageID { Id = 1, RandomId = 2 } },
        });
        Require(joined.Updates is not null && !joined.RequiresWebView,
            "A successful join lost its updates.");
        var web = WorkflowProjection.Join(new MessagesChatInviteJoinResultWebView
        {
            BotId = 5,
            QueryId = 6,
            Users = [],
        });
        Require(web.RequiresWebView && web.BotId == 5 && web.QueryId == 6,
            "A web-view join result was projected incorrectly.");
    }

    private static bool Throws<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }
}
