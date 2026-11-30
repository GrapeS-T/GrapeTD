using GrapeTD.Api.Schema;

namespace GrapeTD.Client.Calls;

/// <summary>
/// Applies the documented partial-constructor merge rules for group call state. Version gating
/// itself lives in <see cref="CallManager"/>; these helpers only merge one accepted update.
/// </summary>
internal static class GroupCallMerge
{
    internal static GroupCall MergeCall(GroupCall cached, GroupCall incoming)
    {
        if (!incoming.Min)
            return incoming;

        return new GroupCall
        {
            // Mandatory fields may always be used from a min constructor.
            Id = incoming.Id,
            AccessHash = incoming.AccessHash,
            ParticipantsCount = incoming.ParticipantsCount,
            Version = incoming.Version,

            // Only the conditional fields explicitly allowed by the constructor documentation are
            // taken from a min constructor, and only when they are present.
            Conference = incoming.Conference || cached.Conference,
            RtmpStream = incoming.RtmpStream || cached.RtmpStream,
            ListenersHidden = incoming.ListenersHidden || cached.ListenersHidden,
            Title = incoming.Title ?? cached.Title,
            MessagesEnabled = incoming.MessagesEnabled || cached.MessagesEnabled,
            RecordStartDate = incoming.RecordStartDate ?? cached.RecordStartDate,
            RecordVideoActive = incoming.RecordVideoActive || cached.RecordVideoActive,
            ScheduleDate = incoming.ScheduleDate ?? cached.ScheduleDate,
            SendPaidMessagesStars = incoming.SendPaidMessagesStars ?? cached.SendPaidMessagesStars,

            // All remaining fields keep the cached values.
            JoinMuted = cached.JoinMuted,
            CanChangeJoinMuted = cached.CanChangeJoinMuted,
            JoinDateAsc = cached.JoinDateAsc,
            ScheduleStartSubscribed = cached.ScheduleStartSubscribed,
            CanStartVideo = cached.CanStartVideo,
            Creator = cached.Creator,
            CanChangeMessagesEnabled = cached.CanChangeMessagesEnabled,
            StreamDcId = cached.StreamDcId,
            UnmutedVideoCount = cached.UnmutedVideoCount,
            UnmutedVideoLimit = cached.UnmutedVideoLimit,
            InviteLink = cached.InviteLink,
            DefaultSendAs = cached.DefaultSendAs,
            Min = false,
        };
    }

    internal static GroupCallParticipant MergeParticipant(
        GroupCallParticipant cached,
        GroupCallParticipant incoming)
    {
        if (!incoming.Min)
            return incoming;

        bool volumeValid = incoming.VolumeByAdmin && cached.VolumeByAdmin;
        return new GroupCallParticipant
        {
            // Flags with true semantics are only applied when the min constructor carries them;
            // an absent flag is not evidence that the value became false.
            Muted = incoming.Muted || cached.Muted,
            Left = incoming.Left || cached.Left,
            CanSelfUnmute = incoming.CanSelfUnmute || cached.CanSelfUnmute,
            JustJoined = incoming.JustJoined || cached.JustJoined,
            Versioned = incoming.Versioned,
            Self = incoming.Self || cached.Self,
            VideoJoined = incoming.VideoJoined || cached.VideoJoined,

            Peer = incoming.Peer,
            Date = incoming.Date,
            Source = incoming.Source,

            // The constructor documentation gives explicit rules for these two fields.
            MutedByYou = cached.MutedByYou,
            VolumeByAdmin = incoming.VolumeByAdmin || cached.VolumeByAdmin,
            Volume = volumeValid ? incoming.Volume : cached.Volume,

            // Optional values are only replaced when present in the partial constructor.
            ActiveDate = incoming.ActiveDate ?? cached.ActiveDate,
            About = incoming.About ?? cached.About,
            RaiseHandRating = incoming.RaiseHandRating ?? cached.RaiseHandRating,
            Video = incoming.Video ?? cached.Video,
            Presentation = incoming.Presentation ?? cached.Presentation,
            PaidStarsTotal = incoming.PaidStarsTotal ?? cached.PaidStarsTotal,
            Min = false,
        };
    }
}
