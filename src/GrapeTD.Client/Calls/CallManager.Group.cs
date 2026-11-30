using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client.Calls;

public sealed partial class CallManager
{
    private readonly Dictionary<long, GroupCallEntry> _groupCalls = [];

    /// <summary>Creates a video chat or live story associated with a group or channel.</summary>
    public async ValueTask<GroupCallInfo> CreateGroupCallAsync(InputPeerBase peer, string? title = null,
        bool rtmpStream = false, int? scheduleDate = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        EnsureActive();
        if (title is { Length: > 128 })
            throw new ArgumentException("Group call title exceeds 128 characters.", nameof(title));
        if (scheduleDate is <= 0)
            throw new ArgumentOutOfRangeException(nameof(scheduleDate));

        var updates = await InvokeMutationAsync(new PhoneCreateGroupCall
        {
            Peer = peer,
            RandomId = CreateRandomId(),
            Title = string.IsNullOrWhiteSpace(title) ? null : title,
            ScheduleDate = scheduleDate,
            RtmpStream = rtmpStream,
        }, timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);

        long? callId = FindGroupCallId(updates);
        if (callId is null)
            throw new CallProtocolException("phone.createGroupCall did not return an updateGroupCall.");
        return GetGroupSnapshot(callId.Value);
    }

    /// <summary>Fetches and caches authoritative group call state and a participant page.</summary>
    public async ValueTask<GroupCallInfo> GetGroupCallAsync(InputGroupCallBase call, int limit = 20,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(call);
        EnsureActive();
        if (limit is < 1 or > 1000)
            throw new ArgumentOutOfRangeException(nameof(limit));

        var result = await InvokeReadAsync(new PhoneGetGroupCall
        {
            Call = call,
            Limit = limit,
        }, timeout, cancellationToken).ConfigureAwait(false);
        _client.MergeCallPeers(result.Users, result.Chats);

        IGroupCallMediaSession? main = null;
        IGroupCallMediaSession? presentation = null;
        long callId;
        lock (_gate)
        {
            callId = GroupCallId(result.Call)
                ?? throw new CallProtocolException("phone.getGroupCall returned a call without an id.");
            var entry = EnsureGroupEntryLocked(result.Call, callId, force: true);
            (main, presentation) = ApplyGroupSnapshotLocked(entry, result.Call, result.Participants);
        }
        DisposeGroupSessions(main, presentation);
        RequestGroupVideoSync(callId);
        return GetGroupSnapshot(callId);
    }

    /// <summary>Refetches a group call after a version gap or a lost update episode.</summary>
    public async ValueTask<GroupCallInfo> RefreshGroupCallAsync(long callId, int limit = 20,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        return await GetGroupCallAsync(input, limit, timeout, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Fetches one participant page. The update-driven participant cache is not replaced by a page.</summary>
    public async ValueTask<PhoneGroupParticipants> GetGroupParticipantsAsync(long callId,
        InputPeerBase[]? ids = null, int[]? sources = null, string offset = "", int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        if (limit is < 1 or > 1000)
            throw new ArgumentOutOfRangeException(nameof(limit));
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var result = await InvokeReadAsync(new PhoneGetGroupParticipants
        {
            Call = input,
            Ids = ids ?? [],
            Sources = sources ?? [],
            Offset = offset,
            Limit = limit,
        }, timeout, cancellationToken).ConfigureAwait(false);
        _client.MergeCallPeers(result.Users, result.Chats);
        return result;
    }

    /// <summary>Returns the peers on whose behalf the current user may join a group call.</summary>
    public async ValueTask<PhoneJoinAsPeers> GetJoinAsAsync(InputPeerBase peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        EnsureActive();
        var result = await InvokeReadAsync(new PhoneGetGroupCallJoinAs { Peer = peer }, timeout, cancellationToken)
            .ConfigureAwait(false);
        _client.MergeCallPeers(result.Users, result.Chats);
        return result;
    }

    /// <summary>
    /// Joins a group call. The application-supplied media engine generates the join payload and
    /// receives the server transport params from <c>updateGroupCallConnection</c>.
    /// </summary>
    public ValueTask<GroupCallInfo> JoinGroupCallAsync(long callId, InputPeerBase joinAs,
        bool muted = false, bool videoStopped = false, string? inviteHash = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        JoinGroupCallCoreAsync(callId, joinAs, muted, videoStopped, inviteHash, false, timeout, cancellationToken);

    /// <summary>Rejoins a group call after its media session has failed, using a fresh join payload.</summary>
    public ValueTask<GroupCallInfo> RejoinGroupCallAsync(long callId, InputPeerBase joinAs,
        bool muted = false, bool videoStopped = false, string? inviteHash = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        JoinGroupCallCoreAsync(callId, joinAs, muted, videoStopped, inviteHash, true, timeout, cancellationToken);

    private async ValueTask<GroupCallInfo> JoinGroupCallCoreAsync(long callId, InputPeerBase joinAs,
        bool muted, bool videoStopped, string? inviteHash, bool rejoin, TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(joinAs);
        EnsureActive();
        ICallMediaEngine engine = _mediaEngine ?? throw new CallMediaUnavailableException(
            "Joining a group call requires an ICallMediaEngine: Telegram join params are generated by the media stack.");
        GroupCallEntry entry;
        InputGroupCall input;
        bool rtmpStream;
        var attempt = new object();
        IGroupCallMediaSession? previous;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_groupCalls.TryGetValue(callId, out entry!))
                throw new CallNotFoundException(callId);
            if (entry.Call is GroupCallDiscarded)
                throw new CallStateException("The group call has ended.");
            if (entry.Call is not GroupCall groupCall)
                throw new CallStateException("Group call state is not available yet.");
            if (groupCall.Conference)
                throw new CallNotSupportedException(
                    "Conference calls require the E2E blockchain protocol, which GrapeTD does not implement.");
            if (entry.Joining || (!rejoin && entry.Joined))
                throw new CallStateException("This account is already joined or joining the group call.");
            if (rejoin && (!entry.Joined || entry.MediaState != CallMediaState.Failed))
                throw new CallStateException("Rejoining requires a group call with failed media.");
            previous = entry.Media;
            entry.Media = null;
            entry.MediaAttempt = attempt;
            entry.Joining = true;
            entry.TransportPumpRunning = false;
            entry.MainTransportApplied = false;
            entry.VideoApplied = null;
            entry.VideoPumpRunning = false;
            entry.PendingTransport = null;
            entry.PendingPresentationTransport = null;
            entry.PresentationJoined = false;
            entry.PresentationJoining = false;
            entry.PresentationMediaState = CallMediaState.Closed;
            rtmpStream = groupCall.RtmpStream;
            input = InputGroupCall(entry);
        }

        IGroupCallMediaSession? unattached = null;
        try
        {
            if (previous is not null)
                await previous.DisposeAsync().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                unattached = await engine.CreateGroupCallAsync(new GroupCallMediaRequest
                {
                    CallId = callId,
                    Video = !videoStopped,
                    RtmpStream = rtmpStream,
                    ReportStateAsync = (state, error) => ReportGroupMediaStateAsync(callId, attempt, state, error),
                    ReportPresentationStateAsync = (state, error) =>
                        ReportGroupPresentationStateAsync(callId, attempt, state, error),
                }, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (error is not (CallException or OperationCanceledException))
            {
                throw new CallMediaUnavailableException(
                    $"The media engine could not create a group call session: {error.Message}");
            }

            var payload = await unattached.PrepareJoinAsync(new GroupCallJoinOptions
            {
                Muted = muted,
                VideoStopped = videoStopped,
            }, cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!entry.Joining || !ReferenceEquals(entry.MediaAttempt, attempt))
                    throw new CallStateException("The group call ended or was left while preparing to join.");
                entry.Media = unattached;
                unattached = null;
                entry.MediaState = CallMediaState.Starting;
                entry.MediaError = null;
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(GroupEvent(entry, GroupCallChange.State));
            }
            var updates = await InvokeMutationAsync(new PhoneJoinGroupCall
            {
                Call = input,
                JoinAs = joinAs,
                Muted = muted,
                VideoStopped = videoStopped,
                InviteHash = inviteHash,
                Params = new DataJSON { Data = payload.Json },
            }, timeout, cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                if (entry.Joining && ReferenceEquals(entry.MediaAttempt, attempt))
                {
                    // The server registers this transport by its join payload, not by a participant snapshot.
                    entry.JoinSource = payload.AudioSource;
                    entry.SelfSource = 0;
                }
            }
            ApplyUpdates(updates, (callId, attempt, false));

            bool refresh;
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!entry.Joining || !ReferenceEquals(entry.MediaAttempt, attempt))
                    throw new CallStateException("The group call ended or was left while joining.");
                entry.Joining = false;
                entry.Joined = true;
                entry.UpdatedAt = _time.GetUtcNow();
                refresh = rejoin || ActiveGroupSource(entry) == 0;
                if (string.IsNullOrWhiteSpace(entry.PendingTransport))
                    SetGroupMediaStateLocked(entry, CallMediaState.Failed,
                        "phone.joinGroupCall did not return main connection parameters.");
                EmitLocked(GroupEvent(entry, GroupCallChange.State));
            }
            StartTransportPumpIfNeeded(callId);
            if (refresh)
            {
                try
                {
                    await GetGroupCallAsync(input, 20, timeout, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception error)
                {
                    ReportWarning(callId,
                        $"Joined the group call but could not read the self source: {error.Message}");
                }
            }
            return GetGroupSnapshot(callId);
        }
        catch
        {
            lock (_gate)
            {
                if (!_disposed && entry.Joining && ReferenceEquals(entry.MediaAttempt, attempt))
                {
                    entry.Joining = false;
                    unattached ??= entry.Media;
                    entry.Media = null;
                    entry.MediaAttempt = null;
                    entry.TransportPumpRunning = false;
                    entry.MainTransportApplied = false;
                    entry.VideoApplied = null;
                    entry.VideoPumpRunning = false;
                    entry.PendingTransport = null;
                    entry.PendingPresentationTransport = null;
                    entry.MediaState = entry.Joined ? CallMediaState.Failed : CallMediaState.Closed;
                    entry.UpdatedAt = _time.GetUtcNow();
                    EmitLocked(GroupEvent(entry, GroupCallChange.State));
                }
            }
            if (unattached is not null)
                await unattached.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Leaves a joined group call. The media session is always disposed locally.</summary>
    public async ValueTask<GroupCallInfo> LeaveGroupCallAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        int source;
        IGroupCallMediaSession? session;
        IGroupCallMediaSession? presentation;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            if (!entry.Joined && !entry.Joining)
                throw new CallStateException("The group call is not joined.");
            input = InputGroupCall(entry);
            source = ActiveGroupSource(entry);
            session = entry.Media;
            presentation = entry.PresentationMedia;
            entry.Joined = false;
            entry.SelfSource = 0;
            entry.JoinSource = 0;
            entry.Joining = false;
            entry.PresentationJoined = false;
            entry.Media = null;
            entry.MediaAttempt = null;
            entry.TransportPumpRunning = false;
            entry.MainTransportApplied = false;
            entry.VideoApplied = null;
            entry.VideoPumpRunning = false;
            entry.PresentationMedia = null;
            entry.MediaState = CallMediaState.Closed;
            entry.PresentationMediaState = CallMediaState.Closed;
            entry.PendingTransport = null;
            entry.PendingPresentationTransport = null;
            entry.UpdatedAt = _time.GetUtcNow();
            EmitLocked(GroupEvent(entry, GroupCallChange.State));
        }
        DisposeGroupSessions(session, presentation);
        try
        {
            var updates = await InvokeMutationAsync(new PhoneLeaveGroupCall
            {
                Call = input,
                Source = source,
            }, timeout, cancellationToken).ConfigureAwait(false);
            ApplyUpdates(updates);
        }
        catch (Exception error)
        {
            ReportWarning(callId, $"phone.leaveGroupCall failed after local media shutdown: {error.Message}");
            throw;
        }
        return GetGroupSnapshot(callId);
    }

    /// <summary>Ends a group call for everyone (admin/creator only).</summary>
    public async ValueTask<UpdatesBase> DiscardGroupCallAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneDiscardGroupCall { Call = input },
            timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        IGroupCallMediaSession? main = null;
        IGroupCallMediaSession? presentation = null;
        lock (_gate)
        {
            if (_groupCalls.TryGetValue(callId, out var entry) && entry.Call is not GroupCallDiscarded)
            {
                var ended = new GroupCallDiscarded { Id = entry.Id, AccessHash = entry.AccessHash, Duration = 0 };
                (main, presentation) = EndGroupLocked(entry, ended);
            }
        }
        DisposeGroupSessions(main, presentation);
        return updates;
    }

    /// <summary>Invites users to a group call.</summary>
    public async ValueTask<UpdatesBase> InviteAsync(long callId, InputUserBase[] users,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(users);
        if (users.Length == 0)
            throw new ArgumentException("At least one user is required.", nameof(users));
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneInviteToGroupCall
        {
            Call = input,
            Users = users,
        }, timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        return updates;
    }

    /// <summary>Exports a video chat deep link.</summary>
    public async ValueTask<string> ExportInviteAsync(long callId, bool canSelfUnmute = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var result = await InvokeReadAsync(new PhoneExportGroupCallInvite
        {
            Call = input,
            CanSelfUnmute = canSelfUnmute,
        }, timeout, cancellationToken).ConfigureAwait(false);
        return result.Link;
    }

    /// <summary>Changes group call settings such as join-muted or in-call messages.</summary>
    public async ValueTask<UpdatesBase> ToggleSettingsAsync(long callId, bool? joinMuted = null,
        bool? messagesEnabled = null, long? sendPaidMessagesStars = null, bool resetInviteHash = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneToggleGroupCallSettings
        {
            Call = input,
            JoinMuted = joinMuted,
            MessagesEnabled = messagesEnabled,
            SendPaidMessagesStars = sendPaidMessagesStars,
            ResetInviteHash = resetInviteHash,
        }, timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        return updates;
    }

    /// <summary>Changes a group call title (video chats and live stories only).</summary>
    public async ValueTask<UpdatesBase> EditTitleAsync(long callId, string title,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        if (title.Length > 128)
            throw new ArgumentException("Group call title exceeds 128 characters.", nameof(title));
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneEditGroupCallTitle
        {
            Call = input,
            Title = title,
        }, timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        return updates;
    }

    /// <summary>Edits one participant's mute/volume/raise-hand/video state.</summary>
    public async ValueTask<UpdatesBase> EditParticipantAsync(long callId, InputPeerBase participant,
        bool? muted = null, int? volume = null, bool? raiseHand = null, bool? videoStopped = null,
        bool? videoPaused = null, bool? presentationPaused = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(participant);
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneEditGroupCallParticipant
        {
            Call = input,
            Participant = participant,
            Muted = muted,
            Volume = volume,
            RaiseHand = raiseHand,
            VideoStopped = videoStopped,
            VideoPaused = videoPaused,
            PresentationPaused = presentationPaused,
        }, timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        return updates;
    }

    /// <summary>Mutes or unmutes the local participant and, when present, the media session.</summary>
    public async ValueTask<UpdatesBase> SetMutedAsync(long callId, bool muted, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        IGroupCallMediaSession? session;
        var updates = await EditParticipantAsync(callId, new InputPeerSelf(), muted: muted,
            timeout: timeout, cancellationToken: cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            _groupCalls.TryGetValue(callId, out var entry);
            session = entry?.Media;
        }
        if (session is not null)
            await session.SetMutedAsync(muted, cancellationToken).ConfigureAwait(false);
        return updates;
    }

    /// <summary>Stops or starts local video and updates the server participant flags.</summary>
    public async ValueTask<UpdatesBase> SetVideoStoppedAsync(long callId, bool stopped,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        IGroupCallMediaSession? session;
        var updates = await EditParticipantAsync(callId, new InputPeerSelf(), videoStopped: stopped,
            timeout: timeout, cancellationToken: cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            _groupCalls.TryGetValue(callId, out var entry);
            session = entry?.Media;
        }
        if (session is not null)
            await session.SetVideoEnabledAsync(!stopped, cancellationToken).ConfigureAwait(false);
        return updates;
    }

    /// <summary>Raises or lowers the local hand.</summary>
    public ValueTask<UpdatesBase> SetRaiseHandAsync(long callId, bool raised, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        EditParticipantAsync(callId, new InputPeerSelf(), raiseHand: raised, timeout: timeout,
            cancellationToken: cancellationToken);

    /// <summary>Starts screen sharing (presentation) through the media engine and Telegram.</summary>
    public async ValueTask<UpdatesBase> JoinPresentationAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        IGroupCallMediaSession session;
        object attempt;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            if (!entry.Joined || entry.Joining || entry.MediaState == CallMediaState.Failed ||
                entry.PresentationJoined || entry.PresentationJoining)
                throw new CallStateException("Screen sharing requires a joined group call without an active or pending presentation.");
            session = entry.Media ?? throw new CallMediaUnavailableException(
                "Screen sharing requires an attached group call media session.");
            attempt = entry.MediaAttempt!;
            input = InputGroupCall(entry);
            entry.PresentationJoining = true;
        }
        bool prepared = false;
        bool joined = false;
        try
        {
            GroupCallJoinPayload payload = await session.PreparePresentationJoinAsync(cancellationToken)
                .ConfigureAwait(false);
            prepared = true;
            var updates = await InvokeMutationAsync(new PhoneJoinGroupCallPresentation
            {
                Call = input,
                Params = new DataJSON { Data = payload.Json },
            }, timeout, cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                if (!_groupCalls.TryGetValue(callId, out var entry) || !ReferenceEquals(entry.MediaAttempt, attempt))
                    throw new CallStateException("The group media session changed while joining the presentation.");
                joined = entry.PresentationJoined = true;
                entry.PresentationMediaState = CallMediaState.Starting;
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(GroupEvent(entry, GroupCallChange.State));
            }
            ApplyUpdates(updates, (callId, attempt, true));
            lock (_gate)
            {
                if (_groupCalls.TryGetValue(callId, out var entry) && ReferenceEquals(entry.MediaAttempt, attempt) &&
                    entry.PresentationJoined && entry.PendingPresentationTransport is null)
                    SetGroupPresentationStateLocked(entry, CallMediaState.Failed,
                        "phone.joinGroupCallPresentation did not return presentation connection parameters.");
            }
            return updates;
        }
        finally
        {
            try
            {
                if (prepared && !joined)
                    await session.StopPresentationAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                ReportWarning(callId, $"Cleaning up a failed presentation join failed: {error.Message}");
            }
            finally
            {
                lock (_gate)
                {
                    if (_groupCalls.TryGetValue(callId, out var entry) && ReferenceEquals(entry.MediaAttempt, attempt))
                        entry.PresentationJoining = false;
                }
                StartTransportPumpIfNeeded(callId);
            }
        }
    }

    /// <summary>Stops screen sharing.</summary>
    public async ValueTask<UpdatesBase> LeavePresentationAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        IGroupCallMediaSession session;
        object attempt;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            if (!entry.PresentationJoined || entry.PresentationJoining)
                throw new CallStateException("No completed presentation join is active for this group call.");
            session = entry.Media ?? throw new CallMediaUnavailableException(
                "Screen sharing requires an attached group call media session.");
            attempt = entry.MediaAttempt!;
            input = InputGroupCall(entry);
            entry.PresentationJoining = true;
            entry.PendingPresentationTransport = null;
        }
        bool stopped = false;
        try
        {
            await session.StopPresentationAsync(cancellationToken).ConfigureAwait(false);
            stopped = true;
            var updates = await InvokeMutationAsync(new PhoneLeaveGroupCallPresentation
            {
                Call = input,
            }, timeout, cancellationToken).ConfigureAwait(false);
            ApplyUpdates(updates);
            return updates;
        }
        finally
        {
            lock (_gate)
            {
                if (_groupCalls.TryGetValue(callId, out var entry) && ReferenceEquals(entry.MediaAttempt, attempt))
                {
                    entry.PresentationJoining = false;
                    if (stopped)
                    {
                        entry.PresentationJoined = false;
                        entry.PresentationMediaState = CallMediaState.Closed;
                        entry.UpdatedAt = _time.GetUtcNow();
                        EmitLocked(GroupEvent(entry, GroupCallChange.State));
                    }
                }
            }
        }
    }

    /// <summary>Starts a scheduled group call (admin).</summary>
    public async ValueTask<UpdatesBase> StartScheduledAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneStartScheduledGroupCall { Call = input },
            timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        return updates;
    }

    /// <summary>Subscribes to or unsubscribes from a scheduled group call.</summary>
    public async ValueTask<UpdatesBase> ToggleStartSubscriptionAsync(long callId, bool subscribed,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputGroupCall input;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            input = InputGroupCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneToggleGroupCallStartSubscription
        {
            Call = input,
            Subscribed = subscribed,
        }, timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        return updates;
    }

    private void ApplyGroupCall(UpdateGroupCall update)
    {
        if (update.Call is GroupCallDiscarded discarded)
        {
            IGroupCallMediaSession? main = null;
            IGroupCallMediaSession? presentation = null;
            lock (_gate)
            {
                if (_groupCalls.TryGetValue(discarded.Id, out var entry) && entry.Call is not GroupCallDiscarded)
                {
                    (main, presentation) = EndGroupLocked(entry, discarded);
                }
            }
            DisposeGroupSessions(main, presentation);
            return;
        }

        if (update.Call is not GroupCall incoming)
            return;

        bool scheduleRefresh = false;
        lock (_gate)
        {
            if (incoming.Min && !_groupCalls.ContainsKey(incoming.Id))
                return;
            GroupCallEntry? entry = GetOrCreateGroupEntryLocked(incoming);
            if (entry is null)
                return;
            if (entry.Call is GroupCallDiscarded)
                return;

            if (entry.Call is null)
            {
                if (incoming.Min)
                    return;
                entry.Call = incoming;
                entry.Version = incoming.Version;
                entry.AccessHash = incoming.AccessHash;
                entry.ParticipantsSeeded = false;
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(GroupEvent(entry, GroupCallChange.State));
                return;
            }

            int cachedVersion = entry.Version;
            if (incoming.Version < cachedVersion + 1)
                return;
            if (incoming.Version == cachedVersion + 1)
            {
                entry.Call = incoming.Min
                    ? GroupCallMerge.MergeCall((GroupCall)entry.Call, incoming)
                    : incoming;
                entry.Version = incoming.Version;
                entry.AccessHash = incoming.AccessHash;
                ResolveGroupRefreshLocked(entry, snapshot: false);
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(GroupEvent(entry, GroupCallChange.State));
                return;
            }

            entry.GapTarget = Math.Max(entry.GapTarget, incoming.Version);
            scheduleRefresh = true;
        }
        if (scheduleRefresh)
            ScheduleGroupRefresh(incoming.Id, "A group call version gap was detected.", versionGap: true);
    }

    private void ApplyGroupParticipants(UpdateGroupCallParticipants update)
    {
        long callId = GroupCallId(update.Call);
        if (callId == 0)
            return;

        bool scheduleRefresh = false;
        IGroupCallMediaSession? main = null;
        IGroupCallMediaSession? presentation = null;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry) || entry.Call is not GroupCall)
                return;

            bool versioned = update.Participants.Any(static participant =>
                participant.Versioned || participant.Left || participant.JustJoined);
            if (!versioned)
            {
                (main, presentation) = ApplyParticipantsLocked(entry, update.Participants);
                entry.ParticipantsSeeded = true;
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(GroupEvent(entry, GroupCallChange.Participants));
            }
            else if (update.Version < entry.Version)
            {
                return;
            }
            else if (update.Version == entry.Version)
            {
                if (entry.ParticipantsSeeded)
                    return;
                (main, presentation) = ApplyParticipantsLocked(entry, update.Participants);
                entry.ParticipantsSeeded = true;
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(GroupEvent(entry, GroupCallChange.Participants));
            }
            else if (update.Version == entry.Version + 1)
            {
                (main, presentation) = ApplyParticipantsLocked(entry, update.Participants);
                entry.Version = update.Version;
                entry.ParticipantsSeeded = true;
                ResolveGroupRefreshLocked(entry, snapshot: false);
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(GroupEvent(entry, GroupCallChange.Participants));
            }
            else
            {
                entry.GapTarget = Math.Max(entry.GapTarget, update.Version);
                scheduleRefresh = true;
            }
        }
        DisposeGroupSessions(main, presentation);
        if (!scheduleRefresh)
            RequestGroupVideoSync(callId);
        else
            ScheduleGroupRefresh(callId, "A group call participant version gap was detected.", versionGap: true);
    }

    private (IGroupCallMediaSession? Main, IGroupCallMediaSession? Presentation) ApplyParticipantsLocked(
        GroupCallEntry entry, GroupCallParticipant[] participants)
    {
        IGroupCallMediaSession? disposeMain = null;
        IGroupCallMediaSession? disposePresentation = null;
        bool selfLeft = false;
        foreach (var participant in participants)
        {
            PeerKey key = RawAccountClient.PeerIdentity(participant.Peer);
            if (participant.Left && participant.Self && participant.Source != 0 &&
                entry.JoinSource != 0 && participant.Source != entry.JoinSource)
                continue;
            if (participant.Left)
            {
                entry.Participants.Remove(key);
                entry.ParticipantOrder.Remove(key);
                if (participant.Self && (entry.Joined || entry.Joining))
                {
                    selfLeft = true;
                    entry.Joined = false;
                    entry.SelfSource = 0;
                    entry.JoinSource = 0;
                    entry.Joining = false;
                    entry.PresentationJoined = false;
                    disposeMain = entry.Media;
                    disposePresentation = entry.PresentationMedia;
                    entry.Media = null;
                    entry.MediaAttempt = null;
                    entry.TransportPumpRunning = false;
                    entry.MainTransportApplied = false;
                    entry.VideoApplied = null;
                    entry.VideoPumpRunning = false;
                    entry.PresentationMedia = null;
                    entry.MediaState = CallMediaState.Closed;
                    entry.PresentationMediaState = CallMediaState.Closed;
                    entry.PendingTransport = null;
                    entry.PendingPresentationTransport = null;
                }
                continue;
            }

            GroupCallParticipant value = participant;
            if (participant.Min)
            {
                if (!entry.Participants.TryGetValue(key, out var cached))
                    continue;
                value = GroupCallMerge.MergeParticipant(cached, participant);
            }
            if (!entry.Participants.ContainsKey(key))
                entry.ParticipantOrder.Add(key);
            entry.Participants[key] = value;

            if (participant.Self)
            {
                if (participant.Source != 0)
                    entry.SelfSource = participant.Source;
                entry.SelfMuted = participant.Muted;
                entry.SelfVideoJoined = participant.VideoJoined;
            }
        }
        if (selfLeft)
        {
            entry.UpdatedAt = _time.GetUtcNow();
            EmitLocked(GroupEvent(entry, GroupCallChange.State));
        }
        return (disposeMain, disposePresentation);
    }

    private void ApplyGroupConnection(UpdateGroupCallConnection update, long callId, object attempt)
    {
        lock (_gate)
        {
            // The update has no call ID. Only the matching join RPC can identify its owner.
            if (!_groupCalls.TryGetValue(callId, out var entry) || !ReferenceEquals(entry.MediaAttempt, attempt) ||
                string.IsNullOrWhiteSpace(update.Params.Data) || (update.Presentation && !entry.PresentationJoined))
                return;
            if (update.Presentation)
            {
                entry.PendingPresentationTransport = update.Params.Data;
            }
            else
            {
                entry.PendingTransport = update.Params.Data;
                entry.MainTransportApplied = false;
                // A new transport resets the engine's remote sources; the full set is re-sent
                // after the parameters are applied.
                entry.VideoEpoch++;
                entry.VideoApplied = null;
            }
            entry.UpdatedAt = _time.GetUtcNow();
            EmitLocked(GroupEvent(entry, GroupCallChange.Connection));
        }
    }

    private void ApplyGroupChainBlocks(UpdateGroupCallChainBlocks update)
    {
        long callId = GroupCallId(update.Call);
        if (callId == 0)
            return;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry) || entry.ChainWarningIssued)
                return;
            entry.ChainWarningIssued = true;
            EmitLocked(new CallWarning
            {
                Sequence = NextSequence(),
                Timestamp = _time.GetUtcNow(),
                CallId = callId,
                Message = "Conference E2E chain blocks are not implemented; call media cannot be verified by this client.",
            });
        }
    }

    private void StartTransportPumpIfNeeded(long callId)
    {
        IGroupCallMediaSession session;
        object attempt;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry) || !entry.Joined || entry.Joining || entry.Media is null ||
                entry.MediaState == CallMediaState.Failed || entry.TransportPumpRunning ||
                (entry.PendingTransport is null && (entry.PresentationJoining || entry.PendingPresentationTransport is null)) ||
                entry.MediaAttempt is not { } currentAttempt)
                return;
            entry.TransportPumpRunning = true;
            session = entry.Media;
            attempt = currentAttempt;
        }

        RunBackground(async cancellationToken =>
        {
            try
            {
                while (true)
                {
                    string? json = null;
                    bool presentation = false;
                    lock (_gate)
                    {
                        if (!_groupCalls.TryGetValue(callId, out var entry) ||
                            !ReferenceEquals(entry.MediaAttempt, attempt) || entry.MediaState == CallMediaState.Failed)
                            break;
                        if (entry.PendingTransport is { } main)
                        {
                            json = main;
                            entry.PendingTransport = null;
                        }
                        else if (!entry.PresentationJoining && entry.PendingPresentationTransport is { } share)
                        {
                            json = share;
                            presentation = true;
                            entry.PendingPresentationTransport = null;
                        }
                    }
                    if (json is null)
                        break;
                    try
                    {
                        await session.ApplyServerTransportAsync(json, presentation, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (Exception error)
                    {
                        lock (_gate)
                        {
                            if (_groupCalls.TryGetValue(callId, out var entry) &&
                                ReferenceEquals(entry.MediaAttempt, attempt))
                            {
                                string message = $"Applying group call transport failed: {error.Message}";
                                if (!presentation)
                                    SetGroupMediaStateLocked(entry, CallMediaState.Failed, message);
                                else if (entry.PresentationJoined)
                                    SetGroupPresentationStateLocked(entry, CallMediaState.Failed, message);
                            }
                        }
                        break;
                    }
                    if (!presentation)
                    {
                        lock (_gate)
                        {
                            if (_groupCalls.TryGetValue(callId, out var entry) &&
                                ReferenceEquals(entry.MediaAttempt, attempt))
                                entry.MainTransportApplied = true;
                        }
                        RequestGroupVideoSync(callId);
                    }
                }
            }
            finally
            {
                bool restart;
                lock (_gate)
                {
                    if (_groupCalls.TryGetValue(callId, out var entry) && ReferenceEquals(entry.MediaAttempt, attempt))
                    {
                        entry.TransportPumpRunning = false;
                        restart = entry.Media is not null && entry.MediaState != CallMediaState.Failed &&
                            (entry.PendingTransport is not null ||
                                (!entry.PresentationJoining && entry.PendingPresentationTransport is not null));
                    }
                    else
                    {
                        restart = false;
                    }
                }
                if (restart)
                    StartTransportPumpIfNeeded(callId);
            }
        });
    }

    /// <summary>
    /// Starts the coalesced video synchronization pump when the attached session opted in to
    /// remote video. Repeated participant or transport changes collapse into one running pump;
    /// the pump always reconciles against the complete cached participant set.
    /// </summary>
    private void RequestGroupVideoSync(long callId)
    {
        IGroupCallVideoReceiver receiver;
        object attempt;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                return;
            entry.VideoRevision++;
            if (!entry.Joined || entry.Joining || !entry.MainTransportApplied ||
                entry.MediaState == CallMediaState.Failed ||
                entry.MediaAttempt is not { } currentAttempt ||
                entry.Media is not IGroupCallVideoReceiver candidate)
                return;
            if (!candidate.ReceivesVideo)
            {
                // Without the opt-in nothing is reconciled; a later opt-in must resend the
                // complete set rather than trust a stale applied snapshot.
                entry.VideoApplied = null;
                return;
            }
            if (entry.VideoPumpRunning || CaptureGroupVideoTracksLocked(entry) is null)
                return;
            entry.VideoPumpRunning = true;
            receiver = candidate;
            attempt = currentAttempt;
        }

        RunBackground(async cancellationToken =>
        {
            bool failed = false;
            int seenRevision = 0;
            try
            {
                while (true)
                {
                    List<GroupCallVideoTrack>? desired;
                    int epoch;
                    lock (_gate)
                    {
                        if (!_groupCalls.TryGetValue(callId, out var entry) ||
                            !ReferenceEquals(entry.MediaAttempt, attempt) ||
                            !ReferenceEquals(entry.Media, receiver) || !entry.Joined ||
                            !entry.MainTransportApplied || entry.MediaState == CallMediaState.Failed ||
                            !receiver.ReceivesVideo)
                            break;
                        desired = CaptureGroupVideoTracksLocked(entry);
                        epoch = entry.VideoEpoch;
                        seenRevision = entry.VideoRevision;
                    }
                    if (desired is null)
                        break;
                    try
                    {
                        await receiver.SynchronizeVideoTracksAsync(desired, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (Exception error)
                    {
                        failed = true;
                        lock (_gate)
                        {
                            if (_groupCalls.TryGetValue(callId, out var entry) &&
                                ReferenceEquals(entry.MediaAttempt, attempt))
                            {
                                entry.VideoApplied = null;
                                entry.VideoEpoch++;
                            }
                        }
                        ReportWarning(callId, $"Synchronizing received group video failed: {error.Message}");
                        break;
                    }
                    lock (_gate)
                    {
                        if (!_groupCalls.TryGetValue(callId, out var entry) ||
                            !ReferenceEquals(entry.MediaAttempt, attempt) ||
                            !ReferenceEquals(entry.Media, receiver) || !entry.MainTransportApplied)
                            break;
                        entry.VideoApplied = desired;
                        entry.VideoAppliedEpoch = epoch;
                    }
                }
            }
            finally
            {
                bool restart;
                lock (_gate)
                {
                    if (_groupCalls.TryGetValue(callId, out var entry) &&
                        ReferenceEquals(entry.MediaAttempt, attempt))
                    {
                        entry.VideoPumpRunning = false;
                        // A failed pass is retried only for a newer request; retrying the same
                        // desired set would loop. A successful pass restarts only when the
                        // cached participant set no longer matches what was applied.
                        bool pending = failed
                            ? entry.VideoRevision != seenRevision
                            : CaptureGroupVideoTracksLocked(entry) is not null;
                        restart = pending && entry.Joined && entry.MainTransportApplied &&
                            entry.MediaState != CallMediaState.Failed &&
                            entry.Media is IGroupCallVideoReceiver candidate && candidate.ReceivesVideo;
                    }
                    else
                    {
                        restart = false;
                    }
                }
                if (restart)
                    RequestGroupVideoSync(callId);
            }
        });
    }

    /// <summary>
    /// Builds the desired remote video set from the accepted participant cache. Returns null when
    /// the set already matches what was handed to the engine, so unchanged updates do no work.
    /// </summary>
    private static List<GroupCallVideoTrack>? CaptureGroupVideoTracksLocked(GroupCallEntry entry)
    {
        var tracks = new List<GroupCallVideoTrack>();
        foreach (PeerKey key in entry.ParticipantOrder)
        {
            if (!entry.Participants.TryGetValue(key, out var participant) || participant.Left || participant.Self)
                continue;
            // Use disjoint dialog-ID ranges: a participant can join as a channel, not just a user.
            long peerId = participant.Peer switch
            {
                PeerUser { UserId: > 0 and <= 0xffffffffff } user => user.UserId,
                PeerChannel { ChannelId: > 0 and <= 3_000_000_000_000 } channel =>
                    -1_000_000_000_000 - channel.ChannelId,
                _ => 0,
            };
            if (peerId == 0)
                continue;
            AddGroupVideoTrack(tracks, peerId, participant.Video);
            AddGroupVideoTrack(tracks, peerId, participant.Presentation);
        }
        tracks.Sort(static (left, right) =>
        {
            int byPeer = left.PeerId.CompareTo(right.PeerId);
            return byPeer != 0 ? byPeer : string.CompareOrdinal(left.Endpoint, right.Endpoint);
        });
        if (entry.VideoApplied is not null && entry.VideoAppliedEpoch == entry.VideoEpoch &&
            SameGroupVideoTracks(entry.VideoApplied, tracks))
            return null;
        return tracks;
    }

    private static void AddGroupVideoTrack(List<GroupCallVideoTrack> tracks, long peerId,
        GroupCallParticipantVideo? video)
    {
        // A paused or endpoint-less variant has no flowing RTP stream; removing it from the
        // desired set makes the receiver tear it down until the participant resumes it.
        if (video is null || video.Paused || string.IsNullOrEmpty(video.Endpoint))
            return;
        var groups = new List<GroupCallVideoSourceGroup>(video.SourceGroups.Length);
        foreach (var group in video.SourceGroups)
        {
            if (string.IsNullOrEmpty(group.Semantics))
                continue;
            var sources = new List<uint>(group.Sources.Length);
            foreach (int source in group.Sources)
                if (source != 0)
                    sources.Add(unchecked((uint)source));
            if (sources.Count != 0)
                groups.Add(new GroupCallVideoSourceGroup(group.Semantics, sources));
        }
        if (groups.Count != 0)
            tracks.Add(new GroupCallVideoTrack(peerId, video.Endpoint, groups));
    }

    private static bool SameGroupVideoTracks(List<GroupCallVideoTrack>? applied,
        List<GroupCallVideoTrack> desired)
    {
        if (applied is null || applied.Count != desired.Count)
            return false;
        for (int i = 0; i < desired.Count; ++i)
        {
            GroupCallVideoTrack current = applied[i];
            GroupCallVideoTrack next = desired[i];
            if (current.PeerId != next.PeerId ||
                !string.Equals(current.Endpoint, next.Endpoint, StringComparison.Ordinal) ||
                current.SourceGroups.Count != next.SourceGroups.Count)
                return false;
            for (int group = 0; group < next.SourceGroups.Count; ++group)
            {
                GroupCallVideoSourceGroup currentGroup = current.SourceGroups[group];
                GroupCallVideoSourceGroup nextGroup = next.SourceGroups[group];
                if (!string.Equals(currentGroup.Semantics, nextGroup.Semantics, StringComparison.Ordinal) ||
                    currentGroup.Sources.Count != nextGroup.Sources.Count)
                    return false;
                for (int source = 0; source < nextGroup.Sources.Count; ++source)
                    if (currentGroup.Sources[source] != nextGroup.Sources[source])
                        return false;
            }
        }
        return true;
    }

    private ValueTask ReportGroupMediaStateAsync(long callId, object attempt, CallMediaState state, string? error)
    {
        lock (_gate)
        {
            if (_groupCalls.TryGetValue(callId, out var entry) && entry.Media is not null &&
                ReferenceEquals(entry.MediaAttempt, attempt) && entry.MediaState != CallMediaState.Failed &&
                state is CallMediaState.Connected or CallMediaState.Interrupted or CallMediaState.Failed)
                SetGroupMediaStateLocked(entry, state, error);
        }
        return ValueTask.CompletedTask;
    }

    private ValueTask ReportGroupPresentationStateAsync(long callId, object attempt, CallMediaState state, string? error)
    {
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry) || !entry.PresentationJoined ||
                !ReferenceEquals(entry.MediaAttempt, attempt) || entry.MediaState == CallMediaState.Failed)
                return ValueTask.CompletedTask;
            if (state is not (CallMediaState.Connected or CallMediaState.Interrupted or CallMediaState.Failed))
                return ValueTask.CompletedTask;
            SetGroupPresentationStateLocked(entry, state, error);
        }
        return ValueTask.CompletedTask;
    }

    private void SetGroupPresentationStateLocked(GroupCallEntry entry, CallMediaState state, string? error)
    {
        entry.PresentationMediaState = state;
        if (state == CallMediaState.Failed)
            entry.MediaError = error;
        entry.UpdatedAt = _time.GetUtcNow();
        EmitLocked(GroupEvent(entry, GroupCallChange.Media));
    }

    private void SetGroupMediaStateLocked(GroupCallEntry entry, CallMediaState state, string? error)
    {
        entry.MediaState = state;
        entry.MediaError = error;
        entry.UpdatedAt = _time.GetUtcNow();
        EmitLocked(GroupEvent(entry, GroupCallChange.Media));
    }

    private void ScheduleGroupRefresh(long callId, string reason, bool versionGap = false)
    {
        GroupCallEntry entry;
        int token;
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var cached) || cached.Call is GroupCallDiscarded)
                return;
            entry = cached;
            if (versionGap && entry.GapTarget <= entry.Version)
                return;
            if (!versionGap)
                entry.SnapshotRefreshRequired = true;
            if (entry.RefreshRequested)
                return;
            entry.RefreshRequested = true;
            token = ++entry.RefreshToken;
        }

        RunBackground(async cancellationToken =>
        {
            await Task.Delay(_options.VersionGapWait, _time, cancellationToken).ConfigureAwait(false);
            InputGroupCall input;
            lock (_gate)
            {
                if (!_groupCalls.TryGetValue(callId, out var cached) || !ReferenceEquals(cached, entry) ||
                    entry.RefreshToken != token || entry.Call is GroupCallDiscarded)
                    return;
                // Updates received while this RPC is in flight can schedule another reconciliation.
                entry.RefreshRequested = false;
                input = InputGroupCall(entry);
            }
            try
            {
                await GetGroupCallAsync(input, 20, null, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                ReportWarning(callId, $"{reason} Refetch failed: {error.Message}");
            }
        });
    }

    private static void ResolveGroupRefreshLocked(GroupCallEntry entry, bool snapshot)
    {
        if (snapshot)
            entry.SnapshotRefreshRequired = false;
        if (entry.Version < entry.GapTarget)
            return;
        entry.GapTarget = 0;
        if (entry.SnapshotRefreshRequired || !entry.RefreshRequested)
            return;
        entry.RefreshRequested = false;
        entry.RefreshToken++;
    }

    private GroupCallEntry? GetOrCreateGroupEntryLocked(GroupCall call)
    {
        if (_groupCalls.TryGetValue(call.Id, out var existing))
            return existing;
        if (_groupCalls.Count >= _options.MaxTrackedGroupCalls)
        {
            var victim = _groupCalls.Values
                .Where(static entry => !entry.Joined && !entry.Joining)
                .OrderBy(static entry => entry.UpdatedAt)
                .FirstOrDefault();
            if (victim is null)
                return null;
            _groupCalls.Remove(victim.Id);
        }
        var entry = new GroupCallEntry
        {
            Id = call.Id,
            AccessHash = call.AccessHash,
            Version = call.Version,
            UpdatedAt = _time.GetUtcNow(),
        };
        _groupCalls.Add(entry.Id, entry);
        return entry;
    }

    private GroupCallEntry EnsureGroupEntryLocked(GroupCallBase call, long callId, bool force)
    {
        if (_groupCalls.TryGetValue(callId, out var existing))
            return existing;
        if (!force && _groupCalls.Count >= _options.MaxTrackedGroupCalls)
        {
            var victim = _groupCalls.Values
                .Where(static entry => !entry.Joined && !entry.Joining)
                .OrderBy(static entry => entry.UpdatedAt)
                .FirstOrDefault();
            if (victim is not null)
                _groupCalls.Remove(victim.Id);
        }
        var entry = new GroupCallEntry
        {
            Id = callId,
            AccessHash = call switch
            {
                GroupCall value => value.AccessHash,
                GroupCallDiscarded value => value.AccessHash,
                _ => 0,
            },
            UpdatedAt = _time.GetUtcNow(),
        };
        _groupCalls.Add(callId, entry);
        return entry;
    }

    private (IGroupCallMediaSession? Main, IGroupCallMediaSession? Presentation) ApplyGroupSnapshotLocked(
        GroupCallEntry entry, GroupCallBase call, GroupCallParticipant[] participants)
    {
        if (call is GroupCallDiscarded discarded)
            return EndGroupLocked(entry, discarded);
        // An RPC snapshot can arrive after a newer participant update or a discard.
        if (call is not GroupCall groupCall || entry.Call is GroupCallDiscarded ||
            groupCall.Version < entry.Version)
            return (null, null);

        entry.Call = entry.Call is GroupCall cached && groupCall.Min
            ? GroupCallMerge.MergeCall(cached, groupCall)
            : groupCall;
        entry.Version = groupCall.Version;
        entry.AccessHash = groupCall.AccessHash;
        entry.Participants.Clear();
        entry.ParticipantOrder.Clear();
        foreach (var participant in participants)
        {
            if (participant.Left)
                continue;
            PeerKey key = RawAccountClient.PeerIdentity(participant.Peer);
            entry.Participants[key] = participant;
            entry.ParticipantOrder.Add(key);
            if (participant.Self)
            {
                if (participant.Source != 0)
                    entry.SelfSource = participant.Source;
                entry.SelfMuted = participant.Muted;
                entry.SelfVideoJoined = participant.VideoJoined;
            }
        }
        entry.ParticipantsSeeded = true;
        ResolveGroupRefreshLocked(entry, snapshot: true);
        entry.UpdatedAt = _time.GetUtcNow();
        EmitLocked(GroupEvent(entry, GroupCallChange.State));
        return (null, null);
    }

    private (IGroupCallMediaSession? Main, IGroupCallMediaSession? Presentation) EndGroupLocked(
        GroupCallEntry entry, GroupCallDiscarded discarded)
    {
        var main = entry.Media;
        var presentation = entry.PresentationMedia;
        entry.Media = null;
        entry.MediaAttempt = null;
        entry.TransportPumpRunning = false;
        entry.MainTransportApplied = false;
        entry.VideoApplied = null;
        entry.VideoPumpRunning = false;
        entry.PresentationMedia = null;
        entry.Call = discarded;
        entry.AccessHash = discarded.AccessHash;
        entry.Participants.Clear();
        entry.ParticipantOrder.Clear();
        entry.SelfSource = 0;
        entry.JoinSource = 0;
        entry.SelfMuted = false;
        entry.SelfVideoJoined = false;
        entry.Joined = false;
        entry.Joining = false;
        entry.PresentationJoined = false;
        entry.MediaState = CallMediaState.Closed;
        entry.PresentationMediaState = CallMediaState.Closed;
        entry.PendingTransport = null;
        entry.PendingPresentationTransport = null;
        entry.UpdatedAt = _time.GetUtcNow();
        EmitLocked(GroupEvent(entry, GroupCallChange.Ended));
        return (main, presentation);
    }

    private GroupCallInfo GetGroupSnapshot(long callId)
    {
        lock (_gate)
        {
            if (!_groupCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            return SnapshotGroup(entry);
        }
    }

    private GroupCallInfo SnapshotGroup(GroupCallEntry entry)
    {
        GroupCallBase call = entry.Call
            ?? throw new InvalidOperationException("A tracked group call has no cached constructor.");
        GroupCallParticipant[] participants;
        if (entry.ParticipantOrder.Count == 0)
        {
            participants = [];
        }
        else
        {
            participants = new GroupCallParticipant[entry.ParticipantOrder.Count];
            int index = 0;
            foreach (PeerKey key in entry.ParticipantOrder)
                participants[index++] = entry.Participants[key];
        }
        return new GroupCallInfo
        {
            Id = entry.Id,
            Call = call,
            Version = entry.Version,
            Participants = participants,
            Joined = entry.Joined,
            Joining = entry.Joining,
            SelfSource = ActiveGroupSource(entry),
            SelfMuted = entry.SelfMuted,
            SelfVideoJoined = entry.SelfVideoJoined,
            MediaState = entry.MediaState,
            PresentationMediaState = entry.PresentationMediaState,
            MediaError = entry.MediaError,
            UpdatesLost = entry.UpdatesLost,
            UpdatedAt = entry.UpdatedAt,
        };
    }

    private GroupCallChanged GroupEvent(GroupCallEntry entry, GroupCallChange change) => new()
    {
        Sequence = NextSequence(),
        Timestamp = _time.GetUtcNow(),
        CallId = entry.Id,
        Call = SnapshotGroup(entry),
        Change = change,
    };

    private void DisposeGroupSessions(IGroupCallMediaSession? main, IGroupCallMediaSession? presentation)
    {
        if (main is not null)
            RunBackground(async _ => await main.DisposeAsync().ConfigureAwait(false));
        if (presentation is not null && !ReferenceEquals(main, presentation))
            RunBackground(async _ => await presentation.DisposeAsync().ConfigureAwait(false));
    }

    private static InputGroupCall InputGroupCall(GroupCallEntry entry) =>
        new() { Id = entry.Id, AccessHash = entry.AccessHash };

    private static int ActiveGroupSource(GroupCallEntry entry) =>
        entry.JoinSource != 0 ? entry.JoinSource : entry.SelfSource;

    private static long? GroupCallId(GroupCallBase call) => call switch
    {
        GroupCall value => value.Id,
        GroupCallDiscarded value => value.Id,
        _ => null,
    };

    private static long GroupCallId(InputGroupCallBase call) => call switch
    {
        InputGroupCall value => value.Id,
        _ => 0,
    };

    private static long? FindGroupCallId(UpdatesBase updates)
    {
        switch (updates)
        {
            case GrapeTD.Api.Schema.Updates batch:
                foreach (var update in batch.UpdatesValue)
                    if (update is UpdateGroupCall { Call: GroupCall call })
                        return call.Id;
                break;
            case UpdatesCombined combined:
                foreach (var update in combined.Updates)
                    if (update is UpdateGroupCall { Call: GroupCall call })
                        return call.Id;
                break;
            case UpdateShort { Update: UpdateGroupCall { Call: GroupCall call } }:
                return call.Id;
        }
        return null;
    }

    private sealed class GroupCallEntry
    {
        internal long Id;
        internal long AccessHash;
        internal GroupCallBase? Call;
        internal int Version;
        internal bool ParticipantsSeeded;
        internal Dictionary<PeerKey, GroupCallParticipant> Participants = [];
        internal List<PeerKey> ParticipantOrder = [];
        internal bool Joined;
        internal bool Joining;
        internal int JoinSource;
        internal int SelfSource;
        internal bool SelfMuted;
        internal bool SelfVideoJoined;
        internal IGroupCallMediaSession? Media;
        internal object? MediaAttempt;
        internal IGroupCallMediaSession? PresentationMedia;
        internal CallMediaState MediaState;
        internal CallMediaState PresentationMediaState;
        internal string? MediaError;
        internal string? PendingTransport;
        internal string? PendingPresentationTransport;
        internal bool TransportPumpRunning;
        internal List<GroupCallVideoTrack>? VideoApplied;
        internal int VideoAppliedEpoch;
        internal int VideoEpoch;
        internal int VideoRevision;
        internal bool VideoPumpRunning;
        internal bool MainTransportApplied;
        internal bool PresentationJoining;
        internal bool PresentationJoined;
        internal bool UpdatesLost;
        internal bool ChainWarningIssued;
        internal int RefreshToken;
        internal bool RefreshRequested;
        internal bool SnapshotRefreshRequired;
        internal int GapTarget;
        internal DateTimeOffset UpdatedAt;
    }
}
