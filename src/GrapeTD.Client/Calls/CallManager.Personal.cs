using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using Channel = System.Threading.Channels.Channel;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;

namespace GrapeTD.Client.Calls;

public sealed partial class CallManager
{
    private const int MaxSignalingDataBytes = 64 * 1024;

    /// <summary>Size of the <c>g_a_hash</c> commitment: <c>SHA256(g_a)</c>.</summary>
    private const int CommitmentBytes = 32;

    private const int MaxCallCommentLength = 4096;

    private readonly Dictionary<long, PersonalCallEntry> _personalCalls = [];

    /// <summary>
    /// Places a one-to-one call: fetches DH parameters, generates <c>a</c>/<c>g_a</c>, sends
    /// <c>phone.requestCall</c>, and returns the waiting call snapshot. Confirmation and media
    /// start are update/RPC driven.
    /// </summary>
    public async ValueTask<PersonalCallInfo> StartCallAsync(InputUserBase user, bool video = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        EnsureActive();
        cancellationToken.ThrowIfCancellationRequested();

        CallDhParameters parameters = await GetDhParametersAsync(timeout, cancellationToken).ConfigureAwait(false);
        CallDhSecret secret = parameters.CreateSecret();
        byte[] gA = secret.PublicValue.ToArray();
        byte[] gAHash = secret.PublicHash.ToArray();
        long peerUserId = PeerUserId(user);
        try
        {
            var response = await InvokeMutationAsync(new PhoneRequestCall
            {
                UserId = user,
                RandomId = CreateRandomId(),
                GAHash = gAHash,
                Protocol = _protocol.ToApi(),
                Video = video,
            }, timeout, cancellationToken).ConfigureAwait(false);

            PhoneCallBase result = response.PhoneCall;
            if (result is PhoneCallEmpty)
                throw new CallProtocolException("phone.requestCall returned phoneCallEmpty.");

            long callId = CallId(result);
            lock (_gate)
            {
                var now = _time.GetUtcNow();
                var entry = new PersonalCallEntry
                {
                    Id = callId,
                    AccessHash = CallAccessHash(result),
                    Direction = PersonalCallDirection.Outgoing,
                    Video = video,
                    PeerUserId = peerUserId,
                    State = PersonalCallState.Requesting,
                    Secret = secret,
                    LocalPublic = gA,
                    CreatedAt = now,
                    UpdatedAt = now,
                    Latest = result,
                    Protocol = CallProtocol(result),
                    MediaState = CallMediaState.NotStarted,
                    Signaling = CreateSignalingChannel(),
                };
                _personalCalls[callId] = entry;
                TrimPersonalCallsLocked();
            }
            secret = null!; // Ownership moved into the entry.
            ApplyPersonalCall(result);
            return GetPersonalSnapshot(callId);
        }
        catch
        {
            secret?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Accepts a ringing incoming call. The callee generates <c>b</c>/<c>g_b</c>, sends
    /// <c>phone.acceptCall</c>, and waits for the final <c>phoneCall</c> to verify the commitment
    /// and fingerprint before starting media.
    /// </summary>
    public async ValueTask<PersonalCallInfo> AcceptCallAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        PersonalCallEntry entry;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out entry!))
                throw new CallNotFoundException(callId);
            if (entry.Direction != PersonalCallDirection.Incoming || entry.State != PersonalCallState.Ringing)
                throw new CallStateException("Only a ringing incoming call can be accepted.");
            if (entry.AcceptInFlight)
                throw new CallStateException("Accept is already in flight for this call.");
            entry.AcceptInFlight = true;
        }

        CallDhSecret? secret = null;
        try
        {
            CallDhParameters parameters = await GetDhParametersAsync(timeout, cancellationToken).ConfigureAwait(false);
            secret = parameters.CreateSecret();
            byte[] gB = secret.PublicValue.ToArray();
            lock (_gate)
            {
                if (entry.State != PersonalCallState.Ringing)
                    throw new CallStateException("The call stopped ringing before it was accepted.");
                entry.Secret?.Dispose();
                entry.Secret = secret;
                entry.LocalPublic = gB;
                entry.State = PersonalCallState.Accepting;
                entry.UpdatedAt = _time.GetUtcNow();
                secret = null; // Ownership moved into the entry.
            }

            var response = await InvokeMutationAsync(new PhoneAcceptCall
            {
                Peer = InputPhoneCall(entry),
                GB = gB,
                Protocol = _protocol.ToApi(),
            }, timeout, cancellationToken).ConfigureAwait(false);

            ApplyPersonalCall(response.PhoneCall);
            return GetPersonalSnapshot(callId);
        }
        catch
        {
            secret?.Dispose();
            lock (_gate)
            {
                entry.AcceptInFlight = false;
                if (entry.State == PersonalCallState.Accepting)
                {
                    entry.Secret?.Dispose();
                    entry.Secret = null;
                    entry.LocalPublic = null;
                    entry.State = PersonalCallState.Ringing;
                    entry.UpdatedAt = _time.GetUtcNow();
                }
            }
            throw;
        }
    }

    /// <summary>Marks an incoming call as received without accepting it (optional Telegram call).</summary>
    public async ValueTask<bool> MarkReceivedAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputPhoneCall peer;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            if (entry.Direction != PersonalCallDirection.Incoming || entry.State != PersonalCallState.Ringing)
                throw new CallStateException("Only a ringing incoming call can be marked received.");
            peer = InputPhoneCall(entry);
        }
        return await InvokeMutationAsync(new PhoneReceivedCall { Peer = peer }, timeout, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Confirms the caller's key after <c>phoneCallAccepted</c> when automatic confirmation is
    /// disabled or after a failed automatic attempt.
    /// </summary>
    public async ValueTask<PersonalCallInfo> ConfirmCallAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        InputPhoneCall peer;
        byte[] gA;
        long fingerprint;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            if (entry.Direction != PersonalCallDirection.Outgoing)
                throw new CallStateException("Only the caller confirms a one-to-one call.");
            if (entry.State != PersonalCallState.AwaitingConfirmation || entry.ConfirmInFlight)
                throw new CallStateException("The call is not awaiting confirmation.");
            if (entry.Key is null || entry.LocalPublic is null || entry.Fingerprint is null)
                throw new CallStateException("The call key is not ready.");
            entry.ConfirmInFlight = true;
            entry.State = PersonalCallState.Confirming;
            entry.UpdatedAt = _time.GetUtcNow();
            EmitLocked(PersonalEvent(entry, PersonalCallState.AwaitingConfirmation));
            peer = InputPhoneCall(entry);
            gA = [.. entry.LocalPublic];
            fingerprint = entry.Fingerprint.Value;
        }

        try
        {
            var response = await InvokeMutationAsync(new PhoneConfirmCall
            {
                Peer = peer,
                GA = gA,
                KeyFingerprint = fingerprint,
                Protocol = _protocol.ToApi(),
            }, timeout, cancellationToken).ConfigureAwait(false);
            ApplyPersonalCall(response.PhoneCall);
            return GetPersonalSnapshot(callId);
        }
        catch
        {
            lock (_gate)
            {
                if (_personalCalls.TryGetValue(callId, out var entry) && entry.State == PersonalCallState.Confirming)
                {
                    entry.State = PersonalCallState.AwaitingConfirmation;
                    entry.ConfirmInFlight = false;
                    entry.UpdatedAt = _time.GetUtcNow();
                    entry.LastError = "phone.confirmCall failed; the call remains unconfirmed.";
                    EmitLocked(PersonalEvent(entry, PersonalCallState.Confirming));
                }
            }
            throw;
        }
    }

    /// <summary>Declines a ringing incoming call with the <c>missed</c> reason.</summary>
    public ValueTask<PersonalCallInfo> DeclineCallAsync(long callId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        DiscardAsync(callId, new PhoneCallDiscardReasonMissed(), connectionId: 0, timeout, cancellationToken);

    /// <summary>Ends a call with the <c>hangup</c> reason. The local state ends even if the RPC fails.</summary>
    public ValueTask<PersonalCallInfo> EndCallAsync(long callId, long connectionId = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        DiscardAsync(callId, new PhoneCallDiscardReasonHangup(), connectionId, timeout, cancellationToken);

    /// <summary>Sends opaque signaling data for an established one-to-one call.</summary>
    public ValueTask<bool> SendSignalingDataAsync(long callId, ReadOnlyMemory<byte> data,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        return SendSignalingCoreAsync(callId, data, timeout, cancellationToken);
    }

    /// <summary>Rates a completed call (1..5), surfacing <c>need_rating</c> to the application.</summary>
    public async ValueTask<UpdatesBase> SetCallRatingAsync(long callId, int rating, string comment = "",
        bool userInitiative = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        if (rating is < 1 or > 5)
            throw new ArgumentOutOfRangeException(nameof(rating));
        if (comment.Length > MaxCallCommentLength)
            throw new ArgumentException($"Call comment exceeds {MaxCallCommentLength} characters.", nameof(comment));
        InputPhoneCall peer;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            peer = InputPhoneCall(entry);
        }
        var updates = await InvokeMutationAsync(new PhoneSetCallRating
        {
            Peer = peer,
            Rating = rating,
            Comment = comment,
            UserInitiative = userInitiative,
        }, timeout, cancellationToken).ConfigureAwait(false);
        ApplyUpdates(updates);
        return updates;
    }

    /// <summary>Saves the media engine's debug JSON for a completed call.</summary>
    public async ValueTask<bool> SaveCallDebugAsync(long callId, string debugJson,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        ArgumentException.ThrowIfNullOrWhiteSpace(debugJson);
        if (debugJson.Length > 64 * 1024)
            throw new ArgumentException("Call debug JSON exceeds 64 KiB.", nameof(debugJson));
        try
        {
            using var _ = JsonDocument.Parse(debugJson);
        }
        catch (JsonException error)
        {
            throw new ArgumentException("Call debug data must be valid JSON.", nameof(debugJson), error);
        }
        InputPhoneCall peer;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            peer = InputPhoneCall(entry);
        }
        return await InvokeMutationAsync(new PhoneSaveCallDebug
        {
            Peer = peer,
            Debug = new DataJSON { Data = debugJson },
        }, timeout, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Mutes or unmutes the local microphone. Requires a real media session.</summary>
    public async ValueTask SetMutedAsync(long callId, bool muted, CancellationToken cancellationToken = default)
    {
        EnsureActive();
        ICallMediaSession session;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            session = entry.Media ?? throw new CallMediaUnavailableException(
                "No media session is attached to this call; microphone state cannot be changed.");
        }
        await session.SetMutedAsync(muted, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Enables or disables the local camera. Requires a real media session.</summary>
    public async ValueTask SetVideoEnabledAsync(long callId, bool enabled,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        ICallMediaSession session;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            session = entry.Media ?? throw new CallMediaUnavailableException(
                "No media session is attached to this call; video state cannot be changed.");
            // phone.discardCall must set its video flag when either side has video enabled.
            if (enabled)
                entry.Video = true;
        }
        await session.SetVideoEnabledAsync(enabled, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<PersonalCallInfo> DiscardAsync(long callId, PhoneCallDiscardReasonBase reason,
        long connectionId, TimeSpan? timeout, CancellationToken cancellationToken)
    {
        EnsureActive();
        InputPhoneCall peer;
        bool video;
        int duration;
        ICallMediaSession? session = null;
        PersonalCallInfo snapshot;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            if (IsTerminal(entry.State))
                return SnapshotPersonal(entry);
            PersonalCallState previous = entry.State;
            peer = InputPhoneCall(entry);
            video = entry.Video;
            duration = reason is PhoneCallDiscardReasonMissed ? 0 : CallDurationSeconds(entry);
            entry.State = PersonalCallState.Ended;
            (entry.EndReason, entry.EndReasonSlug) = MapDiscardReason(reason);
            entry.DurationSeconds = duration;
            entry.UpdatedAt = _time.GetUtcNow();
            entry.MediaState = entry.MediaState == CallMediaState.Unavailable
                ? CallMediaState.Unavailable
                : CallMediaState.Closed;
            session = entry.Media;
            entry.Media = null;
            entry.DisposeSecrets();
            EmitLocked(PersonalEvent(entry, previous));
            TrimPersonalCallsLocked();
            snapshot = SnapshotPersonal(entry);
        }
        if (session is not null)
            RunBackground(async _ => await session.DisposeAsync().ConfigureAwait(false));

        try
        {
            var updates = await InvokeMutationAsync(new PhoneDiscardCall
            {
                Peer = peer,
                Reason = reason,
                Duration = duration,
                ConnectionId = connectionId,
                Video = video,
            }, timeout, cancellationToken).ConfigureAwait(false);
            ApplyUpdates(updates);
        }
        catch (Exception error)
        {
            ReportWarning(callId, $"phone.discardCall failed after the call ended locally: {error.Message}");
            throw;
        }
        return snapshot;
    }

    private void ApplyPersonalCall(PhoneCallBase call)
    {
        if (call is PhoneCallEmpty)
            return;

        long callId = CallId(call);
        bool startMedia = false;
        bool beginConfirm = false;
        bool discardAfterFailure = false;
        bool discardAsMissed = false;
        string? failure = null;
        ICallMediaSession? disposeSession = null;
        lock (_gate)
        {
            bool created = false;
            if (!_personalCalls.TryGetValue(callId, out var entry))
            {
                if (call is PhoneCallRequested requested)
                {
                    entry = CreateIncomingEntry(requested);
                    _personalCalls.Add(callId, entry);
                    created = true;
                }
                else
                {
                    return;
                }
            }

            PersonalCallState previous = entry.State;
            bool changed = false;
            switch (call)
            {
                case PhoneCallWaiting waiting:
                    if (entry.Direction != PersonalCallDirection.Outgoing ||
                        entry.State is not (PersonalCallState.Requesting or PersonalCallState.Waiting))
                        break;
                    entry.AccessHash = waiting.AccessHash;
                    entry.Video |= waiting.Video;
                    entry.PeerUserId = waiting.ParticipantId;
                    entry.Protocol = waiting.Protocol;
                    entry.Latest = waiting;
                    entry.State = PersonalCallState.Waiting;
                    changed = previous != entry.State;
                    break;

                case PhoneCallRequested requested:
                    if (entry.Direction != PersonalCallDirection.Incoming ||
                        entry.State != PersonalCallState.Ringing)
                        break;
                    entry.Latest = requested;
                    break;

                case PhoneCallAccepted accepted:
                    if (entry.Direction == PersonalCallDirection.Incoming)
                    {
                        if (entry.State != PersonalCallState.Accepting)
                            break;
                        entry.AccessHash = accepted.AccessHash;
                        entry.Video |= accepted.Video;
                        entry.Protocol = accepted.Protocol;
                        entry.Latest = accepted;
                        entry.State = PersonalCallState.Accepted;
                        changed = true;
                        break;
                    }
                    // Telegram may deliver an update more than once. A repeated phoneCallAccepted
                    // must not fail a call whose key was already derived from the first one.
                    if (entry.State is PersonalCallState.AwaitingConfirmation or PersonalCallState.Confirming)
                        break;
                    if (entry.State is PersonalCallState.Confirmed or PersonalCallState.Ended
                        or PersonalCallState.Failed)
                        break;
                    if (entry.Secret is null || entry.LocalPublic is null)
                    {
                        failure = "phoneCallAccepted arrived without a local DH secret.";
                        break;
                    }
                    try
                    {
                        using var agreement = entry.Secret.AgreeWith(accepted.GB);
                        entry.Secret.Dispose();
                        entry.Secret = null;
                        entry.PeerPublic = [.. accepted.GB];
                        entry.Key = agreement.Key.ToArray();
                        entry.Fingerprint = agreement.Fingerprint;
                        entry.Emojis = agreement.GetEmojiFingerprint(entry.LocalPublic);
                    }
                    catch (Exception error) when (error is InvalidDataException or CryptographicException or ArgumentException)
                    {
                        failure = $"The peer's g_b failed DH validation: {error.Message}";
                        break;
                    }
                    entry.AccessHash = accepted.AccessHash;
                    entry.Video |= accepted.Video;
                    entry.Protocol = accepted.Protocol;
                    entry.Latest = accepted;
                    entry.State = PersonalCallState.AwaitingConfirmation;
                    changed = true;
                    beginConfirm = _options.AutoConfirmOutgoing;
                    break;

                case PhoneCall finalCall:
                    if (IsTerminal(entry.State) || entry.State == PersonalCallState.Confirmed)
                        break;
                    // The caller only reaches the final phoneCall while phone.confirmCall is in
                    // flight. The callee may see it while acceptCall is still in flight, because
                    // that RPC response and this update can arrive in either order.
                    if (entry.Direction == PersonalCallDirection.Outgoing)
                    {
                        if (entry.State != PersonalCallState.Confirming)
                            break;
                    }
                    else if (entry.State is not (PersonalCallState.Accepting or PersonalCallState.Accepted))
                    {
                        break;
                    }
                    try
                    {
                        if (entry.Direction == PersonalCallDirection.Incoming)
                        {
                            if (finalCall.GAOrB.Length == 0)
                            {
                                failure = "The final phoneCall has no g_a_or_b.";
                                break;
                            }
                            if (entry.Secret is null || entry.GAHash is null)
                            {
                                failure = "The final phoneCall arrived without a callee DH secret or commitment.";
                                break;
                            }
                            if (!CallKeyFingerprint.CommitmentMatches(finalCall.GAOrB, entry.GAHash))
                            {
                                failure = "SHA256(g_a) does not match the commitment from phoneCallRequested.";
                                break;
                            }
                            if (entry.Key is null)
                            {
                                using var agreement = entry.Secret.AgreeWith(finalCall.GAOrB);
                                entry.Secret.Dispose();
                                entry.Secret = null;
                                entry.Key = agreement.Key.ToArray();
                                entry.Fingerprint = agreement.Fingerprint;
                                entry.Emojis = agreement.GetEmojiFingerprint(finalCall.GAOrB);
                            }
                            entry.PeerPublic = [.. finalCall.GAOrB];
                        }
                        // The caller derives its key from g_b in phoneCallAccepted and never uses
                        // the final g_a_or_b: Telegram returns it for both parties, and the
                        // reference clients (TDLib CallActor, tdesktop) only read it on the
                        // callee. key_fingerprint is the caller's check.

                        if (entry.Fingerprint is null)
                        {
                            failure = "The final phoneCall arrived without a locally computed key fingerprint.";
                            break;
                        }
                        if (!CallKeyFingerprint.Matches(entry.Fingerprint.Value, finalCall.KeyFingerprint))
                        {
                            failure = "The final phoneCall key fingerprint does not match the locally computed fingerprint.";
                            break;
                        }
                    }
                    catch (Exception error) when (error is InvalidDataException or CryptographicException or ArgumentException)
                    {
                        failure = $"The final phoneCall failed DH validation: {error.Message}";
                        break;
                    }

                    entry.AccessHash = finalCall.AccessHash;
                    entry.Video |= finalCall.Video;
                    entry.P2pAllowed = finalCall.P2pAllowed;
                    entry.ConferenceSupported = finalCall.ConferenceSupported;
                    entry.Connections = [.. finalCall.Connections.Select(CallConnectionInfo.From)];
                    entry.CustomParameters = finalCall.CustomParameters;
                    entry.ConnectDate = finalCall.StartDate;
                    entry.Protocol = finalCall.Protocol;
                    entry.Latest = finalCall;
                    entry.State = PersonalCallState.Confirmed;
                    entry.KeyVerified = true;
                    entry.ConfirmInFlight = false;
                    entry.AcceptInFlight = false;
                    entry.LastError = null;
                    changed = true;
                    startMedia = true;
                    break;

                case PhoneCallDiscarded discarded:
                    if (IsTerminal(entry.State))
                        break;
                    entry.Latest = discarded;
                    entry.State = PersonalCallState.Ended;
                    (entry.EndReason, entry.EndReasonSlug) = MapDiscardReason(discarded.Reason);
                    entry.DurationSeconds = discarded.Duration;
                    entry.NeedRating = discarded.NeedRating;
                    entry.NeedDebug = discarded.NeedDebug;
                    entry.MediaState = entry.MediaState == CallMediaState.Unavailable
                        ? CallMediaState.Unavailable
                        : CallMediaState.Closed;
                    disposeSession = entry.Media;
                    entry.Media = null;
                    entry.DisposeSecrets();
                    changed = true;
                    break;
            }

            if (created && call is PhoneCallRequested invalidRequested &&
                invalidRequested.GAHash.Length != CommitmentBytes)
            {
                // The callee can never verify g_a without a 32-byte commitment, so ringing it
                // would only end in a failed handshake. tdesktop rejects it immediately.
                failure = $"phoneCallRequested g_a_hash is {invalidRequested.GAHash.Length} bytes; " +
                    $"expected {CommitmentBytes}.";
                // The callee never accepted this call, so it is refused rather than hung up.
                discardAsMissed = true;
            }
            if (created)
                changed = true;
            if (failure is not null)
            {
                disposeSession = FailPersonalLocked(entry, previous, failure);
                discardAfterFailure = true;
            }
            else if (changed)
            {
                entry.UpdatedAt = _time.GetUtcNow();
                EmitLocked(PersonalEvent(entry, previous));
            }
            TrimPersonalCallsLocked();
        }

        if (disposeSession is not null)
        {
            var session = disposeSession!;
            RunBackground(async _ => await session.DisposeAsync().ConfigureAwait(false));
        }
        if (startMedia)
            StartPersonalMedia(callId);
        if (beginConfirm)
            BeginConfirm(callId);
        if (discardAfterFailure)
            TryDiscardFailedCall(callId, discardAsMissed);
    }

    private void BeginConfirm(long callId)
    {
        InputPhoneCall peer;
        byte[] gA;
        long fingerprint;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry) ||
                entry.State != PersonalCallState.AwaitingConfirmation ||
                entry.ConfirmInFlight || entry.Key is null || entry.LocalPublic is null ||
                entry.Fingerprint is null)
                return;
            entry.ConfirmInFlight = true;
            entry.State = PersonalCallState.Confirming;
            entry.UpdatedAt = _time.GetUtcNow();
            EmitLocked(PersonalEvent(entry, PersonalCallState.AwaitingConfirmation));
            peer = InputPhoneCall(entry);
            gA = [.. entry.LocalPublic];
            fingerprint = entry.Fingerprint.Value;
        }

        RunBackground(async cancellationToken =>
        {
            try
            {
                var response = await InvokeMutationAsync(new PhoneConfirmCall
                {
                    Peer = peer,
                    GA = gA,
                    KeyFingerprint = fingerprint,
                    Protocol = _protocol.ToApi(),
                }, null, cancellationToken).ConfigureAwait(false);
                ApplyPersonalCall(response.PhoneCall);
            }
            catch (Exception error)
            {
                lock (_gate)
                {
                    if (_personalCalls.TryGetValue(callId, out var entry) &&
                        entry.State == PersonalCallState.Confirming)
                    {
                        entry.State = PersonalCallState.AwaitingConfirmation;
                        entry.ConfirmInFlight = false;
                        entry.UpdatedAt = _time.GetUtcNow();
                        entry.LastError = "Automatic phone.confirmCall failed.";
                        EmitLocked(PersonalEvent(entry, PersonalCallState.Confirming));
                    }
                }
                ReportWarning(callId, $"Automatic phone.confirmCall failed: {error.Message}");
            }
        });
    }

    private void TryDiscardFailedCall(long callId, bool missed)
    {
        if (!_options.DiscardOnKeyMismatch)
            return;
        InputPhoneCall? peer = null;
        bool video = false;
        lock (_gate)
        {
            if (_personalCalls.TryGetValue(callId, out var entry))
            {
                peer = InputPhoneCall(entry);
                video = entry.Video;
            }
        }
        if (peer is null)
            return;
        // An incoming call that never rang through to acceptance is refused with "missed";
        // a call whose handshake already started ends with "hangup".
        PhoneCallDiscardReasonBase reason = missed
            ? new PhoneCallDiscardReasonMissed()
            : new PhoneCallDiscardReasonHangup();
        RunBackground(async cancellationToken =>
        {
            try
            {
                await InvokeMutationAsync(new PhoneDiscardCall
                {
                    Peer = peer,
                    Reason = reason,
                    Duration = 0,
                    ConnectionId = 0,
                    Video = video,
                }, null, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error)
            {
                ReportWarning(callId, $"Failed to discard a call with an invalid key: {error.Message}");
            }
        });
    }

    private ICallMediaSession? FailPersonalLocked(PersonalCallEntry entry, PersonalCallState previous,
        string error)
    {
        if (IsTerminal(entry.State))
            return null;
        ICallMediaSession? session = entry.Media;
        entry.Media = null;
        entry.State = PersonalCallState.Failed;
        entry.LastError = error;
        entry.UpdatedAt = _time.GetUtcNow();
        entry.MediaState = session is null ? entry.MediaState : CallMediaState.Closed;
        entry.DisposeSecrets();
        EmitLocked(PersonalEvent(entry, previous));
        return session;
    }

    private void StartPersonalMedia(long callId)
    {
        PersonalCallMediaRequest request;
        ICallMediaEngine? engine = _mediaEngine;
        lock (_gate)
        {
            if (_disposed || !_personalCalls.TryGetValue(callId, out var entry) ||
                entry.State != PersonalCallState.Confirmed || entry.MediaState != CallMediaState.NotStarted)
                return;
            if (engine is null)
            {
                entry.MediaState = CallMediaState.Unavailable;
                entry.MediaError = "No ICallMediaEngine is configured; signaling is complete but no media is sent or received.";
                EmitLocked(PersonalEvent(entry, entry.State));
                return;
            }
            if (entry.Key is not { } key || entry.Emojis is null)
                return;
            entry.MediaState = CallMediaState.Starting;
            entry.MediaEngineName = engine.Name;
            entry.MediaError = null;
            request = new PersonalCallMediaRequest
            {
                CallId = entry.Id,
                PeerUserId = entry.PeerUserId,
                Outgoing = entry.Direction == PersonalCallDirection.Outgoing,
                Video = entry.Video,
                EncryptionKey = key,
                KeyFingerprint = entry.Fingerprint ?? 0,
                Emojis = entry.Emojis ?? default,
                Connections = [.. entry.Connections],
                P2pAllowed = entry.P2pAllowed,
                Protocol = MediaProtocol(entry.Protocol),
                CustomParametersJson = entry.CustomParameters?.Data,
                SendSignalingDataAsync = async data =>
                {
                    _ = await SendSignalingCoreAsync(callId, data, null, _lifetime.Token)
                        .ConfigureAwait(false);
                },
                ReportStateAsync = (state, error) =>
                    ReportPersonalMediaStateAsync(callId, state, error),
            };
            // Transfer ownership so ending the call cannot erase a key that the engine is reading.
            entry.Key = null;
            EmitLocked(PersonalEvent(entry, entry.State));
            RunBackground(async cancellationToken =>
            {
                ICallMediaSession session;
                try
                {
                    lock (_gate)
                    {
                        if (_disposed || entry.State != PersonalCallState.Confirmed ||
                            entry.MediaState != CallMediaState.Starting)
                            return;
                    }
                    session = await engine.CreatePersonalCallAsync(request, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception error)
                {
                    SetPersonalMediaFailed(callId, $"Media engine failed to start: {error.Message}");
                    return;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                }

                bool dispose;
                lock (_gate)
                {
                    dispose = _disposed || IsTerminal(entry.State) || entry.MediaState == CallMediaState.Failed;
                    if (!dispose)
                        entry.Media = session;
                }
                if (dispose)
                    await session.DisposeAsync().ConfigureAwait(false);
                else
                    StartSignalingPumpIfNeeded(callId);
            });
        }
    }

    private ValueTask ReportPersonalMediaStateAsync(long callId, CallMediaState state, string? error)
    {
        ICallMediaSession? dispose = null;
        lock (_gate)
        {
            if (_disposed || !_personalCalls.TryGetValue(callId, out var entry) || IsTerminal(entry.State) ||
                entry.MediaState == CallMediaState.Failed)
                return ValueTask.CompletedTask;
            if (state is not (CallMediaState.Connected or CallMediaState.Interrupted or CallMediaState.Failed))
                return ValueTask.CompletedTask;
            entry.MediaState = state;
            entry.MediaError = error;
            if (state == CallMediaState.Failed)
            {
                dispose = entry.Media;
                entry.Media = null;
            }
            entry.UpdatedAt = _time.GetUtcNow();
            EmitLocked(PersonalEvent(entry, entry.State));
        }
        if (dispose is not null)
        {
            var session = dispose!;
            RunBackground(async _ => await session.DisposeAsync().ConfigureAwait(false));
        }
        return ValueTask.CompletedTask;
    }

    private void SetPersonalMediaFailed(long callId, string error)
    {
        ICallMediaSession? dispose = null;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry) || IsTerminal(entry.State) ||
                entry.MediaState == CallMediaState.Failed)
                return;
            entry.MediaState = CallMediaState.Failed;
            entry.MediaError = error;
            dispose = entry.Media;
            entry.Media = null;
            entry.UpdatedAt = _time.GetUtcNow();
            EmitLocked(PersonalEvent(entry, entry.State));
        }
        if (dispose is not null)
        {
            var session = dispose!;
            RunBackground(async _ => await session.DisposeAsync().ConfigureAwait(false));
        }
    }

    private void ApplyPersonalSignaling(UpdatePhoneCallSignalingData update)
    {
        bool overflow = false;
        bool startPump = false;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(update.PhoneCallId, out var entry) || IsTerminal(entry.State) ||
                entry.MediaState == CallMediaState.Failed)
                return;
            if (update.Data.Length is 0 or > MaxSignalingDataBytes)
            {
                overflow = update.Data.Length > MaxSignalingDataBytes;
                if (!overflow)
                    return;
            }
            else
            {
                byte[] data = [.. update.Data];
                if (!entry.Signaling.Writer.TryWrite(data))
                {
                    overflow = true;
                }
                else
                {
                    startPump = entry.Media is not null && !entry.SignalingPumpRunning;
                }
                EmitLocked(new PersonalCallSignalingData
                {
                    Sequence = NextSequence(),
                    Timestamp = _time.GetUtcNow(),
                    CallId = entry.Id,
                    Data = data,
                });
            }
        }
        if (overflow)
            SetPersonalMediaFailed(update.PhoneCallId, "The bounded call signaling queue overflowed.");
        if (startPump)
            StartSignalingPumpIfNeeded(update.PhoneCallId);
    }

    private void StartSignalingPumpIfNeeded(long callId)
    {
        ICallMediaSession? session = null;
        ChannelReader<byte[]>? reader = null;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry) || IsTerminal(entry.State) ||
                entry.Media is null || entry.SignalingPumpRunning)
                return;
            entry.SignalingPumpRunning = true;
            session = entry.Media;
            reader = entry.Signaling.Reader;
        }

        RunBackground(async cancellationToken =>
        {
            try
            {
                await foreach (byte[] data in reader!.ReadAllAsync(cancellationToken).ConfigureAwait(false))
                    await session!.PushSignalingDataAsync(data, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            catch (Exception error)
            {
                SetPersonalMediaFailed(callId, $"Media signaling failed: {error.Message}");
            }
            finally
            {
                lock (_gate)
                {
                    if (_personalCalls.TryGetValue(callId, out var entry))
                        entry.SignalingPumpRunning = false;
                }
            }
        });
    }

    private async ValueTask<bool> SendSignalingCoreAsync(long callId, ReadOnlyMemory<byte> data,
        TimeSpan? timeout, CancellationToken cancellationToken)
    {
        if (data.Length is 0 or > MaxSignalingDataBytes)
            throw new ArgumentException($"Call signaling data must be 1..{MaxSignalingDataBytes} bytes.", nameof(data));
        InputPhoneCall peer;
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            if (entry.State != PersonalCallState.Confirmed)
                throw new CallStateException("Signaling data can be sent only after the call is confirmed.");
            peer = InputPhoneCall(entry);
        }
        return await InvokeMutationAsync(new PhoneSendSignalingData
        {
            Peer = peer,
            Data = data.ToArray(),
        }, timeout, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Selects the protocol handed to the media engine. Telegram negotiates
    /// <c>library_versions</c> in the final <c>phoneCall</c>: the server returns the versions both
    /// peers support, preferred first, and the reference clients initialize tgcalls from exactly
    /// that list. The deprecated libtgvoip fields are not negotiated, so the locally advertised
    /// values are kept for them.
    /// </summary>
    private CallProtocolProfile MediaProtocol(PhoneCallProtocol? negotiated)
    {
        if (negotiated is not { LibraryVersions.Length: > 0 })
            return _protocol;
        string[] versions = negotiated.LibraryVersions
            .Where(static version => !string.IsNullOrWhiteSpace(version) && version.Length <= 32)
            .Take(CallProtocolProfile.MaxLibraryVersions)
            .ToArray();
        return versions.Length == 0
            ? _protocol
            : new CallProtocolProfile(versions, _protocol.MinLayer, _protocol.MaxLayer,
                _protocol.UdpP2p, _protocol.UdpReflector);
    }

    private PersonalCallEntry CreateIncomingEntry(PhoneCallRequested requested)
    {
        var now = _time.GetUtcNow();
        return new PersonalCallEntry
        {
            Id = requested.Id,
            AccessHash = requested.AccessHash,
            Direction = PersonalCallDirection.Incoming,
            Video = requested.Video,
            PeerUserId = requested.AdminId,
            State = PersonalCallState.Ringing,
            Protocol = requested.Protocol,
            GAHash = [.. requested.GAHash],
            Latest = requested,
            CreatedAt = FromUnixSeconds(requested.Date, now),
            UpdatedAt = now,
            MediaState = CallMediaState.NotStarted,
            Signaling = CreateSignalingChannel(),
        };
    }

    private PersonalCallInfo GetPersonalSnapshot(long callId)
    {
        lock (_gate)
        {
            if (!_personalCalls.TryGetValue(callId, out var entry))
                throw new CallNotFoundException(callId);
            return SnapshotPersonal(entry);
        }
    }

    private PersonalCallInfo SnapshotPersonal(PersonalCallEntry entry) => new()
    {
        Id = entry.Id,
        AccessHash = entry.AccessHash,
        Direction = entry.Direction,
        State = entry.State,
        Video = entry.Video,
        PeerUserId = entry.PeerUserId,
        CreatedAt = entry.CreatedAt,
        UpdatedAt = entry.UpdatedAt,
        Latest = entry.Latest,
        Protocol = entry.Protocol,
        KeyVerified = entry.KeyVerified,
        KeyFingerprint = entry.Fingerprint,
        Emojis = entry.Emojis,
        P2pAllowed = entry.P2pAllowed,
        ConferenceSupported = entry.ConferenceSupported,
        Connections = entry.Connections.Count == 0
            ? Array.Empty<CallConnectionInfo>()
            : [.. entry.Connections],
        MediaState = entry.MediaState,
        MediaEngine = entry.MediaEngineName,
        MediaError = entry.MediaError,
        ConnectDate = entry.ConnectDate,
        EndReason = entry.EndReason,
        EndReasonSlug = entry.EndReasonSlug,
        DurationSeconds = entry.DurationSeconds,
        NeedRating = entry.NeedRating,
        NeedDebug = entry.NeedDebug,
        LastError = entry.LastError,
        UpdatesLost = entry.UpdatesLost,
    };

    private PersonalCallChanged PersonalEvent(PersonalCallEntry entry, PersonalCallState previous) => new()
    {
        Sequence = NextSequence(),
        Timestamp = _time.GetUtcNow(),
        CallId = entry.Id,
        Call = SnapshotPersonal(entry),
        Previous = previous,
    };

    private Channel<byte[]> CreateSignalingChannel() =>
        Channel.CreateBounded<byte[]>(new BoundedChannelOptions(_options.MediaQueueCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait, // TryWrite must report a full queue without blocking the update pump.
            SingleReader = true,
            SingleWriter = false,
        });

    private void TrimPersonalCallsLocked()
    {
        List<PersonalCallEntry> terminal = _personalCalls.Values
            .Where(static entry => IsTerminal(entry.State))
            .OrderBy(static entry => entry.UpdatedAt)
            .ToList();
        int excess = terminal.Count - _options.MaxRetainedEndedCalls;
        for (int i = 0; i < excess; ++i)
        {
            PersonalCallEntry entry = terminal[i];
            _personalCalls.Remove(entry.Id);
            entry.DisposeSecrets();
        }
    }

    private static InputPhoneCall InputPhoneCall(PersonalCallEntry entry) =>
        new() { Id = entry.Id, AccessHash = entry.AccessHash };

    private int CallDurationSeconds(PersonalCallEntry entry)
    {
        if (entry.ConnectDate is not int start || start <= 0)
            return 0;
        long now = _time.GetUtcNow().ToUnixTimeSeconds();
        return (int)Math.Clamp(now - start, 0, int.MaxValue);
    }

    private static long CallId(PhoneCallBase call) => call switch
    {
        PhoneCallWaiting value => value.Id,
        PhoneCallRequested value => value.Id,
        PhoneCallAccepted value => value.Id,
        PhoneCall value => value.Id,
        PhoneCallDiscarded value => value.Id,
        _ => 0,
    };

    private static long CallAccessHash(PhoneCallBase call) => call switch
    {
        PhoneCallWaiting value => value.AccessHash,
        PhoneCallRequested value => value.AccessHash,
        PhoneCallAccepted value => value.AccessHash,
        PhoneCall value => value.AccessHash,
        PhoneCallDiscarded value => 0,
        _ => 0,
    };

    private static PhoneCallProtocol? CallProtocol(PhoneCallBase call) => call switch
    {
        PhoneCallWaiting value => value.Protocol,
        PhoneCallRequested value => value.Protocol,
        PhoneCallAccepted value => value.Protocol,
        PhoneCall value => value.Protocol,
        _ => null,
    };

    private static (CallEndReason Reason, string? Slug) MapDiscardReason(PhoneCallDiscardReasonBase? reason) =>
        reason switch
        {
            PhoneCallDiscardReasonMissed => (CallEndReason.Missed, null),
            PhoneCallDiscardReasonHangup => (CallEndReason.Hangup, null),
            PhoneCallDiscardReasonBusy => (CallEndReason.Busy, null),
            PhoneCallDiscardReasonDisconnect => (CallEndReason.Disconnect, null),
            PhoneCallDiscardReasonMigrateConferenceCall migrate =>
                (CallEndReason.MigrateConferenceCall, migrate.Slug),
            _ => (CallEndReason.None, null),
        };

    private DateTimeOffset FromUnixSeconds(int seconds, DateTimeOffset fallback) =>
        seconds > 0 && seconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds()
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : fallback;

    private sealed class PersonalCallEntry
    {
        internal long Id;
        internal long AccessHash;
        internal PersonalCallDirection Direction;
        internal bool Video;
        internal long PeerUserId;
        internal PersonalCallState State;
        internal PhoneCallBase? Latest;
        internal PhoneCallProtocol? Protocol;
        internal CallDhSecret? Secret;
        internal byte[]? LocalPublic;
        internal byte[]? PeerPublic;
        internal byte[]? GAHash;
        internal byte[]? Key;
        internal long? Fingerprint;
        internal CallKeyEmoji? Emojis;
        internal bool KeyVerified;
        internal bool P2pAllowed;
        internal bool ConferenceSupported;
        internal List<CallConnectionInfo> Connections = [];
        internal DataJSON? CustomParameters;
        internal int? ConnectDate;
        internal DateTimeOffset CreatedAt;
        internal DateTimeOffset UpdatedAt;
        internal ICallMediaSession? Media;
        internal CallMediaState MediaState;
        internal string? MediaEngineName;
        internal string? MediaError;
        internal Channel<byte[]> Signaling = null!;
        internal bool SignalingPumpRunning;
        internal bool AcceptInFlight;
        internal bool ConfirmInFlight;
        internal bool UpdatesLost;
        internal CallEndReason EndReason;
        internal string? EndReasonSlug;
        internal int? DurationSeconds;
        internal bool NeedRating;
        internal bool NeedDebug;
        internal string? LastError;

        internal void DisposeSecrets()
        {
            Secret?.Dispose();
            Secret = null;
            if (Key is not null)
            {
                CryptographicOperations.ZeroMemory(Key);
                Key = null;
            }
            if (GAHash is not null)
            {
                CryptographicOperations.ZeroMemory(GAHash);
                GAHash = null;
            }
            Signaling.Writer.TryComplete();
        }
    }
}

