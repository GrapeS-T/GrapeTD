using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Loads the contact list; pass the previous hash to receive a not-modified answer.</summary>
    public ValueTask<ContactsContactsBase> GetContactsAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new ContactsGetContacts { Hash = hash }, timeout, WorkflowRetry.Read,
            cancellationToken);

    /// <summary>Loads contacts imported from the device address book.</summary>
    public ValueTask<SavedContact[]> GetSavedContactsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new ContactsGetSaved(), timeout, WorkflowRetry.Read, cancellationToken);

    /// <summary>Searches users, bots, groups and channels by name or username.</summary>
    public ValueTask<ContactsFound> SearchContactsAsync(string query, int limit = 50, bool bots = false,
        bool broadcasts = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new ContactsSearch
        {
            Q = query,
            Limit = limit,
            Bots = bots,
            Broadcasts = broadcasts,
        }, timeout, WorkflowRetry.Read, cancellationToken);
    }

    /// <summary>Resolves a phone number to an input peer using the cached access hash.</summary>
    public async ValueTask<InputPeerBase> ResolvePhoneAsync(string phone, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phone);
        var resolved = await Raw.InvokeFacadeAsync(new ContactsResolvePhone { Phone = phone },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
        var key = RawAccountClient.PeerIdentity(resolved.Peer);
        return Raw.TryResolvePeer(key, out var peer)
            ? peer
            : throw new PeerResolutionRequiredException(key);
    }

    /// <summary>Adds a user to the contact list.</summary>
    public async ValueTask<UpdatesBase> AddContactAsync(PeerTarget user, string firstName, string lastName,
        string phone, bool addPhonePrivacyException = false, TextWithEntities? note = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(firstName);
        ArgumentNullException.ThrowIfNull(lastName);
        ArgumentException.ThrowIfNullOrWhiteSpace(phone);
        var id = await ResolveUserTargetAsync(user, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ContactsAddContact
        {
            Id = id,
            FirstName = firstName,
            LastName = lastName,
            Phone = phone,
            AddPhonePrivacyException = addPhonePrivacyException,
            Note = note,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes users from the contact list.</summary>
    public async ValueTask<UpdatesBase> DeleteContactsAsync(IReadOnlyList<PeerTarget> users,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(users);
        if (users.Count == 0)
            throw new ArgumentException("At least one contact is required.", nameof(users));
        var ids = new InputUserBase[users.Count];
        for (int i = 0; i < ids.Length; ++i)
            ids[i] = await ResolveUserTargetAsync(users[i], cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ContactsDeleteContacts { Id = ids },
            timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Blocks a peer, optionally only for stories.</summary>
    public async ValueTask<bool> BlockContactAsync(PeerTarget peer, bool stories = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ContactsBlock { Id = target, MyStoriesFrom = stories },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Unblocks a peer, optionally only for stories.</summary>
    public async ValueTask<bool> UnblockContactAsync(PeerTarget peer, bool stories = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ContactsUnblock { Id = target, MyStoriesFrom = stories },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads a page of blocked peers.</summary>
    public ValueTask<ContactsBlockedBase> GetBlockedContactsAsync(int offset = 0, int limit = 100,
        bool stories = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (offset < 0)
            throw new ArgumentOutOfRangeException(nameof(offset));
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new ContactsGetBlocked
        {
            Offset = offset,
            Limit = limit,
            MyStoriesFrom = stories,
        }, timeout, WorkflowRetry.Read, cancellationToken);
    }

    /// <summary>Imports phone-book contacts; retry the same client IDs only when resuming this import.</summary>
    public ValueTask<ContactsImportedContacts> ImportContactsAsync(IReadOnlyList<InputContact> contacts,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contacts);
        if (contacts.Count == 0)
            throw new ArgumentException("At least one contact is required.", nameof(contacts));
        var copy = new InputContact[contacts.Count];
        for (int i = 0; i < copy.Length; ++i)
        {
            var contact = contacts[i] ?? throw new ArgumentException($"Contact at index {i} is null.", nameof(contacts));
            ArgumentException.ThrowIfNullOrWhiteSpace(contact.Phone);
            copy[i] = contact;
        }
        return Raw.InvokeFacadeAsync(new ContactsImportContacts { Contacts = copy },
            timeout, WorkflowRetry.Idempotent, cancellationToken);
    }
}
