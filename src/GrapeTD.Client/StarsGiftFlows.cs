using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Result of buying a collectible gift from a Stars balance.</summary>
public closed record class GiftPurchaseOutcome;
/// <summary>The payment call reached the server; inspect <see cref="PaymentOutcome"/> for verification or completion.</summary>
public sealed record class GiftPurchaseStarted(PaymentOutcome Payment) : GiftPurchaseOutcome;
/// <summary>The gift cannot be sent to this account for the stated reason.</summary>
public sealed record class GiftPurchaseRefused(TextWithEntities Reason) : GiftPurchaseOutcome;

public sealed partial class TelegramClient
{
    /// <summary>Reads the Stars balance and subscription state of a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarsStatus> GetStarsStatusAsync(InputPeerBase peer, bool ton = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarsStatus { Peer = peer, Ton = ton },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads one Stars transaction page. A retry reads a new page snapshot.</summary>
    public ValueTask<PaymentsStarsStatus> GetStarsTransactionsAsync(InputPeerBase peer, string offset = "",
        int limit = 100, bool inbound = false, bool outbound = false, bool ascending = false, bool ton = false,
        string? subscriptionId = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentNullException.ThrowIfNull(offset);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarsTransactions
        {
            Peer = peer,
            Offset = offset,
            Limit = limit,
            Inbound = inbound,
            Outbound = outbound,
            Ascending = ascending,
            Ton = ton,
            SubscriptionId = subscriptionId,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads Stars transactions by server ID. A retry re-reads the same records.</summary>
    public ValueTask<PaymentsStarsStatus> GetStarsTransactionsByIdAsync(InputPeerBase peer,
        InputStarsTransaction[] ids, bool ton = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(ids);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarsTransactionsByID { Peer = peer, Id = ids, Ton = ton },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads recurring Stars subscriptions of a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarsStatus> GetStarsSubscriptionsAsync(InputPeerBase peer, string offset = "",
        bool missingBalance = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(offset);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarsSubscriptions
        {
            Peer = peer,
            Offset = offset,
            MissingBalance = missingBalance,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Cancels or resumes a Stars subscription. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ChangeStarsSubscriptionAsync(InputPeerBase peer, string subscriptionId, bool? canceled,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        return Raw.InvokeFacadeAsync(new PaymentsChangeStarsSubscription
        {
            Peer = peer,
            SubscriptionId = subscriptionId,
            Canceled = canceled,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-side: marks a Stars subscription as fulfilled. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> FulfillStarsSubscriptionAsync(InputPeerBase peer, string subscriptionId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        return Raw.InvokeFacadeAsync(new PaymentsFulfillStarsSubscription
        {
            Peer = peer,
            SubscriptionId = subscriptionId,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-side: cancels or restores a user's Stars subscription. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> BotCancelStarsSubscriptionAsync(InputUserBase userId, string chargeId, bool restore,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(userId);
        ArgumentException.ThrowIfNullOrWhiteSpace(chargeId);
        return Raw.InvokeFacadeAsync(new PaymentsBotCancelStarsSubscription
        {
            UserId = userId,
            ChargeId = chargeId,
            Restore = restore,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads Stars top-up packages. A retry re-reads the list.</summary>
    public ValueTask<StarsTopupOption[]> GetStarsTopupOptionsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarsTopupOptions(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads Stars gift packages, optionally targeted at a user. A retry re-reads the list.</summary>
    public ValueTask<StarsGiftOption[]> GetStarsGiftOptionsAsync(InputUserBase? userId = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarsGiftOptions { UserId = userId },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads Stars giveaway packages. A retry re-reads the list.</summary>
    public ValueTask<StarsGiveawayOption[]> GetStarsGiveawayOptionsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarsGiveawayOptions(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads channel Stars revenue statistics. A retry re-reads the same range.</summary>
    public ValueTask<PaymentsStarsRevenueStats> GetStarsRevenueStatsAsync(InputPeerBase peer, bool ton = false,
        bool dark = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarsRevenueStats
        {
            Peer = peer,
            Ton = ton,
            Dark = dark,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Requests a revenue withdrawal URL. The cloud-password proof is supplied by the authorization owner;
    /// this call does not persist or transport the password. A retry re-requests the same URL.
    /// </summary>
    public ValueTask<PaymentsStarsRevenueWithdrawalUrl> GetStarsRevenueWithdrawalUrlAsync(InputPeerBase peer,
        InputCheckPasswordSRPBase password, long? amount = null, bool ton = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(password);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarsRevenueWithdrawalUrl
        {
            Peer = peer,
            Password = password,
            Amount = amount,
            Ton = ton,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the Stars revenue ads account URL. A retry re-reads the same URL.</summary>
    public ValueTask<PaymentsStarsRevenueAdsAccountUrl> GetStarsRevenueAdsAccountUrlAsync(InputPeerBase peer,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarsRevenueAdsAccountUrl { Peer = peer },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Launches a previously purchased prepaid giveaway. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> LaunchPrepaidGiveawayAsync(InputPeerBase peer, long giveawayId,
        InputStorePaymentPurposeBase purpose, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(purpose);
        return Raw.InvokeFacadeAsync(new PaymentsLaunchPrepaidGiveaway
        {
            Peer = peer,
            GiveawayId = giveawayId,
            Purpose = purpose,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads giveaway progress from its channel message. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsGiveawayInfoBase> GetGiveawayInfoAsync(InputPeerBase peer, int msgId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(msgId);
        return Raw.InvokeFacadeAsync(new PaymentsGetGiveawayInfo { Peer = peer, MsgId = msgId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Checks a premium gift-code slug without applying it. A retry re-reads the same answer.</summary>
    public ValueTask<PaymentsCheckedGiftCode> CheckGiftCodeAsync(string slug, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        return Raw.InvokeFacadeAsync(new PaymentsCheckGiftCode { Slug = slug },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Applies a premium gift code. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> ApplyGiftCodeAsync(string slug, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        return Raw.InvokeFacadeAsync(new PaymentsApplyGiftCode { Slug = slug },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads purchasable premium gift-code options. A retry re-reads the list.</summary>
    public ValueTask<PremiumGiftCodeOption[]> GetPremiumGiftCodeOptionsAsync(InputPeerBase? boostPeer = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetPremiumGiftCodeOptions { BoostPeer = boostPeer },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>
    /// Buys a premium gift code with the account's Stars balance. The option must come from
    /// <see cref="GetPremiumGiftCodeOptionsAsync"/>; the same verification and no-replay rules as other payments apply.
    /// </summary>
    public ValueTask<PaymentOutcome> PurchasePremiumGiftCodeAsync(PremiumGiftCodeOption option,
        InputUserBase[] users, InputPeerBase? boostPeer = null, TextWithEntities? message = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(option);
        ArgumentNullException.ThrowIfNull(users);
        var invoice = new InputInvoicePremiumGiftCode
        {
            Purpose = new InputStorePaymentPremiumGiftCode
            {
                Users = users,
                BoostPeer = boostPeer,
                Currency = option.Currency,
                Amount = option.Amount,
                Message = message,
            },
            Option = option,
        };
        return PurchaseWithStarsAsync(invoice, timeout: timeout, cancellationToken: cancellationToken);
    }

    /// <summary>Reads the gift catalog. A retry re-reads the catalog snapshot.</summary>
    public ValueTask<PaymentsStarGiftsBase> GetStarGiftsAsync(int hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarGifts { Hash = hash }, timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads one unique collectible gift by slug. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsUniqueStarGift> GetUniqueStarGiftAsync(string slug, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        return Raw.InvokeFacadeAsync(new PaymentsGetUniqueStarGift { Slug = slug },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the possible upgrade attributes of a gift. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarGiftUpgradePreview> GetStarGiftUpgradePreviewAsync(long giftId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarGiftUpgradePreview { GiftId = giftId },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads the upgrade attributes of a gift. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarGiftUpgradeAttributes> GetStarGiftUpgradeAttributesAsync(long giftId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarGiftUpgradeAttributes { GiftId = giftId },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Checks whether this account may send a gift. A retry re-reads the answer.</summary>
    public ValueTask<PaymentsCheckCanSendGiftResultBase> CheckCanSendGiftAsync(long giftId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsCheckCanSendGift { GiftId = giftId },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>
    /// Checks gift eligibility, then buys and sends it from the Stars balance. The eligibility check is read-only;
    /// the payment is never replayed after an unknown outcome.
    /// </summary>
    public async ValueTask<GiftPurchaseOutcome> PurchaseStarGiftAsync(InputPeerBase peer, long giftId,
        bool hideName = false, bool includeUpgrade = false, TextWithEntities? message = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        var check = await CheckCanSendGiftAsync(giftId, timeout, cancellationToken).ConfigureAwait(false);
        if (check is PaymentsCheckCanSendGiftResultFail fail)
            return new GiftPurchaseRefused(fail.Reason);
        var invoice = new InputInvoiceStarGift
        {
            Peer = peer,
            GiftId = giftId,
            HideName = hideName,
            IncludeUpgrade = includeUpgrade,
            Message = message,
        };
        return new GiftPurchaseStarted(await PurchaseWithStarsAsync(invoice, timeout: timeout,
            cancellationToken: cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Reads saved gifts of a peer. A retry reads a new page snapshot.</summary>
    public ValueTask<PaymentsSavedStarGifts> GetSavedStarGiftsAsync(InputPeerBase peer, string offset = "",
        int limit = 100, int? collectionId = null, bool sortByValue = false, bool excludeUnsaved = false,
        bool excludeSaved = false, bool excludeUnique = false, bool excludeUnlimited = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new PaymentsGetSavedStarGifts
        {
            Peer = peer,
            Offset = offset,
            Limit = limit,
            CollectionId = collectionId,
            SortByValue = sortByValue,
            ExcludeUnsaved = excludeUnsaved,
            ExcludeSaved = excludeSaved,
            ExcludeUnique = excludeUnique,
            ExcludeUnlimited = excludeUnlimited,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads selected saved gifts by handle. A retry re-reads the same records.</summary>
    public ValueTask<PaymentsSavedStarGifts> GetSavedStarGiftAsync(InputSavedStarGiftBase[] gifts,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gifts);
        return Raw.InvokeFacadeAsync(new PaymentsGetSavedStarGift { Stargift = gifts },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Saves or unsaves a received gift. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SaveStarGiftAsync(InputSavedStarGiftBase gift, bool unsave = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        return Raw.InvokeFacadeAsync(new PaymentsSaveStarGift { Stargift = gift, Unsave = unsave },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Converts a gift into Stars. This destroys the gift; an unknown outcome is not replayed.</summary>
    public ValueTask<bool> ConvertStarGiftAsync(InputSavedStarGiftBase gift, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        return Raw.InvokeFacadeAsync(new PaymentsConvertStarGift { Stargift = gift },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Transfers a collectible gift to another peer. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> TransferStarGiftAsync(InputSavedStarGiftBase gift, InputPeerBase to,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        ArgumentNullException.ThrowIfNull(to);
        return Raw.InvokeFacadeAsync(new PaymentsTransferStarGift { Stargift = gift, ToId = to },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Upgrades a gift into a unique collectible. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> UpgradeStarGiftAsync(InputSavedStarGiftBase gift, bool keepOriginalDetails = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        return Raw.InvokeFacadeAsync(new PaymentsUpgradeStarGift
        {
            Stargift = gift,
            KeepOriginalDetails = keepOriginalDetails,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Pins a unique gift on a profile or channel. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DisplayStarGiftAsync(string slug, InputPeerBase? peer = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        return Raw.InvokeFacadeAsync(new PaymentsDisplayStarGift { Slug = slug, Peer = peer },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes a saved gift. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DeleteStarGiftAsync(InputSavedStarGiftBase gift, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        return Raw.InvokeFacadeAsync(new PaymentsDeleteStarGift { Stargift = gift },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Pins saved gifts to the top of a profile. Repeating the same set is safe.</summary>
    public ValueTask<bool> ToggleStarGiftsPinnedToTopAsync(InputPeerBase peer, InputSavedStarGiftBase[] gifts,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(gifts);
        return Raw.InvokeFacadeAsync(new PaymentsToggleStarGiftsPinnedToTop { Peer = peer, Stargift = gifts },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Enables or disables gift notifications in a chat. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleChatStarGiftNotificationsAsync(InputPeerBase peer, bool enabled,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PaymentsToggleChatStarGiftNotifications { Peer = peer, Enabled = enabled },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads gift collections of a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarGiftCollectionsBase> GetStarGiftCollectionsAsync(InputPeerBase peer, long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarGiftCollections { Peer = peer, Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Creates a gift collection. An unknown outcome is not replayed.</summary>
    public ValueTask<StarGiftCollection> CreateStarGiftCollectionAsync(InputPeerBase peer, string title,
        InputSavedStarGiftBase[] gifts, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        ArgumentNullException.ThrowIfNull(gifts);
        return Raw.InvokeFacadeAsync(new PaymentsCreateStarGiftCollection
        {
            Peer = peer,
            Title = title,
            Stargift = gifts,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Edits a gift collection. An unknown outcome is not replayed.</summary>
    public ValueTask<StarGiftCollection> UpdateStarGiftCollectionAsync(InputPeerBase peer, int collectionId,
        string? title = null, InputSavedStarGiftBase[]? delete = null, InputSavedStarGiftBase[]? add = null,
        InputSavedStarGiftBase[]? order = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PaymentsUpdateStarGiftCollection
        {
            Peer = peer,
            CollectionId = collectionId,
            Title = title,
            DeleteStargift = delete,
            AddStargift = add,
            Order = order,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes a gift collection. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DeleteStarGiftCollectionAsync(InputPeerBase peer, int collectionId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new PaymentsDeleteStarGiftCollection
        {
            Peer = peer,
            CollectionId = collectionId,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reorders gift collections by ID. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ReorderStarGiftCollectionsAsync(InputPeerBase peer, int[] order,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(order);
        return Raw.InvokeFacadeAsync(new PaymentsReorderStarGiftCollections { Peer = peer, Order = order },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads resale offers for a gift. A retry reads a new page snapshot.</summary>
    public ValueTask<PaymentsResaleStarGifts> GetResaleStarGiftsAsync(long giftId, string offset = "", int limit = 100,
        bool sortByPrice = false, bool sortByNum = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new PaymentsGetResaleStarGifts
        {
            GiftId = giftId,
            Offset = offset,
            Limit = limit,
            SortByPrice = sortByPrice,
            SortByNum = sortByNum,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads gifts available for crafting. A retry reads a new page snapshot.</summary>
    public ValueTask<PaymentsSavedStarGifts> GetCraftStarGiftsAsync(long giftId, string offset = "", int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new PaymentsGetCraftStarGifts
        {
            GiftId = giftId,
            Offset = offset,
            Limit = limit,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Crafts a new gift from saved gifts. This destroys the inputs; an unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> CraftStarGiftAsync(InputSavedStarGiftBase[] gifts, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gifts);
        return Raw.InvokeFacadeAsync(new PaymentsCraftStarGift { Stargift = gifts },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Sends a resale offer for a collectible gift. Pass the original random ID again only to resume the same offer;
    /// an unknown outcome is not replayed by the client.
    /// </summary>
    public ValueTask<UpdatesBase> SendStarGiftOfferAsync(InputPeerBase peer, string slug, StarsAmountBase price,
        int durationSeconds, long? randomId = null, long? allowPaidStars = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        ArgumentNullException.ThrowIfNull(price);
        if (durationSeconds <= 0)
            throw new ArgumentOutOfRangeException(nameof(durationSeconds));
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId));
        return Raw.InvokeFacadeAsync(new PaymentsSendStarGiftOffer
        {
            Peer = peer,
            Slug = slug,
            Price = price,
            Duration = durationSeconds,
            RandomId = randomId ?? CreateRandomId(),
            AllowPaidStars = allowPaidStars,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Accepts or declines a resale offer. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> ResolveStarGiftOfferAsync(int offerMsgId, bool decline = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(offerMsgId);
        return Raw.InvokeFacadeAsync(new PaymentsResolveStarGiftOffer
        {
            OfferMsgId = offerMsgId,
            Decline = decline,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Changes the resale price of a collectible gift. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> UpdateStarGiftPriceAsync(InputSavedStarGiftBase gift, StarsAmountBase resellAmount,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        ArgumentNullException.ThrowIfNull(resellAmount);
        return Raw.InvokeFacadeAsync(new PaymentsUpdateStarGiftPrice
        {
            Stargift = gift,
            ResellAmount = resellAmount,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads the live state of a gift auction. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarGiftAuctionState> GetStarGiftAuctionStateAsync(InputStarGiftAuctionBase auction,
        int version = 0, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auction);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarGiftAuctionState { Auction = auction, Version = version },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads active gift auctions. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarGiftActiveAuctionsBase> GetStarGiftActiveAuctionsAsync(long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarGiftActiveAuctions { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads gifts acquired from an auction. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsStarGiftAuctionAcquiredGifts> GetStarGiftAuctionAcquiredGiftsAsync(long giftId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetStarGiftAuctionAcquiredGifts { GiftId = giftId },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads the estimated value of a unique gift. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsUniqueStarGiftValueInfo> GetUniqueStarGiftValueInfoAsync(string slug,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        return Raw.InvokeFacadeAsync(new PaymentsGetUniqueStarGiftValueInfo { Slug = slug },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Withdraws a collectible gift to TON. The temporary password must be obtained from the account password
    /// flow; it is not persisted here. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<bool> WithdrawStarGiftAsync(InputSavedStarGiftBase gift, byte[] tmpPassword,
        bool keepOnProfile = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        ArgumentNullException.ThrowIfNull(tmpPassword);
        return Raw.InvokeFacadeAsync(new PaymentsWithdrawStarGift
        {
            Stargift = gift,
            TmpPassword = tmpPassword,
            KeepOnProfile = keepOnProfile,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Requests a collectible withdrawal URL using a temporary password. A retry re-requests the URL.</summary>
    public ValueTask<PaymentsStarGiftWithdrawalUrl> GetStarGiftWithdrawalUrlAsync(InputSavedStarGiftBase gift,
        byte[] tmpPassword, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(gift);
        ArgumentNullException.ThrowIfNull(tmpPassword);
        return Raw.InvokeFacadeAsync(new PaymentsGetStarGiftWithdrawalUrl
        {
            Stargift = gift,
            TmpPassword = tmpPassword,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads suggested star-referral bots. A retry reads a new page snapshot.</summary>
    public ValueTask<PaymentsSuggestedStarRefBots> GetSuggestedStarRefBotsAsync(InputPeerBase peer,
        string offset = "", int limit = 100, bool orderByRevenue = false, bool orderByDate = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new PaymentsGetSuggestedStarRefBots
        {
            Peer = peer,
            Offset = offset,
            Limit = limit,
            OrderByRevenue = orderByRevenue,
            OrderByDate = orderByDate,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads connected star-referral bots. A retry reads a new page snapshot.</summary>
    public ValueTask<PaymentsConnectedStarRefBots> GetConnectedStarRefBotsAsync(InputPeerBase peer, int limit = 100,
        int? offsetDate = null, string? offsetLink = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (offsetDate.HasValue != (offsetLink is not null))
            throw new ArgumentException("A referral cursor needs both the date and the link.");
        return Raw.InvokeFacadeAsync(new PaymentsGetConnectedStarRefBots
        {
            Peer = peer,
            Limit = limit,
            OffsetDate = offsetDate,
            OffsetLink = offsetLink,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the connected star-referral bot of a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsConnectedStarRefBots> GetConnectedStarRefBotAsync(InputPeerBase peer, InputUserBase bot,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new PaymentsGetConnectedStarRefBot { Peer = peer, Bot = bot },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Revokes a star-referral bot link. An unknown outcome is not replayed.</summary>
    public ValueTask<PaymentsConnectedStarRefBots> RevokeStarRefBotAsync(InputPeerBase peer, string link,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(link);
        return Raw.InvokeFacadeAsync(new PaymentsEditConnectedStarRefBot
        {
            Peer = peer,
            Link = link,
            Revoked = true,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads Fragment collectible information for a username or phone. A retry re-reads it.</summary>
    public ValueTask<FragmentCollectibleInfo> GetCollectibleInfoAsync(InputCollectibleBase collectible,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(collectible);
        return Raw.InvokeFacadeAsync(new FragmentGetCollectibleInfo { Collectible = collectible },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads fiat-to-Stars on-ramp providers. A retry re-reads the list.</summary>
    public ValueTask<OnrampProviderInfo[]> GetOnrampProvidersAsync(string? cryptoCurrency = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetOnrampProviders { CryptoCurrency = cryptoCurrency },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads on-ramp base currencies for a provider. A retry re-reads the list.</summary>
    public ValueTask<string[]> GetOnrampBaseCurrenciesAsync(string provider, string cryptoCurrency,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        ArgumentException.ThrowIfNullOrWhiteSpace(cryptoCurrency);
        return Raw.InvokeFacadeAsync(new PaymentsGetOnrampBaseCurrencies
        {
            Provider = provider,
            CryptoCurrency = cryptoCurrency,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads on-ramp availability. A retry re-reads the answer.</summary>
    public ValueTask<OnrampAvailability> GetOnrampAvailabilityAsync(string provider, string cryptoCurrency,
        string? baseCurrency = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        ArgumentException.ThrowIfNullOrWhiteSpace(cryptoCurrency);
        return Raw.InvokeFacadeAsync(new PaymentsGetOnrampAvailability
        {
            Provider = provider,
            CryptoCurrency = cryptoCurrency,
            BaseCurrency = baseCurrency,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads on-ramp limits. A retry re-reads the answer.</summary>
    public ValueTask<OnrampLimits> GetOnrampLimitsAsync(string provider, string cryptoCurrency, string baseCurrency,
        string? paymentMethod = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        ArgumentException.ThrowIfNullOrWhiteSpace(cryptoCurrency);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseCurrency);
        return Raw.InvokeFacadeAsync(new PaymentsGetOnrampLimits
        {
            Provider = provider,
            CryptoCurrency = cryptoCurrency,
            BaseCurrency = baseCurrency,
            PaymentMethod = paymentMethod,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads an on-ramp quote. A retry re-reads the quote.</summary>
    public ValueTask<OnrampQuote> GetOnrampQuoteAsync(string provider, string cryptoCurrency, string baseCurrency,
        string? baseAmount = null, string? cryptoAmount = null, string? paymentMethod = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        ArgumentException.ThrowIfNullOrWhiteSpace(cryptoCurrency);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseCurrency);
        return Raw.InvokeFacadeAsync(new PaymentsGetOnrampQuote
        {
            Provider = provider,
            CryptoCurrency = cryptoCurrency,
            BaseCurrency = baseCurrency,
            BaseAmount = baseAmount,
            CryptoAmount = cryptoAmount,
            PaymentMethod = paymentMethod,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Creates an external on-ramp payment session. The provider returns a URL; the account is credited only after
    /// the external flow completes. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<OnrampSession> CreateOnrampSessionAsync(string provider, string cryptoCurrency, string address,
        string? paymentMethod = null, string? baseCurrency = null, string? baseAmount = null, string? memo = null,
        string? theme = null, string? successReturnUrl = null, string? failReturnUrl = null,
        string? cryptoAmount = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        ArgumentException.ThrowIfNullOrWhiteSpace(cryptoCurrency);
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        return Raw.InvokeFacadeAsync(new PaymentsCreateOnrampSession
        {
            Provider = provider,
            CryptoCurrency = cryptoCurrency,
            Address = address,
            PaymentMethod = paymentMethod,
            BaseCurrency = baseCurrency,
            BaseAmount = baseAmount,
            Memo = memo,
            Theme = theme,
            SuccessReturnUrl = successReturnUrl,
            FailReturnUrl = failReturnUrl,
            CryptoAmount = cryptoAmount,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads Stars/TON currency rates. A retry re-reads the snapshot.</summary>
    public ValueTask<PaymentsCurrencyRates> GetCurrencyRatesAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetCurrencyRates(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Connects a star-referral bot to a peer. An unknown outcome is not replayed.</summary>
    public ValueTask<PaymentsConnectedStarRefBots> ConnectStarRefBotAsync(InputPeerBase peer, InputUserBase bot,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new PaymentsConnectStarRefBot { Peer = peer, Bot = bot },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-side: refunds a Stars charge. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> RefundStarsChargeAsync(InputUserBase user, string chargeId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrWhiteSpace(chargeId);
        return Raw.InvokeFacadeAsync(new PaymentsRefundStarsCharge { UserId = user, ChargeId = chargeId },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Withdraws Stars revenue to a TON wallet using a temporary password from the account password flow.
    /// An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<bool> WithdrawStarsRevenueToWalletAsync(InputPeerBase peer, byte[] tmpPassword,
        long? amount = null, bool ton = true, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(tmpPassword);
        return Raw.InvokeFacadeAsync(new PaymentsWithdrawStarsRevenueToWallet
        {
            Peer = peer,
            TmpPassword = tmpPassword,
            Amount = amount,
            Ton = ton,
        }, timeout, unknownRetries: 0, cancellationToken);
    }
}
