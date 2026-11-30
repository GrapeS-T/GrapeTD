using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

/// <summary>A form returned by <c>payments.getPaymentForm</c>, already prepared for submission.</summary>
/// <remarks>
/// The plan is a client-side value: it does not represent a charge. Submit a prepared plan once;
/// after a verification request, observe Telegram's resulting updates or read the invoice receipt.
/// </remarks>
public sealed record class PaymentPlan(long FormId, InputInvoiceBase Invoice, PaymentsPaymentFormBase Form,
    string? RequestedInfoId, string? ShippingOptionId, long? TipAmount)
{
    /// <summary>True for invoices paid from the account's Stars balance; those submissions carry no card data.</summary>
    public bool UsesStars => Form is PaymentsPaymentFormStars or PaymentsPaymentFormStarGift;
}

/// <summary>Server evidence that a payment was accepted and is terminal.</summary>
public sealed record class PaymentEvidence(PeerKey Peer, int MessageId, string Currency, long TotalAmount,
    string? InvoiceSlug, bool Recurring, DateTimeOffset? SubscriptionUntil, PaymentRequestedInfo? RequestedInfo);

/// <summary>Result of submitting a payment form. Only <see cref="PaymentCompleted"/> is terminal.</summary>
public closed record class PaymentOutcome;
/// <summary>The server accepted the charge and returned the resulting updates.</summary>
public sealed record class PaymentCompleted(UpdatesBase Updates, PaymentEvidence? Evidence) : PaymentOutcome;
/// <summary>The provider requires an external step (3-D Secure, browser confirmation) before the charge completes.</summary>
public sealed record class PaymentVerificationRequired(string Url, PaymentPlan Plan) : PaymentOutcome;
/// <summary>The invoice asks for a name, phone, e-mail or shipping address; call again with <c>requestedInfo</c>.</summary>
public sealed record class PaymentInformationRequired(PaymentsPaymentForm Form) : PaymentOutcome;
/// <summary>The invoice needs a shipping option from the validated list; call again with <c>shippingOptionId</c>.</summary>
public sealed record class PaymentShippingChoiceRequired(PaymentPlan Plan, PaymentsValidatedRequestedInfo Validated) : PaymentOutcome;
/// <summary>The invoice is paid from Stars; use <see cref="TelegramClient.PurchaseWithStarsAsync"/> instead.</summary>
public sealed record class PaymentMethodMismatch(PaymentsPaymentFormBase Form) : PaymentOutcome;

public sealed partial class TelegramClient
{
    /// <summary>Creates a payment form without validating data or charging anything. Reads may be retried.</summary>
    public ValueTask<PaymentsPaymentFormBase> CreatePaymentFormAsync(InputInvoiceBase invoice,
        DataJSON? themeParams = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invoice);
        return Raw.InvokeFacadeAsync(new PaymentsGetPaymentForm { Invoice = invoice, ThemeParams = themeParams },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Validates requested payment details. This is a mutation; an unknown outcome is never replayed.</summary>
    public ValueTask<PaymentsValidatedRequestedInfo> ValidatePaymentInfoAsync(InputInvoiceBase invoice,
        PaymentRequestedInfo info, bool save = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invoice);
        ArgumentNullException.ThrowIfNull(info);
        return Raw.InvokeFacadeAsync(new PaymentsValidateRequestedInfo
        {
            Invoice = invoice,
            Info = info,
            Save = save,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Runs the card payment workflow: create the form, validate requested details when required, then submit.
    /// A definitive verification request returns <see cref="PaymentVerificationRequired"/>; an unknown outcome
    /// throws <see cref="RpcOutcomeUnknownException"/> and must not be resubmitted automatically.
    /// </summary>
    public async ValueTask<PaymentOutcome> PurchaseWithCardAsync(InputInvoiceBase invoice,
        InputPaymentCredentialsBase credentials, PaymentRequestedInfo? requestedInfo = null,
        string? shippingOptionId = null, bool saveInfo = false, long? tipAmount = null,
        DataJSON? themeParams = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invoice);
        ArgumentNullException.ThrowIfNull(credentials);
        var budget = Raw.CreateBudget(timeout);
        var form = await CreatePaymentFormAsync(invoice, themeParams, budget.Remaining(), cancellationToken).ConfigureAwait(false);
        if (form is not PaymentsPaymentForm card)
            return new PaymentMethodMismatch(form);

        string? requestedInfoId = null;
        if (NeedsPaymentInfo(card.Invoice))
        {
            if (requestedInfo is null)
                return new PaymentInformationRequired(card);
            var validated = await ValidatePaymentInfoAsync(invoice, requestedInfo, saveInfo, budget.Remaining(), cancellationToken)
                .ConfigureAwait(false);
            requestedInfoId = validated.Id;
            if (validated.ShippingOptions is { Length: > 0 } options)
            {
                if (shippingOptionId is null)
                    return new PaymentShippingChoiceRequired(
                        new PaymentPlan(card.FormId, invoice, card, requestedInfoId, null, tipAmount), validated);
                if (Array.FindIndex(options, option => option.Id == shippingOptionId) < 0)
                    throw new ArgumentException("The shipping option was not returned by Telegram.", nameof(shippingOptionId));
            }
        }

        var plan = new PaymentPlan(card.FormId, invoice, card, requestedInfoId, shippingOptionId, tipAmount);
        return await SubmitCardPaymentAsync(plan, credentials, budget.Remaining(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Submits a previously created card plan, for example after selecting a shipping option.
    /// Never resubmit the plan after a verification request or an unknown result.
    /// </summary>
    public async ValueTask<PaymentOutcome> SubmitCardPaymentAsync(PaymentPlan plan,
        InputPaymentCredentialsBase credentials, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(credentials);
        if (plan.UsesStars)
            throw new ArgumentException("The plan is paid from Stars; submit it without card credentials.", nameof(plan));
        var result = await Raw.InvokeFacadeAsync(new PaymentsSendPaymentForm
        {
            FormId = plan.FormId,
            Invoice = plan.Invoice,
            RequestedInfoId = plan.RequestedInfoId,
            ShippingOptionId = plan.ShippingOptionId,
            Credentials = credentials,
            TipAmount = plan.TipAmount,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return ClassifyPayment(result, plan);
    }

    /// <summary>
    /// Runs the Stars payment workflow: create the form, require a Stars/StarGift form, then submit it.
    /// A definitive verification request returns <see cref="PaymentVerificationRequired"/>; an unknown outcome
    /// throws <see cref="RpcOutcomeUnknownException"/> and is not replayed.
    /// </summary>
    public async ValueTask<PaymentOutcome> PurchaseWithStarsAsync(InputInvoiceBase invoice,
        DataJSON? themeParams = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invoice);
        var budget = Raw.CreateBudget(timeout);
        var form = await CreatePaymentFormAsync(invoice, themeParams, budget.Remaining(), cancellationToken).ConfigureAwait(false);
        if (form is PaymentsPaymentFormStars stars)
            return await SubmitStarsPaymentAsync(new PaymentPlan(stars.FormId, invoice, stars, null, null, null),
                budget.Remaining(), cancellationToken).ConfigureAwait(false);
        if (form is PaymentsPaymentFormStarGift gift)
            return await SubmitStarsPaymentAsync(new PaymentPlan(gift.FormId, invoice, gift, null, null, null),
                budget.Remaining(), cancellationToken).ConfigureAwait(false);
        return new PaymentMethodMismatch(form);
    }

    /// <summary>Submits a Stars plan. This call is never retried automatically.</summary>
    public async ValueTask<PaymentOutcome> SubmitStarsPaymentAsync(PaymentPlan plan, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (!plan.UsesStars)
            throw new ArgumentException("The plan requires card credentials; use SubmitCardPaymentAsync.", nameof(plan));
        var result = await Raw.InvokeFacadeAsync(new PaymentsSendStarsForm
        {
            FormId = plan.FormId,
            Invoice = plan.Invoice,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return ClassifyPayment(result, plan);
    }

    /// <summary>
    /// Reads the receipt of a message invoice after external verification or an unknown submit result.
    /// A null result means no receipt was visible, not that the charge failed. This never submits a payment.
    /// </summary>
    public async ValueTask<PaymentsPaymentReceiptBase?> CheckInvoicePaymentAsync(InputInvoiceMessage invoice,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invoice);
        var budget = Raw.CreateBudget(timeout);
        var message = await GetMessageAsync(new PeerTarget(invoice.Peer), invoice.MsgId, budget.Remaining(), cancellationToken)
            .ConfigureAwait(false);
        if (message is not Message { Id: var id, Media: MessageMediaInvoice { ReceiptMsgId: int receiptId } } ||
            id != invoice.MsgId)
            return null;
        return await GetPaymentReceiptAsync(invoice.Peer, receiptId, budget.Remaining(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Returns the receipt of a completed payment message. A retry re-reads the same receipt.</summary>
    public ValueTask<PaymentsPaymentReceiptBase> GetPaymentReceiptAsync(InputPeerBase peer, int msgId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(msgId);
        return Raw.InvokeFacadeAsync(new PaymentsGetPaymentReceipt { Peer = peer, MsgId = msgId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Returns the receipt referenced by accepted payment evidence.</summary>
    public ValueTask<PaymentsPaymentReceiptBase> GetPaymentReceiptAsync(PaymentEvidence evidence,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        return GetPaymentReceiptAsync(ResolveKnownPeer(evidence.Peer), evidence.MessageId, timeout, cancellationToken);
    }

    /// <summary>Reads saved payment credentials and address data. A retry re-reads the same snapshot.</summary>
    public ValueTask<PaymentsSavedInfo> GetSavedPaymentInfoAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsGetSavedInfo(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Deletes saved payment data. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ClearSavedPaymentInfoAsync(bool credentials, bool info, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new PaymentsClearSavedInfo { Credentials = credentials, Info = info },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Reads bank card metadata for a card number. A retry re-reads the same data.</summary>
    public ValueTask<PaymentsBankCardData> GetBankCardDataAsync(string number, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(number);
        return Raw.InvokeFacadeAsync(new PaymentsGetBankCardData { Number = number },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Exports a bot invoice media as a t.me link. A retry re-reads the same link.</summary>
    public ValueTask<PaymentsExportedInvoice> ExportInvoiceAsync(InputMediaBase invoiceMedia,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invoiceMedia);
        return Raw.InvokeFacadeAsync(new PaymentsExportInvoice { InvoiceMedia = invoiceMedia },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Checks whether the current store account can buy a store product. A retry re-reads the answer.</summary>
    public ValueTask<bool> CanPurchaseStoreAsync(InputStorePaymentPurposeBase purpose, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(purpose);
        return Raw.InvokeFacadeAsync(new PaymentsCanPurchaseStore { Purpose = purpose },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Assigns an Apple App Store transaction to a Telegram purchase. The receipt is issued by the platform;
    /// Telegram is not the payment provider here. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<UpdatesBase> AssignAppStorePurchaseAsync(byte[] receipt, InputStorePaymentPurposeBase purpose,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        ArgumentNullException.ThrowIfNull(purpose);
        return Raw.InvokeFacadeAsync(new PaymentsAssignAppStoreTransaction { Receipt = receipt, Purpose = purpose },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Assigns a Google Play transaction to a Telegram purchase. The receipt is issued by the platform;
    /// Telegram is not the payment provider here. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<UpdatesBase> AssignPlayStorePurchaseAsync(DataJSON receipt, InputStorePaymentPurposeBase purpose,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        ArgumentNullException.ThrowIfNull(purpose);
        return Raw.InvokeFacadeAsync(new PaymentsAssignPlayMarketTransaction { Receipt = receipt, Purpose = purpose },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Finds the terminal payment evidence in an updates payload returned by a payment call.</summary>
    public static PaymentEvidence? FindPaymentEvidence(UpdatesBase updates)
    {
        ArgumentNullException.ThrowIfNull(updates);
        foreach (var message in PaymentMessages(updates))
        {
            if (message is not MessageService service)
                continue;
            switch (service.Action)
            {
                case MessageActionPaymentSent sent:
                    return new PaymentEvidence(RawAccountClient.PeerIdentity(service.PeerId), service.Id,
                        sent.Currency, sent.TotalAmount, sent.InvoiceSlug, sent.RecurringInit || sent.RecurringUsed,
                        FromUnix(sent.SubscriptionUntilDate), null);
                case MessageActionPaymentSentMe me:
                    return new PaymentEvidence(RawAccountClient.PeerIdentity(service.PeerId), service.Id,
                        me.Currency, me.TotalAmount, null, me.RecurringInit || me.RecurringUsed,
                        FromUnix(me.SubscriptionUntilDate), me.Info);
            }
        }
        return null;
    }

    private static PaymentOutcome ClassifyPayment(PaymentsPaymentResultBase result, PaymentPlan plan) => result switch
    {
        PaymentsPaymentResult completed => new PaymentCompleted(completed.Updates, FindPaymentEvidence(completed.Updates)),
        PaymentsPaymentVerificationNeeded verification => new PaymentVerificationRequired(verification.Url, plan),
        _ => throw new InvalidDataException("Telegram returned an unknown payment result constructor."),
    };

    private static bool NeedsPaymentInfo(Invoice invoice) =>
        invoice.NameRequested || invoice.PhoneRequested || invoice.EmailRequested || invoice.ShippingAddressRequested;

    private static DateTimeOffset? FromUnix(int? seconds) =>
        seconds is int value ? DateTimeOffset.FromUnixTimeSeconds(value) : null;

    private static IEnumerable<MessageBase> PaymentMessages(UpdatesBase updates)
    {
        switch (updates)
        {
            case UpdateShort one:
                if (MessageOf(one.Update) is { } shortMessage)
                    yield return shortMessage;
                break;
            case GrapeTD.Api.Schema.Updates value:
                foreach (var update in value.UpdatesValue)
                    if (MessageOf(update) is { } message)
                        yield return message;
                break;
            case UpdatesCombined value:
                foreach (var update in value.Updates)
                    if (MessageOf(update) is { } message)
                        yield return message;
                break;
        }
    }

    private static MessageBase? MessageOf(UpdateBase update) => update switch
    {
        UpdateNewMessage value => value.Message,
        UpdateNewChannelMessage value => value.Message,
        UpdateNewScheduledMessage value => value.Message,
        _ => null,
    };
}
