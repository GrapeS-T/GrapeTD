# Платформенные семейства API

Документ описывает этап 8 [плана полного покрытия](../full-api-plan.md): профиль, приватность, уведомления, устройства, истории, стикеры и эмодзи, inline-боты, боты, Web Apps, Business, Premium, Stars, подарки и платежи. Он не меняет [границы v0.1](../MTProto-Architecture.md) и не заменяет контракты [клиента](client.md) и [авторизации](auth.md).

## Как устроен фасад

Типизированный Raw API доступен для каждой функции закреплённой схемы через `client.Raw.InvokeAsync`. Фасадные методы нужны там, где важны порядок вызовов, проверка предусловий, стабильный `random_id` или разбор состояния. Поэтому фасад не обязан иметь отдельный метод на каждую TL-функцию.

| Правило | Поведение |
|---|---|
| Чтение | Повтор разрешён: он читает новый снимок сервера. |
| Изменение | Повтор после неизвестного исхода запрещён: метод сообщает `RpcOutcomeUnknownException`, решение принимает вызывающий код. |
| Явная установка состояния | Методы с готовым значением (`hidden`, `enabled`, `paused`, `unsave`) помечены как безопасные для повтора: повтор того же значения не меняет результат. |
| Отправка с `random_id` | Один `random_id` на намерение. Передайте его снова только для возобновления той же операции; фасад не создаёт новую операцию. |
| Платёж | Форма создаётся отдельно от отправки. `PaymentCompleted` — терминальное состояние, `PaymentVerificationRequired` — требование внешнего шага, неизвестный исход — исключение без повтора. |
| Медиа | Загрузка файлов относится к медиа-конвейеру этапа 6. Фасад принимает уже загруженные `InputPhoto`, `InputDocument`, `InputMedia` или `InputFile`. |

## Семейства и условия

| Семейство | Файл фасада | Основные условия |
|---|---|---|
| Профиль, username, фото, эмодзи-статус | `ProfileFlows.cs` | Обычный аккаунт; фото и музыка требуют уже загруженных документов; коллекционный статус — владение подарком. |
| Приватность, TTL аккаунта | `PrivacyFlows.cs` | Обычный аккаунт; ключи и правила — типизированные `InputPrivacyKey*`/`InputPrivacyValue*`. |
| Уведомления | `NotificationFlows.cs` | Обычный аккаунт; настройки задаются для peer-скоупа или глобально. |
| Устройства | `DeviceFlows.cs` + контракт `auth.md` | Push-токен и секрет выдаёт платформенный провайдер; passcode — локальная настройка; список/отзыв авторизаций, пароли, passkeys и secure values — этап 4 и `auth.md`. |
| Истории | `StoryFlows.cs` | `stories.canSendStory`; публикация в канале требует прав администратора; live требует внешний RTMP-компонент. |
| Стикеры и эмодзи | `StickerEmojiFlows.cs` | Управление набором — владелец/создатель; документы должны быть загружены; установка и избранное — обычный аккаунт. |
| Inline-боты и URL-авторизация | `InlineBotFlows.cs` | Бот должен поддерживать inline; URL-авторизация требует подтверждения пользователя и внешнего сайта. |
| Боты | `BotManagementFlows.cs` | Методы бот-аккаунта требуют токен бота; управление ботами — владелец; custom verification — проверенный бот. |
| Web Apps | `WebAppFlows.cs` | Нужен `platform`; открытие URL — платформенный браузер; бот-сторона требует `bot_query_id`/webhook-сессию. |
| Business | `BusinessFlows.cs` | Требуется подписка Telegram Business; чтение профиля — `users.getFullUser`; бот подключается владельцем. |
| Premium и бусты | `PremiumFlows.cs` | Premium для бустов; буст канала — администратор/владелец; покупка Premium — внешний магазин или Stars-подарок. |
| Stars, подарки, выплаты | `StarsGiftFlows.cs` | Баланс Stars или платёжная форма; выплаты канала — администратор и 2FA; TON-операции — внешний кошелёк. |
| Платежи | `PaymentFlows.cs` | Провайдер платежа; 2FA для сохранённых карт; внешняя верификация 3-D Secure; магазин — внешний провайдер. |

## Профиль и приватность

`GetOwnProfileAsync`/`GetUserProfileAsync` читают `users.getFullUser`, включая Business-поля, истории и подарки. `GetContactRequirementsAsync` показывает условия, при которых пользователь принимает контакт.

Рабочие сценарии:

- `UpdateProfileAsync` — имя/био; `SetUsernameAsync` сначала проверяет `account.checkUsername` и возвращает `UsernameChanged` или `UsernameUnavailable`; `ClearUsernameAsync`, `ReorderUsernamesAsync`, `ToggleUsernameAsync`.
- `UpdateBirthdayAsync`/`ClearBirthdayAsync`, `SetPersonalChannelAsync`/`ClearPersonalChannelAsync`, `UpdateProfileColorAsync`, `SetMainProfileTabAsync`.
- `SetEmojiStatusAsync`, `SetCollectibleEmojiStatusAsync`, `ClearEmojiStatusAsync`; чтение вариантов — `GetDefaultEmojiStatusesAsync`, `GetRecentEmojiStatusesAsync`, `GetCollectibleEmojiStatusesAsync`, `GetChannelDefaultEmojiStatusesAsync`, `GetChannelRestrictedStatusEmojisAsync`, `ClearRecentEmojiStatusesAsync`.
- Фото: `GetProfilePhotosAsync`, `SetProfilePhotoAsync`, `DeleteProfilePhotosAsync`. Сами файлы загружаются медиа-конвейером; затем вызывается `photos.uploadProfilePhoto`/`uploadContactProfilePhoto` (Raw) либо `SetProfilePhotoAsync` для уже существующего фото.
- Музыка и эмодзи-подборки: `GetSavedMusicIdsAsync`, `GetSavedMusicAsync`, `GetSavedMusicByIdAsync`, `GetDefaultProfilePhotoEmojisAsync`, `GetDefaultGroupPhotoEmojisAsync`, `GetDefaultBackgroundEmojisAsync`.
- Контент: `GetContentSettingsAsync`, `SetSensitiveContentEnabledAsync`.

Приватность:

- `GetPrivacyAsync`/`SetPrivacyAsync` принимают сгенерированные ключи и правила. Приватность телефона, звонков, forwards, подарков и платных сообщений — это разные ключи; сервер проверяет их применимость к аккаунту.
- `GetGlobalPrivacySettingsAsync`/`SetGlobalPrivacySettingsAsync` управляют архивом, подарками и правилами контакта.
- `GetAccountTtlAsync`/`SetAccountTtlAsync` — срок самоуничтожения аккаунта.

Смена пароля, passkeys, `account.getTmpPassword`, secure values, смена номера, удаление аккаунта и takeout не дублируются здесь: это контракт [авторизации](auth.md). Используйте методы этапа 4, а при отсутствии сценария — `Raw`.

## Уведомления и устройства

- `GetNotifySettingsAsync`, `UpdateNotifySettingsAsync`, `ResetNotifySettingsAsync`, `GetNotifyExceptionsAsync` работают с `InputNotifyPeer`/`InputNotifyUsers`/`InputNotifyChats`/`InputNotifyBroadcasts` и `InputPeerNotifySettings`.
- `GetReactionsNotifySettingsAsync`/`SetReactionsNotifySettingsAsync`, `GetContactSignUpNotificationAsync`/`SetContactSignUpNotificationAsync`.
- `GetAutoDownloadSettingsAsync`/`SaveAutoDownloadSettingsAsync`, `GetAutoSaveSettingsAsync`/`SaveAutoSaveSettingsAsync`, `DeleteAutoSaveExceptionsAsync`.
- `GetSavedRingtonesAsync`, `SaveRingtoneAsync`, `UploadRingtoneAsync`, `ToggleSponsoredMessagesAsync`, `GetPaidMessagesRevenueAsync`.
- Push: `RegisterPushDeviceAsync`/`UnregisterPushDeviceAsync` принимают тип, токен и секрет провайдера. Секрет не журналируется. `SetDeviceLockPeriodAsync` задаёт локальный период passcode.
- Список авторизаций, отзыв сессий и `account.resetAuthorization` — этап 4; здесь они не повторяются, чтобы не было двух источников истины для жизненного цикла сессий.

## Истории

Чтение: `GetAllStoriesAsync`, `GetPeerStoriesAsync`, `GetPinnedStoriesAsync`, `GetStoriesArchiveAsync`, `GetStoriesByIdAsync`, `GetPeerMaxIdsAsync`, `GetAllReadPeerStoriesAsync`, `GetStoryViewsAsync`, `GetStoryViewersAsync`, `GetStoryReactionsAsync`, `GetStoryAlbumsAsync`, `GetStoryAlbumStoriesAsync`, `SearchStoriesAsync`, `ExportStoryLinkAsync`, `GetChatsToSendStoriesAsync`.

Публикация и изменение:

- `PostStoryAsync` сначала читает `stories.canSendStory`; при нулевом остатке возвращает `StoryQuotaExhausted`, иначе отправляет историю и возвращает `StoryPosted`.
- `SendStoryAsync` — без предварительной проверки; `EditStoryAsync`, `DeleteStoriesAsync`, `TogglePinnedStoriesAsync`, `TogglePinnedAsync`.
- `SendStoryReactionAsync` (повтор той же реакции безопасен), `IncrementStoryViewsAsync` (счётчик, без повтора), `ReadStoriesAsync` (маркер, повтор безопасен).
- `ToggleAllStoriesHiddenAsync`, `TogglePeerStoriesHiddenAsync` — явное значение; `ActivateStealthModeAsync` — временное окно, без повтора.
- Альбомы: `CreateStoryAlbumAsync`, `UpdateStoryAlbumAsync`, `ReorderStoryAlbumsAsync`, `DeleteStoryAlbumAsync`.
- `StartLiveStoryAsync` создаёт live-историю; RTMP-поток и ключ трансляции — внешние. `ReportStoryAsync` — модерация, без повтора.

## Стикеры, маски и эмодзи

Чтение: `GetStickerSetAsync`, `GetAllStickersAsync`, `GetMaskStickersAsync`, `GetEmojiStickersAsync`, `GetFeaturedStickersAsync`, `GetFeaturedEmojiStickersAsync`, `GetRecentStickersAsync`, `GetFavedStickersAsync`, `GetArchivedStickersAsync`, `GetMyStickersAsync`, `GetAttachedStickersAsync`, `SearchStickerSetsAsync`, `SearchEmojiStickerSetsAsync`.

Установка: `InstallStickerSetAsync`, `UninstallStickerSetAsync`, `FaveStickerAsync`, `SaveRecentStickerAsync`, `ReadFeaturedStickersAsync`.

Управление набором: `CheckStickerShortNameAsync`, `SuggestStickerShortNameAsync`, `CreateStickerSetAsync`, `AddStickerToSetAsync`, `RemoveStickerFromSetAsync`, `ChangeStickerPositionAsync`, `ReplaceStickerAsync`, `ChangeStickerAsync`, `SetStickerSetThumbAsync`, `RenameStickerSetAsync`, `DeleteStickerSetAsync`. Документы стикеров и превью должны быть загружены заранее.

Эмодзи: `GetEmojiKeywordsAsync`, `GetEmojiKeywordsDifferenceAsync`, `GetEmojiKeywordLanguagesAsync`, `GetEmojiUrlAsync`, `GetCustomEmojiDocumentsAsync`, `SearchCustomEmojiAsync`, `GetEmojiGroupsAsync`, `GetEmojiStatusGroupsAsync`, `GetEmojiProfilePhotoGroupsAsync`, `GetEmojiStickerGroupsAsync`, `GetEmojiGameInfoAsync`.

## Inline-боты и URL-авторизация

- `QueryInlineBotAsync` читает результаты; `SendInlineBotResultAsync` отправляет выбранный результат с `query_id` и стабильным `random_id` (повтор с тем же ID допустим, как у `SendMessageAsync`).
- `SavePreparedInlineResultAsync`/`GetPreparedInlineResultAsync` — отложенные inline-результаты.
- `PressBotCallbackAsync` вызывает callback бота: возможны побочные эффекты, поэтому без автоматического повтора. Бот-сторона: `AnswerBotCallbackAsync`.
- `RequestUrlAuthAsync` читает запрос; `AcceptUrlAuthAsync`/`DeclineUrlAuthAsync` завершают его. `AcceptUrlAuthAsync` может запросить номер телефона или write-access; `CheckUrlAuthMatchCodeAsync` проверяет код. Внешний сайт и подтверждение пользователя обязательны.

## Боты

Чтение: `GetBotInfoAsync`, `GetBotCommandsAsync`, `GetBotMenuButtonAsync`, `GetAdminedBotsAsync`, `GetBotAccessSettingsAsync`, `GetBotPreviewInfoAsync`, `GetBotPreviewMediasAsync`, `GetPopularAppBotsAsync`, `GetBotRecommendationsAsync`, `GetRequestedWebViewButtonAsync`, `CanBotSendMessageAsync`, `CheckBotUsernameAsync`, `CheckBotDownloadFileParamsAsync`.

Изменение: `SetBotInfoAsync`, `SetBotCommandsAsync`/`ResetBotCommandsAsync`, `SetBotMenuButtonAsync`, `SetBotBroadcastDefaultAdminRightsAsync`/`SetBotGroupDefaultAdminRightsAsync`, `CreateBotAsync`, `ExportBotTokenAsync` (отзыв токена без повтора), `AddBotUsernameAsync`/`RemoveBotUsernameAsync`/`ToggleBotUsernameAsync`/`ReorderBotUsernamesAsync`, `EditBotAccessSettingsAsync`, `UpdateBotStarRefProgramAsync`, `SetCustomVerificationAsync`, `AllowBotSendMessageAsync`, `UpdateUserEmojiStatusAsync`, `ToggleUserEmojiStatusPermissionAsync`, `SetJoinChatResultsAsync`, `AnswerBotWebhookQueryAsync`, `SendBotCustomRequestAsync`, `InvokeBotWebViewCustomMethodAsync`, `RequestWebViewButtonAsync`, `GetRequestedWebViewButtonAsync`.

Превью: `AddBotPreviewMediaAsync`, `EditBotPreviewMediaAsync`, `DeleteBotPreviewMediaAsync`, `ReorderBotPreviewMediaAsync`. Медиа загружается отдельно.

## Web Apps

- `GetBotAppAsync` читает мини-приложение.
- `RequestWebViewAsync` (чат), `RequestMainWebViewAsync` (главный экран бота), `RequestAppWebViewAsync` (мини-приложение), `RequestSimpleWebViewAsync` (без чата) возвращают `WebViewResult`; URL открывает платформенный браузер. Эти запросы создают серверную сессию и не повторяются при неизвестном исходе.
- `ProlongWebViewAsync` продлевает сессию, `SendWebViewDataAsync` отправляет данные с `random_id`, `SendWebViewResultMessageAsync` — бот-сторона.
- Attach menu: `GetAttachMenuBotsAsync`, `GetAttachMenuBotAsync`, `ToggleBotInAttachMenuAsync`.
- Настройки браузера: `GetWebBrowserSettingsAsync`, `UpdateWebBrowserSettingsAsync`, `ToggleWebBrowserSettingsExceptionAsync`, `DeleteWebBrowserSettingsExceptionsAsync`. Доменные исключения применяются к встроенному браузеру.

## Business

Чтение бизнес-профиля — `users.getFullUser` (`GetOwnProfileAsync`/`GetUserProfileAsync`): `UserFull` содержит часы работы, локацию, приветствие, away-сообщение, интро, день рождения, личный канал и подарки.

- `UpdateBusinessWorkHoursAsync`, `UpdateBusinessLocationAsync`, `UpdateBusinessGreetingAsync`, `UpdateBusinessAwayMessageAsync`, `UpdateBusinessIntroAsync`; `null` очищает поле.
- `GetConnectedBotsAsync`, `UpdateConnectedBotAsync`, `RemoveConnectedBotAsync`, `ToggleConnectedBotPausedAsync`, `DisablePeerConnectedBotAsync`, `GetBotBusinessConnectionAsync`.
- `GetBusinessChatLinksAsync`, `CreateBusinessChatLinkAsync`, `EditBusinessChatLinkAsync`, `DeleteBusinessChatLinkAsync`, `ResolveBusinessChatLinkAsync`.
- Бизнес-функции требуют подписки Telegram Business; бот должен быть подключён владельцем, а права — покрывать нужное действие. `account.confirmBotConnection` и авторизация бота остаются в Raw/auth-контракте.

## Premium, Stars и подарки

Premium:

- `GetBoostsStatusAsync`, `GetMyBoostsAsync`, `ApplyBoostAsync`, `GetBoostsListAsync`, `GetUserBoostsAsync`. Бусты требуют Premium; буст канала — прав администратора. `ApplyBoostAsync` — изменение состояния, без автоматического повтора.
- Покупка Premium выполняется через магазин (`AssignAppStorePurchaseAsync`/`AssignPlayStorePurchaseAsync`) или подарок Stars (`PurchasePremiumGiftCodeAsync`, `InputInvoicePremiumGiftStars`). Платёжная форма и правила повтора — в разделе платежей.

Stars и подарки:

- Баланс и история: `GetStarsStatusAsync`, `GetStarsTransactionsAsync`, `GetStarsTransactionsByIdAsync`, `GetStarsSubscriptionsAsync`, `ChangeStarsSubscriptionAsync`, `FulfillStarsSubscriptionAsync`, `BotCancelStarsSubscriptionAsync`.
- Пакеты и код: `GetStarsTopupOptionsAsync`, `GetStarsGiftOptionsAsync`, `GetStarsGiveawayOptionsAsync`, `GetPremiumGiftCodeOptionsAsync`, `CheckGiftCodeAsync`, `ApplyGiftCodeAsync`.
- Выплаты: `GetStarsRevenueStatsAsync`, `GetStarsRevenueWithdrawalUrlAsync` (нужно SRP-доказательство), `GetStarsRevenueAdsAccountUrlAsync`, `WithdrawStarsRevenueToWalletAsync` (tmp-password), `LaunchPrepaidGiveawayAsync`, `GetGiveawayInfoAsync`.
- Каталог и коллекции: `GetStarGiftsAsync`, `GetUniqueStarGiftAsync`, `GetStarGiftUpgradePreviewAsync`, `GetStarGiftUpgradeAttributesAsync`, `CheckCanSendGiftAsync`, `GetSavedStarGiftsAsync`, `GetSavedStarGiftAsync`, `GetStarGiftCollectionsAsync`, `CreateStarGiftCollectionAsync`, `UpdateStarGiftCollectionAsync`, `DeleteStarGiftCollectionAsync`, `ReorderStarGiftCollectionsAsync`, `GetResaleStarGiftsAsync`, `GetCraftStarGiftsAsync`, `GetUniqueStarGiftValueInfoAsync`, `GetCurrencyRatesAsync`, `GetCollectibleInfoAsync`.
- Покупка и передача: `PurchaseStarGiftAsync` (проверка `checkCanSendGift` → Stars-форма), `PurchasePremiumGiftCodeAsync`, `SaveStarGiftAsync`, `ConvertStarGiftAsync`, `TransferStarGiftAsync`, `UpgradeStarGiftAsync`, `DisplayStarGiftAsync`, `DeleteStarGiftAsync`, `ToggleStarGiftsPinnedToTopAsync`, `ToggleChatStarGiftNotificationsAsync`, `CraftStarGiftAsync`, `SendStarGiftOfferAsync`, `ResolveStarGiftOfferAsync`, `UpdateStarGiftPriceAsync`, `WithdrawStarGiftAsync`, `GetStarGiftWithdrawalUrlAsync`.
- Аукционы: чтение — `GetStarGiftAuctionStateAsync`, `GetStarGiftActiveAuctionsAsync`, `GetStarGiftAuctionAcquiredGiftsAsync`.
- Реферальные боты: `GetSuggestedStarRefBotsAsync`, `GetConnectedStarRefBotsAsync`, `GetConnectedStarRefBotAsync`, `ConnectStarRefBotAsync`, `RevokeStarRefBotAsync`.
- On-ramp: `GetOnrampProvidersAsync`, `GetOnrampBaseCurrenciesAsync`, `GetOnrampAvailabilityAsync`, `GetOnrampLimitsAsync`, `GetOnrampQuoteAsync`, `CreateOnrampSessionAsync`. Провайдер, KYC и внешняя платёжная сессия — вне клиента; `CreateOnrampSessionAsync` не повторяется.

Raw остаются операции, требующие подписи TON-кошелька или блокчейн-взаимодействия: `payments.depositStarGift`, `payments.buyStarGiftOnchain`, `payments.updateStarGiftOnchainPrice`, `payments.cancelStarGiftOnchainSale`, `payments.sendStarGiftOnchainOffer`, `payments.acceptStarGiftOnchainOffer`, `payments.declineStarGiftOnchainOffer`, `payments.cancelStarGiftOnchainOffer`. Для чтения используйте фасад; для подписи и отправки транзакции — Raw и внешний кошелёк.

## Платежи

### Стадии

| Стадия | Метод | Результат |
|---|---|---|
| Создание формы | `CreatePaymentFormAsync` | `payments.paymentForm`, `paymentFormStars` или `paymentFormStarGift`; списания нет. |
| Проверка данных | `ValidatePaymentInfoAsync` | `payments.validatedRequestedInfo`; изменение, без повтора при неизвестном исходе. |
| Карта | `PurchaseWithCardAsync` | `PaymentCompleted`, `PaymentVerificationRequired`, `PaymentInformationRequired`, `PaymentShippingChoiceRequired` или `PaymentMethodMismatch`. |
| Stars | `PurchaseWithStarsAsync` | `PaymentCompleted`, `PaymentVerificationRequired` или `PaymentMethodMismatch`. |
| Проверка после верификации | `CheckInvoicePaymentAsync` | Для инвойса из сообщения перечитывает сообщение и, если Telegram проставил `receipt_msg_id`, читает квитанцию. Нет квитанции — исход ещё не подтверждён. |
| Терминальный статус | `PaymentCompleted` + `GetPaymentReceiptAsync` | `payments.paymentReceipt`; квитанция читается по `PaymentEvidence` или по peer/message ID. |
| Магазин | `CanPurchaseStoreAsync`, `AssignAppStorePurchaseAsync`, `AssignPlayStorePurchaseAsync` | Внешний провайдер; чек магазина, без повтора. |

`PaymentPlan` хранит `FormId`, инвойс, `RequestedInfoId`, `ShippingOptionId` и чаевые. При `PaymentVerificationRequired` пользователь открывает URL провайдера; библиотека не отправляет форму повторно. Терминальный результат подтверждают серверное обновление об оплате или квитанция. Для инвойсов по ссылке следи за соответствующим `MessageActionPaymentSent`; отсутствие обновления не доказывает, что списания не было. После `RpcOutcomeUnknownException` не начинай новую оплату без сверки.

Сохранённые данные: `GetSavedPaymentInfoAsync`, `ClearSavedPaymentInfoAsync`, `GetBankCardDataAsync`, `ExportInvoiceAsync`. Сохранённая карта требует 2FA; `passwordMissing` в форме означает, что сохранённые данные использовать нельзя, пока пользователь не настроит пароль.

### Подарки и Premium через платежи

- `PurchaseStarGiftAsync` проверяет `payments.checkCanSendGift`, затем создаёт `InputInvoiceStarGift` и проводит Stars-платёж. Отказ проверки возвращает `GiftPurchaseRefused` с причиной.
- `PurchasePremiumGiftCodeAsync` создаёт `InputInvoicePremiumGiftCode` из опции и проводит Stars-платёж.
- Подарок Premium другому пользователю — `InputInvoicePremiumGiftStars` через `PurchaseWithStarsAsync`.
- Оплата Stars картой (пополнение или подарок) использует `InputInvoiceStars` с `InputStorePaymentPurpose` и карточную форму: создайте форму и вызовите `PurchaseWithCardAsync`.

## Покрытие и оставшиеся Raw-маршруты

| Namespace | Функций | Фасад в этих файлах | Что осталось Raw |
|---|---:|---:|---|
| `account` | 128 | 68 | Авторизация/пароли/passkeys/secure values/смена номера/удаление/takeout — этап 4 и `auth.md`; обои и темы; `reportPeer`, `reportProfilePhoto`; `updateStatus`; `toggleNoPaidMessagesException`, `saveMusic`, `getUniqueGiftChatThemes`, `confirmBotConnection`. |
| `users` | 7 | 6 | `setSecureValueErrors` — паспорт/secure values, контракт авторизации. |
| `photos` | 5 | 3 | `uploadProfilePhoto`, `uploadContactProfilePhoto` — загрузка через медиа-конвейер. |
| `stories` | 33 | 33 | — |
| `stickers` | 11 | 11 | — |
| `bots` | 40 | 40 | — |
| `payments` | 84 | 76 | 8 on-chain/TON-операций из раздела Stars. |
| `premium` | 5 | 5 | — |
| `fragment` | 1 | 1 | — |
| `messages` (inline, стикеры, эмодзи, Web Apps, URL auth) | 50 | 50 | — |

Остальные методы этих семейств, не перечисленные в таблицах выше, остаются доступны через `Raw.InvokeAsync` с сохранением типизированного результата. Это относится к темам и обоям, модерации, платным сообщениям, музыке профиля, TON-операциям и служебным auth-методам. Для них фасад не добавляет политику повтора: применяйте правила `client.md` и `auth.md` вручную.
