# Звонки

`CallManager` - типизированный слой сигнализации звонков поверх одного `RawAccountClient`. Он не открывает вторую сессию, не переписывает `AccountUpdates` и не изображает медиа: без медиадвижка сигнализация one-to-one звонка может дойти до подтверждённого ключа, но звук и видео не передаются, а групповой звонок нельзя присоединить, потому что `phone.joinGroupCall.params` формирует медиастек.

Медиастек подключается отдельно. В репозитории есть адаптер [GrapeTD.Calls.NTgCalls](../../src/GrapeTD.Calls.NTgCalls/) поверх C ABI NTgCalls; нативная библиотека не входит в поставку GrapeTD. Конференц-звонки с E2E-блокчейном и трансляции через stream/RTMP в текущем объёме не реализованы и явно отклоняются.

## Границы

| Что | Где |
|---|---|
| Личная сигнализация, DH, commitment, fingerprint, события | `src/GrapeTD.Client/Calls/CallManager.Personal.cs` |
| Групповая сигнализация, версии, участники, транспорт, презентация | `src/GrapeTD.Client/Calls/CallManager.Group.cs` |
| Контракт медиадвижка и DTO без зависимости от схемы | `src/GrapeTD.Client/Calls/CallMedia.cs` |
| Снимки и события | `src/GrapeTD.Client/Calls/CallModels.cs` |
| Слияние `groupCall`/`groupCallParticipant` | `src/GrapeTD.Client/Calls/GroupCallMerge.cs` |
| Адаптер NTgCalls | `src/GrapeTD.Calls.NTgCalls/` |

Публичный вход: `TelegramClient.Calls` (создаётся лениво, настройки и медиадвижок передаются через `TelegramClientOptions.Calls`). Менеджер подписывается на `UpdatePhoneCall`, `UpdatePhoneCallSignalingData`, `UpdateGroupCall`, `UpdateGroupCallParticipants` и `UpdateGroupCallChainBlocks` через `RawAccountClient.Updates.Subscribe<T>` с ограниченными очередями. При освобождении `TelegramClient` менеджер останавливает подписки, фоновые задачи и медиасессии до закрытия клиента.

## События и снимки

`ReadEventAsync` читает ограниченную очередь `CallEvent`; при переполнении старые события теряются, а `Sequence` показывает разрыв. Снимки (`TryGetPersonalCall`, `ActivePersonalCalls`, `TryGetGroupCall`, `GroupCalls`) остаются доступными и после потери события.

| Событие | Смысл |
|---|---|
| `PersonalCallChanged` | Изменилось состояние сигнализации; `Call` - снимок без приватного ключа |
| `PersonalCallSignalingData` | Пришло `updatePhoneCallSignalingData` |
| `GroupCallChanged` | Изменились состояние, участники, транспорт, медиа или звонок завершился |
| `CallUpdatesLost` / `CallUpdatesRestored` | Движок обновлений сообщил о потере и восстановлении |
| `CallWarning` | Нефатальная ошибка RPC, медиа или очереди |

`PersonalCallInfo.MediaState` и `GroupCallInfo.MediaState` описывают только медиаплоскость; состояние сигнализации хранится отдельно в `State`/`Call`. `UpdatesLost` в снимке означает, что состояние звонка могло быть потеряно и не перечитывается у сервера: для one-to-one звонка отдельного `phone.getCall` нет.

## One-to-one

### Исходящий

1. `StartCallAsync` вызывает `messages.getDhConfig`, создаёт `a`/`g_a` и `phone.requestCall` с `g_a_hash`, `random_id`, протоколом и флагом видео.
2. `phoneCallWaiting` переводит звонок в `Waiting`.
3. `phoneCallAccepted` приносит `g_b`. Менеджер проверяет `g_b` как DH-значение, вычисляет общий ключ, `key_fingerprint` (последние 8 байт SHA-1 ключа как little-endian TL `long`) и emoji-отпечаток `SHA256(key || g_a)`. При `AutoConfirmOutgoing` автоматически отправляется `phone.confirmCall`.
4. В финальном `phoneCall` исходящая сторона сверяет `key_fingerprint` с уже вычисленным отпечатком и не использует `g_a_or_b`. Входящая сторона использует это поле как `g_a` и проверяет commitment `SHA256(g_a)`.
5. `phone.sendSignalingData` доступен только в состоянии `Confirmed`; данные медиадвижка идут через ограниченную очередь `MediaQueueCapacity`.

### Входящий

1. `phoneCallRequested` создаёт снимок `Ringing`, сохраняет `g_a_hash` и протокол.
2. `AcceptCallAsync` создаёт `b`/`g_b`, отправляет `phone.acceptCall`; состояние `Accepting` → `Accepted` по `phoneCallAccepted`.
3. `phoneCall` приносит `g_a_or_b`; проверяются commitment и fingerprint, затем создаётся медиасессия.
4. `DeclineCallAsync` отправляет `phone.discardCall` с `phoneCallDiscardReasonMissed`; `MarkReceivedAsync` вызывает `phone.receivedCall`.

### Завершение и восстановление

`EndCallAsync`/`DeclineCallAsync` локально переводят звонок в `Ended`, освобождают ключ и медиасессию, затем отправляют `phone.discardCall`. Если RPC завершился ошибкой, локальное состояние остаётся завершённым, а ошибка сообщается через `CallWarning`. `phoneCallDiscarded` применяет причину (`missed`, `hangup`, `busy`, `disconnect`, `migrateConferenceCall`) и длительность.

Разрыв соединения и рестарт процесса различаются так же, как в остальном клиенте: переподключение транспорта не повторяет `phone.*` мутацию с неизвестным исходом. Потеря update-событий помечает звонок `UpdatesLost`; one-to-one состояние не восстанавливается автоматически, потому что серверного метода чтения звонка нет. Групповые звонки при потере обновлений перечитываются через `phone.getGroupCall`.

Ограничения локальных ресурсов: `MaxRetainedEndedCalls` хранит завершённые one-to-one звонки для диагностики, `EventCapacity`, `UpdateQueueCapacity`, `MediaQueueCapacity` ограничивают очереди, `MaxSignalingDataBytes` — размер сигнального сообщения. Переполнение очереди сигнализации переводит медиа в `Failed`: поток с пропущенным сообщением не продолжается. DH-секреты и ещё не переданный общий ключ обнуляются при завершении звонка; буфер ключа, переданный медиадвижку, обнуляется сразу после завершения создания медиасессии.

## Групповые звонки

`CreateGroupCallAsync`, `GetGroupCallAsync`, `RefreshGroupCallAsync` и `GetGroupParticipantsAsync` дают типизированные вызовы `phone.createGroupCall`, `phone.getGroupCall`, `phone.getGroupParticipants`. `JoinGroupCallAsync` требует медиадвижок: он вызывает `CreateGroupCallAsync` движка, получает JSON для `params`, отправляет `phone.joinGroupCall` и передаёт серверный `updateGroupCallConnection` обратно в сессию через `ApplyServerTransportAsync`.

Параметры RTC берутся из ответа на вызов присоединения, а не из общей подписки: `updateGroupCallConnection` не содержит ID звонка. Так ответ не применяется дважды и не попадает в другую медиасессию.

Если медиадвижок сообщил `Failed`, приложение может вызвать `RejoinGroupCallAsync`. Менеджер освобождает прежнюю сессию и формирует новый join payload. Поздние события старой медиасессии не меняют состояние новой. Демонстрацию экрана после повторного входа нужно запустить заново.

Участники и версии:

- `updateGroupCall`/`updateGroupCallParticipants` применяются по версии; при пропуске версии менеджер ждёт `VersionGapWait`, затем перечитывает снимок через `phone.getGroupCall`. `groupCall.min` сливается с кэшем, а не затирает поля.
- `updateGroupCallParticipants` без флагов `versioned`, `left` и `just_joined` применяется инкрементально независимо от версии. Ответ `phone.getGroupCall` со старой версией не заменяет новый снимок.
- Выход участника (`left`) удаляет его из снимка. Текущий ненулевой аудио-SSRC берётся из join payload: запоздавший `self` из прежнего входа не заменяет его, а `left` с прежним SSRC не завершает новую сессию. Если движок не сообщил SSRC, используется `self.source`.
- `phone.editGroupCallParticipant` используется для mute/video/raise hand; медиасессия получает `SetMutedAsync`/`SetVideoEnabledAsync`.
- `phone.leaveGroupCall` всегда освобождает локальную медиасессию, даже если RPC завершился ошибкой.

Презентация: `JoinPresentationAsync` получает payload от `PreparePresentationJoinAsync`, отправляет `phone.joinGroupCallPresentation` и передаёт `updateGroupCallConnection` с `presentation=true` в `ApplyServerTransportAsync(..., presentation: true)`. `LeavePresentationAsync` останавливает презентацию в движке и отправляет `phone.leaveGroupCallPresentation`. Состояние презентации сообщается отдельно через `GroupCallMediaRequest.ReportPresentationStateAsync`.

Если в ответе на присоединение нет параметров RTC презентации, состояние демонстрации становится `Failed`, не меняя состояние основного звонка. Перед повтором сначала вызови `LeavePresentationAsync`.

Конференц-звонки (`groupCall.conference`, `phone.createConferenceCall`, E2E subchain blocks) отклоняются с `CallNotSupportedException`: для них нужен E2E-протокол блокчейна, которого в GrapeTD нет. `UpdateGroupCallChainBlocks` принимается, но не применяется к медиа; это отражается предупреждением.

## Медиадвижок: контракт

`ICallMediaEngine` - единственная точка подключения реального медиастека:

```csharp
ValueTask<ICallMediaSession> CreatePersonalCallAsync(PersonalCallMediaRequest request, CancellationToken ct);
ValueTask<IGroupCallMediaSession> CreateGroupCallAsync(GroupCallMediaRequest request, CancellationToken ct);
```

`PersonalCallMediaRequest` передаётся только после проверки DH, commitment и fingerprint. Он содержит общий ключ (256 байт), fingerprint, emoji, соединения `phoneCall.connections`, `p2p_allowed`, протокол и делегаты `SendSignalingDataAsync`/`ReportStateAsync`. `GroupCallMediaRequest` содержит `CallId`, `Video`, `RtmpStream` и делегаты состояния.

Если движок также реализует `ICallProtocolProvider`, `CallManager` берёт из него `CallProtocolProfile` (слои и UDP-флаги), а не значения по умолчанию. Без движка протокол содержит пустой список версий: сигнализация возможна, но медиа нет.

## Адаптер NTgCalls

`GrapeTD.Calls.NTgCalls` - отдельная сборка, не входящая в базовый пакет. Она реализует `ICallMediaEngine` и `ICallProtocolProvider` поверх C ABI NTgCalls 3.0.7.

### Лицензия и происхождение

- NTgCalls распространяется под **LGPL-3.0**; GrapeTD (MIT) не включает и не перелицензирует нативную библиотеку.
- Используется динамическая загрузка `libntgcalls.so`/`ntgcalls.dll`/`libntgcalls.dylib` через P/Invoke; при распространении приложения нужно соблюдать LGPL (в частности, обеспечить замену библиотеки и приложить её лицензию и `THIRD_PARTY_NOTICES.md`).
- Закреплённый выпуск: [v3.0.7](https://github.com/pytgcalls/ntgcalls/releases/tag/v3.0.7), опубликован 2026-11-12.
- Архив для Linux x86_64: `ntgcalls.linux-x86_64-shared_libs.zip`, 41 794 669 байт, SHA-256 `817bf6e070d96117ed3d9e96f61be1f922e699104ed9ab47a59e3b22dc1d2d6a`.
- `lib/libntgcalls.so` из этого архива: 129 684 160 байт, SHA-256 `8e56eb9c49af9d73202ceb954db4cf642f8a0ae5cca70f016237c2b227edcf56`.
- Доступны также сборки Linux arm64 (glibc/musl), macOS arm64, Windows x86_64 и Android; адаптер собирается для `net11.0` и не проверялся на Android.

Установка: скачать архив нужной платформы, распаковать `lib/` рядом с приложением или указать путь:

```csharp
var engine = new NTgCallsEngine(new NTgCallsEngineOptions
{
    LibraryPath = "/opt/ntgcalls/lib/libntgcalls.so",
    Media = new NTgCallsMediaOptions
    {
        Microphone = new NTgCallsAudioSource { Kind = NTgCallsMediaSourceKind.Device },
        Speaker = new NTgCallsAudioSource { Kind = NTgCallsMediaSourceKind.Device },
        Camera = new NTgCallsVideoSource { Width = 1280, Height = 720, Fps = 30 },
        ReceiveVideo = true,
    },
});
var manager = new CallManager(client.Raw, new CallManagerOptions { MediaEngine = engine });
```

`InstallResolver`/`LibraryPath` задаёт явный путь; повторный вызов с другим путём отклоняется, потому что resolver действует на всю сборку. Без пути действует обычный поиск .NET (`LD_LIBRARY_PATH`, каталог приложения).

При `ReceiveVideo = true` приложение читает декодированные кадры через `engine.ReadVideoFrameAsync(cancellationToken)`. Данные — плотно упакованные плоскости I420 (`Y`, `U`, `V`). Один читатель распределяет кадры по `CallId`; `Ssrc` различает источники в групповом звонке. Очередь всего движка хранит до четырёх кадров и при переполнении вытесняет старейший. `Camera` и `Screen` настраивают захват, а не вывод.

### Что делает адаптер

| Операция | Нативные вызовы |
|---|---|
| Инициализация | `ntg_instance_create`, `ntg_get_protocol`, регистрация callbacks |
| One-to-one | `ntg_create_p2p_call` → `ntg_skip_exchange` (готовый 256-байтовый ключ) → `ntg_set_stream_sources` → `ntg_connect_p2p` |
| Групповой вход | `ntg_create_call` → `ntg_set_stream_sources` → `ntg_connect` |
| Презентация | `ntg_init_presentation` → `ntg_connect(..., presentation)` → `ntg_stop_presentation` |
| Приём видео RTC | `ntg_on_frames_callback`; для группы `ntg_add_incoming_video` / `ntg_remove_incoming_video` по списку участников |
| Mute/видео | `ntg_mute`/`ntg_unmute`, `ntg_set_stream_sources` |
| Signaling | `ntg_send_signaling_data` и `ntg_on_signaling_data_callback` |
| Состояние | `ntg_on_connection_change_callback` → `ReportStateAsync` |

`ntg_skip_exchange` используется потому, что GrapeTD уже выполнил DH и проверку отпечатка по MTProto; повторный DH внутри движка не нужен. Callbacks маршалятся через `[UnmanagedCallersOnly]` и `GCHandle`, структуры C ABI объявлены blittable, поэтому адаптер совместим с Native AOT. Публикация `-p:PublishAot=true -r linux-x64` проверена: собранный бинарник инициализирует движок и формирует групповой payload.

### Ограничения адаптера

- **Только RTC.** После `ntg_connect` адаптер проверяет `ntg_get_connection_mode`. Режимы stream/RTMP отклоняются: для них нужны `phone.getGroupCallStreamChannels`/`upload.getFile` и callbacks `ntg_on_request_broadcast_part`/`ntg_on_request_broadcast_timestamp`, которых в `IGroupCallMediaSession` нет. `GroupCallMediaRequest.RtmpStream` отклоняется сразу.
- **Без конференций.** E2E subchain blocks и `phone.createConferenceCall` не реализованы; менеджер отклоняет такие звонки до создания медиасессии.
- **Один звонок на peer.** NTgCalls хранит соединения по ключу; второй одновременный one-to-one звонок с тем же пользователем отклоняется.
- **Презентация требует `Screen`.** Без `NTgCallsMediaOptions.Screen` `PreparePresentationJoinAsync` выбрасывает `CallMediaUnavailableException`.
- **Видео требует `Camera`.** `SetVideoEnabledAsync(true)` без камеры отклоняется.
- **Групповые видеодорожки.** При включённом приёме менеджер обновляет подписки на камеру и экран по принятому списку участников текущего RTC-сеанса. Адаптер не настраивает конференц-мэппинг аудио SSRC.
- **Платформенные устройства.** Источники `Device`/`Desktop` зависят от ОС и наличия микрофона, камеры и экранного захвата. В headless-среде используйте `File`/`Shell` или задайте `null` для ненужного потока.

### Проверено

Для `linux-x64` проверены сборка управляемого адаптера и локальный запуск с NTgCalls 3.0.7:

- инициализация `NTgCallsEngine`: `Name = "NTgCalls 3.0.7"`, версии `8.0.0,9.0.0,12.0.0,13.0.0`, слои `92/92`, `udp_p2p=true`, `udp_reflector=true`;
- `CreateGroupCallAsync` + `PrepareJoinAsync`: нативный join payload сформирован (476 символов), презентация без `Screen` отклонена;
- `CreatePersonalCallAsync` с файловыми аудиоисточниками и фиктивным UDP-соединением: сессия создана и освобождена без падения;
- Native AOT-публикация и запуск того же сценария с групповым payload.
- Два локальных экземпляра NTgCalls установили личное RTC-соединение; принимающий экземпляр выдал декодированный кадр I420 64×64. В прогоне Native AOT также подтверждён приём контрольного тона 440 Гц.

Локальная проверка подтверждает передачу аудио и видео в личном RTC-звонке, но не совместимость с живым Telegram. Для группового RTC проверены подготовка запроса присоединения и смена медиасессии; передача медиа через сервер Telegram не проверена.

### Сетевая приёмка на linux-x64

Используй два согласованных тестовых аккаунта с отдельными снимками из [AccountSmoke](../verification.md#сетевой-сценарий-аккаунта). Для каждого процесса задай профиль и ключ **его** снимка, а также `GRAPETD_NTGCALLS_LIBRARY` с путём к NTgCalls 3.0.7. Программа использует микрофон и динамики по умолчанию; `dial` включает камеру, `group-present` — камеру и захват рабочего стола. Запускай их только с тестовыми собеседниками и на экране без личных данных.

```sh
dotnet publish samples/GrapeTD.CallSmoke -c Release -r linux-x64 -o local/call-smoke
local/call-smoke/GrapeTD.CallSmoke --version
```

- **Личный вызов.** На принимающей стороне запусти `GrapeTD.CallSmoke answer <снимок> <username-звонящего>`. После сообщения об ожидании запусти `GrapeTD.CallSmoke dial <снимок> <username-принимающего>` у звонящего. Приёмка: обе стороны подключились после проверки ключа, `answer` вывел размер декодированного кадра, обе стороны слышат друг друга.
- **Групповой RTC.** Открой обычный голосовой чат тестовой супергруппы с username; оба аккаунта должны иметь право говорить, а отправитель — делиться экраном. Запусти `GrapeTD.CallSmoke group-receive <снимок> <username-группы>` у получателя и `GrapeTD.CallSmoke group-present <снимок> <username-группы>` у отправителя. Приёмка: получатель вывел размеры декодированных кадров камеры и экрана, обе стороны слышат друг друга. `Ctrl+C` после медиапроверки завершает звонок или выход из группы.

`--version` проверяет только запуск бинарника. Размеры кадров подтверждают декодирование, а не звук; звук проверяют оба участника. Управляемую проверку переподключения со сменой медиасессии запускай отдельно: `dotnet run --project tests/GrapeTD.Vectors.csproj -c Release -- calls`.

## Статус

| Возможность | Статус |
|---|---|
| Типизированные one-to-one методы и update-driven состояния | реализовано по схеме |
| DH, commitment, fingerprint, emoji, constant-time сверка | реализовано по схеме |
| Групповые методы, версии, участники, презентация, выход | реализовано по схеме |
| Ограниченные очереди событий и signaling, восстановление после потери | реализовано по схеме |
| Медиа личного RTC через NTgCalls | локально подтверждён приём звука и видео в Native AOT на `linux-x64`; живой звонок не проверен |
| Медиа группового RTC через NTgCalls | реализовано; проверены локальный жизненный цикл и обновление подписок в управляемых тестах, передача медиа через Telegram не проверена |
| Конференции E2E, stream/RTMP | не реализовано, явная ошибка |
