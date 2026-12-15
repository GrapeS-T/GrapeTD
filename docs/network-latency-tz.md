# ТЗ: дальнейшая оптимизация сети, криптографии и синхронизации обновлений в GrapeTD

Документ фиксирует backlog технических улучшений поверх уже внесённых оптимизаций (нативный `AcceptGlobalPts`/`AcceptChannelPts`, per-method `FloodWaitGate`, x86 AES-NI `AesIge`, односегментный буферизованный `TransportLink` + TCP KeepAlive, приоритетная полоса RPC, `PongTimeout` + событийный реконнект, `GlobalResetApplied`, `SetPriorityChannel`).

Все пункты должны сохранять инварианты из [`docs/MTProto-Architecture.md`](MTProto-Architecture.md):
- различать обрыв соединения и рестарт процесса (§1);
- различать отмену ожидания вызывающим и отмену действия на сервере (§3);
- никогда не деградировать обязательный прокси-маршрут в прямое соединение;
- занулять ключевой материал и plaintext (`CryptographicOperations.ZeroMemory`) при возврате буферов.

---

## 1. Синхронизация `UpdateVectors` и покрытие новых механизмов

**Проблема:**
После коммита `d97b21b` здоровые каналы стали ленивыми на старте, из-за чего существующий вектор `UpdateVectors.BrokenChannelDoesNotBlockOthersAsync` (`tests/UpdateVectors.cs:203`) падает на проверке `ChannelPts[2] == 10` сразу после `StartAsync()`. Кроме того, новые механизмы не имеют выделенных векторов в `UpdateVectors` и `RpcVectors`.

**Задачи:**
1. В `tests/UpdateVectors.cs` обновить `BrokenChannelDoesNotBlockOthersAsync`: после `StartAsync()` подать в `engine.AcceptAsync(...)` живое событие для канала `2` с разрывом `pts` и проверить, что канал `2` независимо восстанавливается до `NewPts == 10`, пока канал `1` остаётся в `BrokenChannels`.
2. Добавить векторы:
   - `AcceptGlobalPts` / `AcceptChannelPts`: продвижение `pts` без открытия `GlobalGap` / `ChannelGap` на следующем входящем событии;
   - `GlobalResetApplied`: при `differenceTooLong` приходит `GlobalResetApplied`, а при обычном `updates.getDifference` — только `GapRecovered`;
   - `SetPriorityChannel`: приоритетный канал вызывает `GetChannelDifferenceAsync` без ожидания 500 мс `ChannelDifferenceInterval`;
   - `RpcVectors`: приоритетные методы (`messages.sendMessage`) обгоняют фоновые (`messages.getDialogs`) в `_sendQueue`, сохраняя FIFO среди приоритетных; `PongTimeout` отключает молчащий линк и поднимает `LinkDetached`.

**Критерий приёмки:**
`dotnet run --project tests/GrapeTD.Vectors.csproj` без аргументов завершается с кодом `0`.

---

## 2. Опциональный piggyback и батчинг `msgs_ack` в `msg_container`

**Файлы:** `src/GrapeTD.MtProto/SessionProtocol.cs`, `src/GrapeTD.MtProto/MtSessionOptions.cs`.

**Проблема:**
Сейчас `OnFrame` вызывает `FlushAcks()` на каждый входящий пакет, отправляя отдельный зашифрованный `msgs_ack` фрейм. При активной переписке это удваивает число исходящих TCP-пакетов и шифрований.

**Требования:**
1. Добавить в `MtSessionOptions` параметр `TimeSpan AckCoalescingDelay { get; init; } = TimeSpan.Zero` (значение по умолчанию `TimeSpan.Zero` сохраняет мгновенный ACK для существующих `RpcVectors`; рекомендуемое значение для клиентов — 150–250 мс) и `int AckFlushThreshold { get; init; } = 16`.
2. При `AckCoalescingDelay > TimeSpan.Zero`:
   - `OnFrame` не шлёт `msgs_ack` немедленно, если `_acks.Count < AckFlushThreshold`;
   - при отправке следующего исходящего RPC (`BuildCallEnvelope`), если `_acks.Count > 0`, упаковать `msgs_ack` вместе с RPC в один `msg_container` (piggybacking, 0 лишних TCP-сегментов);
   - если исходящего RPC нет, сбрасывать `_acks` по истечении `AckCoalescingDelay` в `OnTick()` (или при достижении `AckFlushThreshold`).
3. При `DetachLink()` / `OnShutdown()` поведение очистки `_acks` сохраняется.

**Критерий приёмки:**
- Все существующие `RpcVectors` проходят без изменений при `AckCoalescingDelay == TimeSpan.Zero`.
- Новый вектор подтверждает, что при `AckCoalescingDelay > 0` ACK упаковывается в `msg_container` со следующим RPC либо уходит одним батчем после истечения окна.

---

## 3. Короткое окно ожидания переупорядочивания `pts` в `UpdateEngine`

**Файлы:** `src/GrapeTD.Updates/UpdateEngine.cs`, `src/GrapeTD.Updates/UpdateEngineOptions.cs`.

**Проблема:**
При малом переупорядочении пакетов (`pts > expected`, например `pts - expected <= 4`) движок немедленно открывает global gap и делает лишний сетевой RTT `updates.getDifference`, хотя недостающее событие часто приходит через несколько миллисекунд.

**Требования:**
1. Добавить в `UpdateEngineOptions` параметры:
   - `TimeSpan ReorderGracePeriod { get; init; } = TimeSpan.Zero` (рекомендуемое значение для клиентов — 150–200 мс, быстрее окна 500–1000 мс в `tdesktop`);
   - `int ReorderMaxPtsDelta { get; init; } = 4`.
2. Если `ReorderGracePeriod > TimeSpan.Zero` и для глобального (или канального) события `pts > expected && pts - expected <= ReorderMaxPtsDelta`:
   - удерживать событие в небольшом отсортированном буфере ожидания до истечения `ReorderGracePeriod` (по `TimeProvider`);
   - если недостающий `pts` приходит раньше таймера — применить события по порядку с **0 вызовами `getDifference`**;
   - если таймер истёк или разрыв превысил `ReorderMaxPtsDelta` — открыть обычный gap и запустить `getDifference`.

**Критерий приёмки:**
- При `ReorderGracePeriod == TimeSpan.Zero` поведение полностью идентично текущему.
- Вектор с `ManualClock`: события `pts=102` → `pts=101` в пределах окна доставляются в порядке `101, 102` с `DifferenceCalls == 0`; без `pts=101` после продвижения часов на `ReorderGracePeriod` запускается `GetDifferenceAsync`.

---

## 4. Аппаратный AES-IGE для ARM64 (`System.Runtime.Intrinsics.Arm.Aes`)

**Файлы:** `src/GrapeTD.Crypto/AesIge.cs`.

**Проблема:**
Сейчас аппаратный путь реализован только для `x86_64` (`X86.Aes.IsSupported`), тогда как на ARM64 (Apple Silicon, Linux ARM64, Windows on ARM) используется software `ICryptoTransform`.

**Требования:**
1. Реализовать `EncryptArmAes` / `DecryptArmAes` под `System.Runtime.Intrinsics.Arm.Aes.IsSupported` (`Aes.Encrypt`, `Aes.MixColumns`, `Aes.Decrypt`, `Aes.InverseMixColumns`) с `Vector128<byte>` IGE-цепочкой и обнулением round keys в `finally`.
2. Сохранить битовую идентичность с `EncryptSoftware` / `DecryptSoftware` и всеми векторами `CryptoVectors`.

**Критерий приёмки:**
`CryptoVectors` и сравнительный тест «аппаратный путь vs `EncryptSoftware`/`DecryptSoftware`» проходят на `x86_64` и `arm64`.

---

## 5. Zero-allocation буферизация в `MessageCipher` и `SessionProtocol`

**Файлы:** `src/GrapeTD.Crypto/MessageCipher.cs`, `src/GrapeTD.MtProto/SessionProtocol.cs`, `src/GrapeTD.Transport/TransportLink.cs`.

**Проблема:**
На каждый исходящий/входящий пакет выделяются массивы `clear` (`EncryptMessage`), `payload` (`MessageCipher.Encrypt`) и `plaintext` (`MessageCipher.Decrypt`), что создаёт лишнее давление на GC при высокой частоте сообщений и передаче медиа.

**Требования:**
1. Добавить в `MessageCipher` span-перегрузки (`Encrypt(ReadOnlySpan<byte> cleartext, Span<byte> destination)` / `Decrypt(ReadOnlySpan<byte> payload, Span<byte> destination)`).
2. В `SessionProtocol.EncryptMessage` и `OnFrame` арендовать временные буферы из `ArrayPool<byte>.Shared`, гарантированно зануляя их (`CryptographicOperations.ZeroMemory`) в `finally` перед возвратом в пул.
3. Опционально: резервировать 4 байта заголовка TCP Intermediate в начале исходящего буфера, чтобы `TransportLink.SendAsync` отправлял его без дополнительного копирования.

**Критерий приёмки:**
- Все `CryptoVectors`, `TransportVectors`, `RpcVectors` проходят.
- Бенчмарк шифрования/отправки 1000 сообщений по 256 байт показывает снижение аллокаций в heap не менее чем на 70%.

---

## 6. Happy Eyeballs (RFC 8305) для прямых подключений

**Файлы:** `src/GrapeTD.Transport/TransportLink.cs`, `src/GrapeTD.Client/DcDirectory.cs`.

**Проблема:**
На сетях с частично сломанным IPv6 или «чёрной дырой» на одном из IP-адресов DC подключение по одному адресу может зависать на 5–15 секунд до таймаута.

**Требования:**
1. Для **прямого маршрута** (`!route.HasProxy`), когда у DC в `DcDirectory` есть и IPv4, и IPv6 адреса (или несколько endpoints), запускать попытки подключения с шагом 150–250 мс (RFC 8305) и использовать первый успешно подключившийся сокет, немедленно закрывая остальные.
2. **Жёсткий инвариант:** при `route.HasProxy == true` Happy Eyeballs **полностью отключён** — прямое подключение запрещено.

**Критерий приёмки:**
- При недоступном первом адресе (timeout/blackhole) подключение к рабочему второму адресу завершается за `<= 300 мс + RTT`.
- Вектор с настроенным прокси подтверждает отсутствие прямых попыток подключения.

---

## 7. Изоляция фонового трафика от интерактивного соединения Home DC

**Файлы:** `src/GrapeTD.Client/RawAccountClient.cs`, `src/GrapeTD.Client/SessionPool.cs`.

**Проблема:**
Все RPC на Home DC делят один TCP-сокет. Даже с приоритетной полосой `_sendQueue` крупный ответ фонового запроса (`messages.getDialogs`, `channels.getFullChannel`, `messages.search`) может занять TCP receive window и задержать доставку живого сообщения или ack отправки (head-of-line blocking).

**Требования:**
1. Ввести опциональную роль сессии `DcRole.Background` (отдельный `MtSession` с тем же `auth_key` на Home DC, без подписки на `UpdateEngine` или с `ReceiveUpdates = false`), либо маршрутизировать тяжёлые read-only запросы каталога/поиска/профилей на отдельный сокет.
2. Интерактивные отправки (`messages.send*`, `messages.edit*`, `messages.readHistory`) и поток обновлений остаются на основном соединении `DcRole.Primary`.

**Критерий приёмки:**
Массовый `messages.getHistory` / `messages.getDialogs` на медленном канале не увеличивает задержку параллельного `messages.sendMessage` на основном соединении.

---

## 8. Точный `PongId` и адаптивный `SmoothedRtt` в `MtSession`

**Файлы:** `src/GrapeTD.MtProto/SessionProtocol.cs`, `src/GrapeTD.MtProto/MtSession.cs`.

**Проблема:**
Фиксированный `PongTimeout = 10 с` хорошо ловит half-open сокеты, но не учитывает текущий RTT сети, а `PongId` не сопоставляется с конкретным `ping_id`.

**Требования:**
1. Сохранять `_pendingPingId` при отправке `ping_delay_disconnect`; в `ParsePayload` при получении `SessionService.PongId` декодировать `ping_id` и при совпадении вычислять RTT и обновлять `SmoothedRtt` (EWMA).
2. Экспонировать `TimeSpan? SmoothedRtt` на `MtSession` для диагностики и адаптивного расчёта `PongTimeout` (`clamp(SmoothedRtt * 6, 6s, 15s)`).

**Критерий приёмки:**
При получении `pong` с совпадающим `ping_id` обновляется `SmoothedRtt`; `pong` с чужим `ping_id` не искажает метрику RTT.
