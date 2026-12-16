# DTLS 1.3 в rtc-dtls: оценка и контекст (2026-12-16)

> Рабочая запись сессии анализа. План имплементации — см.
> [dtls13-plan.md](dtls13-plan.md). Принцип плана: e2e-инфраструктура
> строится первой (фаза 0), каждая фаза гейтится интероп-прохождением.

## Зачем

- Клиентский флит пока на DTLS 1.2 (libwebrtc держит 1.3 за field trial'ом
  `WebRTC-Dtls13`; MAX — 1.2). Триггер старта работ: флит заявляет 1.3.
- Выигрыш 1.3: меньше RTT в установке, CID (мобильность), смерть CBC,
  KeyUpdate без ре-хендшейка, лучшая крипто-стойкость.
- Связанная работа: SRTP in-place API (feat/srtp-encrypt-in-place) и
  миграция srtp-стека — независимы, но exporter SRTP-ключей для 1.3/1.2
  делается в одном месте после обеих.

## Состояние rtc-dtls 0.21.4 (стартовая точка)

Проверено grep'ом: **ни одной строки DTLS 1.3** (только OID-константы с
"1.3" в номере). Отсутствуют полностью:

- key schedule (HKDF-лестница RFC 8446 §7.1) — в rtc-crypto HKDF нет
  (только SRTP AES-CM PRF);
- record layer 1.3 (unified header, шифрование номера записи, CID);
- handshake-машина 1.3 (supported_versions, key_share, HRR,
  encrypted_extensions);
- ACK-сообщения и ACK-driven ретрансмит (текущая модель — таймер/Carrier);
- 0-RTT, PSK-без-сертификатов, KeyUpdate.

Что переиспользуется: Endpoint Sans-I/O, Carrier-режим ретрансмитов,
replay-детекторы, фрейм-диспетчер по ContentType, каркас handshake-
сообщений, зависимость rustls 0.23.27 (верификация сертификатов), aws-lc-rs
(в rtc-crypto и rustls — там же полная DTLS 1.3 в C, если пойдём по FFI).

## Референс: pion/dtls v4.0.3

- DTLS 1.3 включён по умолчанию с rc.8; релизы v4.0.0..v4.0.3 (декабрь)
  содержат: ACK-семантику, валидацию epoch'ов 1.3, клиентские сертификаты,
  0-RTT, wire-хуки, "Allow DTLS 1.3 clients to complete before Finished ACK".
- v4 реструктуризирован против v2/v3-эры (которую портировал rtc-dtls):
  новые пакеты `clienthello`, `negotiation`, `handshakewire`, `recordwire`,
  `rrc`, `ech`, `handshakecrypto`. Значит порт = перенос подсистем, не
  дельта-патч поверх нашего кода.
- Интероп-инфраструктура pion: репозиторий **pion/dtls-interop** (workflow
  interop.yaml на каждый PR/push), матрица раннеров: boringssl / wolfssl /
  openssl3 / openssl4 / pion-v3 / pion-v4 / mbedtls / anvil. gnutls нет.
  Контракт раннера — по `action.yml` dtls-interop (адаптеры — Go-тесты
  `*_interop_test.go`, дергающие внешние бинарники).

## Маршруты и оценка

| маршрут | объём | примечание |
|---|---|---|
| **A. Порт v4-подсистем DTLS 1.3** (clienthello/negotiation/handshakewire/recordwire/rrc/flight-1.3 + HKDF-лестница) на Endpoint rtc-dtls | **2-3 мес senior** + интероп-фаза | логика обкатана клиентами pion; крипто-примитивы есть крейтами (sha2/hkdf/x25519-dalek/p256) или aws-lc |
| B. aws-lc FFI (DTLS 1.3 в C через BIO-адаптер к Endpoint) | 1-2 мес | теряется Sans-I/O чистота; корректность делегирована aws-lc |
| C. С нуля без референса | 4-6 мес | не нужно при наличии A |

Оценка с AI-ассистентом на boilerplate — те же сроки: доминируют интероп,
фаззинг и security review, а не генерация кода.

## Риски

1. Криптопротокол: цена ошибки — уязвимость (downgrade, replay,
   side-channel на key schedule). Векторы RFC 8448 + интероп + фаззинг
   обязательны; security review извне до прод-раскатки.
2. pion v4 реструктуризирован — порт подсистем с новой архитектурой поверх
   нашего Endpoint/стейт-машины 1.2.
3. Двойной стек 1.2/1.3: регрессии 1.2 недопустимы — baseline-тесты фазы 0
   гейтят каждый мердж.
4. Интероп-пиры на CI: docker/nix образы с pinned версиями — заводить рано.

## Уроки сессии (методология и грабли, уже учтённые в фазе 0)

1. **`rtp::Header::version` дефолт = 0**: заголовки через
   `..Default::default()` маршалятся с version-битами 0 → BadVersion у
   пира. Все бенчи/примеры обязаны ставить `version: RTP_VERSION` (починено
   в feat/srtp-encrypt-in-place).
2. **`send_to` на connected UDP-сокете** — EISCONN (os error 56) на
   macOS/BSD; ошибки нельзя глотать `let _ =` (ClientHello терялся молча).
   Использовать `send` для подключённого сокета, `send_to` — для сервера.
3. **`Certificate::from_pem`** принимает только тег `PRIVATE_KEY`
   (подчёркивание, как пишет `serialize_pem`); стандартные openssl-PEM с
   тегом `PRIVATE KEY` (пробел) — нормализовать перед загрузкой (фикс в
   примере dtls_srv; апстрим-фикс — принимать оба тега).
4. **Виртуальный PMU**: на VM-нодах perf stat работает (counting), perf
   record даёт 0 сэмплов (PMI не доставляется) — профилировать на физике
   или через proc-stat.
5. **criterion iter_batched** с свежевыделенными буферами вносит cache-cold
   налог против b.iter с переиспользуемым буфером — для честных сравнений
   буферных стратегий нужен вариант "reused" (см. bench.rs in-place-reused).
6. **mcc-сессии**: cwd сбрасывается между командами — относительные пути в
   python-правках писали в фантомные файлы другого репо; все пути —
   абсолютные, содержимое — через base64.

## Статус веток

- `feat/srtp-encrypt-in-place` (kuzmig/rtc): in-place SRTP/SRTCP API +
  починенные бенчи + reused-варианты — готово к PR в webrtc-rs/rtc.
- `feat/dtls13-e2e-harness` (kuzmig/rtc): dtls_cli/dtls_srv +
  openssl-интероп-скрипт + этот план — фаза 0 начата; следующий шаг:
  усыновление раннера rtc-rust в pion/dtls-interop.
