# hellcat-raw

«Сырой» Go-клиент для нагрузочного тестирования прокси. Он говорит с прокси
напрямую и **не запускает и не использует Xray-core**. Каждый запрос проходит
через валидный хендшейк (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, MASQUE
или прямой SOCKS/HTTP-прокси), после чего через прокси отправляется реальный
HTTP-запрос.

Использовать только на своей инфраструктуре или при явном разрешении.

## Что реализовано

| Протокол | Транспорты | Примечания |
|---|---|---|
| VLESS | TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS, REALITY | REALITY raw/gRPC/XHTTP; XHTTP H1/H2/H3; `flow=xtls-rprx-vision`, включая direct-copy (splice) downlink; VLESS Encryption (X25519/ML-KEM-768, native/xorpub/random, 0-RTT) |
| VMess | TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS, REALITY | AEAD, `alterId` опционально, шифры `auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`; REALITY raw/gRPC/XHTTP; XHTTP H1/H2/H3 |
| Trojan | TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS, REALITY | SHA-224 пароль + команда + адрес/порт + CRLF; REALITY raw/gRPC/XHTTP; XHTTP H1/H2/H3 |
| Shadowsocks | TCP | AEAD и Shadowsocks 2022; SIP003-плагины не поддерживаются |
| Hysteria2 | QUIC/UDP | TLS, auth, опционально `obfs=salamander`; из `mport` берётся первый порт |
| MASQUE | HTTP/3 CONNECT-IP | TLS, HTTP Basic, `remoteDNS`; только HTTP/3, без WARP/HTTP2 |
| Прямые прокси | TCP | SOCKS5/5h, SOCKS4/4a, HTTP и HTTPS как endpoint; логин/пароль |
| Цепочка / пул прокси | TCP | `-proxy` повторяется = цепочка; `-proxy-file` = пул (один прокси на соединение), `-proxy-chain-file` = цепочка из файла; SOCKS5/4/HTTP/HTTPS |

Пока не реализованы: XDRIVE, mKCP, TUIC, WireGuard, UDP и MASQUE поверх HTTP/2
или WARP. Для них нужен Xray-специфичный транспорт или
дополнительный networking-стек — это следующие этапы проекта.

Режимы `syn` / `ack` / `flood` из старого Hellcat-v2 сознательно не перенесены:
это был невалидный трафик. Здесь только валидные хендшейки. «Жёсткость»
достигается числом воркеров и rate-лимитом, а не мусорными пакетами.

## Установка

`install.sh` собирает checkout с Go 1.26+ **или** скачивает готовый
release-бинарник. Xray не нужен и не устанавливается.

```bash
# из git-checkout: собрать и поставить system-wide
sudo ./install.sh

# user-local сборка
./install.sh --user

# готовый release (Go не нужен; Linux amd64/arm64)
curl -fsSL https://raw.githubusercontent.com/kitten443/hellcat-raw/main/install.sh | sudo bash
curl -fsSL https://raw.githubusercontent.com/kitten443/hellcat-raw/main/install.sh | bash -s -- --user

# готовый release из checkout
sudo ./install.sh --prebuilt --version v0.8.5

# другой prefix / не ставить Go и утилиты
sudo ./install.sh --prefix /opt
sudo ./install.sh --no-deps
```

Опции: `--user`, `--prefix DIR`, `--prebuilt`, `--version TAG`, `--no-deps`.
При запуске через `curl | bash` checkout отсутствует, поэтому автоматически
выбирается prebuilt-режим. Готовые бинарники — Linux `amd64`/`arm64`; для
остальных архитектур нужна сборка из исходников.

## Сборка

Требуется Go 1.26+ (из-за текущих QUIC/gVisor-зависимостей).

```bash
go install github.com/kitten443/hellcat-raw/cmd/hellcat-raw@latest
# или
git clone https://github.com/kitten443/hellcat-raw.git
cd hellcat-raw
go build -o hellcat-raw ./cmd/hellcat-raw
```

Структура:

```
cmd/hellcat-raw/     точка входа CLI
internal/hellcat/    парсинг ссылок, транспорты, протоколы, движок, CLI
internal/vlessenc/   VLESS Encryption (X25519/ML-KEM-768, 0-RTT)
```

См. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) и [`examples/`](examples/) — карта файлов и примеры ссылок.

## Использование

### Share-ссылки (рекомендуется)

```bash
# VLESS over TLS
./hellcat-raw -url 'vless://UUID@example.com:443?security=tls&sni=example.com#node' \
  -clients 100 -duration 30s -target https://example.com/

# VLESS over WebSocket + TLS
./hellcat-raw -url 'vless://UUID@example.com:443?type=ws&security=tls&path=%2Fws&sni=example.com#node' \
  -clients 100 -duration 30s

# VMess (vmess://<base64(JSON)> или vmess://uuid@host:port?...)
./hellcat-raw -url 'vmess://BASE64_PAYLOAD' -clients 100 -duration 30s

# Trojan
./hellcat-raw -url 'trojan://PASSWORD@example.com:443?sni=example.com#node' \
  -clients 100 -duration 30s

# Shadowsocks (SIP002 или legacy base64)
./hellcat-raw -url 'ss://BASE64_METHOD_PASSWORD@example.com:8388' \
  -clients 100 -duration 30s

# Hysteria2 (QUIC)
./hellcat-raw -url 'hysteria2://AUTH@example.com:443?sni=example.com&insecure=1#hy2' \
  -clients 100 -duration 30s

# MASQUE CONNECT-IP поверх HTTP/3
./hellcat-raw -url 'masque://USER:PASS@example.com:443?alpn=h3&sni=example.com&insecure=1' \
  -clients 100 -duration 30s -target https://example.com/

# VLESS поверх gRPC (TLS)
./hellcat-raw -url 'vless://UUID@example.com:443?type=grpc&security=tls&serviceName=mygrpc&sni=example.com#grpc' \
  -clients 100 -duration 30s

# В VMess gRPC поле path из JSON используется как service name.
```

Для MASQUE цель должна быть доступна со стороны **сервера** туннеля. Адрес
`127.0.0.1` локален для клиента и в туннель не попадёт; используйте публичный
или LAN-адрес сервера.

### XHTTP

VLESS/VMess/Trojan поверх XHTTP:

```bash
# TLS, HTTP/2, auto (packet-up)
./hellcat-raw -url 'vless://UUID@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx#xhttp' \
  -clients 100 -duration 30s -target https://example.com/

# HTTP/3
./hellcat-raw -url 'vless://UUID@example.com:443?type=xhttp&security=tls&sni=example.com&alpn=h3&path=%2Fx#xhttp-h3' \
  -clients 100 -duration 30s

# REALITY, auto (stream-one поверх HTTP/2)
./hellcat-raw -url 'vless://UUID@example.com:443?type=xhttp&security=reality&pbk=PUBLIC_KEY&sid=&fp=chrome&sni=example.com&path=%2Fx#xhttp-reality' \
  -clients 100 -duration 30s
```

Режимы: `auto`, `packet-up`, `stream-up`, `stream-one`. В `auto` REALITY
использует `stream-one`, остальные конфигурации — `packet-up`, как в Xray.
Без TLS — HTTP/1.1; TLS/REALITY — HTTP/2; TLS с `alpn=h3` — HTTP/3.
`stream-up` и `stream-one` требуют TLS, REALITY или HTTP/3.

Поддерживаются `extra` JSON и плоские query-опции: кастомные `headers`,
`xPaddingBytes`, `xPaddingObfsMode`/`xPaddingKey`/`xPaddingHeader`/
`xPaddingPlacement`/`xPaddingMethod` (`repeat-x` и `tokenish`),
`sessionIDPlacement`/`sessionIDKey`, `seqPlacement`/`seqKey`,
`uplinkDataPlacement`/`uplinkDataKey`/`uplinkChunkSize`, `uplinkHTTPMethod`,
`noGRPCHeader`, `scMaxEachPostBytes`, `scMinPostsIntervalMs`,
`scMaxBufferedPosts`, `sessionIDTable`/`sessionIDLength`, `xmux` и
`downloadSettings` (отдельный GET-endpoint со своими TLS/HTTP2/HTTP3 и
path/host/опциями XHTTP).

Лимиты `xmux` применяются через пул HTTP-клиентов: `maxConnections`,
`maxConcurrency`, `cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`.
`hKeepAlivePeriod` принимается, но keepalive не настраивает. Серверные опции
(`noSSEHeader`, `scStreamUpServerSecs`) принимаются и игнорируются.

HTTP/3 нельзя использовать с TCP-цепочкой `-proxy`; для цепочек — direct или
H1/H2. REALITY XHTTP всегда использует HTTP/2, как в Xray.

### VLESS Encryption

`encryption=` поддерживается для VLESS. Значение `encryption` берётся из
`xray vlessenc` (на сервере — парный `decryption`):

```bash
./hellcat-raw -url 'vless://UUID@example.com:443?security=none&encryption=mlkem768x25519plus.native.0rtt.KEY#enc' \
  -clients 100 -duration 30s -target https://example.com/

# legacy-флаги
./hellcat-raw -proto vless -server example.com -port 443 -uuid UUID \
  -encryption 'mlkem768x25519plus.native.0rtt.KEY' -tls=false ...
```

Формат: `mlkem768x25519plus.<mode>.<rtt>.<padding>.<key>...`

- режимы: `native`, `xorpub`, `random`;
- RTT: `1rtt` или `0rtt` (0-RTT-тикеты кешируются на ссылку);
- padding-блоки вида `100-111-1111.75-0-111.50-0-3333`;
- публичные ключи сервера: X25519 (32 байта) или ML-KEM-768 (1184 байта),
  base64url.

Работает со всеми VLESS-транспортами, REALITY и `flow=xtls-rprx-vision`.
`encryption=none` или отсутствие поля — обычный VLESS без шифрования.
Некорректные/неподдерживаемые значения отклоняются при разборе ссылки, без
молчаливого даунгрейда.

### REALITY

REALITY поддерживается для VLESS/VMess/Trojan поверх raw TCP и gRPC:

```bash
./hellcat-raw -url 'vless://UUID@example.com:443?security=reality&pbk=PUBLIC_KEY&sid=SHORT_ID&fp=chrome&sni=example.com&flow=xtls-rprx-vision&type=tcp#reality' \
  -clients 100 -duration 30s -target https://example.com/

# REALITY + gRPC
./hellcat-raw -url 'vless://UUID@example.com:443?security=reality&pbk=PUBLIC_KEY&sid=&fp=chrome&sni=example.com&type=grpc&serviceName=mygrpc#reality-grpc' \
  -clients 100 -duration 30s
```

Поля: `pbk` (публичный ключ сервера), `sid` (hex short id, до 8 байт), `fp`
(uTLS fingerprint: `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`,
`random` и т.д.), `sni`, опционально `spx` и `flow=xtls-rprx-vision`. REALITY
разрешён только с `tcp` и `grpc`, как в Xray.

Ограничения: `pqv`/ML-DSA-65 не реализован; при ошибке авторизации клиент
возвращает ошибку и не эмулирует `spx` spider/fallback. `flow=xtls-rprx-vision`
работает для HTTP- и HTTPS-целей: padding сервера декодируется, а переключение
XTLS direct-copy/splice (raw downlink после `CommandPaddingDirect`)
обрабатывается. Клиентский Vision upload padding не реализован; сервер
принимает raw upload.

### Прямые SOCKS5/SOCKS4/HTTP/HTTPS-прокси

Такие ссылки делают endpoint обычным TCP-прокси, без VLESS/Trojan-хендшейка:

```bash
./hellcat-raw -url 'socks5://user:pass@proxy.example.com:1080' \
  -clients 100 -duration 30s -target https://example.com/
./hellcat-raw -url 'socks5h://proxy.example.com:1080' ...
./hellcat-raw -url 'socks4a://proxy.example.com:1080' ...
./hellcat-raw -url 'http://user:pass@proxy.example.com:8080' ...
./hellcat-raw -url 'https://user:pass@proxy.example.com:443' ...
```

Список может смешивать типы; воркеры распределяются по endpoint'ам:

```bash
cat > proxies.txt <<'L'
socks5://127.0.0.1:1080
socks4a://127.0.0.1:1081
http://u:p@127.0.0.1:8080
https://u:p@127.0.0.1:8443
L
./hellcat-raw -list proxies.txt -clients 100 -duration 30s
```

### Цепочка через SOCKS5/4/HTTP/HTTPS

`-proxy` можно повторять. Флаги образуют цепочку в указанном порядке: ваш IP
видит только первый прокси, следующий прокси соединяется со следующим хопом,
последний — с endpoint'ом hellcat-raw.

```bash
# VLESS через один SOCKS5
./hellcat-raw -url 'vless://UUID@node.example.com:443?security=tls&sni=node.example.com#node' \
  -proxy 'socks5://user:pass@proxy.example.com:1080' \
  -clients 100 -duration 30s

# VLESS через SOCKS5 -> HTTP -> HTTPS
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy 'socks5://user:pass@proxy1.example.com:1080' \
  -proxy 'http://user:pass@proxy2.example.com:8080' \
  -proxy 'https://proxy3.example.com:443' \
  -clients 100 -duration 30s

# Пул из файла: один прокси на каждое новое соединение
# (proxy.txt может быть скачанным списком, по одному URL на строку)
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy-file proxy.txt -clients 100 -duration 30s

# Явная цепочка из файла (все строки — последовательные хопы)
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy-file chain.txt -proxy-chain-file -clients 100 -duration 30s

# Ротация повторяющихся -proxy вместо цепочки
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy 'socks5://p1:1080' -proxy 'socks5://p2:1080' -proxy-rotate \
  -clients 100 -duration 30s
```

Схемы: `socks5://`, `socks5h://`, `socks://` (SOCKS5), `socks4://`, `socks4a://`,
`http://`, `https://`. Логин/пароль — через `user:pass@`. HTTPS-прокси
использует TLS и глобальный `-insecure`.

Важно: `-proxy-file` по умолчанию — **пул для ротации**, а не цепочка. Каждое
новое соединение выбирает один прокси (round-robin). Цепочка из файла — только
с `-proxy-chain-file`. Для скачанных списков это критично: 1000 свободных
прокси, выстроенных в цепочку, почти всегда не работают; в режиме пула каждое
соединение получает одного кандидата. Свободные списки в основном мёртвые:
проверяй через `-verbose` и оставляй живые прокси перед запуском 1000 воркеров.

`-proxy` работает только для TCP-протоколов/транспортов (VLESS, VMess, Trojan,
Shadowsocks, прямые прокси). Hysteria2 и MASQUE используют UDP/QUIC и с
`-proxy` отклоняются. Цепочка не является анонимностью от первого прокси: он
всё равно видит ваш IP. Используйте свои или разрешённые прокси и не обходите
защиту, которую вам не разрешено тестировать.

### Несколько ссылок

```bash
./hellcat-raw -list links.txt -clients 200 -duration 60s \
  -target https://example.com/ -rate 1000
```

`links.txt` — по одной ссылке на строку; пустые строки и `#`-комментарии
игнорируются. `-list -` читает stdin.

### Флаги в стиле старого Hellcat-v2

```bash
./hellcat-raw -proto vless -server 127.0.0.1 -port 443 \
  -uuid UUID -tls -mode tcp -clients 100 -duration 30s

./hellcat-raw -proto trojan -server example.com -port 443 \
  -password PASSWORD -tls -sni example.com -clients 100 -duration 30s

./hellcat-raw -proto vmess -server example.com -port 443 \
  -uuid UUID -tls -scy auto -clients 100 -duration 30s

./hellcat-raw -proto ss -server example.com -port 8388 \
  -method aes-256-gcm -password PASSWORD -clients 100 -duration 30s

./hellcat-raw -proto hysteria2 -server example.com -port 443 \
  -password AUTH -sni example.com -clients 100 -duration 30s

./hellcat-raw -proto masque -server example.com -port 443 \
  -username USER -password PASS -sni example.com -clients 100 -duration 30s

./hellcat-raw -proto vless -server example.com -port 443 -uuid UUID \
  -mode grpc -service mygrpc -clients 100 -duration 30s
```

Через upstream-прокси:

```bash
./hellcat-raw -proto vless -server node.example.com -port 443 -uuid UUID \
  -proxy 'socks5://user:pass@proxy.example.com:1080' \
  -clients 100 -duration 30s
```

Для VLESS/VMess нужен UUID, совпадающий с сервером. Для Trojan/Shadowsocks —
пароль. Случайные учётные данные не дадут валидного хендшейка и не
генерируются.

## Тюнинг производительности

- **Оставляй только живые прокси.** В бесплатных списках много мёртвых и
  ломающих REALITY. 1000 воркеров работают ровно настолько, насколько много
  прокси реально поддерживают REALITY; проверяй чекером или через `-verbose`.
- **Подними лимит fd.** Для 1000 воркеров: `ulimit -n 65535`. Каждый воркер
  может держать TCP-соединение плюс TLS/REALITY-сокет.
- **`-proxy-file` — это пул**, а не цепочка. Цепочка из 1000 бесплатных прокси
  не работает по определению.
- **Логи Xray-сервера:** `"loglevel": "warning"` (без access log) — иначе на
  каждый запрос пишется несколько строк, и при 300+ rps логирование начинает
  доминировать по CPU.
- **Быстрая цель для замера RPS** (маленький локальный HTTP-сервер); большой
  файл — для замера пропускной способности. Не используй `www.google.com` для
  стабильных цифр.
- **Не переподписывай воркеры.** 100–300 воркеров через 100 стабильных прокси
  часто эффективнее 1000 через 1100 нестабильных; эффективность —
  `success_rate × RPS`.
- **CPU сервера:** на ~400 rps VLESS+REALITY+Vision занимал ~0.6–1.0 vCPU на
  тестовом сервере в режиме INFO-логов. Профилируй сервер отдельно; сеть и RAM
  не были узким местом.
- **Keep-alive:** с v0.8.5 idle-пул клиента масштабируется от `-clients`
  (1000 воркеров → 1000 idle-соединений на хост), вместо закрытия и
  переподключения после каждой волны.

## Флаги

| Флаг | По умолчанию | Описание |
|---|---|---|
| `-url` | — | Одна ссылка, включая прямые `socks5://`, `socks4://`, `http://`, `https://` прокси. |
| `-list` | — | Файл со ссылками (`-` = stdin). |
| `-proxy` | — | Upstream TCP-прокси; можно повторять, образует цепочку. |
| `-proxy-file` | — | Файл с upstream-прокси; по умолчанию **пул ротации** (один прокси на новое соединение; `-` = stdin). |
| `-proxy-chain-file` | false | Все записи `-proxy-file` считать одним цепочным хопом. |
| `-proxy-rotate` | false | Ротировать повторяющиеся `-proxy` (по одному на соединение) вместо цепочки. |
| `-verbose` | false | Логировать первые 100 ошибок запросов (первые 5 логируются всегда). |
| `-proto` | `vless` | Legacy-режим: `vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `masque`. |
| `-server` | `127.0.0.1` | Сервер в legacy-режиме. |
| `-port` | `443` | Порт в legacy-режиме. |
| `-uuid` | — | UUID для VLESS/VMess. |
| `-username` | — | Логин MASQUE в legacy-режиме. |
| `-password` | — | Пароль для Trojan/Shadowsocks/Hysteria2/MASQUE. |
| `-encryption` | — | VLESS Encryption в legacy-режиме (`none` или `mlkem768x25519plus...`). |
| `-method` | `aes-256-gcm` | Шифр Shadowsocks. |
| `-mode` | `tcp` | Транспорт: `tcp`, `ws`, `httpupgrade`, `grpc` или `xhttp`. |
| `-service` | `GunService` | gRPC service name в legacy-режиме. |
| `-wspath` | `/` | Путь WebSocket. |
| `-tls` | `true` | TLS/WSS в legacy-режиме. |
| `-sni` | server | TLS SNI. |
| `-scy` | `auto` | Шифр VMess. |
| `-aid` | `0` | VMess alterId. |
| `-clients` | `50` | Число воркеров. |
| `-duration` | `30s` | Время работы. Принимает `30s`, `16m40s` или просто секунды, например `1000`; `0` — до `Ctrl+C`. |
| `-rate` | `0` | Общий лимит запросов в секунду; `0` — без лимита. |
| `-target` | `https://www.google.com/` | HTTP(S)-URL, запрашиваемый через прокси. |
| `-insecure` | `true` | Не проверять TLS-сертификаты прокси и цели. |
| `-timeout` | `30s` | Таймаут запроса. Принимает `30s` или просто секунды. |
| `-version` | — | Показать версию. |

## Как это работает

1. Ссылка или набор legacy-флагов разбирается в небольшой `Endpoint`.
2. Открывается транспортное соединение с прокси: TCP, TLS, REALITY/uTLS,
   WS/WSS, HTTPUpgrade, gRPC или XHTTP, опционально через цепочку `-proxy`.
   WebSocket/HTTPUpgrade используют точный `-wspath`/`path` без случайного
   суффикса. gRPC открывает HTTP/2-поток `/serviceName/Tun` (TLS/h2 или h2c).
   XHTTP использует packet-up/stream-up/stream-one поверх HTTP/1.1, HTTP/2 или
   HTTP/3 с настраиваемыми размещениями метаданных, padding, заголовками и
   пулом xmux.
3. Пишется хендшейк протокола для выбранной цели. VLESS/Trojan используют
   собственный протокольный фрейминг; VMess — AEAD-клиент
   [yuhaiin](https://github.com/Asutorufa/yuhaiin), Shadowsocks —
   [go-shadowsocks2](https://github.com/go-gost/go-shadowsocks2).
4. `http.Client` с кастомным `DialContext` шлёт HTTP(S)-GET через прокси.
   TLS до цели, редиректы, таймауты и keep-alive — на стандартной библиотеке.
5. Hysteria2 обслуживается независимым Hysteria-клиентом; MASQUE —
   `quic-go`, `connect-ip-go` и WireGuard netstack. Один CONNECT-IP-туннель
   используется на одну ссылку, как обычный outbound.
6. Прямые `socks5://`, `socks4://`, `http://` и `https://` endpoint'ы не делают
   VLESS/Trojan-хендшейк, а просто туннелируют цель через этот прокси.
7. Воркеры используют общий rate-лимитер (если `-rate > 0`) и печатают
   статистику успехов, ошибок, байт и RPS.

Это реальный клиентский поток, а не подделка пакетов и не SYN/ACK-flood.

## Тесты

```bash
go test ./...
```

Unit-тесты покрывают разбор ссылок, UUID и байты VLESS/Trojan-хендшейков.
Интеграционные проверки вручную: локальные Xray 26.12.22 VLESS/Trojan/VMess/
Shadowsocks/Hysteria2/MASQUE-серверы, TCP/WebSocket/HTTPUpgrade/gRPC/XHTTP/TLS/REALITY/QUIC/HTTP3
и HTTPS-цель. REALITY проверен для VLESS, Trojan и VMess (raw, gRPC и XHTTP),
short ID, `flow=xtls-rprx-vision` (включая HTTPS-цели, где работает XTLS direct
copy) и через цепочку прокси. XHTTP проверен во всех
четырёх режимах без TLS, с TLS, REALITY и HTTP/3, с кастомными
`extra`/размещениями/padding/header-payload, `downloadSettings`, `xmux` и через
цепочки прокси (H1/H2). VLESS Encryption проверен с ключами X25519 и ML-KEM-768,
во всех трёх режимах, с 0-RTT, padding, Vision и REALITY.

## Лицензия

Код проекта — MIT (см. [LICENSE](LICENSE)). `internal/hellcat/reality.go`, `vision.go`, `grpc.go`, `xhttp.go`,
`xhttp_config.go`, `xhttp_pool.go` и `internal/vlessenc/vlessenc.go` реализуют
Xray-совместимые REALITY/Vision/gRPC/XHTTP/VLESS-Encryption и лицензированы по
MPL-2.0 (по мотивам Xray-core); см. [LICENSE-MPL-2.0](LICENSE-MPL-2.0).
