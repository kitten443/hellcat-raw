# hellcat-raw

«Сырой» Go-клиент для нагрузочного тестирования прокси. Он говорит с прокси
напрямую и **не запускает и не использует Xray-core**. Каждый запрос проходит
через валидный хендшейк (VLESS, VMess, Trojan или Shadowsocks), после чего через
прокси отправляется реальный HTTP-запрос.

Использовать только на своей инфраструктуре или при явном разрешении.

## Что реализовано

| Протокол | Транспорты | Примечания |
|---|---|---|
| VLESS | TCP, WebSocket, TLS | Пока без REALITY, Vision flow и VLESS Encryption |
| VMess | TCP, WebSocket, TLS | AEAD, `alterId` опционально, шифры `auto` / `aes-128-gcm` / `chacha20-poly1305` / `none` |
| Trojan | TCP, WebSocket, TLS | SHA-224 пароль + команда + адрес/порт + CRLF |
| Shadowsocks | TCP | AEAD и Shadowsocks 2022; SIP003-плагины не поддерживаются |

Пока не реализованы: Hysteria2, MASQUE, REALITY, XHTTP, XDRIVE, gRPC,
HTTPUpgrade, mKCP, UDP и TUIC. Для них нужен QUIC/HTTP3/user-space IP-стек или
Xray-специфичные транспорты — это следующие этапы проекта.

Режимы `syn` / `ack` / `flood` из старого Hellcat-v2 сознательно не перенесены:
это был невалидный трафик. Здесь только валидные хендшейки. «Жёсткость»
достигается числом воркеров и rate-лимитом, а не мусорными пакетами.

## Сборка

```bash
go install github.com/kitten443/hellcat-raw@latest
# или
git clone https://github.com/kitten443/hellcat-raw.git
cd hellcat-raw
go build -o hellcat-raw .
```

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
```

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
```

Для VLESS/VMess нужен UUID, совпадающий с сервером. Для Trojan/Shadowsocks —
пароль. Случайные учётные данные не дадут валидного хендшейка и не
генерируются.

## Флаги

| Флаг | По умолчанию | Описание |
|---|---|---|
| `-url` | — | Одна ссылка. |
| `-list` | — | Файл со ссылками (`-` = stdin). |
| `-proto` | `vless` | Legacy-режим: `vless`, `vmess`, `trojan`, `ss`. |
| `-server` | `127.0.0.1` | Сервер в legacy-режиме. |
| `-port` | `443` | Порт в legacy-режиме. |
| `-uuid` | — | UUID для VLESS/VMess. |
| `-password` | — | Пароль для Trojan/Shadowsocks. |
| `-method` | `aes-256-gcm` | Шифр Shadowsocks. |
| `-mode` | `tcp` | Транспорт: `tcp` или `ws`. |
| `-wspath` | `/` | Путь WebSocket. |
| `-tls` | `true` | TLS/WSS в legacy-режиме. |
| `-sni` | server | TLS SNI. |
| `-scy` | `auto` | Шифр VMess. |
| `-aid` | `0` | VMess alterId. |
| `-clients` | `50` | Число воркеров. |
| `-duration` | `30s` | Время работы; `0` — до `Ctrl+C`. |
| `-rate` | `0` | Общий лимит запросов в секунду; `0` — без лимита. |
| `-target` | `https://www.google.com/` | HTTP(S)-URL, запрашиваемый через прокси. |
| `-insecure` | `true` | Не проверять TLS-сертификаты прокси и цели. |
| `-timeout` | `30s` | Таймаут одного запроса. |
| `-version` | — | Показать версию. |

## Как это работает

1. Ссылка или набор legacy-флагов разбирается в небольшой `Endpoint`.
2. Открывается транспортное соединение с прокси: TCP, TLS, WS или WSS.
   WebSocket использует точный `-wspath`/`path` без случайного суффикса.
3. Пишется хендшейк протокола для выбранной цели. VLESS/Trojan используют
   собственный протокольный фрейминг; VMess — AEAD-клиент
   [yuhaiin](https://github.com/Asutorufa/yuhaiin), Shadowsocks —
   [go-shadowsocks2](https://github.com/go-gost/go-shadowsocks2).
4. `http.Client` с кастомным `DialContext` шлёт HTTP(S)-GET через прокси.
   TLS до цели, редиректы, таймауты и keep-alive — на стандартной библиотеке.
5. Воркеры используют общий rate-лимитер (если `-rate > 0`) и печатают
   статистику успехов, ошибок, байт и RPS.

Это реальный клиентский поток, а не подделка пакетов и не SYN/ACK-flood.

## Тесты

```bash
go test ./...
```

Unit-тесты покрывают разбор ссылок, UUID и байты VLESS/Trojan-хендшейков.
Интеграционные проверки вручную: локальные Xray 26.12.22 VLESS/Trojan/VMess/
Shadowsocks-серверы, TCP/WebSocket/TLS и HTTPS-цель.

## Лицензия

MIT. См. [LICENSE](LICENSE).
