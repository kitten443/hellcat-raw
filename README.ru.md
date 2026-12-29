# hellcat-raw

«Сырой» Go-клиент для нагрузочного тестирования прокси. Он говорит с прокси
напрямую и **не запускает и не использует Xray-core**. Каждый запрос проходит
через валидный хендшейк (VLESS, VMess, Trojan или Shadowsocks), после чего через
прокси отправляется реальный HTTP-запрос.

Использовать только на своей инфраструктуре или при явном разрешении.

## Что реализовано

| Протокол | Транспорты | Примечания |
|---|---|---|
| VLESS | TCP, WebSocket, HTTPUpgrade, TLS | Пока без REALITY, Vision flow и VLESS Encryption |
| VMess | TCP, WebSocket, HTTPUpgrade, TLS | AEAD, `alterId` опционально, шифры `auto` / `aes-128-gcm` / `chacha20-poly1305` / `none` |
| Trojan | TCP, WebSocket, HTTPUpgrade, TLS | SHA-224 пароль + команда + адрес/порт + CRLF |
| Shadowsocks | TCP | AEAD и Shadowsocks 2022; SIP003-плагины не поддерживаются |
| Hysteria2 | QUIC/UDP | TLS, auth, опционально `obfs=salamander`; из `mport` берётся первый порт |
| MASQUE | HTTP/3 CONNECT-IP | TLS, HTTP Basic, `remoteDNS`; только HTTP/3, без WARP/HTTP2 |

Пока не реализованы: REALITY, XHTTP, XDRIVE, gRPC, mKCP, TUIC, WireGuard, UDP и
MASQUE поверх HTTP/2 или WARP. Для них нужен
Xray-специфичный транспорт или дополнительный networking-стек — это следующие
этапы проекта.

Режимы `syn` / `ack` / `flood` из старого Hellcat-v2 сознательно не перенесены:
это был невалидный трафик. Здесь только валидные хендшейки. «Жёсткость»
достигается числом воркеров и rate-лимитом, а не мусорными пакетами.

## Сборка

Требуется Go 1.26+ (из-за текущих QUIC/gVisor-зависимостей).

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

# Hysteria2 (QUIC)
./hellcat-raw -url 'hysteria2://AUTH@example.com:443?sni=example.com&insecure=1#hy2' \
  -clients 100 -duration 30s

# MASQUE CONNECT-IP поверх HTTP/3
./hellcat-raw -url 'masque://USER:PASS@example.com:443?alpn=h3&sni=example.com&insecure=1' \
  -clients 100 -duration 30s -target https://example.com/
```

Для MASQUE цель должна быть доступна со стороны **сервера** туннеля. Адрес
`127.0.0.1` локален для клиента и в туннель не попадёт; используйте публичный
или LAN-адрес сервера.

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
```

Для VLESS/VMess нужен UUID, совпадающий с сервером. Для Trojan/Shadowsocks —
пароль. Случайные учётные данные не дадут валидного хендшейка и не
генерируются.

## Флаги

| Флаг | По умолчанию | Описание |
|---|---|---|
| `-url` | — | Одна ссылка. |
| `-list` | — | Файл со ссылками (`-` = stdin). |
| `-proto` | `vless` | Legacy-режим: `vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `masque`. |
| `-server` | `127.0.0.1` | Сервер в legacy-режиме. |
| `-port` | `443` | Порт в legacy-режиме. |
| `-uuid` | — | UUID для VLESS/VMess. |
| `-username` | — | Логин MASQUE в legacy-режиме. |
| `-password` | — | Пароль для Trojan/Shadowsocks/Hysteria2/MASQUE. |
| `-method` | `aes-256-gcm` | Шифр Shadowsocks. |
| `-mode` | `tcp` | Транспорт: `tcp`, `ws` или `httpupgrade`. |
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
2. Открывается транспортное соединение с прокси: TCP, TLS, WS/WSS или HTTPUpgrade.
   WebSocket/HTTPUpgrade используют точный `-wspath`/`path` без случайного суффикса.
3. Пишется хендшейк протокола для выбранной цели. VLESS/Trojan используют
   собственный протокольный фрейминг; VMess — AEAD-клиент
   [yuhaiin](https://github.com/Asutorufa/yuhaiin), Shadowsocks —
   [go-shadowsocks2](https://github.com/go-gost/go-shadowsocks2).
4. `http.Client` с кастомным `DialContext` шлёт HTTP(S)-GET через прокси.
   TLS до цели, редиректы, таймауты и keep-alive — на стандартной библиотеке.
5. Hysteria2 обслуживается независимым Hysteria-клиентом; MASQUE —
   `quic-go`, `connect-ip-go` и WireGuard netstack. Один CONNECT-IP-туннель
   используется на одну ссылку, как обычный outbound.
6. Воркеры используют общий rate-лимитер (если `-rate > 0`) и печатают
   статистику успехов, ошибок, байт и RPS.

Это реальный клиентский поток, а не подделка пакетов и не SYN/ACK-flood.

## Тесты

```bash
go test ./...
```

Unit-тесты покрывают разбор ссылок, UUID и байты VLESS/Trojan-хендшейков.
Интеграционные проверки вручную: локальные Xray 26.12.22 VLESS/Trojan/VMess/
Shadowsocks/Hysteria2/MASQUE-серверы, TCP/WebSocket/TLS/QUIC/HTTP3 и HTTPS-цель.

## Лицензия

MIT. См. [LICENSE](LICENSE).
