# Подключение своей машины к Dyatel

Это руководство проводит **клиента** (того, кто запускает машину за NAT,
которую нужно опубликовать) и **потребителя** (приглашённого человека,
который подключается к туннелю приватно) от нуля до работающего
публичного адреса. Для обеих сторон есть два пути: **Tier-0 офлайн**
(без демона, базы и аккаунта — только рендеринг и `wg-quick`) и
**Tier-1 управляемый** (демон хранит состояние, открывает порты и
сам лечит дрейф).

Терминология (RFC §1.1):

| роль | кто это |
|---|---|
| **Сервер** (`сервер`) | управляющий контур: PostgreSQL + веб-панель (рядом Authentik) — вы его здесь не настраиваете |
| **Проксер** (`проксер`) | шлюз с публичным адресом, принимает трафик и заворачивает его в туннель — его эксплуатирует оператор |
| **Клиент** (`клиент`) | **ваша** машина за NAT: владеет хостом и публикует форварды |
| **Потребитель** (`потребитель`) | необязательный приглашённый пир, который подключается к тому же туннелю приватно |

**Транспорты:** AmneziaWG — по умолчанию (флаг `--transport amneziawg`
подразумевается); обычный WireGuard — полноценная альтернатива
(`--transport wireguard`). Выбирайте WireGuard только если маршрут до
проксера пропускает незамаскированный UDP без фильтрации — во многих
российских сетях чистый WG отбрасывается, а обфускация AWG проходит.

---

## 0. Установка `dyatelctl`

Каждый релиз публикует готовые бинарники для Linux (amd64/arm64), macOS
(amd64/arm64) и Windows (amd64) вместе с `SHA256SUMS`, пруфом
OpenTimestamps и Sigstore-происхождением:

```bash
curl -fsSLo dyatelctl \
  https://github.com/DanyaNADAMU/Dyatel/releases/latest/download/dyatelctl-v2.7.0-linux-amd64
chmod +x dyatelctl && sudo install -m 0755 dyatelctl /usr/local/bin/
dyatelctl version            # dyatelctl v2.7.0 (linux/amd64)
dyatelctl --version
```

Перед запуском проверьте бинарник по `SHA256SUMS` из релиза (или
`gh attestation verify dyatelctl --repo DanyaNADAMU/Dyatel`). На машине
без root тот же бинарник работает прямо из `~/.local/bin`.

## Быстрый путь: одна команда

Инсталлятор и `setup` сворачивают весь чек-лист клиента в одну команду:

```bash
curl -fsSL https://raw.githubusercontent.com/DanyaNADAMU/Dyatel/main/scripts/install-client.sh \
  | sh -s -- --api https://dyatel.<domain>
```

Токен копировать не нужно: `setup` печатает короткий код, вы подтверждаете его
в Authentik с телефона или другого браузера (OIDC device grant, RFC 8628), и на
машине сохраняется только read-only токен её собственного хоста. Для скриптов
`--token dyatel_…` по-прежнему работает и пропускает подтверждение.

Команда скачивает подписанный релиз и сверяет `SHA256SUMS`, генерирует
BYOK-ключ в `~/.config/dyatel/keys/<host>.key` (`0600`), создаёт хост с
именем машины (или переиспользует совпадающий по ключу), кэширует конфиг и
форварды, проверяет handshake и ставит
`~/.config/systemd/user/dyatel-up@.service`. Включение для конкретного хоста —
`systemctl --user enable --now dyatel-up@<host>` (`setup` делает это сам).

- Переиспользовать существующий хост: `--host <имя>` (приватный ключ уже
  должен быть на машине, либо передайте `--key FILE`).
- Сторона потребителя: `--host <имя> --side consumer` после регистрации ключа.
- Запуск до входа: `--linger` (один раз выполнит `sudo loginctl
  enable-linger`) либо выполните это сами позже; иначе `setup` напечатает
  подсказку.
- Совсем без control plane: `--config <экспортированный.conf>` и без токена.
- Без сервиса (только ключи, кэш и конфиг): `--no-service`.
- Фиксированный порт транспорта: `--port 7777` (`amneziawg`) или `--port 6666`
  (`wireguard`), либо `setup --preferred-port N`. Без флага порт берётся из
  пула проксера; с флагом туннель всегда слушает именно это число.

### Фиксированные и динамические порты транспорта

Порт транспорта — это UDP-порт, который проксер слушает для конкретного
хоста; публикуемые порты сервисов к нему отношения не имеют.

* **Динамический (по умолчанию)** — из пула (`51820–51899` для WireGuard,
  `51900–51999` для AmneziaWG). На один проксер можно подключить сколько
  угодно машин.
* **Фиксированный (`--port`)** — выбранное вами число, например `6666` для
  WireGuard и `7777` для AmneziaWG. Порт уникален на проксер, поэтому пин
  означает **один клиент на транспорт на проксер**: вторая машина на том же
  проксере должна взять динамический порт или другой узел.

Фиксированные порты нужны, когда сеть перед проксером пропускает лишь
несколько известных UDP-портов или когда правило фаервола пишется один раз.
Всё остальное — форварды, IPv4/IPv6, TCP/UDP — работает одинаково.

`setup` сужает то, чем выполнен вход (bootstrap-PAT или короткоживущий OIDC
access token), до **host_read**-токена, привязанного к новому хосту, и кладёт
в `~/.config/dyatel/env` (`0600`) только его. PAT на диск не попадает, и его
можно сразу отозвать в панели.
Runtime-токен читает только конфиг и форварды своего хоста — без мутаций,
DNS и чужих хостов, поэтому украденная учётка ноутбука не равна захвату
аккаунта. Повторный `setup` с тем же scoped-токеном переиспользует его.

Юнит запускает `dyatelctl up <host>`, читает токен из
`~/.config/dyatel/env` (`0600`) и продолжает проброс из локального кэша,
когда control plane недоступен. Логи: `journalctl --user -u
dyatel-up@<host> -f`.

Ниже — ручной путь: он нужен для rootful `wg-quick` и чтобы понимать, что
именно сделал `setup`.

## 1. Клиент: публикация сервера за CGNAT

### 1.1 Сгенерируйте ключи локально (BYOK)

Приватный ключ не покидает вашу машину; в демон уходит только
публичная половина (RFC §3.4b).

```bash
wg genkey | tee /etc/dyatel-client.key | wg pubkey
chmod 600 /etc/dyatel-client.key
cat /etc/dyatel-client.key.pub   # публичный ключ, 44 символа
```

Для AmneziaWG используйте `awg genkey | tee ... | awg pubkey`.

### 1.2 Создайте хост

**Управляемый путь (панель).** Войдите на `https://dyatel.<domain>`,
нажмите **Add host**, вставьте публичный ключ, выберите потребителя из
каталога и транспорт (AmneziaWG уже выбран по умолчанию).

**Управляемый путь (CLI).**

```bash
export DYATEL_TOKEN=dyatel_…        # панель: Tokens -> Mint token
export DYATEL_API=https://dyatel.<domain>

dyatelctl hosts create --name tiny-mc \
  --wg-pubkey "$(cat /etc/dyatel-client.key.pub)" \
  --transport amneziawg             # или wireguard; по умолчанию amneziawg
  --consumer-id <uuid-потребителя>  # `dyatelctl users list <имя>`
```

**Tier 0 (совсем без демона).** Отрендерите все стороны офлайн:

```bash
dyatelctl gen wireguard --help      # флаги: --name, --transport, --client-pubkey, …
```

### 1.3 Получите конфиг клиента

```bash
dyatelctl hosts config <host-id> client --out /etc/wireguard/dyatel.conf
```

Для AmneziaWG кладите его в `/etc/amnezia/amneziawg/dyatel.conf`. Демон
отдаёт конфиг с плейсхолдером `{{PRIVATE_KEY}}` — вашего приватного ключа
у него никогда не было. Подставьте его:

```bash
sed -i "s|{{PRIVATE_KEY}}|$(cat /etc/dyatel-client.key)|" /etc/wireguard/dyatel.conf
```

### 1.3a Rootless-вариант: `dyatelctl up` (без root и без wg-quick)

На машине без root (ноутбук, общий хост, приглашённый потребитель) можно не
трогать `wg-quick` вовсе: туннель живёт внутри `dyatelctl` на встроенном
userspace-устройстве — без `/dev/net/tun`, без правки файрвола, без `sudo`.

```bash
wg genkey > ~/.config/dyatel.key && chmod 600 ~/.config/dyatel.key   # BYOK-ключ
wg pubkey < ~/.config/dyatel.key        # именно это регистрируется на хосте (BYOK)
dyatelctl up <host-id> --key ~/.config/dyatel.key
```

Для приглашённого **потребителя** ключ сначала регистрируется:
`dyatelctl hosts register-consumer-key <host-id> --wg-pubkey "$(wg pubkey < ключ)"`,
после чего запускается та же команда `up`; демон отдаёт `/config/consumer`.

`up` забирает отрендеренный конфиг, каждые 15 секунд пересинхронизирует
**конфиг и форварды** и сам держит туннель; трафик форвардов приходит на
`127.0.0.1:<target>` (меняется через `--target-host`). Поддерживаются оба
транспорта — по умолчанию AmneziaWG; `--endpoint` переопределяет адрес
проксера, если локальный DNS подменяет IP.

Сервер — удобство, а не зависимость. `up` кэширует конфиг и последний
известный набор форвардов в `~/.config/dyatel/` и `~/.local/state/dyatel/`
(оба `0600`), поэтому после перезагрузки при недоступном сервере туннель
поднимается из кэша, продолжает проброс и сам переподключается. Изменение
конфига в панели (endpoint, keepalive, PSK, параметры AWG) применяется к
работающему туннелю без рестарта; перезапускается процесс только при смене
адреса туннеля.

### 1.3b Экспорт в один файл (Tier 0, совсем без сервера)

Чтобы полностью отвязать машину от control plane, выгрузите всё в один файл:

```bash
dyatelctl hosts export <host-id> --out dyatel.conf            # из демона
dyatelctl hosts export <host-id> --offline --out dyatel.conf  # из кэша
dyatelctl hosts export <host-id> --with-key ~/.config/dyatel.key --out dyatel.conf
```

В файле — параметры туннеля и комментарии `# dyatel-forward: <port>/<proto>`.
Запуск без токена, демона и лишних флагов:

```bash
dyatelctl up --config dyatel.conf --key ~/.config/dyatel.key
```

Форварды, добавленные позже, в замороженный файл не попадут — для их
отслеживания используйте managed-режим (или повторный экспорт). Офлайн-режим
по-прежнему принимает дополнительные `--forward PORT[/tcp|/udp]`.

### 1.4 Поднимите туннель

```bash
wg-quick up dyatel                     # для AmneziaWG: awg-quick up dyatel
systemctl enable wg-quick@dyatel       # по желанию: переживать перезагрузки
```

### 1.5 Откройте файрвол на стороне клиента (контракт RFC §6)

UDP-ответы проксера уходят с его **LAN**-адреса, а не с публичного IP,
к которому вы подключались, поэтому conntrack не сопоставляет
обратный кортеж и UFW с default-deny их отбрасывает как
незапрошенные:

```bash
ufw allow in proto udp from <public-ip-проксера> to any port <listen_port>
# если проксер и ваша машина в одной LAN, добавьте и LAN-путь:
ufw allow in proto udp from <lan-cidr-проксера> to any port <listen_port>
```

### 1.6 Опубликуйте сервис

**Форварды создаёт клиент** (RFC §4): тот, кто запускает машину,
решает, что публиковать.

```bash
dyatelctl forwards create <host-id> --public-port 25565 --target-port 25565 --proto tcp --label minecraft
# необязательное DNS-имя (A/AAAA в Cloudflare публикует демон):
dyatelctl forwards dns set <forward-id> mc1.<domain>
```

В течение одного тика reconcile проксер откроет `25565/tcp` в UFW,
сделает DNAT на ваш туннельный IP и замаскирует обратный путь.
Проверьте:

```bash
dyatelctl status          # отчёт о дрейфе (только админ)
dyatelctl events          # ваши последние действия
```

Игроки подключаются к `<ip-проксера>:25565` или по привязанному DNS-имени.

---

## 2. Потребитель: приватное подключение к туннелю

1. Клиент приглашает вас потребителем хоста (панель: выбор из каталога;
   CLI: `--consumer-id`). У хоста ровно один потребитель.
2. Сгенерируйте ключи локально и зарегистрируйте публичную половину:

   ```bash
   wg genkey | tee /etc/dyatel-consumer.key | wg pubkey
   dyatelctl hosts register-consumer-key <host-id> --wg-pubkey "$(cat /etc/dyatel-consumer.key.pub)"
   ```

3. Получите конфиг, подставьте ключ, поднимите туннель:

   ```bash
   dyatelctl hosts config <host-id> consumer --out /etc/wireguard/dyatel-consumer.conf
   sed -i "s|{{PRIVATE_KEY}}|$(cat /etc/dyatel-consumer.key)|" /etc/wireguard/dyatel-consumer.conf
   wg-quick up dyatel-consumer
   ```

4. Проверьте хендшейк и доступность туннельного IP клиента:

   ```bash
   wg show dyatel-consumer latest-handshakes   # ненулевая метка = туннель жив
   ping -c3 <tunnel-ip-клиента>
   ```

`AllowedIPs` в вашем конфиге — только туннельный адрес клиента,
поэтому обычный интернет-трафик идёт через ваш аплинк: туннель это
приватный путь к одной машине.

### 2a. Потребитель без root: `dyatelctl up --side consumer`

На машине, где `wg-quick` требует root, которого у вас нет, `up` держит
сторону потребителя в user space — и это **зеркальное отражение** стороны
клиента:

```bash
wg genkey > ~/.config/dyatel-consumer.key && chmod 600 ~/.config/dyatel-consumer.key
dyatelctl hosts register-consumer-key <host-id> --wg-pubkey "$(wg pubkey < ~/.config/dyatel-consumer.key)"
dyatelctl up <host-id> --side consumer --key ~/.config/dyatel-consumer.key
```

Клиент **отдаёт** опубликованные порты: проксер делает DNAT публичного
трафика в туннель, а клиент отвечает на своём туннельном адресе. Потребитель
так не может — в него ничего не DNAT-ится, а единственный маршрут его
конфига ведёт на адрес клиента. Поэтому `--side consumer` делает наоборот:
слушает опубликованные порты **на машине самого потребителя** и ходит к ним
через туннель до клиента. Если игровой сервер на стороне клиента слушает
`127.0.0.1:25565`, то `nc localhost 25565` у потребителя достанет до него.

Мост держит только TCP; UDP-форвард пропускается с записью в логе. Как и
путь клиента, он забирает список форвардов каждый тик `--poll`, сохраняет
последний известный набор при недоступном API и не требует правок фаервола.

---

## 3. Диагностика

| симптом | причина | решение |
|---|---|---|
| хендшейк есть, эхо не приходит | нет маршрута или UFW клиента отбросил ответ | §1.5; проверьте `ip route get <tunnel-ip-пира>` на проксере |
| хендшейка нет вовсе | неверный endpoint/порт, публичный порт закрыт или чистый WG режется на маршруте | `dyatelctl status`, затем `ufw status` на проксере; повторите с `--transport amneziawg` (по умолчанию) |
| в конфиге `{{PRIVATE_KEY}}` | плейсхолдер не заменён | подставьте ключ из локального файла |
| `412: consumer key not registered` | потребитель не отправил публичный ключ | §2 шаг 2 |
| TCP работает, UDP по IPv4 молчит, UDP по IPv6 в порядке | форварднутая датаграмма пришла с устаревшей UDP-контрольной суммой (отложена отправителем, поправлена DNAT) | исправлено в v2.12.0 на клиенте; обновите `dyatelctl` |
| форвард создан, но никто не слушает | reconcile ещё не прошёл | `dyatelctl reconcile` |

---

## 4. Шпаргалка

```bash
dyatelctl me                                  # кто я и каким способом авторизован
dyatelctl hosts list                          # мои хосты (как клиент или потребитель)
dyatelctl hosts config <id> client            # конфиг стороны клиента
dyatelctl hosts config <id> consumer          # конфиг стороны потребителя
dyatelctl hosts edit <id> --keepalive 15      # только изменяемые параметры
dyatelctl tokens create --label laptop        # выпустить full-PAT (показывается один раз)
dyatelctl tokens create --label runtime --scope host_read --host my-mc  # read-only токен одного хоста
dyatelctl tokens list / rm <id>               # аудит / отзыв
dyatelctl users list dima                     # каталог для приглашений
dyatelctl events --limit 20                   # журнал действий
dyatelctl reconcile                           # принудительный проход
dyatelctl hosts export <id> --out dyatel.conf # Tier-0 одним файлом (без API)
```