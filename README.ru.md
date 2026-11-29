# Dyatel (Дятел) 🪵

[![Bitcoin Timestamped](https://img.shields.io/badge/OpenTimestamps-Anchored-blue.svg)](https://opentimestamps.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)

> **Мультитранспортный игровой прокси и control plane для пробития NAT**  
> Пробивайте глухие стены провайдерского CGNAT и открывайте домашние игровые серверы для всего мира через публичный шлюз: обфусцированный транспорт переживает DPI, а L4-путь остаётся с минимальными накладными расходами.

---

## [English](README.md) | Русский

---

## 🌟 Обзор

Хостинг выделенных игровых серверов (**Minecraft**, Palworld, Rust, Valheim) на домашнем ПК или в хоумлабе за домашним интернетом сопряжен с трудностями:
* **Серый IP (CGNAT)**: Провайдер не выдает белый адрес, а входящие порты закрыты.
* **Риски безопасности и DDoS**: Публикация домашнего IP раскрывает локацию квартиры и несет риск зависания всего домашнего роутера при атаках.
* **Блокировки и DPI**: Стандартные VPN-протоколы (включая чистый WireGuard) деградируют или глушатся системами ТСПУ/DPI.

**Dyatel** (*«Дятел»*) решает эту проблему чисто и изящно. Он поднимает защищенный скоростной туннель между домашним сервером и публичным шлюзом (VPS), прозрачно пересылая входящие подключения игроков на домашний сервер. **Игрокам не требуются никакие моды, VPN или сторонние программы**.

```text
[ Игроки со всего мира ]
        │  (подключаются к: play.example.com:25565)
        ▼
┌────────────────────────────────────────────────────────┐
│               DYATEL INGRESS GATEWAY                   │
│   - Публичный Dual-Stack VPS (IPv4 + Routed IPv6)      │
│   - L4 DNAT / Прямая сквозная IPv6 маршрутизация       │
│   - TCP MSS Clamping (PMTU выравнивание без лагов)     │
│   - Изоляция периметра (порты хоста надежно закрыты)   │
└──────────────────────────┬─────────────────────────────┘
                           │
       =========================================
       Зашифрованный туннель (один транспорт на хост)
         - AmneziaWG: UDP 51900-51999 (по умолчанию, обход DPI)
         - WireGuard: UDP 51820-51899 (чистый, минимальный оверхед)
       =========================================
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│               DYATEL CLIENT MACHINE                    │
│   - Домашний сервер за глухим NAT                      │
│   - `dyatelctl up` держит туннель в user space         │
│     (amneziawg-go + стек gVisor): без root, без        │
│     TUN-устройства, без правок фаервола                │
│   - Форварды прокинуты на 127.0.0.1:25565              │
│   - Необязательный путь с root: wg-quick / awg-quick   │
└────────────────────────────────────────────────────────┘
```

---

## 🚀 Быстрый старт

Продукт — это control plane: один демон на проксер держит в согласии
Postgres, фаервол, NAT и DNS, а управляется через панель или `dyatelctl`.

### Шаг 1: Поднять control plane
На машине, где будут Postgres и панель — из чекаута `Infra`, где секреты уже
лежат в vault:

```bash
cd Infra
ansible-playbook playbooks/dyatel.yml -i inventory/dyatel/production.yml
```

### Шаг 2: Открыть панель
`https://dyatel.<domain>` — вход через Authentik (или единственный
break-glass администратор), затем создать персональный токен во вкладке
**Tokens**.

### Шаг 3: Подключить свою машину (BYOK, root не нужен)
На домашней машине за NAT сгенерируйте пару ключей локально и оставьте
приватную половину у себя — демон видит только публичный ключ:

```bash
export DYATEL_API=https://dyatel.<domain> DYATEL_TOKEN=dyatel_…   # из шага 2
wg genkey > ~/.config/dyatel.key && chmod 600 ~/.config/dyatel.key
dyatelctl hosts create --name my-mc --wg-pubkey "$(wg pubkey < ~/.config/dyatel.key)"
dyatelctl up <host-id> --key ~/.config/dyatel.key                   # туннель в user space, без sudo
```

Приглашённый **потребитель** запускает тот же `up` с `--side consumer`:
команда публикует форварды на его собственной машине и ходит к ним через
туннель.

### Шаг 4: Опубликовать порт
```bash
dyatelctl forwards create <host-id> --public-port 25565 --target-port 25565 --proto tcp --label minecraft
dyatelctl forwards dns set <forward-id> mc1.<domain>   # необязательно: A/AAAA в зоне Cloudflare
```

Игроки подключаются к `<ip-проксера>:25565` или `mc1.<domain>` обычным
клиентом игры — без модов и VPN. Игровой сервер слушает `127.0.0.1` (или
`server-ip=0.0.0.0` в `server.properties`), а мост до него держит
`dyatelctl up`.

### Standalone-установщик (legacy v1)

`scripts/install.sh` остаётся для пары «один шлюз ↔ один узел», настроенной
вручную: без базы, без панели, без CLI и без управления DNS:

```bash
curl -fsSL https://raw.githubusercontent.com/danyanadamu/Dyatel/main/scripts/install.sh | sudo bash -s -- --role gateway
```

Это путь до v2. Берите его только если control plane поднять негде: всё, что
выше (несколько хостов, форварды, DNS, журнал, самовосстановление дрейфа),
требует демона.

---

## 🧩 Модульность и гибкость

Транспорты — это подключаемые модули. **Хост** (машина за NAT) выбирает
ровно один и получает собственный публичный порт из пула демона:

| Транспортный модуль | Порт | Протокол | Назначение |
| :--- | :--- | :--- | :--- |
| **AmneziaWG** (по умолчанию) | `51900–51999/udp` | Обфусцированный UDP | Обход блокировок ТСПУ/DPI мусорными пакетами (`Jc`) и заголовками (`H1–H4`). По умолчанию, потому что чистый WireGuard UDP режется на ряде российских маршрутов. |
| **WireGuard** | `51820–51899/udp` | UDP | Максимальная скорость и минимальный пинг — на маршрутах, где чистый WG не фильтруется. |
| **Xray VLESS** | пока не выбирается | VLESS поверх TLS | Roadmap: рендер серверной стороны и `dyatelctl gen xray` уже есть, но хост пока не может его выбрать — ни `hosts create`, ни `dyatelctl up`, ни панель его не предлагают. |

AmneziaWG и WireGuard проверены end-to-end на staging и production. Строка
Xray — пометка на будущее, а не поддерживаемое сегодня решение.

---

## 🛠️ Развертывание через Ansible

**Управляемое (рекомендуется):** `Infra/playbooks/dyatel.yml` ставит
`dyatel-core` и панель через общие роли Infra, с секретами из vault и путём
отката. Это то, что запускает шаг 1 выше.

**Отдельные роли** для проксера, которым вы управляете сами:

| Плейбук | Что ставит |
| :--- | :--- |
| `ansible/playbooks/core.yml` | бинарник `dyatel-core`, systemd unit, env-файл, drop-in'ы |
| `ansible/playbooks/panel.yml` | сборка панели + nginx vhost + прокси к API |
| `ansible/playbooks/site.yml` | **legacy v1** пара шлюз + узел (`dyatel_gateway` / `dyatel_node`, заморожены) |

```bash
cd ansible
cp inventory.example.yml inventory.yml
ansible-playbook playbooks/core.yml -i inventory.yml    # плейбук panel.yml — для панели
```

Роли сознательно тонкие: пакеты, юниты, каталоги и env-файлы. Пиры, порты
хостов, правила UFW, цепочки NAT и DNS — это runtime-состояние самого
`dyatel-core`, а не Jinja-шаблоны.

---

## 📦 Релизы

Каждый подписанный тег публикует готовые бинарники `dyatelctl` (Linux, macOS,
Windows), бинарники `dyatel-core`, сборку панели и архив исходников — каждый с
`SHA256SUMS`, пруфом OpenTimestamps и Sigstore-происхождением:
[github.com/DanyaNADAMU/Dyatel/releases](https://github.com/DanyaNADAMU/Dyatel/releases/latest).

## 🎛️ Панель управления (v2)

Декларативный путь: один демон `dyatel-core` на каждый проксер
согласует всю топологию из Postgres — пиры, правила файрвола, NAT и
отрендеренные конфиги — а CLI и веб-панель остаются тонкими клиентами
API ([RFC](docs/RFC-core.md)). Роли: **сервер** (Postgres + панель),
**проксер** (публичный шлюз), **клиент** (машина за NAT, которую
публикуем) и необязательный **потребитель** (приглашённый приватный
доступ).

```bash
# CLI: персональный токен из панели, без админ-пароля в скриптах
export DYATEL_API=https://dyatel.example.com
dyatelctl tokens create --label laptop     # показывается один раз
dyatelctl hosts list
dyatelctl forwards create <host-id> --public-port 25565 --target-port 25565 --proto tcp

# Управляемое развертывание (core + панель) из чекаута Infra
cd Infra
ansible-playbook playbooks/dyatel.yml -i inventory/dyatel/production.yml
```

Панель: `https://dyatel.<domain>` — хосты, форварды, конфиги, PAT,
журнал действий. Пошаговое руководство:
[подключение своей машины](docs/ru/attach-your-machine.md) (EN:
[attach your machine](docs/en/attach-your-machine.md)).

---

## 🔒 Гарантии безопасности

* **Zero Leakage**: Домашний IP-адрес на 100% скрыт за шлюзом.
* **Защита локальной сети**: Локальный фаервол разрешает подключения к игре **только из туннеля**. Никто из соседей по Wi-Fi не сможет подключиться в обход шлюза.
* **Изоляция хоста**: Проксер блокирует любые попытки клиента стучаться в приватные подсети (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) или порты управления (`22`, `80`, `443`).

---

## 📜 Криптографические доказательства

Каждый коммит и релизный тег подписывается SSH-ключом Ed25519 (`.allowed_signers`) и математически фиксируется в блокчейне Bitcoin через **OpenTimestamps**.
