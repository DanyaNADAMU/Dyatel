import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

export type Lang = "en" | "ru";

const STORAGE_KEY = "dyatel_lang";

export function detectLang(): Lang {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "ru") return saved;
  } catch {
    /* ignore storage restrictions */
  }
  const langs = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const l of langs) {
    if (l?.toLowerCase().startsWith("ru")) return "ru";
  }
  return "en";
}

const dict = {
  en: {
    loading: "Loading…",
    signInAuthentik: "Sign in with Authentik",
    tagline: "Tunnel manager — clients, forwards and rendered configs for servers, proxers and clients.",
    breakGlass: "Break-glass admin access",
    fallbackUser: "fallback admin user",
    password: "password",
    signInBasic: "Sign in (Basic)",
    authFailed: "authentication failed",
    oidcFailed: "Authentik sign-in failed",
    apiError: "API error",
    signOut: "Sign out",
    admin: "admin",
    tabHosts: "Hosts",
    tabTokens: "Tokens",
    tabActivity: "Activity",
    tabStatus: "Status",
    hostsTitle: "Hosts",
    loadingHosts: "Loading hosts…",
    addHost: "Add host",
    noHosts: "No hosts yet. Register your server as a host to reach it through the proxer.",
    roleOwner: "owner",
    roleAdmin: "admin",
    suspend: "Suspend",
    activate: "Activate",
    edit: "Edit",
    del: "Delete",
    confirmDeleteHost: "Delete host",
    showClientCfg: "Show client config",
    hideClientCfg: "Hide client config",
    showXrayCfg: "Show xray client config",
    hideXrayCfg: "Hide xray client config",
    xrayClientCfg: "xray client",
    renderedConfig: "Rendered config",
    rendering: "rendering…",
    copy: "Copy",
    copied: "Copied",
    forwardsTitle: "Forwards",
    noForwards: "No forwards yet.",
    addForwardBtn: "+ forward",
    pubPort: "public",
    tgtPort: "target",
    label: "label",
    add: "Add",
    cancel: "Cancel",
    deleteLower: "delete",
    dnsBind: "+ DNS",
    dnsPlaceholder: "subdomain (e.g. mc1)",
    dnsSave: "Save",
    dnsRemove: "remove DNS",
    registerHostTitle: "Register host",
    byokNote: "BYOK: paste the public key you generated on the host. The core only sees public keys.",
    namePlaceholder: "name (a-z0-9-)",
    pubKeyPlaceholder: "wg / awg public key (44 chars)",
    advancedOpts: "Advanced (keepalive, node, pinned addressing)",
    keepalivePlaceholder: "keepalive (default 25s)",
    nodePlaceholder: "proxer node (optional, admin)",
    prefV4Placeholder: "preferred IPv4 (e.g. 10.66.66.6)",
    prefV6Placeholder: "preferred IPv6 (e.g. fd66:66::6)",
    prefPortPlaceholder: "preferred listen port (empty = dynamic)",
    prefPortHint: "Fixed transport ports are 7777 (amneziawg) and 6666 (wireguard). A pinned port is unique per proxer, so leave it empty when several machines share one.",
    create: "Create",
    editHostTitle: "Edit host",
    endpointPlaceholder: "endpoint (optional)",
    save: "Save",
    hostDNSTitle: "Host name (all ports)",
    dnsNamePlaceholder: "gsix",
    bringUpTitle: "Client bring-up instructions",
    connectMachine: "Connect machine",
    hideConnectMachine: "Hide command",
    connectMachineHint:
      "One command for the machine behind NAT. Setup prints a short code, you approve it in Authentik on any device, and the machine generates its key locally, creates a host named after itself and installs a systemd user service — no root, no token to copy.",
    connectMachineDeviceFlow:
      "The machine stores only a read-only token bound to its own host. Sign-in uses the dyatel-cli device flow, so no secret is ever shown in this panel.",
    downloadConfig: "Download config",
    publicEndpoint: "Public endpoint",
    daemonCfgDefault: "see daemon config",
    listenPort: "listen port",
    tunnel: "tunnel",
    tokensTitle: "Personal access tokens",
    tokensDesc: "For the CLI and scripts: dyatelctl --token dyatel_… or DYATEL_TOKEN. Tokens are revoked, never rotated — a leaked token is a delete-and-mint, not an edit.",
    tokenLabelPlaceholder: "label (laptop, vps, ci)",
    mintToken: "Mint token",
    tokenCopyOnce: "copy it now, it is not stored in plaintext.",
    dismiss: "dismiss",
    noTokens: "No tokens yet.",
    thLabel: "Label",
    thScope: "Scope",
    thState: "State",
    scopeFull: "full (account)",
    scopeHostRead: "host_read (one host, read-only)",
    pickHost: "Choose a host…",
    scopeHint:
      "full tokens manage the account; host_read tokens are the runtime credential for one machine and can only read that host's config and forwards.",
    thLastUsed: "Last used",
    thCreated: "Created",
    stateRevoked: "revoked",
    stateActive: "active",
    revoke: "revoke",
    confirmRevoke: "Revoke token",
    scriptsStop: "Scripts using it stop working.",
    activityTitle: "Activity",
    activityAll: "Every mutation in the system, newest first.",
    activityOwn: "Your own actions, newest first.",
    noEvents: "No events recorded yet.",
    thWhen: "When",
    thAction: "Action",
    thObject: "Object",
    thAuth: "Auth",
    statusLoading: "Loading status…",
    statusRefreshed: "refreshed every 15s (reconcile cadence)",
    reconcileNow: "Reconcile now",
    reconcileQueued: "Reconcile queued",
    lastChecked: "Last pass",
    dnsDisabled: "off (no Cloudflare token)",
    dnsInSync: "in sync",
    dnsPending: "awaiting first sync",
    dnsError: "sync error",
    thHost: "Host",
    thIface: "Interface",
    thTransport: "Transport",
    thPort: "Port",
    thClientPeer: "Client peer",
    thError: "Error",
    noHandshake: "no handshake",
    never: "never",
    noPeers: "no status entries yet",
  },
  ru: {
    loading: "Загрузка…",
    signInAuthentik: "Войти через Authentik",
    tagline: "Менеджер туннелей — хосты, пробросы портов и готовые конфиги для серверов, проксеров и клиентов.",
    breakGlass: "Аварийный вход администратора",
    fallbackUser: "резервный логин администратора",
    password: "пароль",
    signInBasic: "Войти (Basic)",
    authFailed: "ошибка аутентификации",
    oidcFailed: "Ошибка входа через Authentik",
    apiError: "Ошибка API",
    signOut: "Выйти",
    admin: "админ",
    tabHosts: "Хосты",
    tabTokens: "Токены",
    tabActivity: "Журнал",
    tabStatus: "Статус",
    hostsTitle: "Хосты",
    loadingHosts: "Загрузка хостов…",
    addHost: "Добавить хост",
    noHosts: "Хостов пока нет. Зарегистрируйте свой сервер как хост, чтобы достучаться до него через проксер.",
    roleOwner: "владелец",
    roleAdmin: "админ",
    suspend: "Приостановить",
    activate: "Активировать",
    edit: "Изменить",
    del: "Удалить",
    confirmDeleteHost: "Удалить хост",
    showClientCfg: "Конфиг клиента",
    hideClientCfg: "Скрыть конфиг клиента",
    showXrayCfg: "Xray-конфиг клиента",
    hideXrayCfg: "Скрыть xray-конфиг клиента",
    xrayClientCfg: "xray-клиент",
    renderedConfig: "Сгенерированный конфиг",
    rendering: "генерация…",
    copy: "Копировать",
    copied: "Скопировано",
    forwardsTitle: "Пробросы портов",
    noForwards: "Пробросов пока нет.",
    addForwardBtn: "+ проброс",
    pubPort: "публичный",
    tgtPort: "целевой",
    label: "метка",
    add: "Добавить",
    cancel: "Отмена",
    deleteLower: "удалить",
    dnsBind: "+ DNS",
    dnsPlaceholder: "поддомен (напр. mc1)",
    dnsSave: "Сохранить",
    dnsRemove: "удалить DNS",
    registerHostTitle: "Регистрация хоста",
    byokNote: "BYOK: вставьте публичный ключ, сгенерированный на хосте. Ядро видит только публичные ключи.",
    namePlaceholder: "имя (a-z0-9-)",
    pubKeyPlaceholder: "публичный ключ wg / awg (44 символа)",
    advancedOpts: "Дополнительно (keepalive, узел, пин адреса/порта)",
    keepalivePlaceholder: "keepalive (по умолч. 25с)",
    nodePlaceholder: "узел проксера (опционально, админ)",
    prefV4Placeholder: "желаемый IPv4 (напр. 10.66.66.6)",
    prefV6Placeholder: "желаемый IPv6 (напр. fd66:66::6)",
    prefPortPlaceholder: "желаемый порт прослушивания (пусто = динамический)",
    prefPortHint: "Фиксированные порты транспорта: 7777 (amneziawg) и 6666 (wireguard). Пин уникален на проксер, поэтому оставляйте пусто, если машин несколько.",
    create: "Создать",
    editHostTitle: "Редактирование хоста",
    endpointPlaceholder: "endpoint (опционально)",
    save: "Сохранить",
    hostDNSTitle: "Имя хоста (все порты)",
    dnsNamePlaceholder: "gsix",
    bringUpTitle: "Инструкция для клиента",
    connectMachine: "Подключить машину",
    hideConnectMachine: "Скрыть команду",
    connectMachineHint:
      "Одна команда для машины за NAT. Setup печатает короткий код, вы подтверждаете его в Authentik с любого устройства, а машина сама генерирует ключ, создаёт хост с именем машины и ставит systemd user-сервис — без root и без копирования токена.",
    connectMachineDeviceFlow:
      "На машине сохраняется только read-only токен, привязанный к её хосту. Вход идёт через device flow клиента dyatel-cli, поэтому в панели не показывается никаких секретов.",
    downloadConfig: "Скачать конфиг",
    publicEndpoint: "Публичный endpoint",
    daemonCfgDefault: "см. конфиг демона",
    listenPort: "порт прослушивания",
    tunnel: "туннель",
    tokensTitle: "Персональные токены доступа",
    tokensDesc: "Для CLI и скриптов: dyatelctl --token dyatel_… или DYATEL_TOKEN. Токены отзываются, а не перевыпускаются: при утечке отзовите старый и создайте новый.",
    tokenLabelPlaceholder: "метка (laptop, vps, ci)",
    mintToken: "Выпустить токен",
    tokenCopyOnce: "скопируйте его сейчас, в открытом виде он больше не хранится.",
    dismiss: "скрыть",
    noTokens: "Токенов пока нет.",
    thLabel: "Метка",
    thScope: "Область",
    thState: "Статус",
    scopeFull: "full (аккаунт)",
    scopeHostRead: "host_read (один хост, только чтение)",
    pickHost: "Выберите хост…",
    scopeHint:
      "Токены full управляют аккаунтом; host_read — runtime-токен одной машины: он читает только конфиг и форварды своего хоста.",
    thLastUsed: "Последнее использование",
    thCreated: "Создан",
    stateRevoked: "отозван",
    stateActive: "активен",
    revoke: "отозвать",
    confirmRevoke: "Отозвать токен",
    scriptsStop: "Скрипты с ним перестанут работать.",
    activityTitle: "Журнал событий",
    activityAll: "Все изменения в системе, сначала новые.",
    activityOwn: "Ваши действия, сначала новые.",
    noEvents: "Событий пока нет.",
    thWhen: "Когда",
    thAction: "Действие",
    thObject: "Объект",
    thAuth: "Метод",
    statusLoading: "Загрузка статуса…",
    statusRefreshed: "обновляется каждые 15с (цикл reconcile)",
    reconcileNow: "Запустить reconcile",
    reconcileQueued: "Запрос отправлен",
    lastChecked: "Последний проход",
    dnsDisabled: "выключен (нет токена Cloudflare)",
    dnsInSync: "синхронизирован",
    dnsPending: "ждёт первой синхронизации",
    dnsError: "ошибка синхронизации",
    thHost: "Хост",
    thIface: "Интерфейс",
    thTransport: "Транспорт",
    thPort: "Порт",
    thClientPeer: "Пир клиента",
    thError: "Ошибка",
    noHandshake: "нет хендшейка",
    never: "никогда",
    noPeers: "записей статуса пока нет",
  },
} satisfies Record<Lang, Record<string, string>>;

export type Dict = { [K in keyof typeof dict.en]: string };

interface LangCtx {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: Dict;
}

const Ctx = createContext<LangCtx>({ lang: "en", setLang: () => {}, t: dict.en });

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(detectLang);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const setLang = (next: Lang) => {
    setLangState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      /* ignore */
    }
  };

  return <Ctx.Provider value={{ lang, setLang, t: dict[lang] }}>{children}</Ctx.Provider>;
}

export function useI18n() {
  return useContext(Ctx);
}
