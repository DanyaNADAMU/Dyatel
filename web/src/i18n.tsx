import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import en from "./i18n/en.json";
import ru from "./i18n/ru.json";

// Copy lives in JSON so a translator (or a linter) can read it without JSX, and
// so Utka's dictionaries and this one can be compared key by key.
export type Lang = "en" | "ru";

const dict = { en, ru } as const;

export const STORAGE_KEY = "dyatel_lang";
// The park keeps one language and one theme across *.nada.mu; local storage stays
// the fallback so a clone on someone else's domain still remembers the choice.
const COOKIE = "dyatel_lang";
export const COOKIE_DOMAIN = (import.meta.env.VITE_COOKIE_DOMAIN as string | undefined) ?? "";

function fromCookie(): Lang | null {
  try {
    const m = document.cookie.match(/(?:^|;\s*)dyatel_lang=(en|ru)/);
    return (m?.[1] as Lang) ?? null;
  } catch {
    return null;
  }
}

export function detectLang(): Lang {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "ru") return saved;
  } catch {
    /* ignore storage restrictions */
  }
  const cookie = fromCookie();
  if (cookie) return cookie;
  const langs = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const l of langs) {
    if (l?.toLowerCase().startsWith("ru")) return "ru";
  }
  return "en";
}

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
    // A cross-subdomain cookie is only written when the deployment asks for it:
    // a public clone must never claim a domain it does not own.
    if (COOKIE_DOMAIN) {
      document.cookie = `${COOKIE}=${next}; Domain=${COOKIE_DOMAIN}; Path=/; SameSite=Lax; Secure; max-age=31536000`;
    }
  };

  return <Ctx.Provider value={{ lang, setLang, t: dict[lang] }}>{children}</Ctx.Provider>;
}

export function useI18n() {
  return useContext(Ctx);
}
