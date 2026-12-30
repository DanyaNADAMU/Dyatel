// Theme is a class on <html>, decided before first paint by the inline script in
// index.html. This module is the runtime half: read, set, persist.
//
// Two sources, in order: the park cookie on *.nada.mu (so the choice follows the
// user across services), then localStorage (so a clone on another domain still
// remembers). System preference is the default when neither is set.

export type Theme = "light" | "dark";

const STORAGE_KEY = "dyatel_theme";
const COOKIE = "dyatel_theme";
const COOKIE_DOMAIN = (import.meta.env.VITE_COOKIE_DOMAIN as string | undefined) ?? "";

export function currentTheme(): Theme {
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
}

export function setTheme(next: Theme): void {
  document.documentElement.classList.toggle("dark", next === "dark");
  try {
    localStorage.setItem(STORAGE_KEY, next);
  } catch {
    /* ignore storage restrictions */
  }
  if (COOKIE_DOMAIN) {
    document.cookie = `${COOKIE}=${next}; Domain=${COOKIE_DOMAIN}; Path=/; SameSite=Lax; Secure; max-age=31536000`;
  }
}

export function toggleTheme(): Theme {
  const next: Theme = currentTheme() === "dark" ? "light" : "dark";
  setTheme(next);
  return next;
}
