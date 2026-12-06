import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { TRANSLATIONS } from "./translations";

const STORAGE_KEY = "idps_lang";
const I18nContext = createContext(null);

export function I18nProvider({ children }) {
  const [lang, setLangState] = useState(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return saved === "vi" ? "vi" : "en";
    } catch (_) {
      return "en";
    }
  });

  const t = useCallback(
    (key, vars) => {
      const table = TRANSLATIONS[lang] || TRANSLATIONS.en;
      let text = table[key] ?? TRANSLATIONS.en[key] ?? key;
      if (vars && typeof text === "string") {
        Object.keys(vars).forEach((k) => {
          text = text.replace(new RegExp(`\\{${k}\\}`, "g"), String(vars[k] ?? ""));
        });
      }
      return text;
    },
    [lang]
  );

  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = t("page.title");
  }, [lang, t]);

  const setLang = useCallback((nextLang) => {
    const normalized = nextLang === "vi" ? "vi" : "en";
    setLangState(normalized);
    try {
      localStorage.setItem(STORAGE_KEY, normalized);
    } catch (_) {
      // Ignore storage error
    }
  }, []);

  const toggleLang = useCallback(() => {
    const next = lang === "en" ? "vi" : "en";
    setLang(next);
    return next;
  }, [lang, setLang]);

  return (
    <I18nContext.Provider value={{ lang, setLang, toggleLang, t }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n() {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within I18nProvider");
  }
  return ctx;
}
