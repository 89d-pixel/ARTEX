"use client";

import * as React from "react";

import { Moon, Sun } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { applyThemeMode } from "@/lib/preferences/theme-utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

export function ThemeToggle({ className }: { className?: string }) {
  const resolvedThemeMode = usePreferencesStore((s) => s.resolvedThemeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const [mounted, setMounted] = React.useState(false);

  React.useEffect(() => {
    setMounted(true);
  }, []);

  const isDark = mounted ? resolvedThemeMode === "dark" : true;

  const toggle = () => {
    const next = isDark ? "light" : "dark";
    applyThemeMode(next);
    setThemeMode(next);
    void persistPreference("theme_mode", next);
  };

  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      onClick={toggle}
      className={className}
      title={isDark ? t("Switch to light mode") : t("Switch to dark mode")}
      aria-label={isDark ? t("Switch to light mode") : t("Switch to dark mode")}
    >
      {isDark ? <Sun className="size-4" /> : <Moon className="size-4" />}
      <span className="hidden text-xs sm:inline">{isDark ? t("Day") : t("Night")}</span>
    </Button>
  );
}
