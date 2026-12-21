// Effective light/dark mode of what is on screen: the global theme, overridden
// by the dashboard theme while one is mounted. Published as
// <html data-theme-mode="dark|light"> so one stylesheet can scope dark rules
// with `[data-theme-mode=dark] .x { ... }`.
import { CategoricalColorNamespace } from '@superset-ui/core';

let globalDark = false;
let dashboardDark: boolean | null = null;

function applyEffectiveMode() {
  const dark = dashboardDark ?? globalDark;
  document.documentElement.dataset.themeMode = dark ? 'dark' : 'light';
  CategoricalColorNamespace.setDarkMode(dark);
}

export function setGlobalDark(isDark: boolean) {
  globalDark = isDark;
  applyEffectiveMode();
}

export function setDashboardDark(isDark: boolean | null) {
  dashboardDark = isDark;
  applyEffectiveMode();
}
