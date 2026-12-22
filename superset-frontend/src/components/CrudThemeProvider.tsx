/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
import { ReactNode, useEffect, useLayoutEffect, useMemo } from 'react';
import { logging } from '@apache-superset/core/utils';
import {
  Theme,
  normalizeThemeConfig,
  isThemeConfigDark,
  useThemeMode,
} from '@apache-superset/core/theme';
import getBootstrapData from 'src/utils/getBootstrapData';
import type { Dashboard } from 'src/types/Dashboard';
import { setDashboardDark } from 'src/theme/effectiveMode';
import { CUSTOM_CSS_CLASS } from 'src/dashboard/util/injectCustomCss';

interface CrudThemeProviderProps {
  children: ReactNode;
  theme?: Dashboard['theme'];
}

/**
 * CrudThemeProvider applies a dashboard-specific theme using theme data
 * from the dashboard API response. Merges with the system's base theme
 * (light or dark) and loads custom fonts. Falls back to the global theme
 * if the theme data is missing or invalid.
 */
export default function CrudThemeProvider({
  children,
  theme,
}: CrudThemeProviderProps) {
  const isGlobalDark = useThemeMode();
  const { dashboardTheme, fontUrls, isDark } = useMemo(() => {
    if (!theme?.json_data) {
      return { dashboardTheme: null, fontUrls: undefined, isDark: null };
    }
    try {
      const { dark: darkOverlay, ...themeConfig } = JSON.parse(theme.json_data);
      // an explicit algorithm decides the base mode, otherwise follow the global mode
      const isBaseDark = themeConfig.algorithm
        ? isThemeConfigDark(themeConfig)
        : isGlobalDark;
      let effectiveConfig = themeConfig;
      if (isBaseDark && darkOverlay) {
        // overlay is tokens only: fonts and brand assets come from the base
        const overlayToken = Object.fromEntries(
          Object.entries(darkOverlay.token ?? {}).filter(
            ([key]) => key !== 'fontUrls' && !key.startsWith('brand'),
          ),
        );
        effectiveConfig = {
          ...themeConfig,
          token: { ...themeConfig.token, ...overlayToken },
        };
      }
      // normalizeThemeConfig fills a missing algorithm with the light one,
      // which would override the dark base theme in Theme.fromConfig
      const normalizedConfig = normalizeThemeConfig(
        isGlobalDark
          ? { algorithm: 'dark', ...effectiveConfig }
          : effectiveConfig,
      );
      const isDark = isThemeConfigDark(normalizedConfig);
      const {
        common: { theme: bootstrapTheme },
      } = getBootstrapData();
      const baseTheme = isDark ? bootstrapTheme.dark : bootstrapTheme.default;
      const createdTheme = Theme.fromConfig(
        normalizedConfig,
        baseTheme || undefined,
      );
      const rawUrls = themeConfig?.token?.fontUrls;
      const urls = Array.isArray(rawUrls) ? (rawUrls as string[]) : undefined;
      // only an explicit algorithm pins the mode; otherwise the global mode
      // already decides it, and is published before this tree renders
      return {
        dashboardTheme: createdTheme,
        fontUrls: urls,
        isDark: themeConfig.algorithm ? isDark : null,
      };
    } catch (error) {
      logging.warn('Failed to load dashboard theme:', error);
      return { dashboardTheme: null, fontUrls: undefined, isDark: null };
    }
  }, [theme?.json_data, isGlobalDark]);

  // layout effect: runs before paint and before child effects, and only for a
  // committed tree, so a render that throws or is replayed (StrictMode) never
  // leaves the dashboard mode set
  useLayoutEffect(() => {
    if (isDark === null) return undefined;
    setDashboardDark(isDark);
    return () => setDashboardDark(null);
  }, [isDark]);

  useEffect(() => {
    if (!dashboardTheme || !fontUrls?.length) return undefined;

    // JSON.stringify provides safe escaping to prevent CSS injection
    const css = fontUrls
      .map((url: string) => `@import url(${JSON.stringify(url)});`)
      .join('\n');
    const style = document.createElement('style');
    style.setAttribute('data-superset-fonts', 'true');
    style.textContent = css;
    // before the dashboard custom CSS so dashboard.css wins ties
    document.head.insertBefore(
      style,
      document.querySelector(`.${CUSTOM_CSS_CLASS}`),
    );

    return () => {
      style.remove();
    };
  }, [dashboardTheme, fontUrls]);

  if (!dashboardTheme) {
    return <>{children}</>;
  }

  return (
    <dashboardTheme.SupersetThemeProvider>
      {children}
    </dashboardTheme.SupersetThemeProvider>
  );
}
