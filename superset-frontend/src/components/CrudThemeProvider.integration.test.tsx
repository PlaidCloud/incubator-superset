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
import { Component, StrictMode, Suspense, type ReactNode } from 'react';
import { render } from '@testing-library/react';
import '@testing-library/jest-dom';
import tinycolor from 'tinycolor2';
import { ThemeMode, useTheme } from '@apache-superset/core/theme';
import {
  CategoricalColorNamespace,
  CategoricalScheme,
  getCategoricalSchemeRegistry,
  getLabelsColorMap,
} from '@superset-ui/core';
import getBootstrapData from 'src/utils/getBootstrapData';
import injectCustomCss from 'src/dashboard/util/injectCustomCss';
import { SupersetThemeProvider } from 'src/theme/ThemeProvider';
import type { ThemeController } from 'src/theme/ThemeController';
import { setDashboardDark, setGlobalDark } from 'src/theme/effectiveMode';
import {
  bootstrap,
  mkController,
  wait,
} from 'src/theme/tests/themeTestHelpers';
import CrudThemeProvider from './CrudThemeProvider';

// Real ThemeController, real Theme.fromConfig: no mocks of the theme package,
// unlike CrudThemeProvider.test.tsx.
jest.mock('src/utils/getBootstrapData');
const mockBootstrap = getBootstrapData as jest.Mock;

const attr = () => document.documentElement.dataset.themeMode ?? 'undefined';
const ctl = (stored?: string, systemDark = false, boot?: unknown) =>
  mkController(mockBootstrap, stored, systemDark, boot).controller;
const style = (json?: string) =>
  json ? { id: 1, theme_name: 'Style', json_data: json } : undefined;
const fontStyles = () =>
  Array.from(document.head.querySelectorAll('style[data-superset-fonts]'));

beforeEach(() => {
  delete document.documentElement.dataset.themeMode;
  document.head.innerHTML = '';
});

afterEach(() => {
  setDashboardDark(null);
  setGlobalDark(false);
  getLabelsColorMap().reset();
  CategoricalColorNamespace.getNamespace('F').resetColors();
});

type Th = [name: string, json: string | undefined];
const THEMES: Th[] = [
  ['T1 tokens only', '{"token":{"colorPrimary":"#d81b60"}}'],
  [
    'T2 explicit dark',
    '{"algorithm":"dark","token":{"colorPrimary":"#d81b60"}}',
  ],
  [
    'T3 light+dark overlay',
    '{"token":{"colorPrimary":"#d81b60"},"dark":{"token":{"colorPrimary":"#f48fb1"}}}',
  ],
  ['T4 none', undefined],
  [
    'T5 explicit default',
    '{"algorithm":"default","token":{"colorPrimary":"#d81b60"}}',
  ],
  [
    'T6 overlay + fontUrls light/dark + brand key in overlay',
    '{"token":{"colorPrimary":"#d81b60","fontUrls":["https://t.example/s.light.css"]},"dark":{"token":{"colorPrimary":"#f48fb1","fontUrls":["https://t.example/s.dark.css"],"brandLogoUrl":"https://t.example/dark-logo.png"}}}',
  ],
  [
    'T7 explicit default + overlay',
    '{"algorithm":"default","token":{"colorPrimary":"#d81b60"},"dark":{"token":{"colorPrimary":"#f48fb1"}}}',
  ],
];
const MODES: [string, ThemeMode, boolean][] = [
  ['DEFAULT', ThemeMode.DEFAULT, false],
  ['DARK', ThemeMode.DARK, false],
  ['SYSTEM(os dark)', ThemeMode.SYSTEM, true],
];

// [tone, colorPrimary] of the dashboard theme for each Style and global mode
const expectedTheme = (name: string, globalDark: boolean) => {
  if (name.startsWith('T1')) return [globalDark ? 'dark' : 'light', '#d81b60'];
  if (name.startsWith('T2')) return ['dark', '#d81b60'];
  if (name.startsWith('T3') || name.startsWith('T6')) {
    return globalDark ? ['dark', '#f48fb1'] : ['light', '#d81b60'];
  }
  if (name.startsWith('T4')) return [globalDark ? 'dark' : 'light', '#2893b3'];
  return ['light', '#d81b60']; // T5, T7: explicit default algorithm
};

describe('dashboard Style vs user mode', () => {
  describe.each(THEMES)('%s', (name, json) => {
    test.each(MODES)('user mode %s', (_modeName, stored, sysDark) => {
      const controller = ctl(stored, sysDark);
      let seen = { bg: '', primary: '', logo: '' };
      const Probe = () => {
        const t = useTheme();
        seen = {
          bg: t.colorBgContainer,
          primary: t.colorPrimary,
          logo: String(t.brandLogoUrl ?? ''),
        };
        return null;
      };
      render(
        <SupersetThemeProvider themeController={controller}>
          <CrudThemeProvider theme={style(json)}>
            <Probe />
          </CrudThemeProvider>
        </SupersetThemeProvider>,
      );
      const tone = tinycolor(seen.bg).isDark() ? 'dark' : 'light';
      expect([tone, seen.primary.toLowerCase()]).toEqual(
        expectedTheme(name, stored !== ThemeMode.DEFAULT),
      );
      if (name.startsWith('T6')) {
        // fonts come from the base config only, never the dark overlay
        const files = fontStyles().map(
          e => (e.textContent || '').match(/s\.(light|dark)\.css/)?.[0],
        );
        expect(files).toEqual(['s.light.css']);
        // brand assets come from the base too
        expect(seen.logo).not.toContain('dark-logo');
      }
    });
  });
});

describe('palette list follows the dashboard Style mode', () => {
  const color = () =>
    CategoricalColorNamespace.getNamespace('F').getScale('S').getColor('A');
  const list = (c: string) =>
    ({ '#aaaaaa': 'dark list', '#111111': 'light list' })[c] ?? c;

  beforeAll(() => {
    getCategoricalSchemeRegistry().registerValue(
      'S',
      new CategoricalScheme({
        id: 'S',
        colors: ['#111111'],
        colorsDark: ['#aaaaaa'],
      }),
    );
  });

  // [name, Style, user mode, global dark, dashboard dark]
  const cases: [string, string, ThemeMode, boolean, boolean][] = [
    [
      'T2 explicit dark Style x user LIGHT',
      '{"algorithm":"dark","token":{"colorPrimary":"#d81b60"}}',
      ThemeMode.DEFAULT,
      false,
      true,
    ],
    [
      'T5 explicit default Style x user DARK',
      '{"algorithm":"default","token":{"colorPrimary":"#d81b60"}}',
      ThemeMode.DARK,
      true,
      false,
    ],
    [
      'T1 tokens-only Style x user DARK',
      '{"token":{"colorPrimary":"#d81b60"}}',
      ThemeMode.DARK,
      true,
      true,
    ],
    [
      'T1 tokens-only Style x user LIGHT',
      '{"token":{"colorPrimary":"#d81b60"}}',
      ThemeMode.DEFAULT,
      false,
      false,
    ],
  ];
  test.each(cases)('%s', (_name, json, stored, globalDark, dashboardDark) => {
    const controller = ctl(stored);
    let bg = '';
    const Probe = () => {
      bg = useTheme().colorBgContainer;
      return null;
    };
    const view = render(
      <SupersetThemeProvider themeController={controller}>
        <CrudThemeProvider theme={style(json)}>
          <Probe />
        </CrudThemeProvider>
      </SupersetThemeProvider>,
    );
    // chart colours must match the dashboard chrome while mounted...
    expect(
      `${list(color())} (chrome ${tinycolor(bg).isDark() ? 'dark' : 'light'})`,
    ).toBe(
      `${dashboardDark ? 'dark' : 'light'} list (chrome ${dashboardDark ? 'dark' : 'light'})`,
    );
    view.unmount();
    // ...and fall back to the global mode afterwards
    expect(list(color())).toBe(globalDark ? 'dark list' : 'light list');
  });
});

describe('html data-theme-mode attribute', () => {
  const T: Th[] = [
    ['no dashboard theme', undefined],
    THEMES[0],
    THEMES[1],
    THEMES[4],
  ];
  const expectedAttr = (name: string, globalDark: boolean) => {
    if (name.startsWith('T2')) return 'dark';
    if (name.startsWith('T5')) return 'light';
    return globalDark ? 'dark' : 'light';
  };
  const tree = (c: ThemeController, json?: string) => (
    <SupersetThemeProvider themeController={c}>
      <CrudThemeProvider theme={style(json)}>
        <div className="x">x</div>
      </CrudThemeProvider>
    </SupersetThemeProvider>
  );

  describe.each(T)('%s', (name, json) => {
    test.each(MODES)('user mode %s', (_modeName, stored, sys) => {
      const globalDark = stored !== ThemeMode.DEFAULT;
      const view = render(tree(ctl(stored, sys), json));
      expect(attr()).toBe(expectedAttr(name, globalDark));
      view.unmount();
      expect(attr()).toBe(globalDark ? 'dark' : 'light');
    });
  });

  test.each([
    ['no dashboard theme', undefined],
    ['T1 tokens only', THEMES[0][1]],
  ])('runtime light->dark->light->dark: %s', async (_name, json) => {
    const c = ctl(ThemeMode.DEFAULT);
    const view = render(tree(c, json));
    const seq = [attr()];
    c.setThemeMode(ThemeMode.DARK);
    await wait();
    seq.push(attr());
    c.setThemeMode(ThemeMode.DEFAULT);
    await wait();
    seq.push(attr());
    c.setThemeMode(ThemeMode.DARK);
    await wait();
    seq.push(attr());
    expect(seq).toEqual(['light', 'dark', 'light', 'dark']);
    view.unmount();
  });

  test('explicit dark Style stays dark through global mode changes', async () => {
    const c = ctl(ThemeMode.DEFAULT);
    const view = render(tree(c, THEMES[1][1]));
    const seq = [attr()];
    c.setThemeMode(ThemeMode.DARK);
    await wait();
    seq.push(attr());
    c.setThemeMode(ThemeMode.DEFAULT);
    await wait();
    seq.push(attr());
    c.setThemeMode(ThemeMode.SYSTEM); // os is light
    await wait();
    seq.push(attr());
    expect(seq).toEqual(['dark', 'dark', 'dark', 'dark']);
    view.unmount();
    expect(attr()).toBe('light');
  });

  test('theme prop changes while mounted', () => {
    const c = ctl(ThemeMode.DEFAULT);
    const view = render(tree(c, THEMES[1][1]));
    const seq = [attr()];
    view.rerender(tree(c, THEMES[4][1]));
    seq.push(attr());
    view.rerender(tree(c, THEMES[1][1]));
    seq.push(attr());
    view.rerender(tree(c, undefined));
    seq.push(attr());
    expect(seq).toEqual(['dark', 'light', 'dark', 'light']);
    view.unmount();
  });

  describe.each([
    ['light', ThemeMode.DEFAULT, 'rgb(0, 0, 0)'],
    ['dark', ThemeMode.DARK, 'rgb(255, 255, 255)'],
  ])('one stylesheet scoped by attribute, global %s', (m, stored, color) => {
    test('computed colour and selector match', () => {
      const sheet = document.createElement('style');
      sheet.textContent =
        '.x{color:#000} [data-theme-mode=dark] .x{color:#fff}';
      document.head.appendChild(sheet);
      const view = render(tree(ctl(stored)));
      const x = view.container.querySelector('.x')!;
      expect(getComputedStyle(x).color).toBe(color);
      expect(x.matches('[data-theme-mode=dark] .x')).toBe(m === 'dark');
      view.unmount();
    });
  });

  test('light global + explicit-dark Style: dark rules apply', () => {
    const sheet = document.createElement('style');
    sheet.textContent = '.x{color:#000} [data-theme-mode=dark] .x{color:#fff}';
    document.head.appendChild(sheet);
    const view = render(tree(ctl(ThemeMode.DEFAULT), THEMES[1][1]));
    const x = view.container.querySelector('.x')!;
    expect(getComputedStyle(x).color).toBe('rgb(255, 255, 255)');
    view.unmount();
  });
});

describe('Style fonts <style> sits before the dashboard custom CSS', () => {
  const json =
    '{"token":{"colorPrimary":"#d81b60","fontUrls":["https://t.example/s.css"]}}';
  const order = () =>
    Array.from(document.head.children)
      .map(e => {
        if (e.matches('style[data-superset-fonts]')) return 'style-fonts';
        return e.matches('.CssEditor-css') ? 'dashboard-css' : '';
      })
      .filter(Boolean);
  const tree = (c: ThemeController) => (
    <SupersetThemeProvider themeController={c}>
      <CrudThemeProvider theme={style(json)}>
        <div />
      </CrudThemeProvider>
    </SupersetThemeProvider>
  );

  test('dashboard css injected before the Style mounts', () => {
    const c = ctl(ThemeMode.DEFAULT);
    document.head.innerHTML = '';
    injectCustomCss('.a{color:red}');
    const view = render(tree(c));
    expect(order()).toEqual(['style-fonts', 'dashboard-css']);
    view.unmount();
  });

  test('dashboard css injected after the Style mounts, and edited later', () => {
    const c = ctl(ThemeMode.DEFAULT);
    document.head.innerHTML = '';
    const view = render(tree(c));
    injectCustomCss('.a{color:red}');
    expect(order()).toEqual(['style-fonts', 'dashboard-css']);
    injectCustomCss('.a{color:blue}');
    expect(order()).toEqual(['style-fonts', 'dashboard-css']);
    view.unmount();
  });
});

describe('empty-token Style is a no-op on useTheme()', () => {
  const HELM_LIGHT = {
    token: {
      colorPrimary: '#2893b3',
      fontFamily: 'Inter, sans-serif',
      brandAppbarBg: '#112233',
      colorBgBase: '#fafafa',
    },
    components: { Button: { colorPrimary: '#aa0000' } },
  };
  const HELM_DARK = {
    algorithm: 'dark',
    token: {
      colorPrimary: '#5ec8e5',
      fontFamily: 'Inter, sans-serif',
      colorBgBase: '#101010',
    },
    components: { Button: { colorPrimary: '#ff5555' } },
  };
  const BOOTS: [string, unknown][] = [
    [
      'helm light+dark',
      { common: { theme: { default: HELM_LIGHT, dark: HELM_DARK } } },
    ],
    [
      'helm light only',
      { common: { theme: { default: HELM_LIGHT, dark: {} } } },
    ],
    ['stock', bootstrap()],
  ];
  // [name, Style, token keys an empty Style may still change]
  const STYLES: [string, string, string[]][] = [
    ['Style {}', '{}', []],
    ['Style {"token":{}}', '{"token":{}}', []],
    // an explicit fontUrls: [] token is itself a (harmless) difference
    [
      'Style {"token":{"fontUrls":[]}}',
      '{"token":{"fontUrls":[]}}',
      ['fontUrls'],
    ],
  ];
  const snap = (t: Record<string, unknown>) =>
    Object.fromEntries(
      Object.keys(t)
        .sort()
        .filter(k => typeof t[k] !== 'function')
        .map(k => [k, t[k]]),
    );
  const diffKeys = (a: Record<string, unknown>, b: Record<string, unknown>) =>
    Object.keys({ ...a, ...b }).filter(
      k => JSON.stringify(a[k]) !== JSON.stringify(b[k]),
    );

  describe.each(BOOTS)('boot %s', (_bn, boot) => {
    describe.each(STYLES)('%s', (_sn, json, allowed) => {
      test.each(MODES)('mode %s', (_mn, stored, sys) => {
        const run = (theme?: string) => {
          const controller = ctl(stored, sys, boot);
          let seen = {};
          const Probe = () => {
            seen = snap(useTheme() as unknown as Record<string, unknown>);
            return null;
          };
          render(
            <SupersetThemeProvider themeController={controller}>
              <CrudThemeProvider theme={style(theme)}>
                <Probe />
              </CrudThemeProvider>
            </SupersetThemeProvider>,
          );
          return seen;
        };
        expect(diffKeys(run(), run(json))).toEqual(allowed);
      });
    });
  });
});

describe('dashboard mode only follows a committed tree', () => {
  const DARK_STYLE = style(
    '{"algorithm":"dark","token":{"colorPrimary":"#d81b60"}}',
  );

  test('StrictMode: dark while mounted, global mode after unmount', () => {
    const controller = ctl(ThemeMode.DEFAULT);
    const view = render(
      <StrictMode>
        <SupersetThemeProvider themeController={controller}>
          <CrudThemeProvider theme={DARK_STYLE}>
            <div />
          </CrudThemeProvider>
        </SupersetThemeProvider>
      </StrictMode>,
    );
    expect(attr()).toBe('dark');
    expect(CategoricalColorNamespace.isDarkMode()).toBe(true);
    view.unmount();
    expect(attr()).toBe('light');
    expect(CategoricalColorNamespace.isDarkMode()).toBe(false);
  });

  test('a child that throws under an error boundary leaves the global mode', () => {
    const controller = ctl(ThemeMode.DEFAULT);
    class Boundary extends Component<
      { children: ReactNode },
      { failed: boolean }
    > {
      state = { failed: false };

      static getDerivedStateFromError() {
        return { failed: true };
      }

      render() {
        return this.state.failed ? <span>fallback</span> : this.props.children;
      }
    }
    const Boom = () => {
      throw new Error('boom');
    };
    const spy = jest.spyOn(console, 'error').mockImplementation(() => {});
    const view = render(
      <SupersetThemeProvider themeController={controller}>
        <Boundary>
          <CrudThemeProvider theme={DARK_STYLE}>
            <Boom />
          </CrudThemeProvider>
        </Boundary>
      </SupersetThemeProvider>,
    );
    spy.mockRestore();
    expect(view.getByText('fallback')).toBeInTheDocument();
    expect(attr()).toBe('light');
    expect(CategoricalColorNamespace.isDarkMode()).toBe(false);
  });

  test('a mounted dashboard that later throws leaves the global mode', () => {
    const controller = ctl(ThemeMode.DEFAULT);
    class Boundary extends Component<
      { children: ReactNode },
      { failed: boolean }
    > {
      state = { failed: false };

      static getDerivedStateFromError() {
        return { failed: true };
      }

      render() {
        return this.state.failed ? <span>fallback</span> : this.props.children;
      }
    }
    const Late = ({ boom }: { boom: boolean }) => {
      if (boom) throw new Error('boom');
      return null;
    };
    const tree = (boom: boolean) => (
      <SupersetThemeProvider themeController={controller}>
        <Boundary>
          <CrudThemeProvider theme={DARK_STYLE}>
            <Late boom={boom} />
          </CrudThemeProvider>
        </Boundary>
      </SupersetThemeProvider>
    );
    const view = render(tree(false));
    expect(attr()).toBe('dark');
    const spy = jest.spyOn(console, 'error').mockImplementation(() => {});
    view.rerender(tree(true));
    spy.mockRestore();
    expect(view.getByText('fallback')).toBeInTheDocument();
    expect(attr()).toBe('light');
    expect(CategoricalColorNamespace.isDarkMode()).toBe(false);
  });

  test('a suspended child restores the global mode on unmount', () => {
    document.documentElement.removeAttribute('data-theme-mode');
    const controller = ctl(ThemeMode.DEFAULT);
    const never = new Promise(() => {});
    const Susp = () => {
      throw never;
    };
    const view = render(
      <SupersetThemeProvider themeController={controller}>
        <Suspense fallback={<span>loading</span>}>
          <CrudThemeProvider theme={DARK_STYLE}>
            <Susp />
          </CrudThemeProvider>
        </Suspense>
      </SupersetThemeProvider>,
    );
    expect(view.getByText('loading')).toBeInTheDocument();
    // React 17 (legacy root) commits a suspended tree hidden, so the layout
    // effect runs while only the fallback shows; it must not outlive the tree
    view.unmount();
    expect(attr()).toBe('light');
  });
});

describe('global mode flips while a dashboard is open', () => {
  test('a tokens-only Style renders its charts with the new palette at once', async () => {
    const controller = ctl(ThemeMode.DEFAULT);
    const seenPalette: boolean[] = [];
    const Chart = () => {
      useTheme();
      seenPalette.push(CategoricalColorNamespace.isDarkMode());
      return null;
    };
    render(
      <SupersetThemeProvider themeController={controller}>
        <CrudThemeProvider
          theme={style('{"token":{"colorPrimary":"#d81b60"}}')}
        >
          <Chart />
        </CrudThemeProvider>
      </SupersetThemeProvider>,
    );
    controller.setThemeMode(ThemeMode.DARK);
    await wait();
    // the render that follows the flip must already see the dark palette
    expect(seenPalette[seenPalette.length - 1]).toBe(true);
    expect(seenPalette.slice(1).includes(false)).toBe(false);
  });
});
