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
import { ThemeMode } from '@apache-superset/core/theme';
import getBootstrapData from 'src/utils/getBootstrapData';
import { setDashboardDark, setGlobalDark } from '../effectiveMode';
import { mkController, wait } from './themeTestHelpers';

jest.mock('src/utils/getBootstrapData');
const mockBootstrap = getBootstrapData as jest.Mock;

const STORAGE_KEY = 'superset-theme-mode';

afterEach(() => {
  window.history.replaceState({}, '', '/');
  setDashboardDark(null);
  setGlobalDark(false);
  document.head.innerHTML = '';
});

describe('?plaid_theme handoff', () => {
  const PARAMS = ['dark', 'light', 'auto', 'bogus', 'constructor', undefined];
  const PRIOR = [undefined, 'dark', 'default', 'system'];

  // a valid param wins and is persisted; anything else keeps the stored mode,
  // or falls back to the boot default (system, as a dark theme is available)
  const expectedFor = (param?: string, prior?: string) => {
    const map: Record<string, string> = {
      dark: 'dark',
      light: 'default',
      auto: 'system',
    };
    if (param && Object.prototype.hasOwnProperty.call(map, param)) {
      return map[param];
    }
    return prior ?? 'system';
  };

  describe.each(PARAMS.map(p => [p]))('plaid_theme=%s', param => {
    test.each(PRIOR.map(p => [p]))('prior=%s', prior => {
      window.history.replaceState(
        {},
        '',
        param ? `/?plaid_theme=${param}` : '/',
      );
      const { controller, mem } = mkController(mockBootstrap, prior);
      const expected = expectedFor(param, prior);
      expect([controller.getCurrentMode(), mem[STORAGE_KEY]]).toEqual([
        expected,
        expected,
      ]);
    });
  });
});

describe('workspace system theme rows and loadFonts', () => {
  const snap = () =>
    Array.from(document.head.querySelectorAll('style[data-superset-fonts]'))
      .map(e => (e.textContent || '').match(/[LD]\.css/)?.[0])
      .join(',') || '(none)';

  async function run(light: object, dark: object) {
    document.head.innerHTML = '';
    const { controller } = mkController(
      mockBootstrap,
      ThemeMode.DEFAULT,
      false,
      {
        common: {
          theme: { default: light, dark, enableUiThemeAdministration: true },
        },
      },
    );
    const seen = [snap()];
    controller.setThemeMode(ThemeMode.DARK);
    await wait();
    seen.push(snap());
    controller.setThemeMode(ThemeMode.DEFAULT);
    await wait();
    seen.push(snap());
    return seen;
  }

  test('system rows carry no CSS (the design): no font styles at any point', async () => {
    expect(
      await run(
        { token: { colorPrimary: '#111111' } },
        { algorithm: 'dark', token: { colorPrimary: '#111111' } },
      ),
    ).toEqual(['(none)', '(none)', '(none)']);
  });

  // documents loadFonts, which never removes styles: why system rows carry no CSS
  test('CSS in system rows is loaded but never removed', async () => {
    expect(
      await run(
        {
          token: {
            colorPrimary: '#111111',
            fontUrls: ['https://t.example/L.css'],
          },
        },
        {
          algorithm: 'dark',
          token: {
            colorPrimary: '#111111',
            fontUrls: ['https://t.example/D.css'],
          },
        },
      ),
    ).toEqual(['L.css', 'L.css,D.css', 'L.css,D.css']);
  });
});
