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
/* eslint-disable storybook/prefer-pascal-case */
import { Theme } from '@apache-superset/core/theme';
import { ThemeController } from '../ThemeController';

export const GLOBAL_LIGHT = { token: { colorPrimary: '#2893b3' } };
export const GLOBAL_DARK = {
  algorithm: 'dark',
  token: { colorPrimary: '#2893b3' },
};

export const bootstrap = (extra: Record<string, unknown> = {}) => ({
  common: { theme: { default: GLOBAL_LIGHT, dark: GLOBAL_DARK, ...extra } },
});

/**
 * Builds a real ThemeController over an in-memory storage.
 * `mockBootstrap` is the jest.mock of src/utils/getBootstrapData.
 */
export function mkController(
  mockBootstrap: jest.Mock,
  stored: string | undefined,
  systemDark = false,
  boot: unknown = bootstrap(),
) {
  mockBootstrap.mockReturnValue(boot);
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: () => ({
      matches: systemDark,
      addEventListener: () => {},
      removeEventListener: () => {},
    }),
  });
  const mem: Record<string, string> = {};
  if (stored) mem['superset-theme-mode'] = stored;
  const controller = new ThemeController({
    themeObject: Theme.fromConfig({}),
    storage: {
      getItem: k => mem[k] ?? null,
      setItem: (k, v) => {
        mem[k] = v;
      },
      removeItem: k => {
        delete mem[k];
      },
    },
  });
  return { controller, mem };
}

export const wait = (ms = 60) => new Promise(r => setTimeout(r, ms));
