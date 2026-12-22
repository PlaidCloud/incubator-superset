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
import { CategoricalColorNamespace } from '@superset-ui/core';
import getBootstrapData from 'src/utils/getBootstrapData';
import { setDashboardDark, setGlobalDark } from './effectiveMode';
import { mkController, wait } from './tests/themeTestHelpers';

jest.mock('src/utils/getBootstrapData');
const mockBootstrap = getBootstrapData as jest.Mock;

const attr = () => document.documentElement.dataset.themeMode;
const paletteDark = () => CategoricalColorNamespace.isDarkMode();

afterEach(() => {
  setDashboardDark(null);
  setGlobalDark(false);
});

test('global mode is published as html data-theme-mode and the palette flag', () => {
  setGlobalDark(true);
  expect([attr(), paletteDark()]).toEqual(['dark', true]);
  setGlobalDark(false);
  expect([attr(), paletteDark()]).toEqual(['light', false]);
});

test('dashboard mode overrides the global mode until it is set to null', () => {
  setGlobalDark(false);
  setDashboardDark(true);
  expect([attr(), paletteDark()]).toEqual(['dark', true]);
  setGlobalDark(true);
  setDashboardDark(false);
  expect([attr(), paletteDark()]).toEqual(['light', false]);
  setDashboardDark(null);
  expect([attr(), paletteDark()]).toEqual(['dark', true]);
});

test('setDashboardDark(null) resets attribute and palette flag to the global mode', () => {
  setGlobalDark(false);
  setDashboardDark(true);
  expect([attr(), paletteDark()]).toEqual(['dark', true]);
  setDashboardDark(null);
  expect([attr(), paletteDark()]).toEqual(['light', false]);
});

test('ThemeController drives the global mode through runtime switches', async () => {
  const { controller } = mkController(mockBootstrap, ThemeMode.DEFAULT);
  const seen = [[attr(), paletteDark()]];
  controller.setThemeMode(ThemeMode.DARK);
  await wait();
  seen.push([attr(), paletteDark()]);
  controller.setThemeMode(ThemeMode.DEFAULT);
  await wait();
  seen.push([attr(), paletteDark()]);
  expect(seen).toEqual([
    ['light', false],
    ['dark', true],
    ['light', false],
  ]);
});
