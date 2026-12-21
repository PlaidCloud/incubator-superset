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
import {
  CategoricalColorNamespace,
  CategoricalScheme,
  SequentialScheme,
  getCategoricalSchemeRegistry,
  getLabelsColorMap,
  setColorSchemeDarkMode,
} from '@superset-ui/core';
import CategoricalColorNamespaceClass from '../../src/color/CategoricalColorNamespace';

const LIGHT = ['#111111', '#222222'];
const DARK = ['#aaaaaa', '#bbbbbb'];
const { setDarkMode, isDarkMode } = CategoricalColorNamespace;

beforeAll(() => {
  const registry = getCategoricalSchemeRegistry();
  registry.registerValue(
    'S',
    new CategoricalScheme({ id: 'S', colors: LIGHT, colorsDark: DARK }),
  );
  registry.registerValue(
    'N',
    new CategoricalScheme({ id: 'N', colors: LIGHT }),
  );
});

beforeEach(() => {
  setDarkMode(false);
  getLabelsColorMap().reset();
});

afterAll(() => {
  setColorSchemeDarkMode(false);
});

const modes: [string, boolean][] = [
  ['light', false],
  ['dark', true],
];

describe.each(modes)('%s mode', (_name, dark) => {
  beforeEach(() => setDarkMode(dark));

  test('a scheme with a dark list colours labels from it', () => {
    const scale = new CategoricalColorNamespaceClass(`ns-S-${dark}`).getScale(
      'S',
    );
    expect([scale.getColor('A'), scale.getColor('B')]).toEqual(
      dark ? DARK : LIGHT,
    );
  });

  test('a scheme without a dark list is unchanged', () => {
    const scale = new CategoricalColorNamespaceClass(`ns-N-${dark}`).getScale(
      'N',
    );
    expect([scale.getColor('A'), scale.getColor('B')]).toEqual(LIGHT);
  });

  test('a label_colors pin wins over the palette', () => {
    const ns = new CategoricalColorNamespaceClass(`pin-${dark}`);
    ns.setColor('A', '#abcdef');
    const scale = ns.getScale('S');
    expect([scale.getColor('A'), scale.getColor('B')]).toEqual([
      '#abcdef',
      (dark ? DARK : LIGHT)[0],
    ]);
  });

  test('direct readers see the active list, other scheme kinds are unaffected', () => {
    const scheme = getCategoricalSchemeRegistry().get('S')!;
    expect(scheme.colors).toEqual(dark ? DARK : LIGHT);
    expect({ type: 'categorical', ...scheme }.colors).toEqual(
      dark ? DARK : LIGHT,
    );
    expect(scheme.colorsLight).toEqual(LIGHT);
    expect(getCategoricalSchemeRegistry().get('N')!.colors).toEqual(LIGHT);
    expect(new SequentialScheme({ id: 'q', colors: LIGHT }).colors).toEqual(
      LIGHT,
    );
  });
});

test('runtime light->dark->light: a new scale re-picks from the active list', () => {
  const ns = new CategoricalColorNamespaceClass('rt');
  const seen = [ns.getScale('S').getColor('A')];
  setDarkMode(true);
  seen.push(ns.getScale('S').getColor('A'));
  setDarkMode(false);
  seen.push(ns.getScale('S').getColor('A'));
  expect(seen).toEqual([LIGHT[0], DARK[0], LIGHT[0]]);
});

test('runtime light->dark with the shared labels color map', () => {
  const ns = new CategoricalColorNamespaceClass('rt-dash');
  const before = ns.getScale('S').getColor('A', 1);
  setDarkMode(true);
  expect([before, ns.getScale('S').getColor('A', 1)]).toEqual([
    LIGHT[0],
    DARK[0],
  ]);
});

test('runtime light->dark->light: the same scheme object follows the mode', () => {
  const scheme = getCategoricalSchemeRegistry().get('S')!;
  const seen = [scheme.colors];
  setDarkMode(true);
  seen.push(scheme.colors);
  setDarkMode(false);
  seen.push(scheme.colors);
  expect(seen).toEqual([LIGHT, DARK, LIGHT]);
});

test('setDarkMode clears the shared labels color map only on a change', () => {
  const map = getLabelsColorMap();
  map.addSlice('A', '#111111', 1);
  setDarkMode(false);
  expect(map.getColorMap().get('A')).toBe('#111111');
  setDarkMode(true);
  expect(isDarkMode()).toBe(true);
  expect(map.getColorMap().size).toBe(0);
});
