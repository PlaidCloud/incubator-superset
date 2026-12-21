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
  LabelsColorMapSource,
  getCategoricalSchemeRegistry,
  getLabelsColorMap,
  setColorSchemeDarkMode,
} from '@superset-ui/core';
import {
  applyColors,
  getColorSchemeDomain,
  getFreshLabelsColorMapEntries,
} from './colorScheme';

const LIGHT = ['#111111', '#222222'];
const DARK = ['#aaaaaa', '#bbbbbb'];
const ns = () => CategoricalColorNamespace.getNamespace();
const scale = () => ns().getScale('S');
const colors = () => {
  const s = scale();
  return [s.getColor('A'), s.getColor('B')];
};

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
  ns().resetColors();
  getLabelsColorMap().reset();
  // Explore: addSlice does not write the color map
  getLabelsColorMap().source = LabelsColorMapSource.Explore;
});

afterAll(() => {
  setColorSchemeDarkMode(false);
});

const metadata = (overrides: Record<string, unknown>) => ({
  color_scheme: 'S',
  map_label_colors: {},
  label_colors: {},
  shared_label_colors: [],
  ...overrides,
});

describe.each([
  ['light', false],
  ['dark', true],
])('%s mode', (_name, dark) => {
  const active = dark ? DARK : LIGHT;
  beforeEach(() => CategoricalColorNamespace.setDarkMode(dark));

  test('stored map_label_colors hold light colors and render in the active list', () => {
    applyColors(
      metadata({ map_label_colors: { A: LIGHT[0], B: LIGHT[1] } }),
      false,
      true,
    );
    expect(colors()).toEqual(active);
  });

  test('stored label_colors slot renders in the active list', () => {
    applyColors(metadata({ label_colors: { A: LIGHT[1] } }), false, true);
    expect(scale().getColor('A')).toBe(active[1]);
  });

  test('user pins outside the palette are left alone', () => {
    applyColors(
      metadata({
        label_colors: { A: '#abcdef' },
        map_label_colors: { B: '#fedcba', A: '#abcdef' },
      }),
      false,
      true,
    );
    expect(colors()).toEqual(['#abcdef', '#fedcba']);
  });

  test('no stored map falls back to the active list', () => {
    expect(colors()).toEqual(active);
  });

  test('save persists light values whatever the mode', () => {
    const map = getLabelsColorMap();
    map.source = LabelsColorMapSource.Dashboard;
    const s = ns().getScale('S');
    s.getColor('A', 1, 'S');
    s.getColor('B', 1, 'S');
    expect(getFreshLabelsColorMapEntries({}, 'S')).toEqual({
      A: LIGHT[0],
      B: LIGHT[1],
    });
    expect(getColorSchemeDomain('S')).toEqual(LIGHT);
    // a user pin outside the palette stays as is
    map.colorMap.set('Z', '#fedcba');
    expect(getFreshLabelsColorMapEntries({}, 'S').Z).toBe('#fedcba');
  });

  test('getColorSchemeDomain is the light list in any mode', () => {
    expect(getColorSchemeDomain('S')).toEqual(LIGHT);
    expect(getColorSchemeDomain('N')).toEqual(LIGHT);
  });

  test('flipping the mode re-colors applied labels and keeps saves light', () => {
    applyColors(
      metadata({ map_label_colors: { A: LIGHT[0], B: LIGHT[1] } }),
      false,
      true,
    );
    CategoricalColorNamespace.setDarkMode(!dark);
    expect(colors()).toEqual(dark ? LIGHT : DARK);
    // what a save would persist right after the flip: still light
    const map = getLabelsColorMap();
    map.source = LabelsColorMapSource.Dashboard;
    scale().getColor('A', 1, 'S');
    expect(getFreshLabelsColorMapEntries({}, 'S').A).toBe(LIGHT[0]);
  });
});
