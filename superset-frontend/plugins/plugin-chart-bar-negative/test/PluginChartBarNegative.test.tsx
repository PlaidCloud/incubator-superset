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
import { buildBarNegativeOption } from '../src/PluginChartBarNegative';
import { BarNegativeTransformedProps } from '../src/types';

const colors = { text: 'text', textSecondary: 'muted', border: 'border' };

const props = (
  over: Partial<BarNegativeTransformedProps> = {},
): BarNegativeTransformedProps => ({
  width: 560,
  height: 300,
  categories: ['Operations', 'Finance', 'Sales'],
  series: [{ name: 'Margin', values: [-1560, 1240, 300] }],
  positiveColor: 'pos',
  negativeColor: 'neg',
  showLabels: true,
  numberFormat: ',d',
  barCategoryLabel: '',
  showLegend: false,
  legendType: 'plain',
  legendOrientation: 'top',
  legendMargin: null,
  ...over,
});

interface TooltipParam {
  seriesId?: string;
  axisValueLabel: string;
  marker: string;
  seriesName: string;
  value: number | number[];
}

interface Built {
  grid: { left: number };
  tooltip: { formatter: (params: TooltipParam[]) => string };
  xAxis: {
    min: number;
    max: number;
    axisLabel: { formatter: (v: number) => string };
  };
  yAxis: {
    axisLine: { onZero: boolean };
    axisLabel: { show: boolean; width: number };
  };
  series: {
    id?: string;
    data: {
      value: number;
      name: string;
      label: { position: string; formatter: (p: { value: number }) => string };
    }[];
    label: { offset: number[] };
  }[];
}

const build = (over?: Partial<BarNegativeTransformedProps>) =>
  buildBarNegativeOption(props(over), colors) as unknown as Built;

test('value labels sit outside the bar end: left for negative, right for positive', () => {
  const { data } = build().series[0];
  const byValue = Object.fromEntries(
    data.map(d => [d.value, d.label.position]),
  );
  expect(byValue).toEqual({ '-1560': 'left', '1240': 'right', '300': 'right' });
});

test('names never sit on the zero line', () => {
  expect(build().yAxis.axisLine.onZero).toBe(false);
});

test('value axis is padded beyond the data extremes for the labels', () => {
  const { min, max } = build().xAxis;
  expect(min).toBeLessThan(-1560);
  expect(max).toBeGreaterThan(1240);
});

test('all-positive data gets no negative padding', () => {
  const { min, max } = build({
    series: [{ name: 'Margin', values: [10, 20, 30] }],
  }).xAxis;
  expect(min).toBe(0);
  expect(max).toBeGreaterThan(30);
});

test('wide chart uses a left name gutter capped at 35% of the width', () => {
  const o = build({ categories: ['x'.repeat(200), 'b', 'c'] });
  expect(o.yAxis.axisLabel.show).toBe(true);
  expect(o.yAxis.axisLabel.width).toBe(560 * 0.35);
  expect(o.grid.left).toBeGreaterThan(8);
  expect(o.series.some(s => s.id === 'category-names')).toBe(false);
});

test('phone chart puts names above the bars with no gutter', () => {
  const o = build({ width: 390 });
  expect(o.yAxis.axisLabel.show).toBe(false);
  expect(o.grid.left).toBe(8);
  const names = o.series.find(
    s => s.id === 'category-names',
  ) as Built['series'][number];
  expect(names.data.map(d => d.name)).toEqual([
    'Operations',
    'Sales',
    'Finance',
  ]);
  expect(names.label.offset[1]).toBeLessThan(0);
});

test('labels use a real minus sign and an explicit plus', () => {
  const { series } = build();
  const fmt = series[0].data[0].label.formatter;
  expect(fmt({ value: -1560 })).toBe('−1,560');
  expect(fmt({ value: 1240 })).toBe('+1,240');
  expect(fmt({ value: 0 })).toBe('0');
  expect(build().xAxis.axisLabel.formatter(-5)).toBe('−5');
});

test('the tooltip does not list the silent name companion series', () => {
  const o = build({ width: 390 });
  const html = o.tooltip.formatter([
    {
      seriesId: 'category-names',
      axisValueLabel: 'Sales',
      marker: '',
      seriesName: 'series1',
      value: [0, 2],
    },
    {
      seriesId: 'Margin',
      axisValueLabel: 'Sales',
      marker: '*',
      seriesName: 'Margin',
      value: 300,
    },
  ]);
  expect(html).toBe('Sales<br/>*Margin: 300');
});

test('the tooltip escapes category and series names; ECharts writes it as HTML', () => {
  const xss = '<img src=x onerror=alert(1)>';
  const html = build().tooltip.formatter([
    {
      seriesId: 'Margin',
      axisValueLabel: xss,
      marker: '',
      seriesName: xss,
      value: 300,
    },
  ]);
  expect(html).not.toContain('<img');
  expect(html).toBe(
    '&lt;img src=x onerror=alert(1)&gt;<br/>&lt;img src=x onerror=alert(1)&gt;: 300',
  );
});
