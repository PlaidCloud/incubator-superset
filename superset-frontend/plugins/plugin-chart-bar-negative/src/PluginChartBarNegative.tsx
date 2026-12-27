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
import { useMemo } from 'react';
import ReactECharts from 'echarts-for-react';
import { format } from 'echarts/core';
import {
  CategoricalColorNamespace,
  getNumberFormatter,
} from '@superset-ui/core';
import { useTheme } from '@apache-superset/core/theme';
import { t } from '@apache-superset/core/translation';
import { BarNegativeTransformedProps } from './types';
import { buildLegend, padGridForLegend } from './legend';

export interface BarNegativeThemeColors {
  text: string;
  textSecondary: string;
  border: string;
}

// Below this chart width the category names move above their bars.
const PHONE_WIDTH = 480;
const NAME_GUTTER_MAX_SHARE = 0.35;
// Label width is estimated at ~7px per character at the 12px chart font.
const CHAR_PX = 7;
const LABEL_GAP = 8;
const NAME_ROW_PX = 16;
const MINUS = '\u2212';

// Real minus sign; the plus variant is for labels so the sign never reads as
// a hyphen.
function signFormatters(formatter: (v: number) => string) {
  const minusOnly = (v: number) =>
    v < 0 ? `${MINUS}${formatter(-v)}` : formatter(v);
  const withPlus = (v: number) => (v > 0 ? `+${formatter(v)}` : minusOnly(v));
  return { minusOnly, withPlus };
}

type Formatter = (v: number) => string;
type Series = BarNegativeTransformedProps['series'];

// Single metric: keep the classic look - sort categories by value and color
// each bar by its sign. Multiple metrics: preserve order and color each series
// by the color scheme (the legend distinguishes them).
function sortSingleSeries(categories: string[], series: Series) {
  if (series.length !== 1) return { cats: categories, ser: series };
  const [only] = series;
  const order = categories
    .map((_, i) => i)
    .sort((a, b) => only.values[a] - only.values[b]);
  return {
    cats: order.map(i => categories[i]),
    ser: [{ name: only.name, values: order.map(i => only.values[i]) }],
  };
}

// Pad the value axis by the longest negative / positive label so every label
// sits inside the plot, clear of the name area and the plot edge.
function valueAxisRange(
  values: number[],
  showLabels: boolean,
  withPlus: Formatter,
  plotW: number,
) {
  const dMin = Math.min(0, ...values);
  const dMax = Math.max(0, ...values);
  const labelPx = (vs: number[]) =>
    showLabels && vs.length
      ? Math.max(...vs.map(v => withPlus(v).length)) * CHAR_PX + LABEL_GAP
      : 0;
  const padNeg = labelPx(values.filter(v => v < 0));
  const padPos = labelPx(values.filter(v => v >= 0));
  if (dMax <= dMin) return { axisMin: undefined, axisMax: undefined };
  const span = (dMax - dMin) / Math.max(0.2, 1 - (padNeg + padPos) / plotW);
  return {
    axisMin: dMin - (span * padNeg) / plotW,
    axisMax: dMax + (span * padPos) / plotW,
  };
}

function buildTooltip(minusOnly: Formatter) {
  return {
    trigger: 'axis',
    axisPointer: { type: 'shadow' },
    confine: true,
    // ECharts writes this string with innerHTML.
    formatter: (
      params: {
        seriesId?: string;
        axisValueLabel: string;
        marker: string;
        seriesName: string;
        value: number;
      }[],
    ) =>
      [
        format.encodeHTML(params[0]?.axisValueLabel ?? ''),
        ...params
          .filter(p => p.seriesId !== 'category-names')
          .map(
            p =>
              `${p.marker}${format.encodeHTML(p.seriesName)}: ${minusOnly(p.value)}`,
          ),
      ].join('<br/>'),
  };
}

function buildBarSeries(
  ser: Series,
  opts: {
    single: boolean;
    barWidth: number | undefined;
    positiveColor: string;
    negativeColor: string;
    colorFn: (name: string, sliceId?: number) => string;
    sliceId?: number;
    pointLabel: (v: number) => object;
    colors: BarNegativeThemeColors;
  },
): object[] {
  const { single, colors } = opts;
  return ser.map((s, i) => ({
    name: s.name,
    type: 'bar' as const,
    data: s.values.map(v => ({
      value: v,
      label: opts.pointLabel(v),
      ...(single
        ? {
            itemStyle: {
              color: v < 0 ? opts.negativeColor : opts.positiveColor,
            },
          }
        : {}),
    })),
    itemStyle: single
      ? undefined
      : { color: opts.colorFn(s.name, opts.sliceId) },
    barWidth: opts.barWidth,
    markLine:
      i === 0
        ? {
            silent: true,
            symbol: 'none',
            label: { show: false },
            lineStyle: { color: colors.textSecondary, type: 'solid' },
            data: [{ xAxis: 0 }],
          }
        : undefined,
  }));
}

// Invisible companion series carrying the names, drawn above each bar group.
function buildNamesSeries(
  cats: string[],
  axisMin: number | undefined,
  groupHeight: number,
  plotW: number,
  textColor: string,
) {
  return {
    id: 'category-names',
    type: 'scatter',
    silent: true,
    symbolSize: 0,
    data: cats.map((c, i) => ({ value: [axisMin ?? 0, i], name: c })),
    label: {
      show: true,
      position: 'right',
      align: 'left',
      offset: [-LABEL_GAP, -(groupHeight / 2 + NAME_ROW_PX / 2)],
      color: textColor,
      width: plotW - LABEL_GAP,
      overflow: 'truncate',
      formatter: (p: { name: string }) => p.name,
    },
  };
}

function buildXAxis(
  opts: {
    axisMin: number | undefined;
    axisMax: number | undefined;
    name: string;
  },
  minusOnly: Formatter,
  colors: BarNegativeThemeColors,
) {
  return {
    type: 'value',
    min: opts.axisMin,
    max: opts.axisMax,
    name: opts.name,
    nameLocation: 'middle',
    nameGap: 28,
    axisLabel: {
      color: colors.text,
      // The padded min/max are not round numbers; only label the ticks.
      showMinLabel: false,
      showMaxLabel: false,
      formatter: minusOnly,
    },
    splitLine: { lineStyle: { type: 'dashed', color: colors.border } },
  };
}

function buildYAxis(
  cats: string[],
  phone: boolean,
  gutter: number,
  colors: BarNegativeThemeColors,
) {
  return {
    type: 'category',
    data: cats,
    axisTick: { show: false },
    axisLine: { onZero: false, lineStyle: { color: colors.border } },
    axisLabel: {
      show: !phone,
      color: colors.text,
      width: gutter,
      overflow: 'truncate',
      margin: LABEL_GAP,
    },
  };
}

export function buildBarNegativeOption(
  props: BarNegativeTransformedProps,
  colors: BarNegativeThemeColors,
) {
  const {
    width,
    height,
    categories,
    series,
    positiveColor,
    negativeColor,
    showLabels,
    numberFormat,
    barCategoryLabel,
    colorScheme,
    showLegend,
    legendType,
    legendOrientation,
    legendMargin,
    sliceId,
  } = props;
  const { minusOnly, withPlus } = signFormatters(
    getNumberFormatter(numberFormat),
  );
  const single = series.length <= 1;
  const phone = width < PHONE_WIDTH;
  const { cats, ser } = sortSingleSeries(categories, series);

  const legendOn = showLegend && ser.length > 1;
  const legendOpts = {
    show: legendOn,
    type: legendType,
    orientation: legendOrientation,
    margin: legendMargin,
  };

  // Names live in a left gutter (wide) or above their bars (phone); value
  // labels are never placed in the name area.
  const longestName = Math.max(0, ...cats.map(c => c.length)) * CHAR_PX;
  const gutter = phone
    ? 0
    : Math.min(longestName, width * NAME_GUTTER_MAX_SHARE);
  const grid = padGridForLegend(legendOpts, {
    left: 8 + (gutter ? gutter + LABEL_GAP : 0),
    right: 8,
    top: 16,
    bottom: 40,
  });
  const plotW = Math.max(1, width - grid.left - grid.right);
  const plotH = Math.max(1, height - grid.top - grid.bottom);

  const { axisMin, axisMax } = valueAxisRange(
    ser.flatMap(s => s.values),
    showLabels,
    withPlus,
    plotW,
  );

  const pointLabel = (v: number) => ({
    show: showLabels,
    color: colors.text,
    formatter: (p: { value: number }) => withPlus(p.value),
    position: v < 0 ? ('left' as const) : ('right' as const),
  });

  // Phone: size bars so the name row fits above each bar group.
  const band = plotH / Math.max(1, cats.length);
  const barWidth = Math.max(
    4,
    Math.min(20, Math.floor((band - NAME_ROW_PX - 6) / ser.length)),
  );
  const groupHeight = barWidth * (ser.length + 0.3 * (ser.length - 1));

  const echartsSeries = buildBarSeries(ser, {
    single,
    barWidth: phone ? barWidth : undefined,
    positiveColor,
    negativeColor,
    colorFn: CategoricalColorNamespace.getScale(colorScheme),
    sliceId,
    pointLabel,
    colors,
  });
  if (phone) {
    echartsSeries.push(
      buildNamesSeries(cats, axisMin, groupHeight, plotW, colors.text),
    );
  }

  return {
    grid,
    legend: legendOn
      ? buildLegend(
          legendOpts,
          ser.map(s => s.name),
        )
      : { show: false },
    tooltip: buildTooltip(minusOnly),
    xAxis: buildXAxis(
      { axisMin, axisMax, name: barCategoryLabel },
      minusOnly,
      colors,
    ),
    yAxis: buildYAxis(cats, phone, gutter, colors),
    series: echartsSeries,
  };
}

export default function PluginChartBarNegative(
  props: BarNegativeTransformedProps,
) {
  const theme = useTheme();
  const { width, height, categories, series } = props;
  const option = useMemo(
    () =>
      buildBarNegativeOption(props, {
        text: theme.colorText,
        textSecondary: theme.colorTextSecondary,
        border: theme.colorBorder,
      }),
    [props, theme],
  );

  if (!categories.length || !series.length) {
    return (
      <div
        style={{
          width,
          height,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: theme.colorTextSecondary,
        }}
      >
        {t('No data for the selected filters.')}
      </div>
    );
  }

  return (
    <ReactECharts
      option={option}
      notMerge
      lazyUpdate
      style={{ width, height }}
    />
  );
}
