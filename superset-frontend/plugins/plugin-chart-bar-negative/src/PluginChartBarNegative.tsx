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
  const formatter = getNumberFormatter(numberFormat);
  const colorFn = CategoricalColorNamespace.getScale(colorScheme);
  const single = series.length <= 1;
  const phone = width < PHONE_WIDTH;

  // Real minus sign; explicit plus on labels so the sign never reads as a hyphen.
  const signed = (v: number, plus: boolean) => {
    if (v < 0) return `${MINUS}${formatter(-v)}`;
    return plus && v > 0 ? `+${formatter(v)}` : formatter(v);
  };

  // Single metric: keep the classic look — sort categories by value and
  // color each bar by its sign. Multiple metrics: preserve order and color
  // each series by the color scheme (legend distinguishes them).
  let cats = categories;
  let ser = series;
  if (single && series.length === 1) {
    const order = categories
      .map((_, i) => i)
      .sort((a, b) => series[0].values[a] - series[0].values[b]);
    cats = order.map(i => categories[i]);
    ser = [
      { name: series[0].name, values: order.map(i => series[0].values[i]) },
    ];
  }

  const legendNames = ser.map(s => s.name);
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

  // Pad the value axis by the longest negative / positive label so every
  // label sits inside the plot, clear of the name area and the plot edge.
  const values = ser.flatMap(s => s.values);
  const dMin = Math.min(0, ...values);
  const dMax = Math.max(0, ...values);
  const labelPx = (vs: number[]) =>
    showLabels && vs.length
      ? Math.max(...vs.map(v => signed(v, true).length)) * CHAR_PX + LABEL_GAP
      : 0;
  const padNeg = labelPx(values.filter(v => v < 0));
  const padPos = labelPx(values.filter(v => v >= 0));
  let axisMin: number | undefined;
  let axisMax: number | undefined;
  if (dMax > dMin) {
    const span = (dMax - dMin) / Math.max(0.2, 1 - (padNeg + padPos) / plotW);
    axisMin = dMin - (span * padNeg) / plotW;
    axisMax = dMax + (span * padPos) / plotW;
  }

  const label = {
    show: showLabels,
    color: colors.text,
    formatter: (p: { value: number }) => signed(p.value, true),
  };
  const pointLabel = (v: number) => ({
    ...label,
    position: v < 0 ? ('left' as const) : ('right' as const),
  });

  // Phone: size bars so the name row fits above each bar group.
  const band = plotH / Math.max(1, cats.length);
  const barWidth = Math.max(
    4,
    Math.min(20, Math.floor((band - NAME_ROW_PX - 6) / ser.length)),
  );
  const groupHeight = barWidth * (ser.length + 0.3 * (ser.length - 1));

  const echartsSeries: object[] = ser.map((s, i) => ({
    name: s.name,
    type: 'bar' as const,
    data: s.values.map(v => ({
      value: v,
      label: pointLabel(v),
      ...(single
        ? { itemStyle: { color: v < 0 ? negativeColor : positiveColor } }
        : {}),
    })),
    itemStyle: single ? undefined : { color: colorFn(s.name, sliceId) },
    barWidth: phone ? barWidth : undefined,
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

  if (phone) {
    // Invisible companion series carrying the names, drawn above each bar group.
    echartsSeries.push({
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
        color: colors.text,
        width: plotW - LABEL_GAP,
        overflow: 'truncate',
        formatter: (p: { name: string }) => p.name,
      },
    });
  }

  return {
    grid,
    legend: legendOn ? buildLegend(legendOpts, legendNames) : { show: false },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      confine: true,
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
          params[0]?.axisValueLabel,
          ...params
            .filter(p => p.seriesId !== 'category-names')
            .map(p => `${p.marker}${p.seriesName}: ${signed(p.value, false)}`),
        ].join('<br/>'),
    },
    xAxis: {
      type: 'value',
      min: axisMin,
      max: axisMax,
      name: barCategoryLabel,
      nameLocation: 'middle',
      nameGap: 28,
      axisLabel: {
        color: colors.text,
        // The padded min/max are not round numbers; only label the ticks.
        showMinLabel: false,
        showMaxLabel: false,
        formatter: (v: number) => signed(v, false),
      },
      splitLine: { lineStyle: { type: 'dashed', color: colors.border } },
    },
    yAxis: {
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
    },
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
