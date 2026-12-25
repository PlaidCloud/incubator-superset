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
import { combineReducers, createStore, applyMiddleware, compose } from 'redux';
import thunk from 'redux-thunk';
import mockState from 'spec/fixtures/mockState';
import reducerIndex from 'spec/helpers/reducerIndex';
import { sliceId as chartId } from 'spec/fixtures/mockChartQueries';
import { render, screen } from 'spec/helpers/testing-library';
import newComponentFactory from 'src/dashboard/util/newComponentFactory';
import { initialState } from 'src/SqlLab/fixtures';
import { CHART_TYPE, ROW_TYPE } from 'src/dashboard/util/componentTypes';
import { StackedGridContext } from 'src/dashboard/util/stackedGrid';
import { GRID_GUTTER_SIZE } from 'src/dashboard/util/constants';
import ChartHolder, { CHART_MARGIN } from './ChartHolder';

jest.mock('src/dashboard/components/gridComponents/Chart', () => ({
  __esModule: true,
  default: ({ width }: { width: number }) => (
    <div data-test="mock-chart" data-width={width} />
  ),
}));

const COLUMN_WIDTH = 30;
const WIDTH_MULTIPLE = 12;

const props = {
  component: {
    ...newComponentFactory(CHART_TYPE),
    id: 'CHART-ID',
    parents: ['ROOT_ID', 'TABS_ID', 'TAB_ID', 'ROW_ID'],
    meta: {
      uuid: `CHART-${chartId}`,
      chartId,
      width: WIDTH_MULTIPLE,
      height: 50,
    },
  },
  parentComponent: {
    ...newComponentFactory(ROW_TYPE),
    id: 'ROW_ID',
    children: ['CHART-ID'],
  },
  index: 0,
  depth: 0,
  id: 'CHART-ID',
  parentId: 'ROW_ID',
  availableColumnCount: 12,
  columnWidth: COLUMN_WIDTH,
  onResizeStart: () => {},
  onResize: () => {},
  onResizeStop: () => {},
  handleComponentDrop: () => {},
  deleteComponent: () => {},
  updateComponents: () => {},
  editMode: false,
  isComponentVisible: true,
  dashboardId: 123,
  fullSizeChartId: null,
  setFullSizeChartId: () => {},
};

function renderHolder(stackedWidth: number | null, vizType = 'table') {
  const store = createStore(
    combineReducers(reducerIndex),
    {
      ...mockState,
      ...(initialState as any),
      sliceEntities: {
        ...mockState.sliceEntities,
        slices: { [chartId]: { slice_id: chartId, viz_type: vizType } },
      },
    },
    compose(applyMiddleware(thunk)),
  );
  return render(
    <StackedGridContext.Provider value={stackedWidth}>
      <ChartHolder {...props} />
    </StackedGridContext.Provider>,
    { useRouter: true, useDnd: true, useRedux: true, store },
  );
}

const chartWidth = () =>
  Number(screen.getByTestId('mock-chart').getAttribute('data-width'));

test('fills the tile when the grid is stacked', () => {
  renderHolder(390);
  expect(chartWidth()).toBe(390 - CHART_MARGIN);
});

test('pairs big number tiles two per row when the grid is stacked', () => {
  const { container } = renderHolder(390, 'big_number_total');
  expect(chartWidth()).toBe(
    Math.floor((390 - GRID_GUTTER_SIZE) / 2 - CHART_MARGIN),
  );
  expect(
    container.querySelector('.dashboard-chart-half-width'),
  ).toBeInTheDocument();
});

test('keeps the 24-column width on the desktop grid', () => {
  renderHolder(null, 'big_number_total');
  expect(chartWidth()).toBe(
    WIDTH_MULTIPLE * COLUMN_WIDTH +
      (WIDTH_MULTIPLE - 1) * GRID_GUTTER_SIZE -
      CHART_MARGIN,
  );
});
