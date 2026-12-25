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
  act,
  fireEvent,
  render,
  screen,
  userEvent,
} from 'spec/helpers/testing-library';
import { stateWithoutNativeFilters } from 'spec/fixtures/mockStore';
import { FilterBarOrientation } from 'src/dashboard/types';
import * as dataMaskActions from 'src/dataMask/actions';
import FilterBar from '.';

jest.useFakeTimers();

jest.mock('./FilterControls/FilterControls', () => ({
  __esModule: true,
  default: ({
    orientation,
    onFilterSelectionChange,
    dataMaskSelected,
  }: {
    orientation: string;
    onFilterSelectionChange: (filter: object, dataMask: object) => void;
    dataMaskSelected: Record<string, { filterState?: { value?: string[] } }>;
  }) => (
    <>
      <span data-test="selected-value">
        {String(dataMaskSelected['NATIVE_FILTER-region']?.filterState?.value)}
      </span>
      <button
        type="button"
        data-orientation={orientation}
        onClick={() =>
          onFilterSelectionChange(
            { id: 'NATIVE_FILTER-region' },
            {
              filterState: { value: ['West'] },
              extraFormData: {
                filters: [{ col: 'region', op: 'IN', val: ['West'] }],
              },
            },
          )
        }
      >
        Pick West
      </button>
    </>
  ),
}));

const regionFilter = {
  id: 'NATIVE_FILTER-region',
  name: 'Region',
  filterType: 'filter_select',
  targets: [{ datasetId: 7, column: { name: 'region' } }],
  defaultDataMask: { filterState: { value: null }, extraFormData: {} },
  controlValues: {},
  cascadeParentIds: [],
  scope: { rootPath: ['ROOT_ID'], excluded: [] },
  type: 'NATIVE_FILTER',
  description: '',
  chartsInScope: [],
  tabsInScope: [],
};

function renderCompact(appliedValue?: string[]) {
  const initialState = {
    ...stateWithoutNativeFilters,
    dashboardInfo: {
      id: 1,
      dash_edit_perm: true,
      filterBarOrientation: FilterBarOrientation.Horizontal,
      metadata: { native_filter_configuration: [regionFilter] },
    },
    dashboardState: {
      ...stateWithoutNativeFilters.dashboardState,
      activeTabs: ['ROOT_ID'],
    },
    dataMask: {
      'NATIVE_FILTER-region': {
        id: 'NATIVE_FILTER-region',
        filterState: { value: appliedValue },
        extraFormData: {},
      },
    },
    nativeFilters: {
      filters: { 'NATIVE_FILTER-region': regionFilter },
      filtersState: {},
    },
  };
  return render(
    <FilterBar orientation={FilterBarOrientation.Vertical} compact />,
    { initialState, useDnd: true, useRedux: true, useRouter: true },
  );
}

const openSheet = async () => {
  await act(async () => {
    userEvent.click(screen.getByTestId('filter-bar-sheet-trigger'));
    jest.advanceTimersByTime(500);
  });
};

test('shows one Filters button with the applied count and no More filters dropdown', () => {
  renderCompact(['East']);

  expect(screen.getByTestId('filter-bar-sheet-trigger')).toHaveTextContent(
    'Filters',
  );
  expect(screen.getByTitle('1')).toBeInTheDocument();
  expect(screen.queryByText('More filters')).not.toBeInTheDocument();
});

test('hides the count badge when no filter is applied', () => {
  renderCompact(undefined);

  expect(screen.queryByTitle('0')).not.toBeInTheDocument();
});

test('opens the sheet with the filters laid out vertically', async () => {
  renderCompact(['East']);
  await openSheet();

  expect(screen.getByRole('dialog')).toBeVisible();
  expect(screen.getByText('Pick West')).toHaveAttribute(
    'data-orientation',
    FilterBarOrientation.Vertical,
  );
  expect(screen.getByText('Apply filters')).toBeInTheDocument();
  expect(screen.getByText('Clear all')).toBeInTheDocument();
});

test('Escape closes the sheet without applying and focus returns to Filters', async () => {
  const updateDataMask = jest.spyOn(dataMaskActions, 'updateDataMask');
  renderCompact(['East']);
  await openSheet();
  await act(async () => {
    userEvent.click(screen.getByText('Pick West'));
  });

  await act(async () => {
    fireEvent.keyDown(screen.getByRole('dialog'), {
      key: 'Escape',
      keyCode: 27,
    });
    jest.advanceTimersByTime(500);
  });

  expect(screen.getByRole('dialog', { hidden: true })).not.toBeVisible();
  expect(updateDataMask).not.toHaveBeenCalled();
  expect(screen.getByTestId('filter-bar-sheet-trigger')).toHaveFocus();
  updateDataMask.mockRestore();
});

test('Escape discards unapplied selections so reopening shows the applied state', async () => {
  renderCompact(['East']);
  await openSheet();
  expect(screen.getByTestId('selected-value')).toHaveTextContent('East');
  await act(async () => {
    userEvent.click(screen.getByText('Pick West'));
  });
  expect(screen.getByTestId('selected-value')).toHaveTextContent('West');

  await act(async () => {
    fireEvent.keyDown(screen.getByRole('dialog'), {
      key: 'Escape',
      keyCode: 27,
    });
    jest.advanceTimersByTime(500);
  });
  await openSheet();

  expect(screen.getByTestId('selected-value')).toHaveTextContent('East');
});

test('Apply filters applies once and closes the sheet', async () => {
  const updateDataMask = jest.spyOn(dataMaskActions, 'updateDataMask');
  renderCompact(['East']);
  await openSheet();
  await act(async () => {
    userEvent.click(screen.getByText('Pick West'));
  });

  await act(async () => {
    userEvent.click(screen.getByTestId('filter-bar__apply-button'));
    jest.advanceTimersByTime(500);
  });

  expect(updateDataMask).toHaveBeenCalledTimes(1);
  expect(screen.getByRole('dialog', { hidden: true })).not.toBeVisible();
  updateDataMask.mockRestore();
});
