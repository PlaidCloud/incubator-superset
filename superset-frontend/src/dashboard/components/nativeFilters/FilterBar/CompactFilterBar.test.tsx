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
import * as chartCustomizationActions from 'src/dashboard/actions/chartCustomizationActions';
import FilterBar from '.';

jest.useFakeTimers();

const PENDING_CUSTOMIZATION_ID = 'CHART_CUSTOMIZATION-pending';

jest.mock('./FilterControls/FilterControls', () => ({
  __esModule: true,
  default: ({
    orientation,
    onFilterSelectionChange,
    onPendingCustomizationDataMaskChange,
    dataMaskSelected,
  }: {
    orientation: string;
    onFilterSelectionChange: (filter: object, dataMask: object) => void;
    onPendingCustomizationDataMaskChange: (
      id: string,
      dataMask: object,
    ) => void;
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
      <button
        type="button"
        onClick={() =>
          onPendingCustomizationDataMaskChange(PENDING_CUSTOMIZATION_ID, {
            filterState: { value: ['country'] },
          })
        }
      >
        Pick customization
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

const rangeFilter = {
  ...regionFilter,
  id: 'NATIVE_FILTER-range',
  name: 'Amount',
  filterType: 'filter_range',
};

const savedCustomization = {
  id: 'CHART_CUSTOMIZATION-saved',
  type: 'CHART_CUSTOMIZATION',
  name: 'Group by',
  filterType: 'chart_customization_dynamic_group_by',
  targets: [{ datasetId: 7 }],
  scope: { rootPath: ['ROOT_ID'], excluded: [] },
  chartsInScope: [],
  tabsInScope: [],
  controlValues: {},
  defaultDataMask: {},
  description: '',
};

function renderCompact(
  appliedValue?: unknown,
  {
    filter = regionFilter,
    dashboardInfo = {},
    dataMask = {},
  }: {
    filter?: typeof regionFilter | null;
    dashboardInfo?: object;
    dataMask?: object;
  } = {},
) {
  const filters = filter ? { [filter.id]: filter } : {};
  const initialState = {
    ...stateWithoutNativeFilters,
    dashboardInfo: {
      id: 1,
      dash_edit_perm: true,
      filterBarOrientation: FilterBarOrientation.Horizontal,
      metadata: { native_filter_configuration: Object.values(filters) },
      ...dashboardInfo,
    },
    dashboardState: {
      ...stateWithoutNativeFilters.dashboardState,
      activeTabs: ['ROOT_ID'],
    },
    dataMask: {
      ...(filter && {
        [filter.id]: {
          id: filter.id,
          filterState: { value: appliedValue },
          extraFormData: {},
        },
      }),
      ...dataMask,
    },
    nativeFilters: { filters, filtersState: {} },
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

test('the count badge ignores a range filter that was cleared', async () => {
  renderCompact([1, 5], { filter: rangeFilter });
  expect(screen.getByTitle('1')).toBeInTheDocument();
  await openSheet();

  await act(async () => {
    userEvent.click(screen.getByText('Clear all'));
  });

  expect(screen.queryByTitle('1')).not.toBeInTheDocument();
});

test('a sheet without filters shows the empty message', async () => {
  renderCompact(undefined, { filter: null });
  await openSheet();

  expect(
    screen.getByText('No global filters are currently added'),
  ).toBeInTheDocument();
});

const escapeSheet = async () => {
  await act(async () => {
    fireEvent.keyDown(screen.getByRole('dialog'), {
      key: 'Escape',
      keyCode: 27,
    });
    jest.advanceTimersByTime(500);
  });
};

// Returns the ids of the data masks dispatched by Apply.
const pickWestAndApply = async (
  updateDataMask: jest.SpyInstance,
): Promise<string[]> => {
  await act(async () => {
    userEvent.click(screen.getByText('Pick West'));
  });
  updateDataMask.mockClear();
  await act(async () => {
    userEvent.click(screen.getByTestId('filter-bar__apply-button'));
  });
  return updateDataMask.mock.calls.map(([id]) => id);
};

test('Escape discards a pending customization selection so Apply does not apply it', async () => {
  const updateDataMask = jest.spyOn(dataMaskActions, 'updateDataMask');
  renderCompact(['East']);
  await openSheet();
  await act(async () => {
    userEvent.click(screen.getByText('Pick customization'));
  });
  await escapeSheet();
  await openSheet();
  const applied = await pickWestAndApply(updateDataMask);

  expect(applied).toEqual(['NATIVE_FILTER-region']);
  updateDataMask.mockRestore();
});

test('Escape discards pending chart customizations so Apply does not save them', async () => {
  const updateDataMask = jest.spyOn(dataMaskActions, 'updateDataMask');
  const save = jest
    .spyOn(chartCustomizationActions, 'saveChartCustomization')
    .mockReturnValue((() => Promise.resolve()) as never);
  renderCompact(['East'], {
    dashboardInfo: {
      pendingChartCustomizations: {
        [savedCustomization.id]: savedCustomization,
      },
    },
  });
  await openSheet();
  await escapeSheet();
  await openSheet();
  const applied = await pickWestAndApply(updateDataMask);

  expect(applied).toEqual(['NATIVE_FILTER-region']);
  expect(save).not.toHaveBeenCalled();
  save.mockRestore();
  updateDataMask.mockRestore();
});

test('Clear all then Escape leaves the saved customizations alone on a later Apply', async () => {
  const save = jest
    .spyOn(chartCustomizationActions, 'saveChartCustomization')
    .mockReturnValue((() => Promise.resolve()) as never);
  const removeDataMask = jest.spyOn(dataMaskActions, 'removeDataMask');
  const updateDataMask = jest.spyOn(dataMaskActions, 'updateDataMask');
  renderCompact(['East'], {
    dashboardInfo: {
      metadata: {
        native_filter_configuration: [regionFilter],
        chart_customization_config: [savedCustomization],
      },
    },
    dataMask: {
      [savedCustomization.id]: {
        id: savedCustomization.id,
        filterState: { value: ['country'] },
        extraFormData: {},
      },
    },
  });
  await openSheet();
  await act(async () => {
    userEvent.click(screen.getByText('Clear all'));
  });
  await escapeSheet();
  await openSheet();
  await pickWestAndApply(updateDataMask);

  const customizationMasks = updateDataMask.mock.calls
    .filter(([id]) => id === savedCustomization.id)
    .map(([, mask]) => mask.filterState.value);
  expect(customizationMasks).not.toContainEqual(null);
  expect(save).not.toHaveBeenCalled();
  expect(removeDataMask).not.toHaveBeenCalled();
  save.mockRestore();
  removeDataMask.mockRestore();
  updateDataMask.mockRestore();
});
