# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""order_by on table and bar chart configs: form_data mapping, the query and
sort it produces, and how update_chart treats saved params."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any
from unittest.mock import Mock, patch

import pytest
from pydantic import ValidationError
from pytest_mock import MockerFixture
from sqlalchemy import create_engine
from sqlalchemy.orm.session import Session
from sqlalchemy.pool import StaticPool

from superset.mcp_service.chart.chart_utils import map_table_config, map_xy_config
from superset.mcp_service.chart.schemas import (
    TableChartConfig,
    UpdateChartRequest,
    XYChartConfig,
)
from superset.mcp_service.chart.tool.update_chart import (
    _build_preview_form_data,
    _build_update_payload,
)
from superset.utils import json

SUM_AMOUNT = "SUM(amount)"


def _table(**kwargs: Any) -> TableChartConfig:
    return TableChartConfig.model_validate(
        {
            "columns": [
                {"name": "region"},
                {"name": "amount", "aggregate": "SUM"},
                {"name": "qty", "aggregate": "MAX", "label": "Max qty"},
            ],
            **kwargs,
        }
    )


def _bar(**kwargs: Any) -> XYChartConfig:
    return XYChartConfig.model_validate(
        {
            "x": {"name": "region"},
            "y": [{"name": "amount", "aggregate": "SUM"}],
            "kind": "bar",
            **kwargs,
        }
    )


class TestTableOrderBy:
    def test_metric_sort_maps_to_timeseries_limit_metric(self) -> None:
        form_data = map_table_config(
            _table(order_by={"column": "amount", "direction": "desc"}, row_limit=10)
        )
        assert form_data["timeseries_limit_metric"]["label"] == SUM_AMOUNT
        assert form_data["order_desc"] is True
        assert form_data["row_limit"] == 10
        assert "order_by_cols" not in form_data
        assert "_mcp_warnings" not in form_data

    def test_metric_sort_matches_label_and_label_asc(self) -> None:
        form_data = map_table_config(
            _table(order_by={"column": "Max qty", "direction": "asc"})
        )
        assert form_data["timeseries_limit_metric"]["label"] == "Max qty"
        assert form_data["order_desc"] is False

    def test_saved_metric_sort_uses_metric_name(self) -> None:
        config = TableChartConfig.model_validate(
            {
                "columns": [
                    {"name": "region"},
                    {"name": "revenue", "saved_metric": True},
                ],
                "order_by": {"column": "revenue"},
            }
        )
        assert map_table_config(config)["timeseries_limit_metric"] == "revenue"

    def test_raw_table_group_column_sort_is_order_by_cols_pair(self) -> None:
        config = TableChartConfig.model_validate(
            {
                "columns": [{"name": "region"}, {"name": "qty"}],
                "order_by": {"column": "qty", "direction": "desc"},
            }
        )
        form_data = map_table_config(config)
        assert form_data["order_by_cols"] == ['["qty", false]']
        assert "timeseries_limit_metric" not in form_data

    def test_aggregate_group_column_sort_warns_it_is_ignored(self) -> None:
        form_data = map_table_config(
            _table(order_by={"column": "region", "direction": "asc"})
        )
        assert form_data["order_by_cols"] == ['["region", true]']
        assert "sorts aggregate tables by a metric" in form_data["_mcp_warnings"][0]

    def test_unknown_column_is_refused(self) -> None:
        with pytest.raises(ValueError, match="'nope' is not in this chart"):
            map_table_config(_table(order_by={"column": "nope"}))

    def test_without_order_by_form_data_is_unchanged(self) -> None:
        form_data = map_table_config(_table(row_limit=25))
        assert not {"timeseries_limit_metric", "order_by_cols"} & form_data.keys()
        assert "order_desc" not in form_data
        assert form_data["row_limit"] == 25

    def test_list_order_by_is_still_the_sort_by_alias(self) -> None:
        assert _table(order_by=["region"]).sort_by == ["region"]

    def test_unknown_order_by_key_is_refused(self) -> None:
        with pytest.raises(ValidationError):
            _table(order_by={"column": "amount", "dir": "asc"})

    def test_raw_table_sorts_by_a_column_that_carries_an_aggregate(self) -> None:
        """Raw mode displays aggregate columns as plain columns."""
        form_data = map_table_config(
            _table(query_mode="raw", order_by={"column": "amount", "direction": "asc"})
        )
        assert form_data["order_by_cols"] == ['["amount", true]']
        assert "timeseries_limit_metric" not in form_data
        assert "_mcp_warnings" not in form_data


@pytest.fixture(autouse=True)
def non_temporal_x():
    with patch(
        "superset.mcp_service.chart.chart_utils.is_column_truly_temporal",
        return_value=False,
    ):
        yield


class TestBarOrderBy:
    def test_metric_sort(self) -> None:
        form_data = map_xy_config(
            _bar(order_by={"column": "amount", "direction": "desc"}, row_limit=5)
        )
        assert form_data["x_axis_sort"] == SUM_AMOUNT
        assert form_data["x_axis_sort_asc"] is False
        assert form_data["row_limit"] == 5

    def test_x_column_sort(self) -> None:
        form_data = map_xy_config(
            _bar(order_by={"column": "region", "direction": "asc"})
        )
        assert form_data["x_axis_sort"] == "region"
        assert form_data["x_axis_sort_asc"] is True

    def test_unknown_column_is_refused(self) -> None:
        with pytest.raises(ValueError, match="'nope' is not in this chart"):
            map_xy_config(_bar(order_by={"column": "nope"}))

    def test_line_chart_warns_and_sets_nothing(self) -> None:
        form_data = map_xy_config(_bar(kind="line", order_by={"column": "amount"}))
        assert "x_axis_sort" not in form_data
        assert "only applies to bar" in form_data["_mcp_warnings"][0]

    def test_group_by_warns(self) -> None:
        form_data = map_xy_config(
            _bar(group_by=["segment"], order_by={"column": "amount"})
        )
        assert "no effect with group_by" in form_data["_mcp_warnings"][-1]

    @pytest.mark.parametrize(
        "order_by",
        [
            {"column": "amount", "direction": "asc"},
            {"column": "region", "direction": "asc"},
            {"column": "region", "direction": "desc"},
        ],
    )
    def test_limited_non_metric_desc_sort_warns_about_cut(
        self, order_by: dict[str, str]
    ) -> None:
        form_data = map_xy_config(_bar(order_by=order_by, row_limit=5))
        assert "cut to row_limit by descending metric" in form_data["_mcp_warnings"][0]

    def test_metric_desc_or_default_limit_has_no_cut_warning(self) -> None:
        desc = map_xy_config(
            _bar(order_by={"column": "amount", "direction": "desc"}, row_limit=5)
        )
        unlimited = map_xy_config(
            _bar(order_by={"column": "amount", "direction": "asc"})
        )
        assert "_mcp_warnings" not in desc
        assert "_mcp_warnings" not in unlimited

    def test_without_order_by_form_data_is_unchanged(self) -> None:
        form_data = map_xy_config(_bar())
        assert "x_axis_sort" not in form_data
        assert "x_axis_sort_asc" not in form_data
        assert "_mcp_warnings" not in form_data

    def test_y_without_aggregate_is_sortable_by_name_and_label(self) -> None:
        """map_xy_config turns every y into a SUM metric."""
        for column in ("amount", SUM_AMOUNT):
            form_data = map_xy_config(
                _bar(y=[{"name": "amount"}], order_by={"column": column})
            )
            assert form_data["x_axis_sort"] == SUM_AMOUNT

    def test_group_by_equal_to_x_is_not_a_group_by(self) -> None:
        """Superset only sees group_by entries that differ from x."""
        form_data = map_xy_config(
            _bar(group_by=["region"], order_by={"column": "amount"})
        )
        assert form_data["x_axis_sort"] == SUM_AMOUNT
        assert "_mcp_warnings" not in form_data


@pytest.fixture
def sales_table(mocker: MockerFixture, session: Session) -> Any:
    """A SqlaTable over a real sqlite table with six regions."""
    from superset.connectors.sqla.models import SqlaTable, TableColumn
    from superset.models.core import Database

    SqlaTable.metadata.create_all(session.get_bind())
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    connection = engine.raw_connection()
    connection.execute("CREATE TABLE sales (region TEXT, amount INTEGER, qty INTEGER)")
    rows = [
        ("east", 10, 1),
        ("east", 15, 2),
        ("west", 90, 3),
        ("north", 40, 4),
        ("north", 5, 5),
        ("south", 70, 6),
        ("central", 20, 7),
        ("pacific", 1, 8),
    ]
    connection.executemany("INSERT INTO sales VALUES (?, ?, ?)", rows)
    connection.commit()

    database = Database(database_name="db", sqlalchemy_uri="sqlite://")

    @contextmanager
    def mock_get_sqla_engine(catalog=None, schema=None, **kwargs):
        yield engine

    mocker.patch.object(database, "get_sqla_engine", new=mock_get_sqla_engine)
    return SqlaTable(
        database=database,
        schema=None,
        table_name="sales",
        columns=[
            TableColumn(column_name="region", type="TEXT"),
            TableColumn(column_name="amount", type="INTEGER"),
            TableColumn(column_name="qty", type="INTEGER"),
        ],
    )


def _query_object(table: Any, form_data: dict[str, Any]) -> dict[str, Any]:
    """The query the table plugin's buildQuery sends for aggregate form_data
    (plugin-chart-table/src/buildQuery.ts: orderby = [[timeseries_limit_metric,
    !order_desc]] when set, else first metric descending)."""
    metrics = form_data["metrics"]
    sort_metric = form_data.get("timeseries_limit_metric")
    orderby = (
        [[sort_metric, not form_data.get("order_desc", False)]]
        if sort_metric
        else [[metrics[0], False]]
    )
    return {
        "columns": form_data["groupby"],
        "metrics": metrics,
        "orderby": orderby,
        "row_limit": form_data["row_limit"],
        "is_timeseries": False,
        "filter": [],
        "extras": {},
        "from_dttm": None,
        "to_dttm": None,
    }


def test_table_form_data_yields_top_n_sorted_query(sales_table: Any) -> None:
    form_data = map_table_config(
        TableChartConfig.model_validate(
            {
                "columns": [
                    {"name": "region"},
                    {"name": "amount", "aggregate": "SUM"},
                    {"name": "qty", "aggregate": "MAX"},
                ],
                "order_by": {"column": "qty", "direction": "desc"},
                "row_limit": 3,
            }
        )
    )
    result = sales_table.query(_query_object(sales_table, form_data))

    assert 'ORDER BY "MAX(qty)" DESC' in result.query
    assert "LIMIT 3" in result.query
    assert result.df["region"].tolist() == ["pacific", "central", "south"]


def test_table_form_data_ascending_bottom_n(sales_table: Any) -> None:
    form_data = map_table_config(
        TableChartConfig.model_validate(
            {
                "columns": [
                    {"name": "region"},
                    {"name": "amount", "aggregate": "SUM"},
                ],
                "order_by": {"column": "amount", "direction": "asc"},
                "row_limit": 2,
            }
        )
    )
    result = sales_table.query(_query_object(sales_table, form_data))

    assert "LIMIT 2" in result.query
    assert result.df["region"].tolist() == ["pacific", "central"]


@pytest.mark.parametrize(
    "direction, regions",
    [
        ("desc", ["west", "south", "north", "east"]),
        ("asc", ["east", "north", "south", "west"]),
    ],
)
def test_bar_form_data_sorts_the_top_n_cut_not_bottom_n(
    sales_table: Any, direction: str, regions: list[str]
) -> None:
    """x_axis_sort is applied by the bar chart's sort post-processing
    (superset-ui-chart-controls sortOperator): sort by the metric label. The
    query's own row_limit cuts by descending metric first, so asc re-orders the
    TOP-N bars; it is not a bottom-N (order_by warns about this)."""
    from superset.utils.pandas_postprocessing import sort

    form_data = map_xy_config(
        _bar(order_by={"column": "amount", "direction": direction}, row_limit=4)
    )
    query = {
        "columns": [form_data["x_axis"]],
        "metrics": form_data["metrics"],
        "orderby": [[form_data["metrics"][0], False]],
        "row_limit": form_data["row_limit"],
        "is_timeseries": False,
        "filter": [],
        "extras": {},
        "from_dttm": None,
        "to_dttm": None,
    }
    df = sales_table.query(query).df.sample(frac=1, random_state=1)
    df = sort(df, by=form_data["x_axis_sort"], ascending=form_data["x_axis_sort_asc"])

    assert df["region"].tolist() == regions


def _chart(params: dict[str, Any]) -> Mock:
    chart = Mock()
    chart.id = 7
    chart.datasource_id = 1
    chart.slice_name = "Top"
    chart.params = json.dumps(params)
    return chart


SAVED = {
    "viz_type": "table",
    "timeseries_limit_metric": "revenue",
    "order_desc": True,
    "row_limit": 10,
}


def test_update_with_config_replaces_saved_params() -> None:
    """The saved update replaces params with the new config's form_data: a saved
    sort and row_limit are lost unless the caller sends them again."""
    request = UpdateChartRequest(
        identifier=7,
        config=_table(),
    )
    payload = _build_update_payload(request, _chart(SAVED))

    params = json.loads(payload["params"])
    assert "timeseries_limit_metric" not in params
    assert params["row_limit"] == 1000


def test_update_resending_order_by_and_limit_keeps_the_sort() -> None:
    request = UpdateChartRequest(
        identifier=7,
        config=_table(order_by={"column": "amount"}, row_limit=10),
    )
    params = json.loads(_build_update_payload(request, _chart(SAVED))["params"])
    assert params["timeseries_limit_metric"]["label"] == SUM_AMOUNT
    assert params["row_limit"] == 10


def test_name_only_update_keeps_saved_params() -> None:
    request = UpdateChartRequest(identifier=7, chart_name="Renamed")
    assert _build_update_payload(request, _chart(SAVED)) == {"slice_name": "Renamed"}


def test_preview_update_merges_with_saved_params() -> None:
    """Unlike the saved update, the preview merges the saved form_data."""
    request = UpdateChartRequest(identifier=7, config=_table())
    merged = _build_preview_form_data(request, _chart(SAVED))

    assert merged["timeseries_limit_metric"] == "revenue"
    assert merged["row_limit"] == 1000
