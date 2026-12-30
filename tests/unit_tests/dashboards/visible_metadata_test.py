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
"""Two databases share a dashboard, and the user can only read the first."""

from collections.abc import Callable
from typing import Any

import pytest
from pytest_mock import MockerFixture
from sqlalchemy.orm.session import Session

from superset import security_manager
from superset.utils import json

SALES, CREDIT = 1, 2
SALES_CHART, CREDIT_CHART = 10, 20
SHARED, CREDIT_ONLY = 1, 2

EVERYWHERE = {"rootPath": ["ROOT_ID"], "excluded": []}


def control(control_id: str, dataset_id: int, column: str, **kwargs: Any) -> Any:
    return {
        "id": control_id,
        "type": "NATIVE_FILTER",
        "targets": [{"datasetId": dataset_id, "column": {"name": column}}],
        "defaultDataMask": {},
        "scope": EVERYWHERE,
        **kwargs,
    }


def default(column: str, value: str) -> dict[str, Any]:
    chosen = {"filters": [{"col": column, "op": "IN", "val": [value]}]}
    return {"extraFormData": chosen, "filterState": {}}


CHOICES = {
    "adhoc_filters": [{"subject": "rating", "comparator": "B-"}],
    "sortMetric": "exposure",
}
BY_LIMIT = control(
    "by-limit",
    CREDIT,
    "credit_limit",
    defaultDataMask=default("credit_limit", "90000"),
)
BY_CREDIT_REGION = control(
    "by-credit-region",
    CREDIT,
    "region",
    defaultDataMask=default("region", "EMEA"),
    controlValues={"multiSelect": True, "sortMetric": "exposure"},
    scope={"rootPath": ["TABS-1"], "excluded": []},
    **CHOICES,
)
SEEN_BY_CREDIT_REGION = {
    **{k: v for k, v in BY_CREDIT_REGION.items() if k not in CHOICES},
    "controlValues": {"multiSelect": True},
}
FILTERS = [
    BY_LIMIT,
    control("by-region", SALES, "region", **CHOICES),
    control("no-default", CREDIT, "region"),
    {"id": "divider", "type": "DIVIDER"},
    BY_CREDIT_REGION,
    control(
        "excluded",
        CREDIT,
        "region",
        defaultDataMask=default("region", "APAC"),
        scope={"rootPath": ["ROOT_ID"], "excluded": [SALES_CHART]},
    ),
    control(
        "other-tab",
        CREDIT,
        "region",
        defaultDataMask=default("region", "LATAM"),
        scope={"rootPath": ["TAB-credit"], "excluded": []},
    ),
    {"id": "time", "type": "NATIVE_FILTER", "targets": [{}], "scope": EVERYWHERE},
]
SEEN = ["by-region", "divider", "by-credit-region", "time"]


def chart_node(chart_id: int, **names: str) -> dict[str, Any]:
    return {
        "id": f"CHART-{chart_id}",
        "type": "CHART",
        "children": [],
        "meta": {"chartId": chart_id, "width": 4, "height": 50, **names},
    }


LAYOUT = {
    "DASHBOARD_VERSION_KEY": "v2",
    "ROOT_ID": {"id": "ROOT_ID", "type": "ROOT", "children": ["TABS-1"]},
    "TABS-1": {
        "id": "TABS-1",
        "type": "TABS",
        "children": ["TAB-sales", "TAB-credit"],
        "meta": {},
    },
    "TAB-sales": {
        "id": "TAB-sales",
        "type": "TAB",
        "children": ["CHART-10"],
        "meta": {"text": "Sales"},
    },
    "TAB-credit": {
        "id": "TAB-credit",
        "type": "TAB",
        "children": ["CHART-20"],
        "meta": {"text": "Credit"},
    },
    "CHART-10": chart_node(SALES_CHART, sliceName="Sales by region"),
    "CHART-20": chart_node(
        CREDIT_CHART, sliceName="Limits", sliceNameOverride="Limits by customer"
    ),
}
SEEN_LAYOUT = {**LAYOUT, "CHART-20": chart_node(CREDIT_CHART)}

METADATA = {
    "color_scheme": "supersetColors",
    "native_filter_configuration": FILTERS,
    "chart_customization_config": [
        control("group-by", CREDIT, "customer", type="CHART_CUSTOMIZATION"),
        control("group-sales-by", SALES, "region", type="CHART_CUSTOMIZATION"),
    ],
    "default_filters": '{"10": {"region": ["EMEA"]}, "20": {"customer": ["Acme"]}}',
    "filter_scopes": {"10": {"region": {}}, "20": {"customer": {}}},
}


@pytest.fixture
def dashboard(session: Session, mocker: MockerFixture) -> Any:
    from flask_appbuilder.security.sqla.models import User

    from superset.charts.api import ChartRestApi
    from superset.connectors.sqla.models import SqlaTable, TableColumn
    from superset.models.core import Database
    from superset.models.dashboard import Dashboard
    from superset.models.slice import Slice

    Dashboard.metadata.create_all(session.get_bind())
    charts = []
    for dataset_id, chart_id, name, columns in (
        (SALES, SALES_CHART, "Sales by region", ["region", "amount"]),
        (CREDIT, CREDIT_CHART, "Limits", ["region", "customer", "credit_limit"]),
    ):
        database = Database(
            id=dataset_id, database_name=f"db{dataset_id}", sqlalchemy_uri="sqlite://"
        )
        dataset = SqlaTable(
            id=dataset_id,
            table_name=f"table{dataset_id}",
            database=database,
            columns=[TableColumn(column_name=column) for column in columns],
        )
        chart = Slice(
            id=chart_id,
            slice_name=name,
            datasource_id=dataset_id,
            datasource_type="table",
            viz_type="table",
            params="{}",
        )
        session.add_all([database, dataset, chart])
        charts.append(chart)
    shared = Dashboard(
        id=SHARED,
        dashboard_title="Sales and credit",
        published=True,
        slices=charts,
        json_metadata=json.dumps(METADATA),
        position_json=json.dumps(LAYOUT),
    )
    credit = Dashboard(
        id=CREDIT_ONLY,
        dashboard_title="Credit",
        published=True,
        slices=[charts[1]],
        json_metadata=json.dumps(METADATA),
    )
    user = User(
        id=1, first_name="Ann", last_name="Lee", username="ann", email="ann@example.com"
    )
    session.add_all([shared, credit, user])
    session.commit()

    mocker.patch("flask_login.utils._get_user", return_value=user)
    mocker.patch.object(ChartRestApi.datamodel, "_session", session)
    for name, value in (
        ("get_accessible_databases", [SALES]),
        ("user_view_menu_names", set()),
        ("can_access_all_datasources", False),
        ("is_admin", False),
        ("is_guest_user", False),
        ("raise_for_ownership", None),
    ):
        mocker.patch.object(security_manager, name, return_value=value)
    mocker.patch.object(
        security_manager,
        "can_access_datasource",
        side_effect=lambda dataset: dataset.database_id == SALES,
    )
    return shared


@pytest.fixture
def api(client: Any, full_api_access: None, dashboard: Any) -> Callable[..., Any]:
    def call(method: str, path: str, **kwargs: Any) -> Any:
        response = getattr(client, method)(f"/api/v1/{path}", **kwargs)
        assert response.status_code == 200, response.json
        return response.json

    return call


def ids(controls: list[dict[str, Any]]) -> list[str]:
    return [item["id"] for item in controls]


def stored(dashboard: Any) -> dict[str, Any]:
    return json.loads(dashboard.json_metadata)


def test_a_viewer_gets_the_filters_on_what_they_can_read(api: Any) -> None:
    result = api("get", f"dashboard/{SHARED}")["result"]

    metadata = json.loads(result["json_metadata"])
    filters = {item["id"]: item for item in metadata["native_filter_configuration"]}
    assert list(filters) == SEEN
    assert filters["by-region"] == FILTERS[1]
    assert ids(metadata["chart_customization_config"]) == ["group-sales-by"]
    assert metadata["color_scheme"] == "supersetColors"


def test_a_filter_that_acts_on_a_chart_the_viewer_sees_keeps_its_default(
    api: Any,
) -> None:
    result = api("get", f"dashboard/{SHARED}")["result"]

    metadata = json.loads(result["json_metadata"])
    assert SEEN_BY_CREDIT_REGION in metadata["native_filter_configuration"]


def test_a_viewer_gets_the_layout_without_the_names_of_other_charts(api: Any) -> None:
    result = api("get", f"dashboard/{SHARED}")["result"]

    assert json.loads(result["position_json"]) == SEEN_LAYOUT
    assert result["charts"] == ["Sales by region"]


def test_a_viewer_gets_the_settings_of_filter_boxes_they_see(api: Any) -> None:
    metadata = json.loads(api("get", f"dashboard/{SHARED}")["result"]["json_metadata"])

    assert json.loads(metadata["default_filters"]) == {"10": {"region": ["EMEA"]}}
    assert metadata["filter_scopes"] == {"10": {"region": {}}}


def test_the_tabs_come_with_the_same_filters(api: Any) -> None:
    result = api("get", f"dashboard/{SHARED}/tabs")["result"]

    assert ids(result["native_filters"]["all"]) == SEEN
    assert SEEN_BY_CREDIT_REGION in result["native_filters"]["all"]


def test_an_answer_of_chosen_columns_gains_none(api: Any) -> None:
    result = api("get", f"dashboard/{SHARED}?q=(columns:!(id,position_json))")["result"]

    assert set(result) == {"id", "position_json"}


def test_an_admin_gets_and_saves_everything(
    api: Any, dashboard: Any, mocker: MockerFixture
) -> None:
    mocker.patch.object(security_manager, "is_admin", return_value=True)
    layout = {**LAYOUT, "CHART-30": chart_node(30, sliceName="Deleted since")}
    dashboard.position_json = json.dumps(layout)

    result = api("get", f"dashboard/{SHARED}")["result"]
    assert json.loads(result["json_metadata"]) == METADATA
    assert json.loads(result["position_json"]) == layout
    assert result["charts"] == ["Sales by region", "Limits"]

    api("put", f"dashboard/{SHARED}/filters", json={"deleted": ["no-default"]})
    assert "no-default" not in ids(stored(dashboard)["native_filter_configuration"])


@pytest.mark.parametrize("flag", ["DASHBOARD_RBAC", "EMBEDDED_SUPERSET"])
def test_a_filter_on_a_dataset_without_a_chart_is_shown_to_whom_it_answers(
    api: Any, dashboard: Any, mocker: MockerFixture, flag: str
) -> None:
    """Both let their users list a filter's values, whatever the charts are on."""
    from flask_appbuilder.security.sqla.models import Role

    role = Role(id=5, name="Finance")
    dashboard.roles = [role]
    dashboard.slices = [chart for chart in dashboard.slices if chart.id == SALES_CHART]
    mocker.patch("superset.is_feature_enabled", side_effect=lambda name: name == flag)
    mocker.patch.object(security_manager, "get_user_roles", return_value=[role])
    mocker.patch.object(
        security_manager, "is_guest_user", return_value=flag == "EMBEDDED_SUPERSET"
    )
    mocker.patch.object(security_manager, "has_guest_access", return_value=True)
    mocker.patch(
        "superset.dashboards.api.DashboardDAO.get_by_id_or_slug", return_value=dashboard
    )

    result = api("get", f"dashboard/{SHARED}")["result"]

    metadata = json.loads(result["json_metadata"])
    assert metadata["native_filter_configuration"] == FILTERS


def test_a_save_keeps_what_the_editor_did_not_get(api: Any, dashboard: Any) -> None:
    result = api("get", f"dashboard/{SHARED}")["result"]
    metadata = json.loads(result["json_metadata"])
    metadata["color_scheme"] = "bnbColors"
    for item in metadata["native_filter_configuration"]:
        if item["id"] in ("by-region", "by-credit-region"):
            item["name"] = "Renamed"

    answer = api(
        "put",
        f"dashboard/{SHARED}",
        json={
            "json_metadata": json.dumps(metadata),
            "position_json": result["position_json"],
        },
    )

    assert "by-limit" not in json.dumps(answer)
    assert "Limits by customer" not in json.dumps(answer)
    saved = stored(dashboard)
    assert saved["color_scheme"] == "bnbColors"
    assert saved["native_filter_configuration"] == [
        {**item, "name": "Renamed"}
        if item["id"] in ("by-region", "by-credit-region")
        else item
        for item in FILTERS
    ]
    assert saved["chart_customization_config"] == METADATA["chart_customization_config"]
    assert json.loads(dashboard.position_json) == LAYOUT


def test_a_chart_without_details_in_the_layout_is_answered_and_saved(
    api: Any, dashboard: Any
) -> None:
    layout = {**LAYOUT, "CHART-30": {"id": "CHART-30", "type": "CHART"}}
    dashboard.position_json = json.dumps(layout)

    result = api("get", f"dashboard/{SHARED}")["result"]
    assert json.loads(result["position_json"])["CHART-30"] == layout["CHART-30"]

    layout["CHART-20"] = {"id": "CHART-20", "type": "CHART"}
    api("put", f"dashboard/{SHARED}", json={"position_json": json.dumps(layout)})
    assert json.loads(dashboard.position_json)["CHART-20"]["meta"] == {
        "sliceName": "Limits",
        "sliceNameOverride": "Limits by customer",
    }


def test_a_layout_saved_within_the_metadata_keeps_the_names_too(
    api: Any, dashboard: Any
) -> None:
    result = api("get", f"dashboard/{SHARED}")["result"]
    positions = json.loads(result["position_json"])
    positions["CHART-20"]["meta"]["width"] = 12
    metadata = {**json.loads(result["json_metadata"]), "positions": positions}

    api("put", f"dashboard/{SHARED}", json={"json_metadata": json.dumps(metadata)})

    meta = json.loads(dashboard.position_json)["CHART-20"]["meta"]
    assert meta.pop("uuid")
    assert meta == {**LAYOUT["CHART-20"]["meta"], "width": 12}  # type: ignore[index]


def test_what_an_editor_takes_out_of_what_they_got_is_gone(
    api: Any, dashboard: Any
) -> None:
    result = api("get", f"dashboard/{SHARED}")["result"]
    metadata = json.loads(result["json_metadata"])
    metadata["native_filter_configuration"] = []
    layout = json.loads(result["position_json"])
    del layout["CHART-20"]
    layout["TAB-credit"]["children"] = []

    api(
        "put",
        f"dashboard/{SHARED}",
        json={
            "json_metadata": json.dumps(metadata),
            "position_json": json.dumps(layout),
        },
    )

    saved = ids(stored(dashboard)["native_filter_configuration"])
    assert sorted(saved) == ["by-limit", "excluded", "no-default", "other-tab"]
    assert "CHART-20" not in json.loads(dashboard.position_json)


def test_a_save_does_not_stop_reports_on_a_filter_the_editor_did_not_get(
    api: Any, mocker: MockerFixture
) -> None:
    find = mocker.patch(
        "superset.commands.dashboard.update.ReportScheduleDAO.find_by_native_filter_id",
        return_value=[],
    )
    metadata = json.loads(api("get", f"dashboard/{SHARED}")["result"]["json_metadata"])
    metadata["native_filter_configuration"].pop(0)

    api("put", f"dashboard/{SHARED}", json={"json_metadata": json.dumps(metadata)})

    find.assert_called_once_with("by-region")


@pytest.mark.parametrize(
    "path, key, seen",
    [
        ("filters", "native_filter_configuration", SEEN),
        ("chart_customizations", "chart_customization_config", ["group-sales-by"]),
    ],
)
def test_a_change_of_order_keeps_what_the_editor_did_not_get(
    api: Any, dashboard: Any, path: str, key: str, seen: list[str]
) -> None:
    new = {"id": "new", "type": "NATIVE_FILTER", "targets": [{}]}
    wanted = [*reversed(seen), "new"]

    result = api(
        "put",
        f"dashboard/{SHARED}/{path}",
        json={"deleted": [], "modified": [new], "reordered": wanted},
    )["result"]

    assert ids(result) == wanted
    saved = stored(dashboard)[key]
    assert [item["id"] for item in saved if item["id"] in wanted] == wanted
    hidden = [item for item in METADATA[key] if item["id"] not in seen]  # type: ignore[attr-defined]
    assert [item for item in saved if item["id"] not in wanted] == hidden


def test_a_changed_filter_keeps_how_its_values_are_listed(
    api: Any, dashboard: Any
) -> None:
    changed = {**SEEN_BY_CREDIT_REGION, "name": "Region"}

    result = api(
        "put",
        f"dashboard/{SHARED}/filters",
        json={"deleted": [], "modified": [changed], "reordered": []},
    )["result"]

    assert changed in result
    assert {**BY_CREDIT_REGION, "name": "Region"} in stored(dashboard)[
        "native_filter_configuration"
    ]


@pytest.mark.parametrize("dataset", [CREDIT, str(CREDIT), {"value": CREDIT}])
@pytest.mark.parametrize(
    "column, chart_id, is_shown",
    [
        ("region", None, True),
        (["region"], SALES_CHART, True),
        ("region", CREDIT_CHART, False),
        ("customer", None, False),
    ],
)
def test_a_customization_in_the_earlier_format_follows_the_same_rule(
    api: Any, dashboard: Any, dataset: Any, column: Any, chart_id: Any, is_shown: bool
) -> None:
    earlier = {
        "id": "earlier",
        "chartId": chart_id,
        "customization": {
            "dataset": dataset,
            "column": column,
            "sortMetric": "exposure",
            "defaultDataMask": {"filterState": {"value": "region"}},
        },
    }
    dashboard.json_metadata = json.dumps({"chart_customization_config": [earlier]})

    result = api("get", f"dashboard/{SHARED}")["result"]
    metadata = json.loads(result["json_metadata"])
    if is_shown:
        [shown] = metadata["chart_customization_config"]
        assert shown["customization"].keys() == earlier["customization"].keys() - {  # type: ignore[attr-defined]
            "sortMetric"
        }
    else:
        assert metadata["chart_customization_config"] == []

    api("put", f"dashboard/{SHARED}", json={"json_metadata": json.dumps(metadata)})
    assert stored(dashboard)["chart_customization_config"] == [earlier]


@pytest.mark.parametrize(
    "metadata", [None, "{}", '{"native_filter_configuration": null}']
)
def test_a_dashboard_without_filters_or_layout_is_answered_and_saved(
    api: Any, dashboard: Any, metadata: Any
) -> None:
    dashboard.json_metadata, dashboard.position_json = metadata, None

    result = api("get", f"dashboard/{SHARED}")["result"]
    assert not json.loads(result["json_metadata"] or "{}").get(
        "native_filter_configuration"
    )
    assert result["position_json"] is None
    api("put", f"dashboard/{SHARED}", json={"json_metadata": '{"color_scheme": "a"}'})
    assert stored(dashboard)["color_scheme"] == "a"


@pytest.mark.parametrize(
    "serialize", ["dashboard_serializer", "serialize_dashboard_object"]
)
def test_an_ai_client_gets_the_same_filters(
    dashboard: Any, mocker: MockerFixture, serialize: str
) -> None:
    from superset.mcp_service.dashboard import schemas

    mocker.patch(
        "superset.mcp_service.utils.url_utils.get_superset_base_url",
        return_value="http://localhost",
    )

    info = getattr(schemas, serialize)(dashboard)

    assert [item.id for item in info.native_filters] == SEEN


def test_an_ai_client_gets_no_filters_with_a_row_that_has_no_charts(
    mocker: MockerFixture,
) -> None:
    from types import SimpleNamespace

    from superset.mcp_service.dashboard.schemas import serialize_dashboard_object

    mocker.patch(
        "superset.mcp_service.utils.url_utils.get_superset_base_url",
        return_value="http://localhost",
    )
    row = SimpleNamespace(id=SHARED, slug=None, json_metadata=json.dumps(METADATA))

    info = serialize_dashboard_object(row)

    assert info.id == SHARED
    assert info.native_filters == []


def test_explore_names_the_dashboards_the_user_can_open(
    api: Any, chart_on_a_closed_dashboard: None, mocker: MockerFixture
) -> None:
    mocker.patch.object(security_manager, "raise_for_access")

    result = api("get", f"explore/?slice_id={SALES_CHART}")["result"]

    assert result["metadata"]["dashboards"] == [
        {"id": SHARED, "dashboard_title": "Sales and credit"}
    ]


@pytest.fixture
def chart_on_a_closed_dashboard(dashboard: Any) -> None:
    from superset import db
    from superset.models.dashboard import Dashboard

    draft = Dashboard(
        id=3, dashboard_title="Draft", published=False, json_metadata="{}"
    )
    draft.slices = [chart for chart in dashboard.slices if chart.id == SALES_CHART]
    db.session.add(draft)
    db.session.commit()


@pytest.mark.parametrize(
    "path", [f"dataset/{SALES}/related_objects", f"database/{SALES}/related_objects/"]
)
def test_a_dataset_or_database_names_the_dashboards_the_user_can_open(
    api: Any, chart_on_a_closed_dashboard: None, path: str
) -> None:
    """The count stays whole: it is what a delete is confirmed on."""
    result = api("get", path)["dashboards"]

    assert result["count"] == 2
    [named] = result["result"]
    assert named["title"] == "Sales and credit"
    metadata = json.loads(named["json_metadata"])
    assert ids(metadata["native_filter_configuration"]) == SEEN


def test_a_chart_names_the_dashboards_the_user_can_open(
    api: Any, chart_on_a_closed_dashboard: None
) -> None:
    """A save sends the ids back, so the others stay without their names."""
    result = api("get", f"chart/{SALES_CHART}")["result"]["dashboards"]

    named = {dashboard.pop("id"): dashboard for dashboard in result}
    assert named.keys() == {SHARED, 3}
    assert named[3] == {}
    assert named[SHARED]["dashboard_title"] == "Sales and credit"
    metadata = json.loads(named[SHARED]["json_metadata"])
    assert ids(metadata["native_filter_configuration"]) == SEEN


def test_the_list_of_charts_names_the_dashboards_the_user_can_open(
    api: Any, chart_on_a_closed_dashboard: None
) -> None:
    [chart] = api("get", "chart/")["result"]

    assert chart["dashboards"] == [
        {"id": SHARED, "dashboard_title": "Sales and credit"}
    ]


def test_a_database_names_the_charts_the_user_can_see(api: Any) -> None:
    [seen] = api("get", f"database/{SALES}/related_objects/")["charts"]["result"]
    assert seen["slice_name"] == "Sales by region"

    result = api("get", f"database/{CREDIT}/related_objects/")["charts"]
    assert result == {"count": 1, "result": []}


def test_a_list_of_charts_without_dashboards_is_left_as_it_is(api: Any) -> None:
    [chart] = api("get", "chart/?q=(columns:!(slice_name))")["result"]

    assert chart == {"slice_name": "Sales by region"}
