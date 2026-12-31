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


LAYOUT: dict[str, Any] = {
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


def test_an_admin_can_take_the_names_out_of_the_layout(
    api: Any, dashboard: Any, mocker: MockerFixture
) -> None:
    mocker.patch.object(security_manager, "is_admin", return_value=True)
    deleted = chart_node(30, sliceName="Deleted since")
    dashboard.position_json = json.dumps({**LAYOUT, "CHART-30": deleted})

    layout = {**SEEN_LAYOUT, "CHART-30": chart_node(30)}
    api("put", f"dashboard/{SHARED}", json={"position_json": json.dumps(layout)})

    assert json.loads(dashboard.position_json) == layout


def test_only_a_chart_in_the_layout_places_a_chart(api: Any, dashboard: Any) -> None:
    text = {"id": "MARKDOWN-1", "type": "MARKDOWN", "meta": {"chartId": SALES_CHART}}
    credit = {**LAYOUT["TAB-credit"], "children": ["CHART-20", "MARKDOWN-1"]}
    layout = {**LAYOUT, "TAB-credit": credit, "MARKDOWN-1": text}
    dashboard.position_json = json.dumps(layout)

    result = api("get", f"dashboard/{SHARED}")["result"]

    metadata = json.loads(result["json_metadata"])
    assert ids(metadata["native_filter_configuration"]) == SEEN


def test_an_old_copy_of_the_layout_in_the_metadata_is_left_out(
    api: Any, dashboard: Any
) -> None:
    dashboard.json_metadata = json.dumps({**METADATA, "positions": LAYOUT})

    result = api("get", f"dashboard/{SHARED}")["result"]

    assert json.loads(result["json_metadata"]).keys() == METADATA.keys()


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

    answered = json.loads(answer["result"]["json_metadata"])
    assert ids(answered["native_filter_configuration"]) == SEEN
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
    assert json.loads(dashboard.position_json) == layout


@pytest.mark.parametrize(
    "changed",
    [
        {"meta": {"chartId": SALES_CHART}},
        {"meta": {"chartId": 30}},
        {"type": "MARKDOWN"},
        {"meta": {}},
        {"meta": None},
    ],
)
def test_a_node_that_no_longer_holds_an_unseen_chart_gets_none_of_its_names(
    api: Any, dashboard: Any, changed: dict[str, Any]
) -> None:
    layout = json.loads(api("get", f"dashboard/{SHARED}")["result"]["position_json"])
    layout["CHART-20"].update(changed)

    api("put", f"dashboard/{SHARED}", json={"position_json": json.dumps(layout)})

    assert json.loads(dashboard.position_json) == layout


def test_a_name_the_editor_gives_an_unseen_chart_is_kept(
    api: Any, dashboard: Any
) -> None:
    layout = json.loads(api("get", f"dashboard/{SHARED}")["result"]["position_json"])
    layout["CHART-20"]["meta"]["sliceNameOverride"] = "Credit"

    api("put", f"dashboard/{SHARED}", json={"position_json": json.dumps(layout)})

    meta = json.loads(dashboard.position_json)["CHART-20"]["meta"]
    assert (meta["sliceName"], meta["sliceNameOverride"]) == ("Limits", "Credit")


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
    assert meta == {**LAYOUT["CHART-20"]["meta"], "width": 12}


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
    closed = ["by-credit-region", "by-limit", "excluded", "no-default", "other-tab"]
    assert sorted(saved) == closed
    assert "CHART-20" not in json.loads(dashboard.position_json)


def test_only_a_filter_the_editor_got_can_be_deleted(
    api: Any, dashboard: Any, caplog: pytest.LogCaptureFixture
) -> None:
    everything = [item["id"] for item in FILTERS]

    with caplog.at_level("INFO", logger="superset.dashboards.visible_metadata"):
        api("put", f"dashboard/{SHARED}/filters", json={"deleted": everything})

    saved = ids(stored(dashboard)["native_filter_configuration"])
    assert sorted(saved) == ["by-limit", "excluded", "no-default", "other-tab"]
    assert (
        "Dashboard 1 keeps its stored filters "
        "['by-limit', 'no-default', 'excluded', 'other-tab']" in caplog.text
    )


STUB = control(
    "by-limit",
    SALES,
    "region",
    customization={"defaultDataMask": default("region", "EMEA")},
)


@pytest.mark.parametrize("sent", [STUB, {"id": "by-limit"}, {**STUB, "targets": []}])
@pytest.mark.parametrize("path", ["filters", "chart_customizations"])
def test_a_filter_the_editor_did_not_get_is_not_changed_by_its_id(
    api: Any,
    dashboard: Any,
    caplog: pytest.LogCaptureFixture,
    path: str,
    sent: dict[str, Any],
) -> None:
    with caplog.at_level("INFO", logger="superset.dashboards.visible_metadata"):
        answer = api("put", f"dashboard/{SHARED}/{path}", json={"modified": [sent]})

    assert "by-limit" not in ids(answer["result"])
    for key in ("native_filter_configuration", "chart_customization_config"):
        assert stored(dashboard)[key] == METADATA[key]
    assert ("['by-limit']" in caplog.text) == (path == "filters")


def test_a_filter_the_editor_did_not_get_is_not_added_to_another_list(
    api: Any, dashboard: Any
) -> None:
    dashboard.json_metadata = json.dumps({"native_filter_configuration": FILTERS})

    path = f"dashboard/{SHARED}/chart_customizations"
    api("put", path, json={"modified": [STUB]})

    assert stored(dashboard) == {
        "native_filter_configuration": FILTERS,
        "chart_customization_config": [],
    }


def test_a_page_cannot_replace_a_filter_the_editor_did_not_get(
    api: Any, dashboard: Any, caplog: pytest.LogCaptureFixture
) -> None:
    metadata = json.loads(api("get", f"dashboard/{SHARED}")["result"]["json_metadata"])
    metadata["native_filter_configuration"] += [STUB, {**STUB, "name": "Twice"}]

    with caplog.at_level("INFO", logger="superset.dashboards.visible_metadata"):
        answer = api(
            "put",
            f"dashboard/{SHARED}",
            json={"json_metadata": json.dumps(metadata)},
        )

    answered = json.loads(answer["result"]["json_metadata"])
    assert ids(answered["native_filter_configuration"]) == SEEN
    saved = stored(dashboard)["native_filter_configuration"]
    assert saved == METADATA["native_filter_configuration"]
    assert "['by-limit']" in caplog.text


def test_an_ordinary_save_logs_no_kept_filter(
    api: Any, caplog: pytest.LogCaptureFixture
) -> None:
    metadata = api("get", f"dashboard/{SHARED}")["result"]["json_metadata"]

    with caplog.at_level("INFO", logger="superset.dashboards.visible_metadata"):
        api("put", f"dashboard/{SHARED}", json={"json_metadata": metadata})
        api("put", f"dashboard/{SHARED}/filters", json={"modified": [FILTERS[1]]})

    assert "keeps its stored filters" not in caplog.text


@pytest.mark.parametrize("duplicate", [False, True])
def test_a_copy_keeps_the_names_of_charts_its_maker_does_not_see(
    api: Any, dashboard: Any, duplicate: bool
) -> None:
    from superset import db
    from superset.models.dashboard import Dashboard

    result = api("get", f"dashboard/{SHARED}")["result"]
    metadata = json.loads(result["json_metadata"])
    metadata["positions"] = json.loads(result["position_json"])

    copied = api(
        "post",
        f"dashboard/{SHARED}/copy/",
        json={
            "dashboard_title": "Copy",
            "duplicate_slices": duplicate,
            "json_metadata": json.dumps(metadata),
        },
    )["result"]

    copy = db.session.get(Dashboard, copied["id"])
    meta = json.loads(copy.position_json)["CHART-20"]["meta"]
    assert (meta["sliceName"], meta["sliceNameOverride"]) == (
        "Limits",
        "Limits by customer",
    )
    assert (meta["chartId"] == CREDIT_CHART) is not duplicate
    assert stored(copy)["native_filter_configuration"] == FILTERS


def test_a_filter_the_editor_starts_to_see_survives_a_save_of_the_older_page(
    api: Any, dashboard: Any, caplog: pytest.LogCaptureFixture
) -> None:
    dashboard.json_metadata = json.dumps(
        {"native_filter_configuration": [BY_CREDIT_REGION]}
    )
    page = {"native_filter_configuration": [], "color_scheme": "bnbColors"}

    with caplog.at_level("INFO", logger="superset.dashboards.visible_metadata"):
        answer = api(
            "put", f"dashboard/{SHARED}", json={"json_metadata": json.dumps(page)}
        )
    assert "['by-credit-region']" in caplog.text
    assert stored(dashboard)["native_filter_configuration"] == [BY_CREDIT_REGION]
    answered = json.loads(answer["result"]["json_metadata"])
    assert answered["native_filter_configuration"] == [SEEN_BY_CREDIT_REGION]

    api("put", f"dashboard/{SHARED}/filters", json={"modified": [], "reordered": ["x"]})
    assert stored(dashboard)["native_filter_configuration"] == [BY_CREDIT_REGION]


@pytest.mark.parametrize(
    "sent, saved",
    [
        (["by-region"], ["by-region", "by-limit"]),
        ([], ["by-limit"]),
        (["by-region", "by-limit"], ["by-region", "by-limit"]),
    ],
)
def test_a_child_filter_keeps_a_parent_the_editor_did_not_get(
    api: Any, dashboard: Any, sent: list[str], saved: list[str]
) -> None:
    """The page takes a parent it doesn't have off the filters it saves."""
    child = control(
        "child", SALES, "region", cascadeParentIds=["by-region", "by-limit", "time"]
    )
    dashboard.json_metadata = json.dumps(
        {"native_filter_configuration": [*FILTERS, child]}
    )

    changed = {**child, "cascadeParentIds": sent, "name": "Renamed"}
    api("put", f"dashboard/{SHARED}/filters", json={"modified": [changed]})

    assert stored(dashboard)["native_filter_configuration"][-1] == {
        **changed,
        "cascadeParentIds": saved,
    }


def test_a_chart_the_editor_does_not_see_keeps_its_cross_filter_scope(
    api: Any, dashboard: Any
) -> None:
    """The page builds these for the charts it got."""
    scopes = {
        str(chart_id): {"id": chart_id, "crossFilters": {"scope": EVERYWHERE}}
        for chart_id in (SALES_CHART, CREDIT_CHART, 30)
    }
    dashboard.json_metadata = json.dumps({"chart_configuration": scopes})
    page = {"chart_configuration": {"10": {"id": 10, "crossFilters": {}}}}

    api("put", f"dashboard/{SHARED}", json={"json_metadata": json.dumps(page)})

    assert stored(dashboard)["chart_configuration"] == {
        "10": {"id": 10, "crossFilters": {}},
        "20": scopes["20"],
    }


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
    hidden = [item for item in METADATA[key] if item["id"] not in seen]
    assert [item for item in saved if item["id"] not in wanted] == hidden


def test_a_changed_filter_keeps_how_its_values_are_listed(
    api: Any, dashboard: Any
) -> None:
    """The page sends every choice, empty where its viewer didn't get one."""
    changed = {**SEEN_BY_CREDIT_REGION, "name": "Region"}

    result = api(
        "put",
        f"dashboard/{SHARED}/filters",
        json={
            "deleted": [],
            "modified": [{**changed, "sortMetric": None, "adhoc_filters": []}],
            "reordered": [],
        },
    )["result"]

    assert changed in result
    assert {**BY_CREDIT_REGION, "name": "Region"} in stored(dashboard)[
        "native_filter_configuration"
    ]


def test_a_filter_whose_dataset_the_window_cannot_load_keeps_it(
    api: Any, dashboard: Any
) -> None:
    """The window has no dataset field then, and sends the form as it is."""
    dashboard.json_metadata = json.dumps(
        {
            "native_filter_configuration": [
                *FILTERS,
                {**BY_CREDIT_REGION, "id": "child", "cascadeParentIds": ["by-limit"]},
            ]
        }
    )
    form = {
        "id": "child",
        "type": "NATIVE_FILTER",
        "name": "Region",
        "filterType": "filter_select",
        "description": "",
        "column": "region",
        "controlValues": {"enableEmptyFilter": False},
        "defaultDataMask": BY_CREDIT_REGION["defaultDataMask"],
        "scope": EVERYWHERE,
        "dependencies": ["by-region"],
    }

    api("put", f"dashboard/{SHARED}/filters", json={"modified": [form]})

    saved = stored(dashboard)["native_filter_configuration"][-1]
    assert saved == {
        **BY_CREDIT_REGION,
        **{key: value for key, value in form.items() if key != "dependencies"},
        "controlValues": {"enableEmptyFilter": False, "sortMetric": "exposure"},
        "cascadeParentIds": ["by-limit", "by-region"],
    }


def test_the_form_of_a_filter_without_a_dataset_is_saved_as_it_is(
    api: Any, dashboard: Any
) -> None:
    form = {"id": "time", "type": "NATIVE_FILTER", "name": "Year", "scope": EVERYWHERE}

    api("put", f"dashboard/{SHARED}/filters", json={"modified": [form]})

    assert form in stored(dashboard)["native_filter_configuration"]


def test_an_editor_can_change_how_values_are_listed(api: Any, dashboard: Any) -> None:
    """All of it on a dataset they read, and what they send on another."""
    no_choices: dict[str, Any] = {"adhoc_filters": [], "sortMetric": None}
    on_sales = control("by-region", SALES, "region", **no_choices)
    on_credit = {**SEEN_BY_CREDIT_REGION, "sortMetric": "margin"}

    api(
        "put",
        f"dashboard/{SHARED}/filters",
        json={"modified": [on_sales, on_credit]},
    )

    saved = stored(dashboard)["native_filter_configuration"]
    assert on_sales in saved
    assert {**BY_CREDIT_REGION, "sortMetric": "margin"} in saved


def test_a_filter_moved_to_another_dataset_starts_without_choices(
    api: Any, dashboard: Any
) -> None:
    moved = {
        **SEEN_BY_CREDIT_REGION,
        "targets": [{"datasetId": SALES, "column": {"name": "region"}}],
    }

    api("put", f"dashboard/{SHARED}/filters", json={"modified": [moved]})

    assert moved in stored(dashboard)["native_filter_configuration"]


@pytest.mark.parametrize(
    "dataset", [CREDIT, f"{CREDIT}__table", {"value": str(CREDIT)}]
)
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
        assert shown["customization"].keys() == earlier["customization"].keys() - {
            "sortMetric"
        }
    else:
        assert metadata["chart_customization_config"] == []

    api("put", f"dashboard/{SHARED}", json={"json_metadata": json.dumps(metadata)})
    assert stored(dashboard)["chart_customization_config"] == [earlier]


def test_an_older_customization_on_a_dataset_the_viewer_can_read_is_shown_whole(
    api: Any, dashboard: Any
) -> None:
    dataset = f"{SALES}__table"
    older = {"id": "older", "customization": {"dataset": dataset, **CHOICES}}
    metadata = {"chart_customization_config": [older]}
    dashboard.json_metadata = json.dumps(metadata)

    result = api("get", f"dashboard/{SHARED}")["result"]

    assert json.loads(result["json_metadata"]) == metadata


def test_an_earlier_customization_saved_in_the_current_format_stays_closed(
    api: Any, dashboard: Any
) -> None:
    earlier = {
        "id": "earlier",
        "customization": {
            "dataset": CREDIT,
            "column": "region",
            "sortMetric": "exposure",
            "controlValues": {"adhoc_filters": CHOICES["adhoc_filters"]},
            "defaultDataMask": default("region", "EMEA"),
        },
    }
    dashboard.json_metadata = json.dumps({"chart_customization_config": [earlier]})
    result = api("get", f"dashboard/{SHARED}")["result"]
    assert "exposure" not in result["json_metadata"]
    assert "rating" not in result["json_metadata"]
    current = control(
        "earlier",
        CREDIT,
        "region",
        type="CHART_CUSTOMIZATION",
        defaultDataMask=default("region", "EMEA"),
        controlValues={"canSelectMultiple": True},
    )

    [answered] = api(
        "put", f"dashboard/{SHARED}/chart_customizations", json={"modified": [current]}
    )["result"]

    assert answered == current
    [saved] = stored(dashboard)["chart_customization_config"]
    assert saved == {**current, "controlValues": {"canSelectMultiple": True, **CHOICES}}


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


@pytest.mark.parametrize("dataset_id", ["orders", "3.5", [CREDIT]])
def test_a_filter_on_what_is_no_dataset_id_is_withheld(
    api: Any, dashboard: Any, dataset_id: Any
) -> None:
    broken = {
        **BY_LIMIT,
        "scope": {"rootPath": []},
        "targets": [None, {"datasetId": dataset_id}],
    }
    dashboard.json_metadata = json.dumps({"native_filter_configuration": [broken]})

    result = api("get", f"dashboard/{SHARED}")["result"]

    assert json.loads(result["json_metadata"]) == {"native_filter_configuration": []}


@pytest.mark.parametrize("seen", [True, False])
def test_a_filter_without_a_column_acts_on_every_chart_in_its_scope(
    api: Any, dashboard: Any, seen: bool
) -> None:
    scope = {"rootPath": ["TAB-sales" if seen else "TAB-credit"], "excluded": []}
    whole = {**BY_LIMIT, "scope": scope, "targets": [{"datasetId": CREDIT}]}
    dashboard.json_metadata = json.dumps({"native_filter_configuration": [whole]})

    result = api("get", f"dashboard/{SHARED}")["result"]

    filters = json.loads(result["json_metadata"])["native_filter_configuration"]
    assert ids(filters) == (["by-limit"] if seen else [])


def test_a_save_without_a_list_of_filters_keeps_those_on_closed_datasets(
    api: Any, dashboard: Any
) -> None:
    api("put", f"dashboard/{SHARED}", json={"json_metadata": '{"color_scheme": "a"}'})

    saved = stored(dashboard)
    assert sorted(ids(saved["native_filter_configuration"])) == [
        "by-credit-region",
        "by-limit",
        "excluded",
        "no-default",
        "other-tab",
    ]
    assert ids(saved["chart_customization_config"]) == ["group-by"]


@pytest.mark.parametrize("metadata", ["null", json.dumps(METADATA)])
def test_a_layout_of_null_is_answered(api: Any, dashboard: Any, metadata: str) -> None:
    dashboard.json_metadata, dashboard.position_json = metadata, "null"

    result = api("get", f"dashboard/{SHARED}")["result"]

    assert result["position_json"] == "null"
    assert "by-limit" not in result["json_metadata"]


def test_a_layout_of_null_is_saved(api: Any, dashboard: Any) -> None:
    api("put", f"dashboard/{SHARED}", json={"position_json": "null"})

    assert not json.loads(dashboard.position_json)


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


@pytest.mark.parametrize(
    "row, seen",
    [
        ({"id": SHARED, "json_metadata": json.dumps(METADATA)}, SEEN),
        ({"id": SHARED, "position_json": json.dumps(LAYOUT)}, SEEN),
        ({"id": SHARED}, []),
        ({"json_metadata": json.dumps(METADATA)}, []),
    ],
)
def test_an_ai_client_gets_the_same_filters_with_a_row_of_chosen_columns(
    dashboard: Any, mocker: MockerFixture, row: dict[str, Any], seen: list[str]
) -> None:
    from types import SimpleNamespace

    from superset.mcp_service.dashboard.schemas import serialize_dashboard_object

    mocker.patch(
        "superset.mcp_service.utils.url_utils.get_superset_base_url",
        return_value="http://localhost",
    )

    info = serialize_dashboard_object(SimpleNamespace(**row))

    assert info.id == row.get("id")
    assert [item.id for item in info.native_filters] == seen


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
    assert result["result"] == [
        {"id": SHARED, "slug": None, "title": "Sales and credit"}
    ]


def test_a_chart_names_the_dashboards_the_user_can_open(
    api: Any, chart_on_a_closed_dashboard: None
) -> None:
    result = api("get", f"chart/{SALES_CHART}")["result"]

    assert result["dashboards"] == [
        {"id": SHARED, "dashboard_title": "Sales and credit"}
    ]


def dashboards_of_the_sales_chart() -> set[int]:
    from superset import db
    from superset.models.slice import Slice

    db.session.expire_all()
    chart = db.session.query(Slice).filter_by(id=SALES_CHART).one()
    return {dashboard.id for dashboard in chart.dashboards}


@pytest.mark.parametrize(
    "sent, kept", [([SHARED], {SHARED, 3}), ([], {3}), ([SHARED, 3], {SHARED, 3})]
)
def test_a_chart_stays_on_the_dashboards_its_editor_cannot_open(
    api: Any,
    chart_on_a_closed_dashboard: None,
    caplog: pytest.LogCaptureFixture,
    sent: list[int],
    kept: set[int],
) -> None:
    caplog.set_level("INFO", "superset.commands.chart.update")

    api("put", f"chart/{SALES_CHART}", json={"dashboards": sent})

    assert dashboards_of_the_sales_chart() == kept
    assert ("Chart 10 stays on dashboards [3]" in caplog.text) == (3 not in sent)


def test_a_chart_leaves_the_dashboards_its_editor_can_open(
    api: Any, chart_on_a_closed_dashboard: None, mocker: MockerFixture
) -> None:
    mocker.patch.object(security_manager, "is_admin", return_value=True)

    api("put", f"chart/{SALES_CHART}", json={"dashboards": []})

    assert dashboards_of_the_sales_chart() == set()


def test_a_save_without_dashboards_leaves_them_as_they_are(
    api: Any, chart_on_a_closed_dashboard: None
) -> None:
    api("put", f"chart/{SALES_CHART}", json={"slice_name": "Sales"})

    assert dashboards_of_the_sales_chart() == {SHARED, 3}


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
