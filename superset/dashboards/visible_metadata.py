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
"""A dashboard's filters and layout as one viewer gets them."""

from __future__ import annotations

from collections.abc import Collection
from functools import cached_property
from typing import Any, TYPE_CHECKING

from superset import db, security_manager
from superset.connectors.sqla.models import SqlaTable
from superset.utils import json

if TYPE_CHECKING:
    from superset.models.dashboard import Dashboard
    from superset.models.slice import Slice

ROOT = "ROOT_ID"
CONTROL_LISTS = ("native_filter_configuration", "chart_customization_config")
FILTER_BOX_SETTINGS = ("default_filters", "filter_scopes")
CHART_NAMES = ("sliceName", "sliceNameOverride")
CHOICES = ("adhoc_filters", "granularity_sqla", "sortMetric", "time_range")
NESTED_CHOICES = ("controlValues", "customization")


def _dataset_ids(control: dict[str, Any]) -> set[int]:
    earlier = (control.get("customization") or {}).get("dataset")
    ids = [
        earlier.get("value") if isinstance(earlier, dict) else earlier,
        *(target.get("datasetId") for target in control.get("targets") or []),
    ]
    # An older customization has it as "3__table"
    return {int(str(dataset_id).split("__")[0]) for dataset_id in ids if dataset_id}


def _columns(control: dict[str, Any]) -> set[str]:
    if earlier := control.get("customization"):
        column = earlier.get("column") or []
        return set(column if isinstance(column, list) else [column])
    return {
        target["column"]["name"]
        for target in control.get("targets") or []
        if (target.get("column") or {}).get("name")
    }


def _applies_a_default(control: dict[str, Any]) -> bool:
    mask = (control.get("customization") or control).get("defaultDataMask") or {}
    return bool(
        mask.get("extraFormData") or (mask.get("filterState") or {}).get("value")
    )


def _choices(control: dict[str, Any]) -> dict[str, Any]:
    """How the control's own list of values is built."""
    choices = {key: control[key] for key in CHOICES if key in control}
    for part in NESTED_CHOICES:
        if control.get(part) and (nested := _choices(control[part])):
            choices[part] = nested
    return choices


def _without_choices(control: dict[str, Any]) -> dict[str, Any]:
    kept = {key: value for key, value in control.items() if key not in CHOICES}
    for part in NESTED_CHOICES:
        if kept.get(part):
            kept[part] = _without_choices(kept[part])
    return kept


def _in_current_format(choices: dict[str, Any]) -> dict[str, Any]:
    """The choices of an earlier customization, where the page puts them on a save."""
    earlier = dict(choices.get("customization") or {})
    control_values = earlier.pop("controlValues", {})
    return {"controlValues": {**earlier, **control_values}}


def _complete_form(form: dict[str, Any], stored: dict[str, Any]) -> None:
    """The filter window can't load a closed dataset, and then saves its bare form: no
    target or anything else that hangs on it, and the parents under the field's name."""
    if "dependencies" in form:
        form["cascadeParentIds"] = form.pop("dependencies") or []
    for key, value in stored.items():
        form.setdefault(key, value)


def _put_choices_back(control: dict[str, Any], choices: dict[str, Any]) -> None:
    """Put ``choices`` where the control has none: the page sends an empty value for
    one its viewer didn't get."""
    for key, value in choices.items():
        if key in NESTED_CHOICES:
            control[key] = control.get(key) or {}
            _put_choices_back(control[key], value)
        elif not control.get(key):
            control[key] = value


class VisibleMetadata:
    """
    What a viewer gets of a dashboard's stored metadata, given the charts they see.

    A control (a native filter or a chart customization) is left out when its dataset
    is closed to the viewer. One whose default applies to a chart they see stays, or
    the chart would show them other figures than it shows everyone else; only how its
    own list of values is built is left out.

    ``restore`` and ``restore_layout`` put what was left out back into what the same
    viewer saves. Take the instance before the dashboard is changed. A page may be
    older than what its viewer sees now, so a control on a closed dataset that is
    missing from a save is put back, unless the viewer sees it and it is in
    ``deleted``.
    """

    def __init__(self, dashboard: Dashboard, slices: list[Slice]) -> None:
        self.slices = slices
        self._dashboard = dashboard
        self._json_metadata = dashboard.json_metadata
        self._position_json = dashboard.position_json

    @property
    def json_metadata(self) -> str | None:
        if security_manager.is_admin() or not self._stored:
            return self._json_metadata
        shown = dict(self._stored)
        for key in CONTROL_LISTS:
            if key in shown:
                shown[key] = [
                    control if self._is_open(control) else _without_choices(control)
                    for control in shown[key] or []
                    if self._is_shown(control)
                ]
        for key in FILTER_BOX_SETTINGS:
            if settings := shown.get(key):
                is_text = isinstance(settings, str)
                seen = {
                    chart_id: value
                    for chart_id, value in (
                        json.loads(settings) if is_text else settings
                    ).items()
                    if chart_id in {str(chart.id) for chart in self.slices}
                }
                shown[key] = json.dumps(seen) if is_text else seen
        return json.dumps(shown)

    @property
    def position_json(self) -> str | None:
        """The layout, without the names of the charts the viewer doesn't see."""
        if security_manager.is_admin() or not self._layout:
            return self._position_json
        return json.dumps(
            {
                node_id: {
                    **node,
                    "meta": {
                        key: value
                        for key, value in node["meta"].items()
                        if key not in CHART_NAMES
                    },
                }
                if self._is_unseen_chart(node)
                else node
                for node_id, node in self._layout.items()
            }
        )

    @property
    def charts(self) -> list[str]:
        return [chart.chart for chart in self.slices]

    def restore(self, json_metadata: str, deleted: Collection[str] = ()) -> str:
        if security_manager.is_admin():
            return json_metadata
        saved = json.loads(json_metadata)
        for key in CONTROL_LISTS:
            controls = {control.get("id"): control for control in saved.get(key) or []}
            for index, stored in enumerate(self._stored.get(key) or []):
                if saved_control := controls.get(stored.get("id")):
                    self._restore_control(saved_control, stored)
                elif not self._is_open(stored) and not (
                    stored.get("id") in deleted and self._is_shown(stored)
                ):
                    saved[key] = saved.get(key) or []
                    saved[key].insert(index, stored)
        if scopes := self._cross_filters_of_unseen_charts:
            saved["chart_configuration"] = {
                **scopes,
                **(saved.get("chart_configuration") or {}),
            }
        if positions := saved.get("positions"):
            self._put_names_back(positions)
        return json.dumps(saved)

    def restore_layout(self, position_json: str) -> str:
        if security_manager.is_admin():
            return position_json
        layout = json.loads(position_json)
        self._put_names_back(layout)
        return json.dumps(layout)

    def _restore_control(self, saved: dict[str, Any], stored: dict[str, Any]) -> None:
        if "targets" not in saved and not self._is_open(stored):
            _complete_form(saved, stored)
        for index, parent in enumerate(stored.get("cascadeParentIds") or []):
            parents = saved.get("cascadeParentIds") or []
            if parent in self._hidden_ids and parent not in parents:
                parents.insert(index, parent)
                saved["cascadeParentIds"] = parents
        if self._is_open(stored) or _dataset_ids(saved) != _dataset_ids(stored):
            return
        choices = _choices(stored)
        if stored.get("customization") and not saved.get("customization"):
            choices = _in_current_format(choices)
        _put_choices_back(saved, choices)

    def _put_names_back(self, layout: dict[str, Any]) -> None:
        for node_id, node in self._layout.items():
            if self._is_unseen_chart(node) and node_id in layout:
                names = {k: node["meta"][k] for k in CHART_NAMES if k in node["meta"]}
                layout[node_id]["meta"] = {**names, **layout[node_id].get("meta", {})}

    @cached_property
    def _stored(self) -> dict[str, Any]:
        return json.loads(self._json_metadata or "{}")

    @cached_property
    def _layout(self) -> dict[str, Any]:
        return json.loads(self._position_json or "{}") or {}

    @cached_property
    def _hidden_ids(self) -> set[str | None]:
        return {
            control.get("id")
            for key in CONTROL_LISTS
            for control in self._stored.get(key) or []
            if not self._is_shown(control)
        }

    @cached_property
    def _cross_filters_of_unseen_charts(self) -> dict[str, Any]:
        """The page saves these only for the charts it got."""
        unseen = {
            str(node["meta"].get("chartId"))
            for node in self._layout.values()
            if self._is_unseen_chart(node)
        }
        settings = self._stored.get("chart_configuration") or {}
        return {k: value for k, value in settings.items() if k in unseen}

    def _is_unseen_chart(self, node: Any) -> bool:
        return (
            isinstance(node, dict)
            and node.get("type") == "CHART"
            and bool(node.get("meta"))
            and node["meta"].get("chartId") not in {chart.id for chart in self.slices}
        )

    @cached_property
    def _open_dataset_ids(self) -> set[int]:
        """The datasets the viewer can read, out of those the controls are on."""
        ids = {
            dataset_id
            for key in CONTROL_LISTS
            for control in self._stored.get(key) or []
            for dataset_id in _dataset_ids(control)
        }
        return {
            dataset.id
            for dataset in db.session.query(SqlaTable).filter(SqlaTable.id.in_(ids))
            if security_manager.can_access_datasource(dataset)
            or security_manager.can_filter_by_dataset_via_dashboard_access(
                dataset, self._dashboard
            )
        }

    def _is_open(self, control: dict[str, Any]) -> bool:
        return _dataset_ids(control) <= self._open_dataset_ids

    def _is_shown(self, control: dict[str, Any]) -> bool:
        return self._is_open(control) or (
            _applies_a_default(control)
            and any(self._acts_on(control, chart) for chart in self.slices)
        )

    def _acts_on(self, control: dict[str, Any], chart: Slice) -> bool:
        if control.get("chartId") not in (None, chart.id):
            return False
        scope = control.get("scope") or {"rootPath": [ROOT]}
        if chart.id in (scope.get("excluded") or []):
            return False
        held_by = self._holders.get(chart.id, {ROOT})
        if held_by.isdisjoint(scope.get("rootPath") or []):
            return False
        columns = _columns(control)
        return not columns or not columns.isdisjoint(
            chart.datasource.column_names  # type: ignore[union-attr]
        )

    @cached_property
    def _holders(self) -> dict[int, set[str]]:
        """By chart, the ids of everything it sits in, up to the root of the layout."""
        nodes = {k: node for k, node in self._layout.items() if isinstance(node, dict)}
        parent = {
            child: node_id
            for node_id, node in nodes.items()
            for child in node.get("children") or []
        }
        holders: dict[int, set[str]] = {}
        for node_id, node in nodes.items():
            if chart_id := (node.get("meta") or {}).get("chartId"):
                held_by = holders.setdefault(chart_id, {ROOT})
                while node_id in parent and parent[node_id] not in held_by:
                    node_id = parent[node_id]
                    held_by.add(node_id)
        return holders
