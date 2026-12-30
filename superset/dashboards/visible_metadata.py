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

import logging
from collections.abc import Collection
from functools import cached_property
from typing import Any, TYPE_CHECKING

from superset import db, security_manager
from superset.connectors.sqla.models import SqlaTable
from superset.utils import json

if TYPE_CHECKING:
    from superset.models.dashboard import Dashboard
    from superset.models.slice import Slice

logger = logging.getLogger(__name__)

ROOT = "ROOT_ID"
CONTROL_LISTS = ("native_filter_configuration", "chart_customization_config")
FILTER_BOX_SETTINGS = ("default_filters", "filter_scopes")
CHART_NAMES = ("sliceName", "sliceNameOverride")
VALUE_LIST_SETTINGS = ("adhoc_filters", "granularity_sqla", "sortMetric", "time_range")
NESTED_SETTINGS = ("controlValues", "customization")


def _dataset_ids(control: dict[str, Any]) -> set[str]:
    """The ids of the datasets a control is on, as text: a stored one may be no number,
    and is then no dataset the viewer can read."""
    earlier = (control.get("customization") or {}).get("dataset")
    ids = [
        earlier.get("value") if isinstance(earlier, dict) else earlier,
        *(
            target.get("datasetId")
            for target in control.get("targets") or []
            if isinstance(target, dict)
        ),
    ]
    # An older customization has it as "3__table"
    return {str(dataset_id).split("__")[0] for dataset_id in ids if dataset_id}


def _value_list_settings(control: dict[str, Any]) -> dict[str, Any]:
    """The settings that only build the control's own list of values."""
    settings = {key: control[key] for key in VALUE_LIST_SETTINGS if key in control}
    for part in NESTED_SETTINGS:
        if control.get(part) and (nested := _value_list_settings(control[part])):
            settings[part] = nested
    return settings


def _without_value_list_settings(control: dict[str, Any]) -> dict[str, Any]:
    """The control without the settings that only build its own list of values."""
    kept = {k: value for k, value in control.items() if k not in VALUE_LIST_SETTINGS}
    for part in NESTED_SETTINGS:
        if kept.get(part):
            kept[part] = _without_value_list_settings(kept[part])
    return kept


def _fill_value_list_settings(
    control: dict[str, Any], settings: dict[str, Any]
) -> None:
    """Give the control each of ``settings`` it has no value for: the page sends an
    empty one where its viewer was not shown the stored one."""
    for key, value in settings.items():
        if key in NESTED_SETTINGS:
            control[key] = control.get(key) or {}
            _fill_value_list_settings(control[key], value)
        elif not control.get(key):
            control[key] = value


class VisibleMetadata:
    """
    What a viewer gets of a dashboard's stored metadata, given the charts they see.

    A control (a native filter or a chart customization) is withheld when its dataset
    is closed to the viewer. One whose default applies to a chart they see is shown, or
    the chart would show them other figures than it shows everyone else; only the
    settings that build its own list of values are withheld.

    ``with_withheld_parts`` and ``with_withheld_names`` add what was withheld to what
    the same viewer saves. Take the instance before the dashboard is changed. A
    withheld control stays as it is stored, whatever the save says of it. A page may be
    older than what its viewer sees now, so a control on a closed dataset that they do
    see is put back when it is missing from a save, unless it is in ``deleted``.
    """

    def __init__(self, dashboard: Dashboard, slices: list[Slice]) -> None:
        self.slices = slices
        self._dashboard = dashboard
        self._json_metadata = dashboard.json_metadata
        self._position_json = dashboard.position_json

    @property
    def json_metadata(self) -> str | None:
        """The metadata, without the controls and settings withheld from the viewer, or
        an old copy of the layout: ``position_json`` answers with that."""
        if security_manager.is_admin() or not self._stored:
            return self._json_metadata
        shown = {k: value for k, value in self._stored.items() if k != "positions"}
        for key in CONTROL_LISTS:
            if key in shown:
                shown[key] = [
                    control
                    if self._is_open(control)
                    else _without_value_list_settings(control)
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
        """The names of the charts the viewer sees."""
        return [chart.chart for chart in self.slices]

    def with_withheld_parts(
        self, json_metadata: str, deleted: Collection[str] = ()
    ) -> str:
        """The metadata an editor saves, with what they were not shown of the stored."""
        if security_manager.is_admin():
            return json_metadata
        saved = json.loads(json_metadata)
        kept = [
            control_id
            for key in CONTROL_LISTS
            for control_id in self._add_withheld_controls(saved, key, deleted)
        ]
        if kept:
            logger.info(
                "Dashboard %s keeps its stored filters %s: the editor can't read "
                "their datasets",
                self._dashboard.id,
                kept,
            )
        if scopes := self._cross_filters_of_unseen_charts:
            saved["chart_configuration"] = {
                **scopes,
                **(saved.get("chart_configuration") or {}),
            }
        if positions := saved.get("positions"):
            self._add_withheld_names(positions)
        return json.dumps(saved)

    def with_withheld_names(self, position_json: str) -> str:
        """The layout an editor saves, with the names of the charts they don't see."""
        if security_manager.is_admin():
            return position_json
        layout = json.loads(position_json) or {}
        self._add_withheld_names(layout)
        return json.dumps(layout)

    def _add_withheld_controls(
        self, saved: dict[str, Any], key: str, deleted: Collection[str]
    ) -> list[str]:
        """Complete the controls under ``key``; return the ids of those that stay
        although the save removes or changes them."""
        sent = {control.get("id"): control for control in saved.get(key) or []}
        controls = [
            control
            for control in saved.get(key) or []
            if control.get("id") not in self._withheld_ids
        ]
        kept = []
        for index, stored in enumerate(self._stored.get(key) or []):
            control_id = stored.get("id")
            if control_id in self._withheld_ids:
                controls.insert(index, stored)
                if control_id in deleted or sent.get(control_id, stored) != stored:
                    kept.append(control_id)
            elif control := sent.get(control_id):
                self._add_withheld_settings(control, stored)
            elif not self._is_open(stored) and control_id not in deleted:
                controls.insert(index, stored)
                kept.append(control_id)
        if controls or saved.get(key):
            saved[key] = controls
        return kept

    def _add_withheld_settings(
        self, saved: dict[str, Any], stored: dict[str, Any]
    ) -> None:
        """Add to a control the editor was shown what they were not shown of it."""
        if "targets" not in saved and not self._is_open(stored):
            # The filter window can't load a closed dataset, and then saves its bare
            # form: no target or anything else that hangs on it, and the parents under
            # the field's name
            if "dependencies" in saved:
                saved["cascadeParentIds"] = saved.pop("dependencies") or []
            for key, value in stored.items():
                saved.setdefault(key, value)
        for index, parent in enumerate(stored.get("cascadeParentIds") or []):
            parents = saved.get("cascadeParentIds") or []
            if parent in self._withheld_ids and parent not in parents:
                parents.insert(index, parent)
                saved["cascadeParentIds"] = parents
        if self._is_open(stored) or _dataset_ids(saved) != _dataset_ids(stored):
            return
        settings = _value_list_settings(stored)
        if stored.get("customization") and not saved.get("customization"):
            # The page saves an earlier customization in the current format, which has
            # all of them under controlValues
            earlier = dict(settings.get("customization") or {})
            control_values = earlier.pop("controlValues", {})
            settings = {"controlValues": {**earlier, **control_values}}
        _fill_value_list_settings(saved, settings)

    def _add_withheld_names(self, layout: dict[str, Any]) -> None:
        """Give each node that still holds the unseen chart it is stored with that
        chart's names back. One that holds anything else now would show them."""
        for node_id, stored in self._layout.items():
            node = layout.get(node_id) or {}
            if (
                self._is_unseen_chart(stored)
                and self._is_unseen_chart(node)
                and node["meta"].get("chartId") == stored["meta"].get("chartId")
            ):
                names = {k: v for k, v in stored["meta"].items() if k in CHART_NAMES}
                node["meta"] = {**names, **node["meta"]}

    @cached_property
    def _stored(self) -> dict[str, Any]:
        """The metadata as it was when the instance was taken."""
        return json.loads(self._json_metadata or "{}")

    @cached_property
    def _layout(self) -> dict[str, Any]:
        """The layout as it was when the instance was taken."""
        return json.loads(self._position_json or "{}") or {}

    @cached_property
    def _withheld_ids(self) -> set[str | None]:
        """The ids of the controls the viewer is not shown."""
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
        """Whether a node of the layout holds a chart the viewer doesn't see."""
        return (
            isinstance(node, dict)
            and node.get("type") == "CHART"
            and bool(node.get("meta"))
            and node["meta"].get("chartId") not in {chart.id for chart in self.slices}
        )

    @cached_property
    def _open_dataset_ids(self) -> set[str]:
        """The datasets the viewer can read, out of those the controls are on."""
        ids = {
            dataset_id
            for key in CONTROL_LISTS
            for control in self._stored.get(key) or []
            for dataset_id in _dataset_ids(control)
        }
        datasets = db.session.query(SqlaTable).filter(
            SqlaTable.id.in_([int(text) for text in ids if text.isdecimal()])
        )
        return {
            str(dataset.id)
            for dataset in datasets
            if security_manager.can_access_datasource(dataset)
            or security_manager.can_filter_by_dataset_via_dashboard_access(
                dataset, self._dashboard
            )
        }

    def _is_open(self, control: dict[str, Any]) -> bool:
        """Whether the viewer can read every dataset the control is on."""
        return _dataset_ids(control) <= self._open_dataset_ids

    def _is_shown(self, control: dict[str, Any]) -> bool:
        """Whether the viewer gets the control: it is open to them, or it has a default
        that applies to a chart they see."""
        if self._is_open(control):
            return True
        mask = (control.get("customization") or control).get("defaultDataMask") or {}
        default = mask.get("extraFormData") or (mask.get("filterState") or {}).get(
            "value"
        )
        return bool(default) and any(
            self._acts_on(control, chart) for chart in self.slices
        )

    def _acts_on(self, control: dict[str, Any], chart: Slice) -> bool:
        """Whether the chart is in the control's scope and has a column it is on."""
        if control.get("chartId") not in (None, chart.id):
            return False
        scope = control.get("scope") or {"rootPath": [ROOT]}
        if chart.id in (scope.get("excluded") or []):
            return False
        ancestors = self._ancestor_ids.get(chart.id, {ROOT})
        if ancestors.isdisjoint(scope.get("rootPath") or []):
            return False
        if earlier := control.get("customization"):
            column = earlier.get("column") or []
            columns = set(column if isinstance(column, list) else [column])
        else:
            columns = {
                target["column"]["name"]
                for target in control.get("targets") or []
                if isinstance(target, dict) and (target.get("column") or {}).get("name")
            }
        return not columns or not columns.isdisjoint(
            chart.datasource.column_names  # type: ignore[union-attr]
        )

    @cached_property
    def _ancestor_ids(self) -> dict[int, set[str]]:
        """By chart, the ids of the nodes it sits in, up to the root of the layout."""
        nodes = {k: node for k, node in self._layout.items() if isinstance(node, dict)}
        parent = {
            child: node_id
            for node_id, node in nodes.items()
            for child in node.get("children") or []
        }
        ancestors: dict[int, set[str]] = {}
        for node_id, node in nodes.items():
            chart_id = (node.get("meta") or {}).get("chartId")
            if chart_id and node.get("type") == "CHART":
                found = ancestors.setdefault(chart_id, {ROOT})
                while node_id in parent and parent[node_id] not in found:
                    node_id = parent[node_id]
                    found.add(node_id)
        return ancestors
