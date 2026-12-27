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

"""Change outbox for plaid's "what changed" feature.

A commit that really changes a dashboard, chart or dataset writes one
`plaid_change_outbox` row per touched object, in the same transaction. plaid drains
the table into Flashback versions; the row shape is a contract with that drainer.
Writes the ORM does not see (bulk updates, Alembic data migrations) are left to
plaid's `changed_on` poll.
"""

import logging
from datetime import datetime, timezone
from typing import Any

import sqlalchemy as sa
from flask import g, has_app_context, has_request_context, request
from flask_appbuilder import Model
from sqlalchemy import event
from sqlalchemy.orm import Session

from plaid import rls_guard
from superset.utils import json
from superset.utils.core import MediumText

logger = logging.getLogger(__name__)

ACTOR_HEADER = "X-Plaid-Actor"
INFO_KEY = "plaid_change_outbox"
SNAPSHOT_KEY = "plaid_change_outbox_savepoints"

# The color sync on dashboard unload rewrites these when the stored colors are
# stale; not a user edit.
COLOR_SYNC_KEYS = ("shared_label_colors", "map_label_colors", "color_scheme_domain")

# On Superset's own metadata so Alembic autogenerate never proposes dropping it.
OUTBOX = sa.Table(
    "plaid_change_outbox",
    Model.metadata,  # pylint: disable=no-member
    sa.Column(
        "id",
        sa.BigInteger().with_variant(sa.Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    sa.Column("created_at", sa.DateTime, nullable=False),
    sa.Column("kind", sa.String(16), nullable=False),
    sa.Column("object_id", sa.Integer, nullable=False),
    sa.Column("object_uuid", sa.String(36), nullable=False),
    sa.Column("op", sa.String(8), nullable=False),
    sa.Column("state", MediumText(), nullable=False),
    sa.Column("changed_on", sa.DateTime),
    sa.Column("user_id", sa.Integer),
    sa.Column("user_email", sa.String(320)),
    sa.Column("username", sa.String(255)),
    sa.Column("actor", sa.String(255)),
    sa.Column("project_ids", sa.Text, nullable=False),
)


def _kind_by_model() -> dict[type, str]:
    # Imported late: this module is installed from the security manager's
    # __init__, before the models can be imported.
    from superset.connectors.sqla.models import SqlaTable
    from superset.models.dashboard import Dashboard
    from superset.models.slice import Slice

    return {Dashboard: "dashboard", Slice: "chart", SqlaTable: "dataset"}


def _watched_attrs(obj: Any, kind: str | None) -> set[str]:
    """Attributes whose change is a user edit. Everything else (thumbnails,
    backrefs, query_context, and `changed_on` except on a dataset) is bookkeeping.
    `kind` is None for a dataset's column or metric."""
    fields = set(obj.export_fields)
    if kind is None:
        return fields
    fields.add("owners")
    if kind == "dashboard":
        return fields | {
            "theme_id",
            "external_url",
            "is_managed_externally",
            "roles",
            "slices",
        }
    if kind == "chart":
        return (fields - {"query_context"}) | {"datasource_id"}
    # The dataset's `cache_timeout` is a property over `_cache_timeout`. A column or
    # metric edit saved by DatasetDAO bypasses the ORM and only sets `changed_on`.
    return (fields - {"cache_timeout"}) | {
        "_cache_timeout",
        "changed_on",
        "columns",
        "metrics",
    }


def _without_color_sync(text: str | None) -> Any:
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return text
    if isinstance(data, dict):
        for key in COLOR_SYNC_KEYS:
            data.pop(key, None)
    return data


def _really_changed(obj: Any, kind: str | None) -> bool:
    watched = _watched_attrs(obj, kind)
    for attr in sa.inspect(obj).attrs:
        history = attr.history
        if attr.key not in watched or not history.has_changes():
            continue
        if (
            attr.key == "json_metadata"
            and history.deleted
            and history.added
            and _without_color_sync(history.deleted[0])
            == _without_color_sync(history.added[0])
        ):
            continue
        return True
    return False


def _state_snapshot(obj: Any, kind: str) -> dict[str, Any]:
    def field_values(item: Any, fields: list[str]) -> dict[str, Any]:
        return {field: getattr(item, field) for field in fields}

    state = {
        "id": obj.id,
        "uuid": str(obj.uuid),
        **field_values(obj, obj.export_fields),
    }
    if kind == "dashboard":
        state.update(
            field_values(obj, ["theme_id", "external_url", "is_managed_externally"])
        )
    state["owners"] = sorted((u.email or "").lower() for u in obj.owners)
    if kind == "dashboard":
        state["roles"] = sorted(
            ({"id": r.id, "name": r.name} for r in obj.roles), key=lambda r: r["id"]
        )
        state["slices"] = sorted(str(s.uuid) for s in obj.slices)
    elif kind == "chart":
        state["datasource_uuid"] = str(obj.table.uuid) if obj.table else None
    else:
        state["cache_timeout"] = obj._cache_timeout  # raw column, not the fallback
        state["database_uuid"] = str(obj.database.uuid)
        state["columns"] = sorted(
            (field_values(c, c.update_from_object_fields) for c in obj.columns),
            key=lambda c: c["column_name"],
        )
        state["metrics"] = sorted(
            (field_values(m, m.update_from_object_fields) for m in obj.metrics),
            key=lambda m: m["metric_name"],
        )
    return state


def _outbox_row(obj: Any, kind: str, op: str) -> dict[str, Any]:
    if kind == "dashboard":
        datasets = {s.table for s in obj.slices if s.table}
    elif kind == "chart":
        datasets = {obj.table} if obj.table else set()
    else:
        datasets = {obj}
    return {
        "kind": kind,
        "object_id": obj.id,
        "object_uuid": str(obj.uuid),
        "op": op,
        "state": json.dumps(_state_snapshot(obj, kind), default=str),
        "changed_on": obj.changed_on
        and obj.changed_on.astimezone(timezone.utc).replace(tzinfo=None),
        "project_ids": json.dumps(sorted({str(d.database.uuid) for d in datasets})),
    }


def _pending_row(session: Session, item: Any, kind: str) -> dict[str, Any]:
    if isinstance(item, dict):  # a delete's row, read before the flush
        return item
    _refresh_relationships(session, item, kind)
    return _outbox_row(item, kind, "upsert")


def _attribution_columns(connection: sa.engine.Connection) -> dict[str, Any]:
    columns: dict[str, Any] = dict.fromkeys(
        ("user_id", "user_email", "username", "actor")
    )
    # An expired g.user reloads and the JWT check may query, so both read in a
    # savepoint; failing to tell must not lose the row.
    try:
        with connection.begin_nested():
            user = getattr(g, "user", None) if has_app_context() else None
            columns.update(
                user_id=getattr(user, "id", None),
                user_email=(getattr(user, "email", None) or "").lower() or None,
                username=getattr(user, "username", None),
            )
            # Users call Superset REST directly, so only plaid's own automation
            # user may name the actor.
            if has_request_context() and rls_guard.is_automation_principal():
                columns["actor"] = request.headers.get(ACTOR_HEADER, "")[:255] or None
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning(
            "plaid change outbox: editor not resolved (%s)", type(exc).__name__
        )
    return columns


def _error_code(exc: Exception) -> str:
    return getattr(getattr(exc, "orig", None), "pgcode", None) or type(exc).__name__


def _log_failure(action: str, obj: Any, exc: Exception) -> None:
    """Names the object without reading it: no traceback, SQL parameters or repr,
    which would carry the object's state and the editor's email."""
    identity = sa.inspect(obj).identity
    logger.warning(
        "plaid change outbox: %s %s %s failed (%s)",
        action,
        _kind_by_model().get(type(obj), type(obj).__name__),
        identity[0] if identity else None,
        _error_code(exc),
    )


def _before_flush(session: Session, *_: Any) -> None:
    """A deleted object is gone after the flush, so its last state is read now.
    Every outbox read runs in a savepoint: on Postgres a failed read outside one
    would abort the user's transaction, and its COMMIT would silently roll back."""
    kinds = _kind_by_model()
    pending = session.info.setdefault(INFO_KEY, {})
    for obj in session.deleted:
        if type(obj) not in kinds:
            continue
        kind = kinds[type(obj)]
        try:
            with session.connection().begin_nested():
                pending[(kind, obj.id)] = _outbox_row(obj, kind, "delete")
                if kind == "chart":
                    for dashboard in obj.dashboards:
                        pending.setdefault(("dashboard", dashboard.id), dashboard)
        except Exception as exc:  # pylint: disable=broad-except
            _log_failure("recording deleted", obj, exc)


def _is_dataset_child(obj: Any) -> bool:
    """A dataset's column or metric."""
    model = type(obj)  # the class: an instance lookup could load `table`
    return hasattr(model, "table") and hasattr(model, "update_from_object_fields")


def _collect(session: Session, obj: Any, queue_row: Any) -> None:
    kind = _kind_by_model().get(type(obj))
    if obj in session.deleted:
        if kind is None:
            queue_row(obj.table)
        return
    if obj in session.new or _really_changed(obj, kind):
        queue_row(obj.table if kind is None else obj)
    if kind == "chart":
        # Dashboards the chart was added to or removed from, from the chart's
        # side. An unloaded collection has no history (None).
        history = sa.inspect(obj).attrs.dashboards.history
        for dashboard in [*(history.added or ()), *(history.deleted or ())]:
            queue_row(dashboard)


def _after_flush(session: Session, _: Any) -> None:
    """Collect objects whose flush really changed them, before SQLAlchemy resets
    their attribute history. The reads run in one savepoint (see `_before_flush`)."""
    kinds = _kind_by_model()
    objs = [
        obj
        for obj in [*session.new, *session.dirty, *session.deleted]
        if type(obj) in kinds or _is_dataset_child(obj)
    ]
    if not objs:
        return
    pending = session.info.setdefault(INFO_KEY, {})

    def queue_row(root: Any) -> None:
        if root is not None and root not in session.deleted:
            pending.setdefault((kinds[type(root)], root.id), root)

    obj = objs[0]
    try:
        with session.connection().begin_nested():
            for obj in objs:
                _collect(session, obj, queue_row)
    except Exception as exc:  # pylint: disable=broad-except
        _log_failure("inspecting changed", obj, exc)


def _refresh_relationships(session: Session, obj: Any, kind: str) -> None:
    """The dataset editor and dashboard import write columns, metrics and
    dashboard_slices behind the ORM's back, leaving loaded collections stale.
    Setting a chart's `datasource_id` does not re-sync its loaded `table` either."""
    if kind == "dataset":
        for child in [*obj.columns, *obj.metrics]:
            if sa.inspect(child).persistent:  # a bulk delete detaches its rows
                session.expire(child)
        session.expire(obj, ["columns", "metrics"])
        return
    if kind == "dashboard":
        session.expire(obj, ["slices"])
    for chart in obj.slices if kind == "dashboard" else [obj]:
        if getattr(chart.table, "id", None) != chart.datasource_id:
            session.expire(chart, ["table"])


def _before_commit(session: Session) -> None:
    # The commit flushes only after this event, so flush now to collect.
    session.flush()
    pending = session.info.pop(INFO_KEY, None)
    if not pending:
        return
    connection = session.connection()
    who = _attribution_columns(connection)
    created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    failures = []
    for (kind, object_id), item in pending.items():
        # Each row has its own savepoint: a failure here must never fail, or
        # poison the transaction of, the user's save.
        try:
            with connection.begin_nested():
                row = _pending_row(session, item, kind)
                connection.execute(
                    OUTBOX.insert().values(**row, **who, created_at=created_at)
                )
        except Exception as exc:  # pylint: disable=broad-except
            failures.append((kind, object_id, _error_code(exc)))
    if failures:
        kind, object_id, code = failures[0]
        logger.warning(
            "plaid change outbox: %d row(s) not written, first %s %s (%s)",
            len(failures),
            kind,
            object_id,
            code,
        )


def _after_transaction_create(session: Session, transaction: Any) -> None:
    if transaction.nested:
        snapshots = session.info.setdefault(SNAPSHOT_KEY, {})
        snapshots[transaction] = dict(session.info.get(INFO_KEY, {}))


def _after_soft_rollback(session: Session, previous_transaction: Any) -> None:
    """A rolled-back savepoint drops the changes collected inside it."""
    snapshot = session.info.get(SNAPSHOT_KEY, {}).pop(previous_transaction, None)
    if snapshot is not None:
        session.info[INFO_KEY] = snapshot


def _after_transaction_end(session: Session, transaction: Any) -> None:
    # Only the outermost transaction: a savepoint keeps the rest.
    if transaction.parent is None:
        session.info.pop(INFO_KEY, None)
        session.info.pop(SNAPSHOT_KEY, None)


LISTENERS = (
    ("before_flush", _before_flush),
    ("after_flush", _after_flush),
    ("before_commit", _before_commit),
    ("after_transaction_create", _after_transaction_create),
    ("after_soft_rollback", _after_soft_rollback),
    ("after_transaction_end", _after_transaction_end),
)


def install_orm_listeners() -> None:
    """Attach the outbox listeners to every Session. Idempotent."""
    for name, listener in LISTENERS:
        if not event.contains(Session, name, listener):
            event.listen(Session, name, listener)
