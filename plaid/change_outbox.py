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

"""Change outbox for plaid's "what changed" feature (sc-41242).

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

logger = logging.getLogger(__name__)

ACTOR_HEADER = "X-Plaid-Actor"
INFO_KEY = "plaid_change_outbox"

# The unload color sync rewrites these on every dashboard view; not a user edit.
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
    sa.Column("state", sa.Text, nullable=False),
    sa.Column("changed_on", sa.DateTime),
    sa.Column("user_id", sa.Integer),
    sa.Column("user_email", sa.String(320)),
    sa.Column("username", sa.String(255)),
    sa.Column("actor", sa.String(255)),
    sa.Column("project_ids", sa.Text, nullable=False),
)


def _kinds() -> dict[type, str]:
    # Imported late: this module is installed from the security manager's
    # __init__, before the models can be imported.
    from superset.connectors.sqla.models import SqlaTable
    from superset.models.dashboard import Dashboard
    from superset.models.slice import Slice

    return {Dashboard: "dashboard", Slice: "chart", SqlaTable: "dataset"}


def _watched(obj: Any, kind: str | None) -> set[str]:
    """Attributes whose change is a user edit. Everything else (changed_on,
    thumbnails, backrefs, query_context) is bookkeeping. `kind` is None for a
    dataset's column or metric."""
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
    watched = _watched(obj, kind)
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


def _state(obj: Any, kind: str) -> dict[str, Any]:
    def values(item: Any, fields: list[str]) -> dict[str, Any]:
        return {field: getattr(item, field) for field in fields}

    state = {"id": obj.id, "uuid": str(obj.uuid), **values(obj, obj.export_fields)}
    if kind == "dashboard":
        state.update(values(obj, ["theme_id", "external_url", "is_managed_externally"]))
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
            (values(c, c.update_from_object_fields) for c in obj.columns),
            key=lambda c: c["column_name"],
        )
        state["metrics"] = sorted(
            (values(m, m.update_from_object_fields) for m in obj.metrics),
            key=lambda m: m["metric_name"],
        )
    return state


def _project_ids(obj: Any, kind: str) -> list[str]:
    if kind == "dashboard":
        datasets = {s.table for s in obj.slices if s.table}
    elif kind == "chart":
        datasets = {obj.table} if obj.table else set()
    else:
        datasets = {obj}
    return sorted({str(d.database.uuid) for d in datasets})


def _row(obj: Any, kind: str, op: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "object_id": obj.id,
        "object_uuid": str(obj.uuid),
        "op": op,
        "state": json.dumps(_state(obj, kind), default=str),
        "changed_on": obj.changed_on,
        "project_ids": json.dumps(_project_ids(obj, kind)),
    }


def _who() -> dict[str, Any]:
    user = getattr(g, "user", None) if has_app_context() else None
    who = {
        "user_id": getattr(user, "id", None),
        "user_email": (getattr(user, "email", None) or "").lower() or None,
        "username": getattr(user, "username", None),
        "actor": None,
    }
    # Users call Superset REST directly, so only plaid's own automation user may
    # name the actor. Failing to tell must not lose the row.
    try:
        if has_request_context() and rls_guard.is_automation_principal():
            who["actor"] = request.headers.get(ACTOR_HEADER, "")[:255] or None
    except Exception:  # pylint: disable=broad-except
        logger.exception("plaid change outbox: actor not resolved")
    return who


def _before_flush(session: Session, *_: Any) -> None:
    """A deleted object is gone after the flush, so its last state is read now."""
    kinds = _kinds()
    pending = session.info.setdefault(INFO_KEY, {})
    for obj in session.deleted:
        if type(obj) not in kinds:
            continue
        kind = kinds[type(obj)]
        try:
            pending[(kind, obj.id)] = (obj, _row(obj, kind, "delete"))
            if kind == "chart":
                for dashboard in obj.dashboards:
                    pending.setdefault(("dashboard", dashboard.id), dashboard)
        except Exception:  # pylint: disable=broad-except
            logger.exception("plaid change outbox: delete of %s %s", kind, obj.id)


def _is_child(obj: Any) -> bool:
    """A dataset's column or metric."""
    return hasattr(obj, "table") and hasattr(obj, "update_from_object_fields")


def _membership_changes(chart: Any) -> list[Any]:
    """Dashboards a chart was added to or removed from, from the chart's side.
    An unloaded collection has no history (None)."""
    history = sa.inspect(chart).attrs.dashboards.history
    return [*(history.added or ()), *(history.deleted or ())]


def _collect(session: Session, obj: Any, touch: Any) -> None:
    kind = _kinds().get(type(obj))
    if obj in session.deleted:
        if _is_child(obj):
            touch(obj.table)
        return
    if kind is None and not _is_child(obj):
        return
    if obj in session.new or _really_changed(obj, kind):
        touch(obj.table if kind is None else obj)
    if kind == "chart":
        for dashboard in _membership_changes(obj):
            touch(dashboard)


def _after_flush(session: Session, _: Any) -> None:
    """Collect objects whose flush really changed them, before SQLAlchemy resets
    their attribute history. Never lets an outbox error fail the flush."""
    kinds = _kinds()
    pending = session.info.setdefault(INFO_KEY, {})

    def touch(root: Any) -> None:
        if root is not None and root not in session.deleted:
            pending.setdefault((kinds[type(root)], root.id), root)

    for obj in [*session.new, *session.dirty, *session.deleted]:
        try:
            _collect(session, obj, touch)
        except Exception:  # pylint: disable=broad-except
            logger.exception("plaid change outbox: could not inspect %r", obj)


def _refresh_children(session: Session, obj: Any, kind: str) -> None:
    """The dataset editor and dashboard import write columns, metrics and
    dashboard_slices behind the ORM's back, leaving loaded collections stale."""
    if kind == "dataset":
        for child in [*obj.columns, *obj.metrics]:
            if sa.inspect(child).persistent:  # a bulk delete detaches its rows
                session.expire(child)
        session.expire(obj, ["columns", "metrics"])
    elif kind == "dashboard":
        session.expire(obj, ["slices"])


def _before_commit(session: Session) -> None:
    # The commit flushes only after this event, so flush now to collect.
    session.flush()
    pending = session.info.pop(INFO_KEY, None)
    if not pending:
        return
    try:
        who = _who()
        connection = session.connection()
    except Exception:  # pylint: disable=broad-except
        logger.exception("plaid change outbox: no row written")
        return
    created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    for (kind, object_id), item in pending.items():
        # Each row has its own savepoint: a failure here must never fail, or
        # poison the transaction of, the user's save.
        try:
            with connection.begin_nested():
                if isinstance(item, tuple):
                    obj, row = item
                    if sa.inspect(obj).persistent:  # the delete was rolled back
                        continue
                else:
                    _refresh_children(session, item, kind)
                    row = _row(item, kind, "upsert")
                connection.execute(
                    OUTBOX.insert().values(**row, **who, created_at=created_at)
                )
        except Exception:  # pylint: disable=broad-except
            logger.exception(
                "plaid change outbox: row for %s %s not written", kind, object_id
            )


def _after_transaction_end(session: Session, transaction: Any) -> None:
    # Only the outermost transaction: a savepoint rollback keeps the rest.
    if transaction.parent is None:
        session.info.pop(INFO_KEY, None)


def install_orm_listeners() -> None:
    """Attach the outbox listeners to every Session. Idempotent."""
    for name, listener in (
        ("before_flush", _before_flush),
        ("after_flush", _after_flush),
        ("before_commit", _before_commit),
        ("after_transaction_end", _after_transaction_end),
    ):
        if not event.contains(Session, name, listener):
            event.listen(Session, name, listener)
