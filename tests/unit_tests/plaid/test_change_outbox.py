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


import os
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from flask import g
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker

from plaid import change_outbox, rls_guard
from superset.utils import json


def seeded(session: Session) -> Iterator[Any]:
    """A dashboard with one chart on one dataset, saved before the outbox listens."""
    from superset.connectors.sqla.models import SqlaTable, SqlMetric, TableColumn
    from superset.models.core import Database
    from superset.models.dashboard import Dashboard
    from superset.models.slice import Slice

    Dashboard.metadata.create_all(session.get_bind())  # pylint: disable=no-member

    database = Database(database_name="warehouse", sqlalchemy_uri="sqlite://")
    dataset = SqlaTable(
        table_name="sales",
        database=database,
        columns=[TableColumn(column_name="region", expression="region")],
        metrics=[SqlMetric(metric_name="n", expression="count(*)")],
    )
    session.add(dataset)
    session.flush()
    chart = Slice(
        slice_name="Sales",
        datasource_id=dataset.id,
        datasource_type="table",
        viz_type="table",
        params="{}",
    )
    dashboard = Dashboard(
        dashboard_title="Overview",
        slices=[chart],
        json_metadata=json.dumps(
            {"color_scheme": "a", "shared_label_colors": {"x": "#111"}}
        ),
    )
    session.add_all([chart, dashboard])
    session.commit()

    change_outbox.install_orm_listeners()
    g.user = SimpleNamespace(
        id=7, email="Alice@Example.com", username="alice", is_authenticated=True
    )
    yield SimpleNamespace(
        session=session,
        database=database,
        dataset=dataset,
        chart=chart,
        dashboard=dashboard,
    )
    for name, listener in change_outbox.LISTENERS:
        event.remove(Session, name, listener)


@pytest.fixture
def db(session: Session) -> Iterator[Any]:
    yield from seeded(session)


@pytest.fixture
def pg_db(mocker: Any) -> Iterator[Any]:
    """`db` on a real Postgres, where a failed statement aborts the transaction.
    Point PLAID_TEST_POSTGRES_URI at a throwaway database: its schema is wiped."""
    uri = os.environ.get("PLAID_TEST_POSTGRES_URI")
    if not uri:
        pytest.skip("PLAID_TEST_POSTGRES_URI is not set")
    from superset.models.dashboard import Dashboard

    engine = sa.create_engine(uri)
    with engine.begin() as connection:
        connection.execute(sa.text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
        Dashboard.metadata.create_all(connection)  # pylint: disable=no-member
        connection.execute(  # the editor `seeded` sets, for the changed_by FK
            sa.text(
                "INSERT INTO ab_user (id, first_name, last_name, username, email,"
                " active) VALUES (7, 'Alice', 'A', 'alice', 'alice@example.com', true)"
            )
        )
    session = sessionmaker(bind=engine)()
    security_session = mocker.patch("superset.security.SupersetSecurityManager.session")
    security_session.return_value = session
    security_session.get_bind.return_value = engine
    mocker.patch("superset.db.session", session)
    yield from seeded(session)
    session.close()
    engine.dispose()


def rows(session: Session) -> list[Any]:
    return list(session.execute(change_outbox.OUTBOX.select()).mappings())


def test_edit_writes_one_row_with_the_editor(db: Any) -> None:
    db.dashboard.dashboard_title = "Renamed"
    db.session.commit()

    (row,) = rows(db.session)
    assert (row["kind"], row["op"], row["object_id"]) == ("dashboard", "upsert", 1)
    assert row["object_uuid"] == str(db.dashboard.uuid)
    assert (row["user_id"], row["user_email"], row["username"]) == (
        7,
        "alice@example.com",
        "alice",
    )
    assert row["actor"] is None
    assert json.loads(row["project_ids"]) == [str(db.database.uuid)]
    state = json.loads(row["state"])
    assert state["dashboard_title"] == "Renamed"
    assert state["slices"] == [str(db.chart.uuid)]
    assert row["created_at"] is not None


def test_overwrite_import_writes_a_row_per_imported_object(
    db: Any, mocker: Any
) -> None:
    from superset.commands.dashboard.importers.v1 import utils as dashboard_utils
    from superset.commands.dataset.importers.v1 import utils as dataset_utils

    mocker.patch.object(dashboard_utils, "get_user", return_value=None)
    mocker.patch.object(dataset_utils, "get_user", return_value=None)
    dashboard_utils.import_dashboard(
        {
            "uuid": str(db.dashboard.uuid),
            "dashboard_title": "Imported title",
            "position": {"DASHBOARD_VERSION_KEY": "v2"},
            "metadata": {"color_scheme": "a"},
            "version": "1.0.0",
        },
        overwrite=True,
        ignore_permissions=True,
    )
    dataset_utils.import_dataset(
        {
            "uuid": str(db.dataset.uuid),
            "table_name": "sales",
            "database_id": db.database.id,
            "columns": [{"column_name": "region", "expression": "lower(region)"}],
            "metrics": [{"metric_name": "n", "expression": "count(*)"}],
            "version": "1.0.0",
        },
        overwrite=True,
        ignore_permissions=True,
    )
    db.session.commit()

    by_kind = {row["kind"]: row for row in rows(db.session)}
    assert set(by_kind) == {"dashboard", "dataset"}
    assert json.loads(by_kind["dashboard"]["state"])["dashboard_title"] == (
        "Imported title"
    )
    dataset = json.loads(by_kind["dataset"]["state"])
    assert dataset["columns"][0]["expression"] == "lower(region)"
    assert json.loads(by_kind["dataset"]["project_ids"]) == [str(db.database.uuid)]


def test_dataset_editor_save_stores_the_saved_metrics(db: Any) -> None:
    """DatasetDAO writes metrics with bulk mappings, behind the loaded collection."""
    from superset.daos.dataset import DatasetDAO

    metric = db.dataset.metrics[0]
    DatasetDAO.update(
        db.dataset,
        {
            "description": "edited",
            "metrics": [{"id": metric.id, "metric_name": "n", "expression": "sum(x)"}],
        },
    )
    db.session.commit()

    (row,) = rows(db.session)
    state = json.loads(row["state"])
    assert state["description"] == "edited"
    assert state["metrics"][0]["expression"] == "sum(x)"


def test_dataset_editor_metric_only_save_writes_a_row(db: Any) -> None:
    from superset.daos.dataset import DatasetDAO

    metric = db.dataset.metrics[0]
    DatasetDAO.update(
        db.dataset,
        {"metrics": [{"id": metric.id, "metric_name": "n", "expression": "sum(y)"}]},
    )
    db.session.commit()

    (row,) = rows(db.session)
    assert row["user_id"] == 7
    assert json.loads(row["state"])["metrics"][0]["expression"] == "sum(y)"


def test_dataset_cache_timeout_is_the_column_not_the_database_fallback(
    db: Any,
) -> None:
    db.database.cache_timeout = 600
    db.session.commit()
    assert rows(db.session) == []

    db.dataset.description = "x"
    db.session.commit()
    assert json.loads(rows(db.session)[-1]["state"])["cache_timeout"] is None

    db.dataset.cache_timeout = 30
    db.session.commit()
    assert json.loads(rows(db.session)[-1]["state"])["cache_timeout"] == 30


def second_dashboard(db: Any) -> Any:
    from superset.models.dashboard import Dashboard

    other = Dashboard(dashboard_title="Second", json_metadata="{}")
    db.session.add(other)
    db.session.commit()
    db.session.expire_all()  # its slices stay unloaded
    return other


def test_chart_added_to_a_dashboard_from_the_chart_side_writes_that_dashboard(
    db: Any,
) -> None:
    from superset.daos.chart import ChartDAO

    other = second_dashboard(db)
    written = len(rows(db.session))
    ChartDAO.update(db.chart, {"dashboards": [db.dashboard, other]})
    db.session.commit()

    (row,) = rows(db.session)[written:]
    assert (row["kind"], row["object_id"]) == ("dashboard", other.id)
    assert json.loads(row["state"])["slices"] == [str(db.chart.uuid)]


def test_deleting_a_chart_writes_its_dashboards(db: Any) -> None:
    chart_uuid = str(db.chart.uuid)
    db.session.delete(db.chart)
    db.session.commit()

    by_kind = {row["kind"]: row for row in rows(db.session)}
    assert by_kind["chart"]["op"] == "delete"
    assert by_kind["chart"]["object_uuid"] == chart_uuid
    assert json.loads(by_kind["dashboard"]["state"])["slices"] == []


def test_nested_rollback_keeps_the_outer_changes(db: Any) -> None:
    from superset.models.slice import Slice

    db.dashboard.dashboard_title = "Kept"
    db.session.flush()
    nested = db.session.begin_nested()
    db.dataset.description = "discarded"
    db.session.add(
        Slice(
            slice_name="Never created",
            datasource_id=db.dataset.id,
            datasource_type="table",
            viz_type="table",
            params="{}",
        )
    )
    db.session.flush()
    nested.rollback()
    db.session.commit()

    (row,) = rows(db.session)
    assert row["kind"] == "dashboard"
    assert json.loads(row["state"])["dashboard_title"] == "Kept"


def test_rolled_back_delete_writes_no_delete_row(db: Any) -> None:
    nested = db.session.begin_nested()
    db.session.delete(db.dashboard)
    db.session.flush()
    nested.rollback()
    db.session.commit()

    assert rows(db.session) == []


def test_closing_a_session_drops_its_pending_changes(db: Any) -> None:
    db.dashboard.dashboard_title = "Abandoned"
    db.session.flush()
    assert change_outbox.INFO_KEY in db.session.info
    db.session.close()

    assert change_outbox.INFO_KEY not in db.session.info


def test_delete_writes_a_row_with_the_last_state(db: Any) -> None:
    uuid = str(db.dashboard.uuid)
    db.session.delete(db.dashboard)
    db.session.commit()

    (row,) = rows(db.session)
    assert (row["kind"], row["op"], row["object_uuid"]) == ("dashboard", "delete", uuid)
    assert json.loads(row["state"])["dashboard_title"] == "Overview"
    assert json.loads(row["project_ids"]) == [str(db.database.uuid)]
    assert row["user_id"] == 7


def load(db: Any) -> None:
    """Superset's commands load an object before editing it."""
    db.session.refresh(db.dashboard)


def test_view_noop_and_bookkeeping_saves_write_nothing(db: Any) -> None:
    db.session.query(type(db.dashboard)).all()
    db.session.commit()

    load(db)
    db.dashboard.dashboard_title = "Overview"
    db.session.commit()

    load(db)
    db.dashboard.changed_on = db.dashboard.created_on
    db.session.commit()

    assert rows(db.session) == []


def test_color_sync_alone_writes_nothing_but_a_color_scheme_change_does(
    db: Any,
) -> None:
    load(db)
    db.dashboard.json_metadata = json.dumps(
        {
            "color_scheme": "a",
            "shared_label_colors": {"x": "#222"},
            "map_label_colors": {"y": "#333"},
            "color_scheme_domain": ["#333"],
        }
    )
    db.session.commit()
    assert rows(db.session) == []

    load(db)
    db.dashboard.json_metadata = json.dumps({"color_scheme": "b"})
    db.session.commit()
    assert [row["kind"] for row in rows(db.session)] == ["dashboard"]


def test_color_sync_on_an_expired_dashboard_still_writes_a_row(db: Any) -> None:
    """With no old value loaded the colors cannot be compared, so the row is
    written; plaid strips the color keys when it stores, so no version results."""
    db.dashboard.json_metadata = json.dumps(
        {"color_scheme": "a", "shared_label_colors": {"x": "#999"}}
    )
    db.session.commit()

    assert [row["kind"] for row in rows(db.session)] == ["dashboard"]


def test_failing_outbox_insert_does_not_fail_the_save(db: Any) -> None:
    change_outbox.OUTBOX.drop(db.session.get_bind())

    db.dashboard.dashboard_title = "Still saved"
    db.session.commit()

    db.session.expire_all()
    assert db.dashboard.dashboard_title == "Still saved"


def test_failed_rows_in_one_commit_log_one_warning(db: Any, caplog: Any) -> None:
    change_outbox.OUTBOX.drop(db.session.get_bind())

    db.dashboard.dashboard_title = "One"
    db.chart.slice_name = "Two"
    with caplog.at_level("WARNING"):
        db.session.commit()

    (record,) = [r for r in caplog.records if "plaid change outbox" in r.getMessage()]
    assert "2 row(s)" in record.getMessage()


def test_failed_row_warning_names_the_postgres_error_code(
    db: Any, mocker: Any, caplog: Any
) -> None:
    orig = SimpleNamespace(pgcode="42P01")
    mocker.patch.object(
        change_outbox, "_outbox_row", side_effect=sa.exc.DBAPIError("stmt", {}, orig)
    )

    db.dashboard.dashboard_title = "One"
    with caplog.at_level("WARNING"):
        db.session.commit()

    (record,) = [r for r in caplog.records if "plaid change outbox" in r.getMessage()]
    assert "42P01" in record.getMessage()


def test_rolled_back_save_writes_nothing(db: Any) -> None:
    db.dashboard.dashboard_title = "Never"
    db.session.flush()
    db.session.rollback()
    db.session.commit()

    assert rows(db.session) == []


def edit_in_request(app: Any, db: Any, user: Any, header: str) -> dict[str, Any]:
    with app.test_request_context(headers={change_outbox.ACTOR_HEADER: header}):
        g.user = user
        db.dashboard.dashboard_title = f"by {user.username}"
        db.session.commit()
    return rows(db.session)[-1]


def test_actor_header_is_ignored_for_ordinary_users(app: Any, db: Any) -> None:
    alice = SimpleNamespace(
        id=7, email="a@example.com", username="alice", is_authenticated=True
    )
    row = edit_in_request(app, db, alice, "person:someone-else")

    assert row["actor"] is None
    assert row["user_id"] == 7


def test_actor_header_is_kept_for_the_automation_user(app: Any, db: Any) -> None:
    automation = SimpleNamespace(
        id=1, email="a@example.com", username="admin", is_authenticated=True
    )
    with app.test_request_context():
        g.user = automation
        assert rls_guard.is_automation_principal() is True
    assert edit_in_request(app, db, automation, "person:42")["actor"] == "person:42"
    assert edit_in_request(app, db, automation, "x" * 300)["actor"] == "x" * 255


def test_unresolvable_actor_still_writes_the_row(
    app: Any, db: Any, mocker: Any
) -> None:
    mocker.patch.object(
        rls_guard, "is_automation_principal", side_effect=RuntimeError("no jwt")
    )
    with app.test_request_context(headers={change_outbox.ACTOR_HEADER: "person:1"}):
        g.user = SimpleNamespace(
            id=7, email="a@example.com", username="alice", is_authenticated=True
        )
        db.dashboard.dashboard_title = "Still recorded"
        db.session.commit()

    (row,) = rows(db.session)
    assert (row["user_id"], row["actor"]) == (7, None)


def test_chart_save_with_unloaded_dashboards_commits_and_writes_its_row(
    db: Any,
) -> None:
    from superset.models.slice import Slice

    db.session.expire_all()
    chart = db.session.query(Slice).filter_by(id=db.chart.id).one()
    chart.query_context = "{}"
    chart.slice_name = "Renamed"
    db.session.commit()

    assert [row["kind"] for row in rows(db.session)] == ["chart"]


def test_dataset_editor_deleting_a_metric_writes_the_row_without_it(db: Any) -> None:
    from superset.daos.dataset import DatasetDAO

    DatasetDAO.update(db.dataset, {"description": "edited", "metrics": []})
    db.session.commit()

    (row,) = rows(db.session)
    state = json.loads(row["state"])
    assert state["description"] == "edited"
    assert state["metrics"] == []


def second_dataset(db: Any) -> Any:
    """A dataset on another database, i.e. another plaid project."""
    from superset.connectors.sqla.models import SqlaTable
    from superset.models.core import Database

    lake = Database(database_name="lake", sqlalchemy_uri="sqlite://")
    dataset = SqlaTable(table_name="orders", database=lake)
    db.session.add(dataset)
    db.session.commit()
    return dataset


def test_changing_a_charts_dataset_records_the_new_dataset_and_project(
    db: Any,
) -> None:
    """UpdateChartCommand loads the chart, which eager-loads `table`, and then
    sets `datasource_id`; the loaded `table` still points at the old dataset."""
    from superset.daos.chart import ChartDAO

    other = second_dataset(db)
    written = len(rows(db.session))
    chart = ChartDAO.find_by_id(db.chart.id, skip_base_filter=True)
    assert chart is not None
    assert chart.table is db.dataset
    ChartDAO.update(chart, {"datasource_id": other.id})
    db.session.commit()

    (row,) = rows(db.session)[written:]
    assert row["kind"] == "chart"
    assert json.loads(row["state"])["datasource_uuid"] == str(other.uuid)
    assert json.loads(row["project_ids"]) == [str(other.database.uuid)]


def test_dashboard_saved_with_a_chart_moved_to_another_dataset_records_its_project(
    db: Any,
) -> None:
    other = second_dataset(db)
    written = len(rows(db.session))
    load(db)
    assert db.dashboard.slices[0].table is db.dataset
    # The dashboard is queued first, so its row cannot rely on the chart's re-sync.
    db.dashboard.dashboard_title = "Moved"
    db.session.flush()
    db.chart.datasource_id = other.id
    db.session.commit()

    by_kind = {row["kind"]: row for row in rows(db.session)[written:]}
    assert json.loads(by_kind["dashboard"]["project_ids"]) == [str(other.database.uuid)]
    assert json.loads(by_kind["chart"]["project_ids"]) == [str(other.database.uuid)]


def saved_dashboard_titles(db: Any) -> list[str]:
    """Read on a fresh connection: what the commit really stored."""
    with db.session.get_bind().connect() as connection:
        return list(
            connection.execute(sa.text("SELECT dashboard_title FROM dashboards"))
            .scalars()
            .all()
        )


def test_failing_outbox_insert_does_not_fail_the_save_on_postgres(pg_db: Any) -> None:
    change_outbox.OUTBOX.drop(pg_db.session.get_bind())

    pg_db.dashboard.dashboard_title = "Still saved"
    pg_db.session.commit()

    assert saved_dashboard_titles(pg_db) == ["Still saved"]


def fail_with_a_database_error(db: Any) -> Any:
    def fail(*_: Any) -> None:
        db.session.connection().execute(sa.text("SELECT 1 / 0"))

    return fail


def test_failing_read_while_collecting_does_not_lose_the_save_on_postgres(
    pg_db: Any, mocker: Any
) -> None:
    mocker.patch.object(
        change_outbox, "_really_changed", side_effect=fail_with_a_database_error(pg_db)
    )
    pg_db.dashboard.dashboard_title = "Still saved"
    pg_db.session.commit()

    assert saved_dashboard_titles(pg_db) == ["Still saved"]


def test_failing_read_of_a_deleted_object_does_not_lose_the_delete_on_postgres(
    pg_db: Any, mocker: Any
) -> None:
    mocker.patch.object(
        change_outbox, "_outbox_row", side_effect=fail_with_a_database_error(pg_db)
    )
    pg_db.session.delete(pg_db.dashboard)
    pg_db.session.commit()

    assert saved_dashboard_titles(pg_db) == []


def test_failing_editor_lookup_does_not_lose_the_save_on_postgres(
    app: Any, pg_db: Any, mocker: Any
) -> None:
    mocker.patch.object(
        rls_guard,
        "is_automation_principal",
        side_effect=fail_with_a_database_error(pg_db),
    )
    with app.test_request_context():
        g.user = SimpleNamespace(
            id=7, email="a@example.com", username="alice", is_authenticated=True
        )
        pg_db.dashboard.dashboard_title = "Still saved"
        pg_db.session.commit()

    assert saved_dashboard_titles(pg_db) == ["Still saved"]
    (row,) = rows(pg_db.session)
    assert (row["user_id"], row["actor"]) == (7, None)


def test_row_changed_on_is_utc_when_the_pod_clock_is_not(
    db: Any, monkeypatch: Any
) -> None:
    monkeypatch.setenv("TZ", "America/Chicago")
    time.tzset()
    try:
        db.dashboard.dashboard_title = "Renamed"
        db.session.commit()
    finally:
        monkeypatch.undo()
        time.tzset()

    (row,) = rows(db.session)
    utc_now = datetime.now(timezone.utc).replace(tzinfo=None)
    assert abs(row["changed_on"] - utc_now) < timedelta(minutes=5)


def test_row_of_an_object_without_changed_on_keeps_it_null(db: Any) -> None:
    db.dashboard.changed_on = None

    row = change_outbox._outbox_row(db.dashboard, "dashboard", "upsert")

    assert row["changed_on"] is None
