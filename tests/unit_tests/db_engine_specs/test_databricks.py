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
# pylint: disable=unused-argument, import-outside-toplevel, protected-access

from datetime import datetime
from typing import Any, Optional
from unittest.mock import Mock

import pytest
from flask import current_app
from pytest_mock import MockerFixture
from sqlalchemy import types

from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec
from superset.errors import ErrorLevel, SupersetError, SupersetErrorType
from superset.sql.parse import Table
from superset.utils import json
from tests.unit_tests.db_engine_specs.utils import assert_convert_dttm
from tests.unit_tests.fixtures.common import dttm  # noqa: F401


def _user_agent() -> str:
    return f"PlaidCloud_Lakehouse/{current_app.config['VERSION_STRING']}"


def test_partner_user_agent_is_product_slash_version() -> None:
    """
    Databricks' partner format is ``<isv_product>/<version>``.
    """
    database = Mock()
    database.extra = {}
    connect_args = DatabricksNativeEngineSpec.get_extra_params(database)[
        "engine_params"
    ]["connect_args"]
    product, _, version = connect_args["user_agent_entry"].partition("/")
    assert product == "PlaidCloud_Lakehouse"
    assert version
    assert connect_args["http_headers"] == [
        ("User-Agent", connect_args["user_agent_entry"])
    ]


def test_partner_user_agent_falls_back_to_dev_without_version(
    mocker: MockerFixture,
) -> None:
    mocker.patch.dict(current_app.config, {"VERSION_STRING": None})
    database = Mock()
    database.extra = {}
    connect_args = DatabricksNativeEngineSpec.get_extra_params(database)[
        "engine_params"
    ]["connect_args"]
    assert connect_args["user_agent_entry"] == "PlaidCloud_Lakehouse/dev"


def test_get_parameters_from_uri() -> None:
    """
    Test that the result from ``get_parameters_from_uri`` is JSON serializable.
    """
    from superset.db_engine_specs.databricks import (
        DatabricksNativeEngineSpec,
        DatabricksNativeParametersType,
    )

    parameters = DatabricksNativeEngineSpec.get_parameters_from_uri(
        "databricks+connector://token:abc12345@my_hostname:1234/test"
    )
    assert parameters == DatabricksNativeParametersType(
        {
            "access_token": "abc12345",
            "host": "my_hostname",
            "port": 1234,
            "database": "test",
            "encryption": False,
        }
    )
    assert json.loads(json.dumps(parameters)) == parameters


def test_build_sqlalchemy_uri() -> None:
    """
    test that the parameters are can correctly be compiled into a
    sqlalchemy_uri
    """
    from superset.db_engine_specs.databricks import (
        DatabricksNativeEngineSpec,
        DatabricksNativeParametersType,
    )

    parameters = DatabricksNativeParametersType(
        {
            "access_token": "abc12345",
            "host": "my_hostname",
            "port": 1234,
            "database": "test",
            "encryption": False,
        }
    )
    encrypted_extra = None
    sqlalchemy_uri = DatabricksNativeEngineSpec.build_sqlalchemy_uri(
        parameters, encrypted_extra
    )
    assert sqlalchemy_uri == (
        "databricks+connector://token:abc12345@my_hostname:1234/test"
    )


def test_parameters_json_schema() -> None:
    """
    test that the parameters schema can be converted to json
    """
    from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec

    json_schema = DatabricksNativeEngineSpec.parameters_json_schema()

    assert json_schema == {
        "type": "object",
        "properties": {
            "access_token": {"type": "string"},
            "database": {"type": "string"},
            "encryption": {
                "description": "Use an encrypted connection to the database",
                "type": "boolean",
            },
            "host": {"type": "string"},
            "http_path": {"type": "string"},
            "port": {
                "description": "Database port",
                "maximum": 65536,
                "minimum": 0,
                "type": "integer",
            },
        },
        "required": ["access_token", "database", "host", "http_path", "port"],
    }


def test_get_extra_params(mocker: MockerFixture) -> None:
    """
    Test the ``get_extra_params`` method.
    """
    from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec

    database = mocker.MagicMock()

    database.extra = {}
    assert DatabricksNativeEngineSpec.get_extra_params(database) == {
        "engine_params": {
            "connect_args": {
                "http_headers": [("User-Agent", _user_agent())],
                "user_agent_entry": _user_agent(),
                "enable_metric_view_metadata": True,
            }
        }
    }

    database.extra = json.dumps(
        {
            "engine_params": {
                "connect_args": {
                    "http_headers": [
                        ("User-Agent", "Custom user agent"),
                        ("X-Trace", "1"),
                    ],
                    "_user_agent_entry": "Custom user agent",
                    "foo": "bar",
                }
            }
        }
    )
    assert DatabricksNativeEngineSpec.get_extra_params(database) == {
        "engine_params": {
            "connect_args": {
                "http_headers": [
                    ("X-Trace", "1"),
                    ("User-Agent", _user_agent()),
                ],
                "user_agent_entry": _user_agent(),
                "enable_metric_view_metadata": True,
                "foo": "bar",
            }
        }
    }

    # it should also remove whitespace from http_path
    database.extra = json.dumps(
        {
            "engine_params": {
                "connect_args": {
                    "http_headers": [("User-Agent", "Custom user agent")],
                    "user_agent_entry": "Custom user agent",
                    "http_path": "/some_path_here_with_whitespace ",
                }
            }
        }
    )
    assert DatabricksNativeEngineSpec.get_extra_params(database) == {
        "engine_params": {
            "connect_args": {
                "http_headers": [("User-Agent", _user_agent())],
                "user_agent_entry": _user_agent(),
                "enable_metric_view_metadata": True,
                "http_path": "/some_path_here_with_whitespace",
            }
        }
    }


def test_extract_errors() -> None:
    """
    Test that custom error messages are extracted correctly.
    """

    msg = ": mismatched input 'from_'. Expecting: "
    result = DatabricksNativeEngineSpec.extract_errors(Exception(msg))

    assert result == [
        SupersetError(
            message=": mismatched input 'from_'. Expecting: ",
            error_type=SupersetErrorType.GENERIC_DB_ENGINE_ERROR,
            level=ErrorLevel.ERROR,
            extra={
                "engine_name": "Databricks (legacy)",
                "issue_codes": [
                    {
                        "code": 1002,
                        "message": "Issue 1002 - The database returned an unexpected error.",  # noqa: E501
                    }
                ],
            },
        )
    ]


def test_extract_errors_with_context() -> None:
    """
    Test that custom error messages are extracted correctly with context.
    """

    msg = ": mismatched input 'from_'. Expecting: "
    context = {"hostname": "foo"}
    result = DatabricksNativeEngineSpec.extract_errors(Exception(msg), context)

    assert result == [
        SupersetError(
            message=": mismatched input 'from_'. Expecting: ",
            error_type=SupersetErrorType.GENERIC_DB_ENGINE_ERROR,
            level=ErrorLevel.ERROR,
            extra={
                "engine_name": "Databricks (legacy)",
                "issue_codes": [
                    {
                        "code": 1002,
                        "message": "Issue 1002 - The database returned an unexpected error.",  # noqa: E501
                    }
                ],
            },
        )
    ]


@pytest.mark.parametrize(
    "target_type,expected_result",
    [
        ("Date", "CAST('2019-01-02' AS DATE)"),
        (
            "TimeStamp",
            "CAST('2019-01-02 03:04:05.678900' AS TIMESTAMP)",
        ),
        ("UnknownType", None),
    ],
)
def test_convert_dttm(
    target_type: str,
    expected_result: Optional[str],
    dttm: datetime,  # noqa: F811
) -> None:
    from superset.db_engine_specs.databricks import (
        DatabricksNativeEngineSpec as spec,  # noqa: N813
    )

    assert_convert_dttm(spec, target_type, expected_result, dttm)


def test_get_prequeries(mocker: MockerFixture) -> None:
    """
    Test the ``get_prequeries`` method.
    """
    from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec

    database = mocker.MagicMock()

    assert DatabricksNativeEngineSpec.get_prequeries(database) == []
    assert DatabricksNativeEngineSpec.get_prequeries(database, schema="test") == [
        "USE SCHEMA `test`",
    ]
    assert DatabricksNativeEngineSpec.get_prequeries(database, catalog="test") == [
        "USE CATALOG `test`",
    ]
    assert DatabricksNativeEngineSpec.get_prequeries(
        database, catalog="foo", schema="bar"
    ) == [
        "USE CATALOG `foo`",
        "USE SCHEMA `bar`",
    ]

    assert DatabricksNativeEngineSpec.get_prequeries(
        database, catalog="with-hyphen", schema="hyphen-again"
    ) == [
        "USE CATALOG `with-hyphen`",
        "USE SCHEMA `hyphen-again`",
    ]

    assert DatabricksNativeEngineSpec.get_prequeries(
        database, catalog="`escaped-hyphen`", schema="`hyphen-escaped`"
    ) == [
        "USE CATALOG `escaped-hyphen`",
        "USE SCHEMA `hyphen-escaped`",
    ]


def m2m_database(
    mocker: MockerFixture, encrypted_extra: Optional[dict[str, Any]] = None
):
    database = mocker.MagicMock()
    database.url_object.host = "dbc-1.cloud.databricks.com"
    database.encrypted_extra = encrypted_extra and json.dumps(encrypted_extra)
    return database


M2M = {
    "auth_method": "oauth-m2m",
    "auth_params": {"client_id": "sp-id", "client_secret": "sp-secret"},
}


def test_oauth_m2m_credentials_refresh_on_expiry(mocker: MockerFixture) -> None:
    from superset.db_engine_specs.databricks import (
        DatabricksNativeEngineSpec,
        oauth_m2m_credentials,
    )

    oauth_m2m_credentials.cache_clear()
    clock = mocker.patch(
        "superset.db_engine_specs.databricks.time.monotonic", return_value=0.0
    )
    post = mocker.patch("superset.db_engine_specs.databricks.requests.post")
    post.return_value.json.side_effect = [
        {"access_token": "t1", "expires_in": 3600},
        {"access_token": "t2", "expires_in": 3600},
    ]
    params: dict[str, Any] = {"connect_args": {"http_path": "/sql/1"}}

    DatabricksNativeEngineSpec.update_params_from_encrypted_extra(
        m2m_database(mocker, M2M), params
    )
    provider = params["connect_args"]["credentials_provider"]
    headers = provider()

    assert params["connect_args"]["http_path"] == "/sql/1"
    assert headers() == {"Authorization": "Bearer t1"}
    clock.return_value = 3000.0
    assert headers() == {"Authorization": "Bearer t1"}
    clock.return_value = 3541.0  # within a minute of expiry
    assert headers() == {"Authorization": "Bearer t2"}
    post.assert_called_with(
        "https://dbc-1.cloud.databricks.com/oidc/v1/token",
        data={"grant_type": "client_credentials", "scope": "sql"},
        auth=("sp-id", "sp-secret"),
        headers={"User-Agent": _user_agent()},
        timeout=30,
    )
    assert post.call_count == 2

    # A new engine for the next query reuses the same provider and token.
    again: dict[str, Any] = {}
    DatabricksNativeEngineSpec.update_params_from_encrypted_extra(
        m2m_database(mocker, M2M), again
    )
    assert again["connect_args"]["credentials_provider"] is provider


def test_pat_and_other_encrypted_extra_unchanged(mocker: MockerFixture) -> None:
    from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec

    params: dict[str, Any] = {}
    DatabricksNativeEngineSpec.update_params_from_encrypted_extra(
        m2m_database(mocker), params
    )
    assert params == {}

    DatabricksNativeEngineSpec.update_params_from_encrypted_extra(
        m2m_database(mocker, {"pool_size": 5}), params
    )
    assert params == {"pool_size": 5}


def test_oauth_m2m_secret_masked(mocker: MockerFixture) -> None:
    from superset.constants import PASSWORD_MASK
    from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec

    masked = DatabricksNativeEngineSpec.mask_encrypted_extra(json.dumps(M2M))

    assert masked is not None
    assert "sp-secret" not in masked
    assert json.loads(masked)["auth_params"] == PASSWORD_MASK
    assert DatabricksNativeEngineSpec.unmask_encrypted_extra(
        json.dumps(M2M), masked
    ) == json.dumps(M2M)
    rotated = {**M2M, "auth_params": {"client_id": "sp-id", "client_secret": "new"}}
    assert (
        json.loads(
            DatabricksNativeEngineSpec.unmask_encrypted_extra(  # type: ignore[arg-type]
                json.dumps(M2M), json.dumps(rotated)
            )
        )
        == rotated
    )


def test_oauth_m2m_credentials_fit_connector(mocker: MockerFixture) -> None:
    authenticators = pytest.importorskip("databricks.sql.auth.authenticators")
    from superset.db_engine_specs.databricks import OAuthM2MCredentials

    post = mocker.patch("superset.db_engine_specs.databricks.requests.post")
    post.return_value.json.return_value = {"access_token": "t1", "expires_in": 60}
    headers: dict[str, Any] = {}

    authenticators.ExternalAuthProvider(
        OAuthM2MCredentials(
            "dbc-1.cloud.databricks.com", "sp-id", "sp-secret", _user_agent()
        )
    ).add_headers(headers)

    assert headers == {"Authorization": "Bearer t1"}


@pytest.mark.parametrize(
    "host",
    [
        "evil.example.com",
        "dbc-1.cloud.databricks.com.evil.io",
        "cloud.databricks.com",
        "dbc-1.cloud-databricks.com",
        "",
    ],
)
def test_oauth_m2m_secret_only_to_databricks_hosts(
    mocker: MockerFixture, host: str
) -> None:
    from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec

    database = m2m_database(mocker, M2M)
    database.url_object.host = host
    post = mocker.patch("superset.db_engine_specs.databricks.requests.post")

    with pytest.raises(ValueError, match="Databricks workspace host"):
        DatabricksNativeEngineSpec.update_params_from_encrypted_extra(database, {})
    post.assert_not_called()


@pytest.mark.parametrize(
    "host",
    [
        "DBC-1.Cloud.Databricks.com",
        "adb-123.4.azuredatabricks.net",
        "1234.5.gcp.databricks.com",
    ],
)
def test_oauth_m2m_workspace_hosts_accepted(mocker: MockerFixture, host: str) -> None:
    from superset.db_engine_specs.databricks import DatabricksNativeEngineSpec

    database = m2m_database(mocker, M2M)
    database.url_object.host = host
    params: dict[str, Any] = {}

    DatabricksNativeEngineSpec.update_params_from_encrypted_extra(database, params)

    assert "credentials_provider" in params["connect_args"]


PLAID_SCHEMA = "report2cb4d1ff-62fc-4aa7-981a-e4db56ab2ff9"


@pytest.fixture
def databricks_dialect() -> Any:
    """Databricks dialect with the Superset monkeypatch applied (1.x dialect only)."""
    pytest.importorskip("databricks.sqlalchemy.dialect")
    from databricks.sqlalchemy.dialect import DatabricksDialect

    from superset.db_engine_specs.databricks import (
        monkeypatch_dialect_identifier_quoting,
    )

    monkeypatch_dialect_identifier_quoting()
    dialect = DatabricksDialect()
    dialect.catalog = "plaid_test"
    dialect.schema = "default"
    return dialect


def test_has_table_quotes_identifiers(databricks_dialect: Any, mocker: MockerFixture):
    connection = mocker.MagicMock()

    assert databricks_dialect.has_table(connection, "t", schema=PLAID_SCHEMA) is True

    connection.execute.assert_called_once_with(
        f"DESCRIBE TABLE `plaid_test`.`{PLAID_SCHEMA}`.`t`"
    )


def test_has_table_escapes_backticks(databricks_dialect: Any, mocker: MockerFixture):
    connection = mocker.MagicMock()

    databricks_dialect.has_table(connection, "a`b", schema="s`1", catalog="c`")

    connection.execute.assert_called_once_with("DESCRIBE TABLE `c```.`s``1`.`a``b`")


@pytest.mark.parametrize(
    "message", ["Table or view not found", "[TABLE_OR_VIEW_NOT_FOUND] nope"]
)
def test_has_table_not_found(
    databricks_dialect: Any, mocker: MockerFixture, message: str
):
    from sqlalchemy.exc import DatabaseError

    connection = mocker.MagicMock()
    connection.execute.side_effect = DatabaseError("stmt", {}, Exception(message))

    assert databricks_dialect.has_table(connection, "t") is False


def test_has_table_reraises_other_errors(
    databricks_dialect: Any, mocker: MockerFixture
):
    from sqlalchemy.exc import DatabaseError

    connection = mocker.MagicMock()
    connection.execute.side_effect = DatabaseError("stmt", {}, Exception("boom"))

    with pytest.raises(DatabaseError):
        databricks_dialect.has_table(connection, "t")


def test_get_table_and_view_names_quote_identifiers(
    databricks_dialect: Any, mocker: MockerFixture
):
    cursor = mocker.MagicMock()
    cursor.execute.return_value.fetchall.return_value = [("s", "t1", False)]
    databricks_dialect.get_connection_cursor = mocker.MagicMock()
    databricks_dialect.get_connection_cursor.return_value.__enter__.return_value = (
        cursor
    )

    assert databricks_dialect.get_table_names(None, schema=PLAID_SCHEMA) == ["t1"]
    assert databricks_dialect.get_view_names(None, schema=PLAID_SCHEMA) == ["t1"]

    assert [call.args[0] for call in cursor.execute.call_args_list] == [
        f"SHOW TABLES FROM `plaid_test`.`{PLAID_SCHEMA}`",
        f"SHOW VIEWS FROM `plaid_test`.`{PLAID_SCHEMA}`",
    ]


def test_identifier_quoting_is_applied_on_import() -> None:
    pytest.importorskip("databricks.sqlalchemy.dialect")
    from databricks.sqlalchemy.dialect import DatabricksDialect

    import superset.db_engine_specs.databricks  # noqa: F401

    module = DatabricksDialect.has_table.__module__
    assert module == "superset.db_engine_specs.databricks"


# --- Unity Catalog metric views -------------------------------------------------


def _row(
    name: str,
    type_name: str,
    remarks: str | None = None,
    table: tuple[str | None, str, str] = ("c", "s", "mv"),
) -> Any:
    catalog, schema, table_name = table
    return Mock(
        TABLE_CAT=catalog,
        TABLE_SCHEM=schema,
        TABLE_NAME=table_name,
        COLUMN_NAME=name,
        TYPE_NAME=type_name,
        NULLABLE=1,
        COLUMN_DEF=None,
        IS_AUTO_INCREMENT="NO",
        REMARKS=remarks,
    )


@pytest.fixture
def stub_dialect(
    mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, Any]:
    """
    A patched stand-in for the 1.x dialect, so these tests run without
    databricks-sqlalchemy, and the cursor it reads from.
    """
    import sys
    import types as pytypes

    from superset.db_engine_specs.databricks import (
        monkeypatch_dialect_measure_columns,
    )

    stub = pytypes.ModuleType("databricks.sqlalchemy.dialect")
    for name in ("DatabricksDate", "DatabricksDecimal", "DatabricksTimestamp"):
        setattr(stub, name, type(name, (), {}))

    class DatabricksDialect:
        catalog = "c"
        schema = "default"

    stub.DatabricksDialect = DatabricksDialect  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "databricks.sqlalchemy.dialect", stub)
    monkeypatch_dialect_measure_columns()

    dialect: Any = DatabricksDialect()
    cursor = mocker.MagicMock()
    dialect.get_connection_cursor = mocker.MagicMock()
    dialect.get_connection_cursor.return_value.__enter__.return_value = cursor
    return dialect, cursor


def test_dialect_get_columns_marks_measures(stub_dialect: tuple[Any, Any]) -> None:
    """One cursor.columns() call; measures keep the bit and their comment."""
    from databricks.sqlalchemy.dialect import DatabricksDecimal

    dialect, cursor = stub_dialect
    cursor.columns.return_value.fetchall.return_value = [
        _row("region", "STRING", "a dimension comment"),
        _row("Amount", "DECIMAL(18,2) measure", "Sum of revenue"),
        _row("Order Count", "BIGINT measure"),
    ]

    columns = dialect.get_columns(None, "mv", schema="s")

    cursor.columns.assert_called_once_with(
        catalog_name="c", schema_name="s", table_name="mv"
    )
    base = {"nullable": True, "default": None, "autoincrement": False}
    assert columns == [
        {"name": "region", "type": types.String, **base},
        {
            "name": "Amount",
            "type": DatabricksDecimal,
            **base,
            "is_measure": True,
            "comment": "Sum of revenue",
        },
        {
            "name": "Order Count",
            "type": types.BigInteger,
            **base,
            "is_measure": True,
            "comment": None,
        },
    ]


def test_dialect_get_columns_skips_tables_the_pattern_also_matches(
    stub_dialect: tuple[Any, Any],
) -> None:
    """cursor.columns() takes LIKE patterns, where "_" matches any one character."""
    dialect, cursor = stub_dialect
    dialect.catalog = "my_catalog"
    dialect.schema = "my_schema"
    cursor.columns.return_value.fetchall.return_value = [
        _row("mine", "STRING", table=("my_catalog", "my_schema", "my_table")),
        _row("catalog", "STRING", table=("my-catalog", "my_schema", "my_table")),
        _row("schema", "STRING", table=("my_catalog", "my-schema", "my_table")),
        _row("table", "STRING", table=("my_catalog", "my_schema", "my-table")),
    ]

    columns = dialect.get_columns(None, "my_table")

    assert [column["name"] for column in columns] == ["mine"]


@pytest.mark.parametrize(
    "catalog, schema, reported_catalog",
    [
        pytest.param("Main", "Sales", "main", id="another case"),
        pytest.param("main", "sales", None, id="no catalog reported"),
        pytest.param("spark_catalog", "sales", "hive_metastore", id="an alias"),
        pytest.param(None, None, "main", id="no catalog or schema in the URI"),
    ],
)
def test_dialect_get_columns_keeps_the_table_when_names_differ(
    stub_dialect: tuple[Any, Any],
    catalog: str | None,
    schema: str | None,
    reported_catalog: str | None,
) -> None:
    """A table left without columns would make a dataset sync delete its columns."""
    dialect, cursor = stub_dialect
    dialect.catalog = catalog
    dialect.schema = schema
    cursor.columns.return_value.fetchall.return_value = [
        _row("region", "STRING", table=(reported_catalog, "sales", "orders")),
    ]

    columns = dialect.get_columns(None, "Orders")

    assert [column["name"] for column in columns] == ["region"]


def test_real_dialect_get_columns_marks_measures(mocker: MockerFixture) -> None:
    """The patched databricks-sqlalchemy 1.0.5 dialect, fed cursor.columns() rows."""
    pytest.importorskip("databricks.sqlalchemy.dialect")
    from databricks.sqlalchemy.dialect import DatabricksDecimal, DatabricksDialect
    from sqlalchemy.engine.url import make_url

    import superset.db_engine_specs.databricks  # noqa: F401

    dialect = DatabricksDialect()
    dialect.create_connect_args(make_url("databricks://token:x@h?catalog=c&schema=s"))
    cursor = mocker.MagicMock()
    cursor.columns.return_value.fetchall.return_value = [
        _row("region", "STRING", "a dimension comment"),
        _row("Amount", "DECIMAL(18,2) measure", "Sum of revenue"),
    ]
    mocker.patch.object(dialect, "get_connection_cursor")
    dialect.get_connection_cursor.return_value.__enter__.return_value = cursor

    columns = dialect.get_columns(None, "mv")

    # 1.0.5's own output for a plain column, untouched
    base = {"nullable": True, "default": None, "autoincrement": False}
    assert columns == [
        {"name": "region", "type": types.String, **base},
        {
            "name": "Amount",
            "type": DatabricksDecimal,
            **base,
            "is_measure": True,
            "comment": "Sum of revenue",
        },
    ]
    assert cursor.columns.call_args_list == [
        mocker.call(catalog_name="c", schema_name="s", table_name="mv")
    ]


MV_COLUMNS = [
    {"name": "region", "type": types.String(), "nullable": True},
    {
        "name": "Total Revenue",
        "type": types.BigInteger(),
        "nullable": True,
        "is_measure": True,
        "comment": "Sum of revenue",
    },
]


def _inspector(mocker: MockerFixture, columns: list[dict[str, Any]]) -> Any:
    inspector = mocker.MagicMock()
    inspector.get_columns.return_value = [dict(column) for column in columns]
    return inspector


def test_get_columns_measure_carries_metric(mocker: MockerFixture) -> None:
    from superset.db_engine_specs.databricks import DatabricksPythonConnectorEngineSpec

    inspector = _inspector(mocker, MV_COLUMNS)
    columns = DatabricksPythonConnectorEngineSpec.get_columns(
        inspector, Table("mv", "s", "c")
    )

    assert [(c["column_name"], c.get("metric")) for c in columns] == [
        ("region", None),
        (
            "Total Revenue",
            {
                "metric_name": "Total Revenue",
                "expression": "MEASURE(`Total Revenue`)",
                "description": "Sum of revenue",
            },
        ),
    ]
    assert not any("is_measure" in c for c in columns)


def test_get_columns_regular_table_unchanged(mocker: MockerFixture) -> None:
    from superset.db_engine_specs.base import BaseEngineSpec
    from superset.db_engine_specs.databricks import DatabricksPythonConnectorEngineSpec

    table_columns = [MV_COLUMNS[0], {"name": "revenue", "type": types.Integer()}]
    table = Table("t", "s", "c")

    assert DatabricksPythonConnectorEngineSpec.get_columns(
        _inspector(mocker, table_columns), table
    ) == BaseEngineSpec.get_columns(_inspector(mocker, table_columns), table)


def test_measure_with_backtick_is_escaped(mocker: MockerFixture) -> None:
    from superset.db_engine_specs.databricks import DatabricksPythonConnectorEngineSpec

    inspector = _inspector(
        mocker, [{"name": "a`b", "type": types.BigInteger(), "is_measure": True}]
    )
    (column,) = DatabricksPythonConnectorEngineSpec.get_columns(
        inspector, Table("mv", "s", "c")
    )

    assert column["metric"]["expression"] == "MEASURE(`a``b`)"


def _mv_cols(mocker: MockerFixture) -> list[Any]:
    from superset.db_engine_specs.databricks import DatabricksPythonConnectorEngineSpec

    return DatabricksPythonConnectorEngineSpec.get_columns(
        _inspector(mocker, MV_COLUMNS), Table("mv", "s", "c")
    )


@pytest.mark.parametrize(
    "spec_name, source",
    [
        ("DatabricksPythonConnectorEngineSpec", "s.mv"),
        ("DatabricksNativeEngineSpec", "c.s.mv"),
    ],
)
def test_select_star_metric_view(
    mocker: MockerFixture, spec_name: str, source: str
) -> None:
    """SQL Lab passes the columns it fetched: no second lookup."""
    from sqlalchemy.engine.default import DefaultDialect

    from superset.db_engine_specs import databricks

    database = mocker.MagicMock()
    sql = getattr(databricks, spec_name).select_star(
        database,
        Table("mv", "s", "c"),
        DefaultDialect(),
        limit=100,
        show_cols=True,
        indent=False,
        cols=_mv_cols(mocker),
    )

    assert sql == (
        "SELECT `region`, MEASURE(`Total Revenue`) AS `Total Revenue` "  # noqa: S608
        f"FROM {source} GROUP BY ALL LIMIT 100"
    )
    database.get_columns.assert_not_called()


def test_select_star_api_fetches_columns_once(mocker: MockerFixture) -> None:
    """/select_star (latest_partition, no cols) fetches columns once, as base does."""
    from sqlalchemy.engine.default import DefaultDialect

    from superset.db_engine_specs.base import BaseEngineSpec
    from superset.db_engine_specs.databricks import DatabricksPythonConnectorEngineSpec

    ours, base = mocker.MagicMock(), mocker.MagicMock()
    ours.get_columns.return_value = _mv_cols(mocker)
    base.get_columns.return_value = _mv_cols(mocker)

    sql = DatabricksPythonConnectorEngineSpec.select_star(
        ours, Table("mv", "s", "c"), DefaultDialect(), indent=False
    )
    BaseEngineSpec.select_star(base, Table("mv", "s", None), DefaultDialect())

    assert sql == (
        "SELECT `region`, MEASURE(`Total Revenue`) AS `Total Revenue` "
        "FROM s.mv GROUP BY ALL LIMIT 100"
    )
    assert ours.get_columns.call_args_list == base.get_columns.call_args_list


@pytest.mark.parametrize("show_cols, latest_partition", [(False, False), (True, True)])
def test_select_star_regular_table_is_base(
    mocker: MockerFixture, show_cols: bool, latest_partition: bool
) -> None:
    """A table without measures gets base's SQL from the same single lookup."""
    from sqlalchemy.engine.default import DefaultDialect

    from superset.db_engine_specs.base import BaseEngineSpec
    from superset.db_engine_specs.databricks import DatabricksPythonConnectorEngineSpec

    def database() -> Any:
        database = mocker.MagicMock()
        database.get_columns.return_value = [
            {"column_name": "region", "name": "region", "type": types.String()}
        ]
        database.compile_sqla_query = lambda qry, *a: str(
            qry.compile(
                dialect=DefaultDialect(), compile_kwargs={"literal_binds": True}
            )
        )
        return database

    ours, base = database(), database()
    args = (
        Table("t", "s", "c"),
        DefaultDialect(),
        100,
        show_cols,
        False,
        latest_partition,
    )

    assert DatabricksPythonConnectorEngineSpec.select_star(ours, *args) == (
        BaseEngineSpec.select_star(base, Table("t", "s", None), *args[1:])
    )
    assert ours.get_columns.call_args_list == base.get_columns.call_args_list


def test_escape_identifier_doubles_backticks() -> None:
    """Runs without databricks-sqlalchemy: a preparer configured like 1.x's."""
    from sqlalchemy.engine.default import DefaultDialect
    from sqlalchemy.sql.compiler import IdentifierPreparer

    from superset.db_engine_specs.databricks import escape_identifier

    class BacktickPreparer(IdentifierPreparer):
        def __init__(self, dialect: Any) -> None:
            super().__init__(dialect, initial_quote="`")

    assert BacktickPreparer(DefaultDialect()).quote_identifier("a`b") == "`a`b`"
    BacktickPreparer._escape_identifier = escape_identifier
    assert BacktickPreparer(DefaultDialect()).quote_identifier("a`b") == "`a``b`"


def test_identifier_preparer_escapes_backticks() -> None:
    pytest.importorskip("databricks.sqlalchemy.dialect")
    from databricks.sqlalchemy.dialect import DatabricksDialect
    from databricks.sqlalchemy.dialect.base import DatabricksIdentifierPreparer

    import superset.db_engine_specs.databricks  # noqa: F401

    preparer = DatabricksIdentifierPreparer(DatabricksDialect())
    assert preparer.quote_identifier("a`b") == "`a``b`"


def test_connect_without_metric_view_metadata_on_older_runtime(
    mocker: MockerFixture,
) -> None:
    """
    A runtime that does not know the conf refuses the session: connect without
    it, and skip it for that warehouse afterwards (one refused attempt in all).
    """
    from superset.db_engine_specs import databricks

    class Error(Exception):
        pass

    refused = []

    def refuse(**cparams: Any) -> None:
        # like the connector: the conf goes into the caller's session_configuration
        conf = cparams.setdefault("session_configuration", {})
        conf["spark.sql.thriftserver.metadata.metricview.enabled"] = "true"
        refused.append(cparams["http_path"])
        raise Error(
            "[CONFIG_NOT_AVAILABLE.WITHOUT_SUGGESTION] Configuration "
            "spark.sql.thriftserver.metadata.metricview.enabled is not available."
        )

    dialect = mocker.MagicMock()
    dialect.dbapi.Error = Error
    dialect.dbapi.connect.side_effect = refuse
    mocker.patch.object(databricks, "METRIC_VIEW_METADATA_UNSUPPORTED", set())

    def connect() -> tuple[Any, dict[str, Any]]:
        cparams = {
            "server_hostname": "h",
            "http_path": "/p",
            "session_configuration": {"ANSI_MODE": "true"},
            "enable_metric_view_metadata": True,
        }
        return (
            databricks.connect_with_metric_view_metadata(dialect, None, [], cparams),
            cparams,
        )

    # None: SQLAlchemy then connects with the remaining cparams, conf removed
    plain = {
        "server_hostname": "h",
        "http_path": "/p",
        "session_configuration": {"ANSI_MODE": "true"},
    }
    assert connect() == (None, plain)
    assert connect() == (None, plain)
    assert refused == ["/p"]


def test_metric_view_metadata_skipped_per_warehouse(mocker: MockerFixture) -> None:
    """Two warehouses on one host: only the one that refused goes without the flag."""
    from superset.db_engine_specs import databricks

    class Error(Exception):
        pass

    def connect(**cparams: Any) -> Any:
        if cparams["http_path"] == "/old":
            raise Error("Configuration ...metricview.enabled is not available.")
        return cparams

    dialect = mocker.MagicMock()
    dialect.dbapi.Error = Error
    dialect.dbapi.connect.side_effect = connect
    mocker.patch.object(databricks, "METRIC_VIEW_METADATA_UNSUPPORTED", set())

    def flag_sent(http_path: str) -> bool:
        cparams = {
            "server_hostname": "h",
            "http_path": http_path,
            "enable_metric_view_metadata": True,
        }
        opened = databricks.connect_with_metric_view_metadata(
            dialect, None, [], cparams
        )
        return opened is not None and opened["enable_metric_view_metadata"]

    assert [flag_sent(p) for p in ("/old", "/new", "/old", "/new")] == [
        False,
        True,
        False,
        True,
    ]


def test_fallback_reconnects_without_conf_through_real_connector(
    mocker: MockerFixture,
) -> None:
    """
    The real connector and dialect, a database extra with session_configuration,
    and a runtime that refuses the conf at OpenSession: the retry must not carry it.
    """
    pytest.importorskip("databricks.sqlalchemy")
    import databricks.sql.exc
    import databricks.sql.session
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool

    from superset.db_engine_specs import databricks as spec

    conf = "spark.sql.thriftserver.metadata.metricview.enabled"
    opened = []

    class SessionOpenedError(Exception):
        pass

    def open_session(session: Any) -> None:
        sent = dict(session.session_configuration or {})
        if conf in sent:
            raise databricks.sql.exc.DatabaseError(
                f"[CONFIG_NOT_AVAILABLE.WITHOUT_SUGGESTION] Configuration {conf} "
                "is not available."
            )
        opened.append(sent)
        raise SessionOpenedError  # stop before any network

    mocker.patch.object(databricks.sql.session.Session, "open", open_session)
    mocker.patch.object(spec, "METRIC_VIEW_METADATA_UNSUPPORTED", set())
    engine = create_engine(
        "databricks://token:x@h.example.com?http_path=/sql/1.0/warehouses/w",
        poolclass=NullPool,
        connect_args={
            "enable_metric_view_metadata": True,
            "enable_telemetry": False,
            "session_configuration": {"ANSI_MODE": "true"},
        },
    )

    for _ in range(2):
        with pytest.raises(SessionOpenedError):
            engine.raw_connection()

    assert opened == [{"ANSI_MODE": "true"}] * 2


def test_connect_listener_runs_after_the_dialect_listener() -> None:
    from sqlalchemy import create_engine, event
    from sqlalchemy.engine import Engine

    from superset.db_engine_specs.databricks import connect_with_metric_view_metadata

    assert event.contains(Engine, "do_connect", connect_with_metric_view_metadata)

    pytest.importorskip("databricks.sqlalchemy")
    from databricks.sqlalchemy.dialect import receive_do_connect

    listeners = list(create_engine("databricks://h").dialect.dispatch.do_connect)
    assert listeners.index(receive_do_connect) < listeners.index(
        connect_with_metric_view_metadata
    )


def test_connect_with_metric_view_metadata(mocker: MockerFixture) -> None:
    from superset.db_engine_specs import databricks

    dialect = mocker.MagicMock()
    mocker.patch.object(databricks, "METRIC_VIEW_METADATA_UNSUPPORTED", set())
    cparams = {
        "server_hostname": "h",
        "http_path": "/p",
        "enable_metric_view_metadata": True,
    }

    connection = databricks.connect_with_metric_view_metadata(
        dialect, None, [], cparams
    )

    assert connection is dialect.dbapi.connect.return_value
    assert dialect.dbapi.connect.call_args.kwargs["enable_metric_view_metadata"]


def test_connect_other_errors_propagate(mocker: MockerFixture) -> None:
    from superset.db_engine_specs import databricks

    class Error(Exception):
        pass

    dialect = mocker.MagicMock()
    dialect.dbapi.Error = Error
    dialect.dbapi.connect.side_effect = Error("[CONFIG_NOT_AVAILABLE] foo.bar")
    mocker.patch.object(databricks, "METRIC_VIEW_METADATA_UNSUPPORTED", set())

    with pytest.raises(Error):
        databricks.connect_with_metric_view_metadata(
            dialect, None, [], {"enable_metric_view_metadata": True}
        )
