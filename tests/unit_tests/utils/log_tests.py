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

# Corpus rows are request bodies (long strings, SQL text).
# ruff: noqa: E501, S608
import re
import time
from typing import Any

import pytest
from pytest_mock import MockerFixture
from sqlalchemy.exc import IntegrityError

from superset import db
from superset.app import SupersetApp
from superset.constants import PASSWORD_MASK
from superset.utils import json
from superset.utils.log import (
    DBEventLogger,
    get_logger_from_status,
    redact_log_payload,
    StdOutEventLogger,
)


def test_log_from_status_exception() -> None:
    (func, log_level) = get_logger_from_status(500)
    assert func.__name__ == "exception"
    assert log_level == "exception"


def test_log_from_status_warning() -> None:
    (func, log_level) = get_logger_from_status(422)
    assert func.__name__ == "warning"
    assert log_level == "warning"


def test_log_from_status_info() -> None:
    (func, log_level) = get_logger_from_status(300)
    assert func.__name__ == "info"
    assert log_level == "info"


# Every secret contains S; a record leaks if S appears anywhere in it.
# KEEP_ values are non-secret and must survive redaction.
S = "S3CR3T"
J = json.dumps

PEM = f"-----BEGIN PRIVATE KEY-----\\n{S}pem\\n-----END PRIVATE KEY-----"
URI = f"starrocks://report_user:{S}pw@sr-fe:9030/KEEP_catalog.KEEP_db"

# name, action, request kwargs, payload_override
CORPUS = [
    # --- secret-bearing (must not leak) ---
    (
        "plaid internal POST (password + uri)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "database_name": "KEEP_proj",
                "password": f"{S}pw",
                "sqlalchemy_uri": URI,
                "extra": J({"plaid_credential_fingerprint": "KEEP_fp"}),
            },
        },
        {},
    ),
    (
        "plaid stale-rewrite PUT",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/7",
            "json": {
                "database_name": "KEEP_proj",
                "password": f"{S}pw",
                "sqlalchemy_uri": URI,
            },
        },
        {"pk": 7},
    ),
    (
        "plaid Databricks M2M",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/8",
            "json": {
                "database_name": "KEEP_dbx",
                "sqlalchemy_uri": "databricks://token:@host:443/KEEP_cat",
                "masked_encrypted_extra": J(
                    {
                        "auth_method": "oauth-m2m",
                        "auth_params": {"client_id": "cid", "client_secret": f"{S}m2m"},
                    }
                ),
            },
        },
        {},
    ),
    (
        "plaid Snowflake keypair",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "database_name": "KEEP_sf",
                "masked_encrypted_extra": J(
                    {"auth_method": "keypair", "auth_params": {"privatekey_body": PEM}}
                ),
            },
        },
        {},
    ),
    (
        "plaid Databricks PAT in uri+password",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "database_name": "KEEP_pat",
                "password": f"{S}pat",
                "sqlalchemy_uri": f"databricks://token:{S}pat@adb-1.azuredatabricks.net:443/KEEP_cat",
            },
        },
        {},
    ),
    (
        "raw encrypted_extra key",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "database_name": "KEEP_bq",
                "encrypted_extra": J({"credentials_info": {"private_key": PEM}}),
            },
        },
        {},
    ),
    (
        "ssh_tunnel nested",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "database_name": "KEEP_ssh",
                "ssh_tunnel": {
                    "server_address": "KEEP_bastion",
                    "password": f"{S}a",
                    "private_key": PEM,
                    "private_key_password": f"{S}b",
                },
            },
        },
        {},
    ),
    (
        "dynamic form parameters.password",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "engine": "postgresql",
                "parameters": {"host": "KEEP_host", "password": f"{S}p"},
            },
        },
        {},
    ),
    (
        "parameters.access_token (databricks)",
        "DatabaseRestApi.validate_parameters",
        {
            "method": "POST",
            "path": "/api/v1/database/validate_parameters/",
            "json": {
                "engine": "databricks",
                "parameters": {"host": "KEEP_host", "access_token": f"{S}tok"},
            },
        },
        {},
    ),
    (
        "parameters.credentials_info dict (bigquery)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "parameters": {
                    "credentials_info": {"project_id": "p", "private_key": PEM}
                }
            },
        },
        {},
    ),
    (
        "parameters.service_account_info string (gsheets)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {"parameters": {"service_account_info": J({"private_key": PEM})}},
        },
        {},
    ),
    (
        "parameters.oauth2_client_info.secret",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "parameters": {
                    "oauth2_client_info": {"id": "KEEP_id", "secret": f"{S}o"}
                }
            },
        },
        {},
    ),
    (
        "test_connection endpoint",
        "DatabaseRestApi.test_connection",
        {
            "method": "POST",
            "path": "/api/v1/database/test_connection/",
            "json": {"sqlalchemy_uri": URI, "password": f"{S}pw"},
        },
        {},
    ),
    (
        "secondary action test_connection_attempt",
        "test_connection_attempt",
        {
            "method": "POST",
            "path": "/api/v1/database/test_connection/",
            "json": {"sqlalchemy_uri": URI, "password": f"{S}pw"},
        },
        {"engine": "KEEP_starrocks"},
    ),
    (
        "secondary action db_creation_failed",
        "db_creation_failed.DatabaseInvalidError",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {"password": f"{S}pw", "sqlalchemy_uri": URI},
        },
        {"engine": "KEEP_starrocks"},
    ),
    (
        "secondary action execute_sql in db request",
        "execute_sql",
        {
            "method": "PUT",
            "path": "/api/v1/database/7",
            "json": {"password": f"{S}pw", "sqlalchemy_uri": URI},
        },
        {"object_ref": "KEEP_ref"},
    ),
    (
        "oauth2 callback args",
        "DatabaseRestApi.oauth2",
        {
            "method": "GET",
            "path": "/api/v1/database/oauth2/",
            "query_string": {
                "code": f"{S}code",
                "state": f"{S}state",
                "scope": "KEEP_scope",
            },
        },
        {},
    ),
    (
        "import form: dashboards",
        "DashboardRestApi.import_",
        {
            "method": "POST",
            "path": "/api/v1/dashboard/import/",
            "data": {
                "overwrite": "KEEP_true",
                "passwords": J({"databases/x.yaml": f"{S}1"}),
                "ssh_tunnel_passwords": J({"databases/x.yaml": f"{S}2"}),
                "ssh_tunnel_private_keys": J({"databases/x.yaml": PEM}),
                "ssh_tunnel_private_key_passwords": J({"databases/x.yaml": f"{S}3"}),
            },
        },
        {},
    ),
    (
        "import form: encrypted_extra_secrets",
        "ImportExportRestApi.import_",
        {
            "method": "POST",
            "path": "/api/v1/assets/import/",
            "data": {
                "encrypted_extra_secrets": J(
                    {"databases/x.yaml": {"$.credentials_info.private_key": PEM}}
                )
            },
        },
        {},
    ),
    (
        "user changes own password",
        "CurrentUserRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/me/",
            "json": {"first_name": "KEEP_name", "password": f"{S}new"},
        },
        {},
    ),
    (
        "uri query secret (motherduck_token)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {"sqlalchemy_uri": f"duckdb:///md:KEEP_db?motherduck_token={S}md"},
        },
        {},
    ),
    (
        "uri query secret (kusto azure_ad_client_secret)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "sqlalchemy_uri": f"kustosql+https://KEEP_cluster/db?azure_ad_client_id=a&azure_ad_client_secret={S}k"
            },
        },
        {},
    ),
    (
        "uri userinfo client_id:secret (firebolt)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {"sqlalchemy_uri": f"firebolt://cid:{S}fb@KEEP_db/engine"},
        },
        {},
    ),
    (
        "unparseable uri",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {"sqlalchemy_uri": f"not a url {S}u"},
        },
        {},
    ),
    (
        "extra connect_args secret",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    {
                        "engine_params": {
                            "connect_args": {
                                "http_path": "KEEP_path",
                                "access_token": f"{S}x",
                                "password": f"{S}y",
                            }
                        }
                    }
                )
            },
        },
        {},
    ),
    (
        "extra connect_args unanticipated key name",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    {
                        "engine_params": {
                            "connect_args": {
                                "sas_token": f"{S}x",
                                "privatekey_pass": f"{S}y",
                            }
                        }
                    }
                )
            },
        },
        {},
    ),
    (
        "explode list carrying a secret",
        "log",
        {
            "method": "POST",
            "path": "/superset/log/",
            "data": {
                "explode": "events",
                "events": J([{"event_name": "KEEP_ev", "password": f"{S}e"}]),
            },
        },
        {},
    ),
    (
        "payload_override carrying a secret",
        "DatabaseRestApi.put",
        {"method": "PUT", "path": "/api/v1/database/7", "json": {}},
        {"password": f"{S}kw", "pk": 7},
    ),
    (
        "upgrade-step probe: GET list with canary arg",
        "DatabaseRestApi.get_list",
        {
            "method": "GET",
            "path": "/api/v1/database/",
            "query_string": {"password": f"{S}canary", "plaid_probe": "KEEP_marker"},
        },
        {},
    ),
    (
        "ADV key spelled with hyphen (x-api-key)",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    {
                        "engine_params": {
                            "connect_args": {
                                "x-api-key": f"{S}h",
                                "Private-Key": f"{S}i",
                                "http_path": "KEEP_p",
                            }
                        }
                    }
                )
            },
        },
        {},
    ),
    # --- controls (nothing to redact; must be kept intact) ---
    (
        "CTRL chart post",
        "ChartRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/chart/",
            "json": {
                "slice_name": "KEEP_chart",
                "params": J({"metric": "KEEP_metric"}),
                "datasource_id": 3,
            },
        },
        {},
    ),
    (
        "CTRL dashboard put json_metadata",
        "DashboardRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/dashboard/4",
            "json": {
                "dashboard_title": "KEEP_title",
                "json_metadata": J({"color_scheme": "KEEP_scheme"}),
            },
        },
        {"pk": 4},
    ),
    (
        "CTRL sqllab execute",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": "select KEEP_col from t where token_count > 1",
                "runAsync": True,
            },
        },
        {},
    ),
    (
        "CTRL rison list",
        "DatasetRestApi.get_list",
        {
            "method": "GET",
            "path": "/api/v1/dataset/",
            "query_string": {"q": "(page:0,page_size:25)"},
        },
        {
            "rison": {
                "page": 0,
                "page_size": 25,
                "filters": [{"col": "KEEP_col", "opr": "eq", "value": "KEEP_val"}],
            }
        },
    ),
    (
        "CTRL dataset put with column named password",
        "DatasetRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/dataset/6",
            "json": {
                "table_name": "KEEP_users",
                "columns": [
                    {"column_name": "KEEP_password_hash", "verbose_name": "KEEP_token"}
                ],
                "extra": J({"certification": {"details": "KEEP_cert"}}),
            },
        },
        {},
    ),
    (
        "CTRL dashboard state key outside oauth2",
        "DashboardRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/dashboard/4",
            "json": {"state": "KEEP_state", "code": "KEEP_code"},
        },
        {},
    ),
    (
        "CTRL legacy log event",
        "log",
        {
            "method": "POST",
            "path": "/superset/log/",
            "data": {
                "explode": "events",
                "events": J([{"event_name": "KEEP_mount", "source_id": 4}]),
            },
        },
        {},
    ),
    (
        "CTRL plaid extra-only PUT (bootstrap marker)",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/7",
            "json": {
                "extra": J(
                    {
                        "plaid_credential_fingerprint": "KEEP_fp",
                        "datasets_on_catalog": True,
                    }
                )
            },
        },
        {},
    ),
    (
        "CTRL export download token (non-credential)",
        "ChartRestApi.export",
        {
            "method": "GET",
            "path": "/api/v1/chart/export/",
            "query_string": {"q": "!(1)", "token": "KEEP_dl"},
        },
        {},
    ),
    (
        "CTRL guest token request body",
        "guest_token",
        {
            "method": "POST",
            "path": "/api/v1/security/guest_token/",
            "json": {
                "user": {"username": "KEEP_u"},
                "resources": [{"type": "dashboard", "id": "KEEP_id"}],
                "rls": [],
            },
        },
        {},
    ),
    # --- framing review (added): Referer header -> Log.referrer column (log.py:184, :407); Stub captures records/curated only ---
    (
        "CTRL referrer column preserved",
        "ChartRestApi.get",
        {
            "method": "GET",
            "path": "/api/v1/chart/1",
            "headers": {
                "Referer": "https://KEEP_host/superset/welcome/?native_filters_key=KEEP_nf"
            },
        },
        {},
    ),
    # --- adversarial pass (added 2026-12-04) ---
    (
        "ADV uri api_key as username (arc.py:47)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "database_name": "KEEP_arc",
                "sqlalchemy_uri": f"arc+arrow://{S}ak@KEEP_host:443/KEEP_db",
            },
        },
        {},
    ),
    (
        "ADV uri token as username (dremio.py:81)",
        "test_connection_attempt",
        {
            "method": "POST",
            "path": "/api/v1/database/test_connection/",
            "json": {
                "sqlalchemy_uri": f"dremio+pyodbc://{S}tok@KEEP_host:31010/dremio"
            },
        },
        {},
    ),
    (
        "ADV uri unencoded @ in password",
        "db_creation_failed.DatabaseTestConnectionFailedError",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "sqlalchemy_uri": f"postgresql://KEEP_user:pa@{S}ss@KEEP_host:5432/KEEP_db"
            },
        },
        {},
    ),
    (
        "ADV JSON string with leading whitespace",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": " "
                + J({"engine_params": {"connect_args": {"password": f"{S}w"}}})
            },
        },
        {},
    ),
    (
        "ADV JSON string inside a list",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {"database_name": "KEEP_l", "items": [J({"password": f"{S}l"})]},
        },
        {},
    ),
    (
        "ADV double-encoded JSON string",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    J({"engine_params": {"connect_args": {"password": f"{S}d"}}})
                )
            },
        },
        {},
    ),
    (
        "ADV JSON string too deep for json.loads",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {"extra": "[" * 3000 + J({"password": f"{S}z"}) + "]" * 3000},
        },
        {},
    ),
    (
        "CTRL chart params column_config keyed by column name",
        "ChartRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/chart/3",
            "json": {
                "slice_name": "KEEP_c",
                "params": J(
                    {
                        "column_config": {
                            "api_token_count": {"d3NumberFormat": "KEEP_fmt"}
                        }
                    }
                ),
            },
        },
        {},
    ),
    # --- delta verification (added 2026-12-04) ---
    (
        "DV uri unencoded ? in password",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "sqlalchemy_uri": f"postgresql://KEEP_user:pa?{S}@KEEP_host:5432/KEEP_db"
            },
        },
        {},
    ),
    (
        "DV CTRL sqllab Jinja sql naming token",
        "SqlLabRestApi.execute",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": "{% set n = 1 %} select token_count as KEEP_col from t",
            },
        },
        {},
    ),
    (
        "DV CTRL uri without userinfo or query",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {"sqlalchemy_uri": "trino://KEEP_host:443/KEEP_cat"},
        },
        {},
    ),
    # --- R2B (blast-radius reviewer) ---
    (
        "R2B MCP mcp_tool_error error_message bare non-pg URI (redactor sees free text)",
        "mcp_tool_error",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "error_message": f"could not connect starrocks://report_user:{S}pw@sr-fe:9030/KEEP_db",
        },
    ),
    (
        "R2B MCP error_message password=kv free text",
        "mcp_tool_error",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "error_message": f"connection failed: host=h user=u password={S}kv",
        },
    ),
    (
        "R2B MCP params nested arguments.database.password",
        "mcp_tool_call",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "params": {
                "name": "KEEP_n",
                "arguments": {"database": {"password": f"{S}n"}},
            },
        },
    ),
    (
        "R2B MCP size_exceeded params with top-level sqlalchemy_uri",
        "mcp_response_size_exceeded",
        {"method": "POST", "path": "/mcp"},
        {"tool": "KEEP_tool", "params": {"sqlalchemy_uri": URI, "KEEP_k": "KEEP_v"}},
    ),
    (
        "DV CTRL realistic explode log event",
        "log",
        {
            "method": "POST",
            "path": "/superset/log/",
            "data": {
                "explode": "events",
                "events": J(
                    [
                        {
                            "event_name": "KEEP_mount",
                            "source": "dashboard",
                            "source_id": 4,
                            "impression_id": "KEEP_imp",
                            "path": "/superset/dashboard/4/?native_filters_key=KEEP_nf",
                            "ts": 1,
                        }
                    ]
                ),
            },
        },
        {},
    ),
    # --- R2 correctness review (added 2026-12-05) ---
    # fork template docs/src/data/databases.json:3275 with an Azure SQL login "user@server" typed unencoded
    (
        "R2 uri @ inside odbc_connect query (Azure SQL template)",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "sqlalchemy_uri": f"mssql+pyodbc:///?odbc_connect=Driver%3D%7BODBC+Driver+17+for+SQL+Server%7D%3BServer%3Dtcp%3AKEEP_host%2C1433%3BDatabase%3DKEEP_db%3BUid%3Dsvc@KEEP_srv%3BPwd%3D{S}az%3BEncrypt%3Dyes"
            },
        },
        {},
    ),
    (
        "R2 uri @ in query value then &password= (synthetic)",
        "test_connection_attempt",
        {
            "method": "POST",
            "path": "/api/v1/database/test_connection/",
            "json": {
                "sqlalchemy_uri": f"trino://KEEP_host:443/KEEP_cat?user=svc@KEEP_corp.com&password={S}q"
            },
        },
        {},
    ),
    # SQL Lab execute is logged with its body (sqllab/api.py:504-506, action SqlLabRestApi.get_results)
    (
        'R2 CTRL sqllab snowflake path "refresh_token..."::cast',
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": 'select payload:"refresh_token_expires_at"::timestamp as KEEP_col from KEEP_events',
                "runAsync": True,
            },
        },
        {},
    ),
    (
        'R2 CTRL sqllab quoted identifier cast "api_token_count"::int',
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": 'select "api_token_count"::int as KEEP_col from KEEP_t',
                "runAsync": True,
            },
        },
        {},
    ),
    (
        "R2 CTRL Jinja SQL with dict literal naming token",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": '{% set fmt = {"token_count": "KEEP_fmt"} %} select token_count as KEEP_col from t',
            },
        },
        {},
    ),
    (
        "R2 extra as Python dict repr (synthetic)",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": f"{{'engine_params': {{'connect_args': {{'password': '{S}r', 'http_path': 'KEEP_p'}}}}}}"
            },
        },
        {},
    ),
    (
        "R2 connect_args passwd alias (synthetic)",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    {
                        "engine_params": {
                            "connect_args": {"passwd": f"{S}m", "host": "KEEP_h"}
                        }
                    }
                )
            },
        },
        {},
    ),
    # --- pass-2 fixes: free text is judged by the same key shape as predicate D ---
    (
        "P2 sqllab SQL with a JSON literal carrying api_key",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": f'select parse_json(\'{{"api_key": "{S}j"}}\') from t',
            },
        },
        {},
    ),
    (
        "P2 CTRL sqllab SQL with JSON literal, non-secret key",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": 'select parse_json(\'{"region": "KEEP_r"}\') as KEEP_col from t',
            },
        },
        {},
    ),
    # --- V2 final delta verification (2026-12-05) ---
    (
        "V2 MCP error_message access_token= in request URL (\\b misses _token)",
        "mcp_tool_error",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "error_message": f"HTTPSConnectionPool(host='KEEP_h', port=443): Max retries exceeded with url: /oauth/v1/userinfo?access_token={S}t",
        },
    ),
    (
        "V2 MCP error_message URI, unencoded @ in password",
        "mcp_tool_error",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "error_message": f"could not connect snowflake://svc:pa@{S}x@KEEP_acct/KEEP_db",
        },
    ),
    (
        "V2 MCP error_message URI, unencoded / in password",
        "mcp_tool_error",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "error_message": f"could not connect snowflake://svc:ab/{S}c@KEEP_acct/KEEP_db",
        },
    ),
    (
        "V2 CTRL MCP tool params SQL LIKE '%access_token=%'",
        "mcp_tool_call",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "params": {
                "name": "execute_sql",
                "arguments": {
                    "request": {
                        "database_id": 1,
                        "sql": "select count(*) as KEEP_col from KEEP_web where url like '%access_token=%'",
                    }
                },
            },
        },
    ),
    (
        "V2 CTRL sqllab Jinja dict literal, value None",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": '{% set opts = {"include_token": None} %} select token_count as KEEP_col from t',
            },
        },
        {},
    ),
    (
        "V2 CTRL sqllab PG cast of a literal naming password",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": "select count(*) as KEEP_col from KEEP_audit where kind = 'password_reset'::text",
            },
        },
        {},
    ),
    (
        "V2 extra JSON with duplicate password key (synthetic)",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": '{"connect_args": {"password": "'
                + S
                + 'dup", "password": "XXXXXXXXXX"}, "KEEP_k": 1}'
            },
        },
        {},
    ),
    (
        "CR report webhook target with userinfo",
        "ReportScheduleRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/report/",
            "json": {
                "name": "KEEP_n",
                "recipients": [
                    {
                        "type": "Webhook",
                        "recipient_config_json": {
                            "target": f"https://u:{S}w@hook.example/KEEP_path"
                        },
                    }
                ],
            },
        },
        {},
    ),
    (
        "CR report webhook target with api_key query",
        "ReportScheduleRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/report/",
            "json": {
                "name": "KEEP_n",
                "recipients": [
                    {
                        "type": "Webhook",
                        "recipient_config_json": {
                            "target": f"https://KEEP_host/hook?api_key={S}k"
                        },
                    }
                ],
            },
        },
        {},
    ),
    (
        "CR CTRL MCP response_truncated token counters stay numbers",
        "mcp_response_truncated",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "original_tokens": 51234,
            "truncated_tokens": 24999,
            "token_limit": 25000,
        },
    ),
    (
        "CR CTRL sqllab SQL with token = quoted literal",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": 'select KEEP_c from t where kind="token" and note = "KEEP_v"',
            },
        },
        {},
    ),
    (
        "SA trino extra_credential pair list",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    {
                        "engine_params": {
                            "connect_args": {
                                "extra_credential": [["KEEP_k", f"{S}t"]],
                                "http_scheme": "KEEP_https",
                            }
                        }
                    }
                )
            },
        },
        {},
    ),
    (
        "SA databricks http_headers pair list with Bearer",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    {
                        "engine_params": {
                            "connect_args": {
                                "http_headers": [["Authorization", f"Bearer {S}b"]],
                                "http_path": "KEEP_p",
                            }
                        }
                    }
                )
            },
        },
        {},
    ),
    (
        "SA passphrase and http_auth in connect_args",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {
                "extra": J(
                    {
                        "engine_params": {
                            "connect_args": {
                                "passphrase": f"{S}p",
                                "http_auth": f"elastic:{S}h",
                                "pwd": f"{S}w",
                                "host": "KEEP_h",
                            }
                        }
                    }
                )
            },
        },
        {},
    ),
    (
        "SA report webhook presigned URL access_key and signature",
        "ReportScheduleRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/report/",
            "json": {
                "name": "KEEP_n",
                "recipients": [
                    {
                        "type": "Webhook",
                        "recipient_config_json": {
                            "target": f"https://KEEP_host/x?access_key={S}a&signature={S}s"
                        },
                    }
                ],
            },
        },
        {},
    ),
    (
        "SA free text inside a JSON string",
        "DatabaseRestApi.put",
        {
            "method": "PUT",
            "path": "/api/v1/database/9",
            "json": {"extra": J({"note": f"dsn=db://u:{S}f@KEEP_dsnhost/x"})},
        },
        {},
    ),
    (
        "SA CTRL prose with the words basic and bearer",
        "SqlLabRestApi.get_results",
        {
            "method": "POST",
            "path": "/api/v1/sqllab/execute/",
            "json": {
                "database_id": 5,
                "sql": "select KEEP_c from plans where tier = 'KEEP_basic' -- bearer\n",
            },
        },
        {},
    ),
    (
        "DR error text with back-to-back quoted keys",
        "DatabaseRestApi.post",
        {
            "method": "POST",
            "path": "/api/v1/database/",
            "json": {
                "note": f'Invalid value "a": "password": "{S}e"',
                "database_name": "KEEP_n",
            },
        },
        {},
    ),
    (
        "DR CTRL MCP payload with URL and kv text as dict keys",
        "mcp_tool_call",
        {"method": "POST", "path": "/mcp"},
        {
            "tool": "KEEP_tool",
            "counts": {"https://u@example.com/KEEP_x": 1, "token=KEEP_abc": 2},
        },
    ),
]

# Values the redactor drops on purpose: a non-credential export token, URI parts
# that cannot be told apart from userinfo, and text whose keys merely contain a
# listed word.
ACCEPTED_LOSSES = {
    "CTRL export download token (non-credential)": {"KEEP_dl"},
    "ADV uri unencoded @ in password": {"KEEP_user"},
    "CTRL chart params column_config keyed by column name": {"KEEP_fmt"},
    "DV uri unencoded ? in password": {"KEEP_db", "KEEP_host", "KEEP_user"},
    "R2 uri @ inside odbc_connect query (Azure SQL template)": {
        "KEEP_db",
        "KEEP_host",
        "KEEP_srv",
    },
    "R2 uri @ in query value then &password= (synthetic)": {
        "KEEP_cat",
        "KEEP_corp",
        "KEEP_host",
    },
    "R2 CTRL Jinja SQL with dict literal naming token": {"KEEP_col", "KEEP_fmt"},
    "R2 extra as Python dict repr (synthetic)": {"KEEP_p"},
    "SA trino extra_credential pair list": {"KEEP_k"},
}


def _keeps(value: Any) -> set[str]:
    return set(re.findall(r"KEEP_\w+", json.dumps(value, default=str)))


@pytest.mark.parametrize(
    "name, action, request_kwargs, payload_override",
    CORPUS,
    ids=[row[0] for row in CORPUS],
)
def test_log_with_context_redacts_credentials(
    app: SupersetApp,
    mocker: MockerFixture,
    name: str,
    action: str,
    request_kwargs: dict[str, Any],
    payload_override: dict[str, Any],
) -> None:
    event_logger = DBEventLogger()
    log = mocker.patch.object(event_logger, "log")
    kwargs = dict(request_kwargs)
    with app.test_request_context(kwargs.pop("path"), **kwargs):
        event_logger.log_with_context(action, log_to_statsd=False, **payload_override)

    logged = {
        key: log.call_args.kwargs[key]
        for key in ("referrer", "records", "curated_payload")
    }
    assert S not in json.dumps(logged, default=str)
    expected = _keeps([request_kwargs, payload_override])
    assert expected - _keeps(logged) == ACCEPTED_LOSSES.get(name, set())


def _db_log_curated_payload(
    mocker: MockerFixture, curated_payload: dict[str, Any]
) -> list[Any]:
    session = mocker.patch.object(db, "session")
    DBEventLogger().log(
        user_id=1,
        action="mcp_tool_error",
        dashboard_id=None,
        duration_ms=5,
        slice_id=None,
        referrer=None,
        curated_payload=curated_payload,
    )
    return session.bulk_save_objects.call_args.args[0]


def test_direct_curated_payload_is_redacted(
    mocker: MockerFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    curated_payload = {
        "tool": "KEEP_tool",
        "params": {"database": {"password": f"{S}n"}},
        "error_message": f"could not connect starrocks://u:{S}pw@sr-fe:9030/db",
    }

    (row,) = _db_log_curated_payload(mocker, curated_payload)
    assert S not in row.json
    assert "KEEP_tool" in row.json

    StdOutEventLogger().log(
        user_id=1,
        action="mcp_tool_error",
        dashboard_id=None,
        duration_ms=5,
        slice_id=None,
        referrer=None,
        curated_payload=curated_payload,
        curated_form_data=None,
    )
    printed = capsys.readouterr().out
    assert S not in printed
    assert "KEEP_tool" in printed


def test_failed_insert_logs_exception_class_only(
    mocker: MockerFixture, caplog: pytest.LogCaptureFixture
) -> None:
    session = mocker.patch.object(db, "session")
    session.commit.side_effect = IntegrityError(
        "INSERT INTO logs (json) VALUES (?)", (f'{{"x": "{S}"}}',), Exception("dup")
    )

    DBEventLogger().log(
        user_id=1,
        action="ChartRestApi.get",
        dashboard_id=None,
        duration_ms=5,
        slice_id=None,
        referrer=None,
        records=[{"x": "KEEP_x"}],
    )

    assert "IntegrityError" in caplog.text
    assert S not in caplog.text
    session.rollback.assert_called_once()


def test_redaction_is_linear_on_large_text() -> None:
    text = '{"' + "token" * 60_000

    start = time.perf_counter()
    redact_log_payload({"sql": text}, "mcp_tool_call")
    assert time.perf_counter() - start < 5  # quadratic took 7 s; linear takes ms


def test_numeric_counters_under_secret_shaped_keys_survive() -> None:
    record = {"token_limit": 25000, "estimated_tokens": 51234, "token": "abc"}
    assert redact_log_payload(record, "mcp_response_size_exceeded") == {
        "token_limit": 25000,
        "estimated_tokens": 51234,
        "token": PASSWORD_MASK,
    }


def test_failed_redaction_drops_the_record_content() -> None:
    nested: Any = f"{S}deep"
    for _ in range(5000):
        nested = {"k": nested}
    assert redact_log_payload(nested, "any") == {"redaction_failed": PASSWORD_MASK}
