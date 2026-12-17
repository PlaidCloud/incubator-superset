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
"""Add plaid_change_outbox

Revision ID: 7e4c1a9d2b63
Revises: 1622b23d91e2
Create Date: 2026-12-16 12:00:00.000000

plaid's "what changed" feature drains this table into Flashback versions of
dashboards, charts and datasets. Written by `plaid/change_outbox.py`.
"""

import sqlalchemy as sa

from superset.migrations.shared.utils import create_table, drop_table
from superset.utils.core import MediumText

# revision identifiers, used by Alembic.
revision = "7e4c1a9d2b63"
down_revision = "1622b23d91e2"

TABLE_NAME = "plaid_change_outbox"


def upgrade() -> None:
    create_table(
        TABLE_NAME,
        sa.Column(
            "id",
            sa.BigInteger().with_variant(sa.Integer, "sqlite"),
            primary_key=True,
            autoincrement=True,
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("object_id", sa.Integer(), nullable=False),
        sa.Column("object_uuid", sa.String(36), nullable=False),
        sa.Column("op", sa.String(8), nullable=False),
        sa.Column("state", MediumText(), nullable=False),
        sa.Column("changed_on", sa.DateTime(), nullable=True),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("user_email", sa.String(320), nullable=True),
        sa.Column("username", sa.String(255), nullable=True),
        sa.Column("actor", sa.String(255), nullable=True),
        sa.Column("project_ids", sa.Text(), nullable=False),
    )


def downgrade() -> None:
    drop_table(TABLE_NAME)
