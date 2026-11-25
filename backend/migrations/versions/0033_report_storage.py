"""Create persistent report artifacts and report audit events."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "generated_reports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "assessment_id", sa.Uuid(),
            sa.ForeignKey("assessments.id"), nullable=False,
        ),
        sa.Column(
            "generated_by", sa.Uuid(),
            sa.ForeignKey("users.id"), nullable=False,
        ),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("report_type", sa.String(32), nullable=False),
        sa.Column("format", sa.String(8), nullable=False),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("media_type", sa.String(120), nullable=False),
        sa.Column("schema_version", sa.Integer(), nullable=False),
        sa.Column("snapshot", JSONB(), nullable=False),
        sa.Column("snapshot_digest", sa.String(64), nullable=False),
        sa.Column("artifact", sa.LargeBinary(), nullable=False),
        sa.Column("artifact_digest", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column(
            "generated_at",
            sa.DateTime(timezone=True), nullable=False,
        ),
        sa.UniqueConstraint(
            "id", "assessment_id",
            name="uq_generated_report_assessment",
        ),
        sa.CheckConstraint(
            "report_type IN ('comprehensive', "
            "'executive_summary', 'technical_findings')",
            name="ck_generated_report_type",
        ),
        sa.CheckConstraint(
            "format IN ('PDF', 'HTML', 'DOCX')",
            name="ck_generated_report_format",
        ),
        sa.CheckConstraint(
            "artifact_digest ~ '^[0-9a-f]{64}$' "
            "AND snapshot_digest ~ '^[0-9a-f]{64}$'",
            name="ck_generated_report_digest",
        ),
        sa.CheckConstraint(
            "size_bytes > 0 AND size_bytes <= 33554432 "
            "AND octet_length(artifact) = size_bytes",
            name="ck_generated_report_size",
        ),
        sa.CheckConstraint(
            "encode(sha256(artifact), 'hex') = artifact_digest",
            name="ck_generated_report_artifact_integrity",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(snapshot) = 'object' "
            "AND (snapshot->'assessment'->>'id') "
            "IS NOT DISTINCT FROM assessment_id::text",
            name="ck_generated_report_snapshot",
        ),
        sa.CheckConstraint(
            "schema_version > 0",
            name="ck_generated_report_schema_version",
        ),
    )

    op.create_index(
        "ix_generated_reports_assessment",
        "generated_reports",
        ["assessment_id", "generated_at", "id"],
    )

    op.create_table(
        "report_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "assessment_id", sa.Uuid(),
            sa.ForeignKey("assessments.id"), nullable=False,
        ),
        sa.Column("report_id", sa.Uuid(), nullable=True),
        sa.Column(
            "actor_id", sa.Uuid(),
            sa.ForeignKey("users.id"), nullable=False,
        ),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("reason_code", sa.String(80), nullable=True),
        sa.Column(
            "occurred_at", sa.DateTime(timezone=True),
            server_default=sa.func.now(), nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["report_id", "assessment_id"],
            ["generated_reports.id",
             "generated_reports.assessment_id"],
            name="fk_report_event_assessment",
        ),
        sa.CheckConstraint(
            "action IN ('Generated', 'GenerationFailed', "
            "'Previewed', 'Downloaded')",
            name="ck_report_event_action",
        ),
        sa.CheckConstraint(
            "(action = 'GenerationFailed' "
            "AND report_id IS NULL "
            "AND reason_code IS NOT NULL) OR "
            "(action <> 'GenerationFailed' "
            "AND report_id IS NOT NULL)",
            name="ck_report_event_binding",
        ),
    )

    op.create_index(
        "ix_report_events_assessment",
        "report_events",
        ["assessment_id", "occurred_at", "id"],
    )

    op.execute("""
        CREATE FUNCTION public.reject_report_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'Report records are immutable';
        END;
        $$
    """)

    for table in ("generated_reports", "report_events"):
        op.execute(f"""
            CREATE TRIGGER trg_{table}_immutable
            BEFORE UPDATE OR DELETE OR TRUNCATE
            ON public.{table}
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.reject_report_mutation()
        """)


    op.execute("""
        REVOKE ALL ON TABLE
            public.generated_reports,
            public.report_events
        FROM PUBLIC;

        REVOKE ALL ON TABLE
            public.generated_reports,
            public.report_events
        FROM uptip_runtime;

        GRANT SELECT, INSERT ON TABLE
            public.generated_reports,
            public.report_events
        TO uptip_runtime;

        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM pg_roles
                WHERE rolname = 'uptip_worker'
            ) THEN
                REVOKE ALL ON TABLE
                    public.generated_reports,
                    public.report_events
                FROM uptip_worker;
            END IF;
        END $$;
    """)


def downgrade():
    raise RuntimeError(
        "Report storage cannot be downgraded automatically "
        "because doing so would destroy report history."
    )
