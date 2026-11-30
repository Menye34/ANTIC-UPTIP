"""Record historical assessment target changes.

Revision ID: 0036
Revises: 0035
"""

from alembic import op
import sqlalchemy as sa

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "target_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "assessment_id",
            sa.Uuid(),
            sa.ForeignKey("assessments.id"),
            nullable=False,
        ),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column(
            "actor_id",
            sa.Uuid(),
            sa.ForeignKey("users.id"),
            nullable=True,
        ),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("before", sa.JSON(none_as_null=True)),
        sa.Column("after", sa.JSON(none_as_null=True)),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "action IN ('added', 'edited', 'removed', 'revalidated')",
            name="ck_target_event_action",
        ),
        sa.CheckConstraint(
            "(action = 'added' AND before IS NULL AND after IS NOT NULL) OR "
            "(action = 'removed' AND before IS NOT NULL AND after IS NULL) OR "
            "(action IN ('edited', 'revalidated') AND "
            "before IS NOT NULL AND after IS NOT NULL)",
            name="ck_target_event_snapshots",
        ),
        sa.CheckConstraint(
            "actor_id IS NOT NULL OR action = 'revalidated'",
            name="ck_target_event_actor",
        ),
    )

    op.create_index(
        "ix_target_events_assessment_id",
        "target_events",
        ["assessment_id"],
    )

    op.execute(
        "REVOKE ALL ON public.target_events FROM uptip_runtime"
    )

    op.execute(
        "GRANT SELECT, INSERT ON public.target_events "
        "TO uptip_runtime"
    )


def downgrade():
    op.drop_index(
        "ix_target_events_assessment_id",
        table_name="target_events",
    )
    op.drop_table("target_events")
