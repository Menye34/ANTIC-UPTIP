"""Grant read access for Analyst Audit Log.

Revision ID: 0035
Revises: 0034
"""

from alembic import op

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "GRANT SELECT ON public.assessment_start_events "
        "TO uptip_runtime"
    )


def downgrade():
    op.execute(
        "REVOKE SELECT ON public.assessment_start_events "
        "FROM uptip_runtime"
    )
