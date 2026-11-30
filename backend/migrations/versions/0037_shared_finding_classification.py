"""Shared severity metadata and append-only analyst finding revisions."""
from alembic import op
import sqlalchemy as sa

revision = '0037'
down_revision = '0036'
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint('ck_finding_severity', 'consolidated_findings', type_='check')
    op.create_check_constraint('ck_finding_severity', 'consolidated_findings',
        "severity IN ('Critical','High','Medium','Low','Informational','Unclassified')")
    op.add_column('consolidated_findings', sa.Column('classification', sa.JSON(), nullable=False, server_default='{}'))
    op.create_table('finding_revisions',
        sa.Column('id', sa.UUID(), primary_key=True),
        sa.Column('finding_id', sa.UUID(), nullable=False),
        sa.Column('assessment_id', sa.UUID(), sa.ForeignKey('assessments.id'), nullable=False),
        sa.Column('actor_id', sa.UUID(), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('revision', sa.Integer(), nullable=False),
        sa.Column('before', sa.JSON(), nullable=False), sa.Column('after', sa.JSON(), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('occurred_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(['finding_id', 'assessment_id'], ['consolidated_findings.id', 'consolidated_findings.assessment_id']),
        sa.UniqueConstraint('finding_id', 'revision', name='uq_finding_revision'),
        sa.CheckConstraint('revision > 0', name='ck_finding_revision_positive'))
    op.execute("""
        CREATE FUNCTION reject_finding_revision_mutation() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION 'finding revisions are append only'; END;
        $$ LANGUAGE plpgsql;
        CREATE TRIGGER immutable_finding_revisions BEFORE UPDATE OR DELETE ON finding_revisions
        FOR EACH ROW EXECUTE FUNCTION reject_finding_revision_mutation();
        GRANT SELECT, INSERT ON finding_revisions TO uptip_runtime;
        REVOKE UPDATE, DELETE ON finding_revisions FROM uptip_runtime;
    """)


def downgrade():
    raise RuntimeError('Automatic downgrade disabled to preserve finding classification and audit history.')
