"""Bind UDP port-state observations to their authorized execution plan."""
from alembic import op

revision = '0034'
down_revision = '0033'
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""CREATE FUNCTION validate_udp_observation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE profile text; parameters jsonb;
BEGIN
 SELECT a.profile_id, a.parameters INTO profile, parameters
 FROM public.execution_attempts a WHERE a.id=NEW.attempt_id;
 IF profile IS DISTINCT FROM 'udp-discovery' THEN
   IF NEW.observation_type='udp_port_discovery' THEN
     RAISE EXCEPTION 'UDP observation requires UDP execution';
   END IF;
   RETURN NEW;
 END IF;
 IF NEW.observation_type IS DISTINCT FROM 'udp_port_discovery'
 OR jsonb_typeof(NEW.data) IS DISTINCT FROM 'object'
 OR (NEW.data - ARRAY['address','port','state','transport']) <> '{}'::jsonb
 OR NEW.data->>'address' IS DISTINCT FROM parameters->>'target'
 OR NEW.data->>'transport' IS DISTINCT FROM 'udp'
 OR coalesce(NEW.data->>'state','') NOT IN ('open','open|filtered','closed','filtered')
 OR jsonb_typeof(NEW.data->'port') IS DISTINCT FROM 'number'
 OR coalesce(NEW.data->>'port','') !~ '^[0-9]{1,5}$'
 THEN RAISE EXCEPTION 'Invalid normalized UDP observation'; END IF;
 IF (NEW.data->>'port')::integer NOT BETWEEN 1 AND 65535
 OR NOT coalesce(parameters->'ports' @> jsonb_build_array((NEW.data->>'port')::integer),false)
 THEN RAISE EXCEPTION 'UDP observation exceeds authorized plan'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION validate_udp_observation() FROM PUBLIC;
CREATE TRIGGER validate_udp_observation BEFORE INSERT ON security_observations
FOR EACH ROW EXECUTE FUNCTION validate_udp_observation();""")


def downgrade():
    # Never remove the integrity boundary while protected history exists.
    op.execute("""LOCK TABLE baseline_execution_requests, security_observations IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM baseline_execution_requests WHERE profile_id='udp-discovery')
OR EXISTS (SELECT 1 FROM security_observations WHERE observation_type='udp_port_discovery')
THEN RAISE EXCEPTION 'Cannot remove UDP execution history protection'; END IF; END $$;
DROP TRIGGER validate_udp_observation ON security_observations;
DROP FUNCTION validate_udp_observation();""")
