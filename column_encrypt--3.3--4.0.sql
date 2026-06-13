/* column_encrypt--3.3--4.0.sql */

-- Upgrade script: Clean API Release
--
-- v4.0 removes all deprecated features and provides only the simplified API.
--
-- REMOVED in v4.0:
-- - cipher_key_disable_log() / cipher_key_enable_log()
-- - register_cipher_key() (use encrypt.register_key)
-- - load_key() / load_key_by_version() (use encrypt.load_key)
-- - rm_key_details() (use encrypt.unload_key)
-- - activate_cipher_key() / revoke_cipher_key()
-- - cipher_key_versions() (use encrypt.keys)
-- - cipher_key_reencrypt_data*() (use encrypt.rotate)
-- - cipher_verify_column_encryption() (use encrypt.verify)
-- - cipher_key_audit_log table and functions
-- - Rate limiting tables and functions
-- - Coverage audit functions
-- - Rotation job scheduler
-- - Monitoring/metrics functions
-- - 3-role system (replaced by column_encrypt_user)
--
-- MIGRATION: Update your code to use encrypt.* functions before upgrading.

\echo Use "ALTER EXTENSION column_encrypt UPDATE TO '4.0'" to load this file. \quit

/*
 * =============================================================================
 * REMOVE DEPRECATED FUNCTIONS
 * =============================================================================
 */

-- Key management (old API)
DROP FUNCTION IF EXISTS cipher_key_disable_log();
DROP FUNCTION IF EXISTS cipher_key_enable_log();
DROP FUNCTION IF EXISTS register_cipher_key(text, text, text);
DROP FUNCTION IF EXISTS register_cipher_key(text, text, text, integer, boolean, timestamptz, text);
DROP FUNCTION IF EXISTS load_key(text);
DROP FUNCTION IF EXISTS load_key_by_version(text, integer);
DROP FUNCTION IF EXISTS rm_key_details();
DROP FUNCTION IF EXISTS activate_cipher_key(integer);
DROP FUNCTION IF EXISTS revoke_cipher_key(integer);
DROP FUNCTION IF EXISTS cipher_key_versions();
DROP FUNCTION IF EXISTS cipher_key_reencrypt_data(text, text, text);
DROP FUNCTION IF EXISTS cipher_key_reencrypt_data(text, text, text, integer);
DROP FUNCTION IF EXISTS cipher_key_reencrypt_data_batch(text, text, text, integer);
DROP FUNCTION IF EXISTS cipher_verify_column_encryption(text, text, text, integer);

-- Audit logging
DROP FUNCTION IF EXISTS cipher_key_audit_log_view(integer, integer);
DROP FUNCTION IF EXISTS cipher_key_check_expired();
DROP TABLE IF EXISTS cipher_key_audit_log;

-- Rate limiting (if exists from v3.2 or manual install)
DROP FUNCTION IF EXISTS cipher_key_is_locked_out(name);
DROP FUNCTION IF EXISTS cipher_key_record_failed_attempt(name);
DROP FUNCTION IF EXISTS cipher_key_clear_failed_attempts(name);
DROP FUNCTION IF EXISTS cipher_key_unlock_user(name);
DROP FUNCTION IF EXISTS cipher_key_lockout_status();
DROP FUNCTION IF EXISTS cipher_key_rate_limit_config();
DROP TABLE IF EXISTS cipher_key_failed_attempts;

-- Coverage audit
DROP FUNCTION IF EXISTS cipher_coverage_audit(text);
DROP FUNCTION IF EXISTS cipher_coverage_summary(text);

-- Rotation job scheduler
DROP FUNCTION IF EXISTS cipher_start_rotation_job(text, text, text, integer, integer, integer);
DROP FUNCTION IF EXISTS cipher_process_rotation_batch(bigint);
DROP FUNCTION IF EXISTS cipher_run_rotation_job(bigint);
DROP FUNCTION IF EXISTS cipher_pause_rotation_job(bigint);
DROP FUNCTION IF EXISTS cipher_resume_rotation_job(bigint);
DROP FUNCTION IF EXISTS cipher_cancel_rotation_job(bigint);
DROP FUNCTION IF EXISTS cipher_rotation_progress();
DROP TABLE IF EXISTS cipher_rotation_jobs;

-- Monitoring/metrics
DROP FUNCTION IF EXISTS cipher_encryption_stats();
DROP FUNCTION IF EXISTS cipher_key_usage_stats();
DROP FUNCTION IF EXISTS cipher_metrics();
DROP FUNCTION IF EXISTS is_key_loaded();
DROP FUNCTION IF EXISTS cipher_dump_warnings(text);
DROP FUNCTION IF EXISTS cipher_pre_dump_check(text, boolean);
DROP FUNCTION IF EXISTS cipher_guc_reference();
DROP FUNCTION IF EXISTS cipher_status();

-- Replication check
DROP FUNCTION IF EXISTS cipher_key_logical_replication_check(text, text);

-- Internal/legacy functions that were exposed
DROP FUNCTION IF EXISTS enc_store_prv_key(text, text);
DROP FUNCTION IF EXISTS enc_rm_prv_key();

/*
 * =============================================================================
 * CLEAN UP ROLES
 * =============================================================================
 * Keep column_encrypt_user as the canonical role.
 * Old roles are NOT dropped (would break existing grants) but permissions are revoked.
 * Users should migrate to column_encrypt_user (see MIGRATION.md Step 3).
 */

-- Ensure new role exists
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'column_encrypt_user') THEN
        EXECUTE 'CREATE ROLE column_encrypt_user NOLOGIN';
    END IF;
END;
$$;

-- Revoke permissions from legacy 3-role system (granted in v3.3 for compatibility).
-- This aligns upgraded databases with fresh v4.0 installs which only use column_encrypt_user.
-- The roles themselves are kept (dropping would break GRANT role TO user chains).
DO $$
DECLARE
    v_extschema TEXT;
BEGIN
    -- Look up extension schema dynamically (can't use @extschema@ in DO blocks)
    SELECT n.nspname INTO v_extschema
      FROM pg_catalog.pg_extension e
      JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'column_encrypt';

    -- Revoke from column_encrypt_admin if it exists
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'column_encrypt_admin') THEN
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM column_encrypt_admin', v_extschema);
        EXECUTE pg_catalog.format('REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA %I FROM column_encrypt_admin', v_extschema);
    END IF;

    -- Revoke from column_encrypt_runtime if it exists
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'column_encrypt_runtime') THEN
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM column_encrypt_runtime', v_extschema);
        EXECUTE pg_catalog.format('REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA %I FROM column_encrypt_runtime', v_extschema);
    END IF;

    -- Revoke from column_encrypt_reader if it exists
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'column_encrypt_reader') THEN
        EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %I FROM column_encrypt_reader', v_extschema);
        EXECUTE pg_catalog.format('REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA %I FROM column_encrypt_reader', v_extschema);
    END IF;
END;
$$;

/*
 * =============================================================================
 * REVOKE PUBLIC EXECUTION ON INTERNAL FUNCTIONS
 * =============================================================================
 */

REVOKE EXECUTE ON FUNCTION enc_store_key(text, text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION enc_rm_key() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION pgstat_actv_mask() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION loaded_cipher_key_versions() FROM PUBLIC;
-- Parity with fresh v4.0 install: deny PUBLIC the key-version metadata reader,
-- which legacy (pre-v4.0) installs may have left executable by PUBLIC.
REVOKE EXECUTE ON FUNCTION enc_key_version(encrypted_text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION enc_key_version(encrypted_bytea) FROM PUBLIC;

-- is_flagged: ciphertext format predicate, new in v4.0. Used by rotate() to
-- migrate legacy data to the flagged format and by operators to audit how much
-- legacy data remains. New function, so set least-privilege access explicitly.
CREATE OR REPLACE FUNCTION is_flagged(encrypted_text) RETURNS boolean
    LANGUAGE c IMMUTABLE STRICT AS 'column_encrypt', 'enc_is_flagged';
CREATE OR REPLACE FUNCTION is_flagged(encrypted_bytea) RETURNS boolean
    LANGUAGE c IMMUTABLE STRICT AS 'column_encrypt', 'enc_is_flagged';
REVOKE EXECUTE ON FUNCTION is_flagged(encrypted_text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION is_flagged(encrypted_bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION is_flagged(encrypted_text) TO column_encrypt_user;
GRANT EXECUTE ON FUNCTION is_flagged(encrypted_bytea) TO column_encrypt_user;

/*
 * =============================================================================
 * REFRESH ENCRYPT.* FUNCTION BODIES TO V4.0 DEFINITIONS
 * =============================================================================
 * Ensures upgraded databases have identical function bodies to fresh installs.
 */

/*
 * Move _pgcrypto_schema from encrypt schema to extension schema for consistency
 */
DROP FUNCTION IF EXISTS @extschema@._pgcrypto_schema();

/*
 * _pgcrypto_schema - Get the schema where pgcrypto is installed
 *
 * This helper function dynamically looks up the pgcrypto extension's schema
 * to avoid hardcoding assumptions. Used by SECURITY DEFINER functions to
 * safely call pgcrypto functions regardless of where the extension is installed.
 * Created in @extschema@ for consistent relocatability patterns.
 */
CREATE FUNCTION _pgcrypto_schema() RETURNS TEXT
    LANGUAGE sql STABLE
    SET search_path TO pg_catalog
AS $$
    SELECT n.nspname::text
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pgcrypto';
$$;

COMMENT ON FUNCTION _pgcrypto_schema() IS
    'Returns the schema where pgcrypto extension is installed.';

-- Internal function, not for direct use
REVOKE EXECUTE ON FUNCTION _pgcrypto_schema() FROM PUBLIC;

CREATE OR REPLACE FUNCTION register_key(
    dek TEXT,
    passphrase TEXT,
    activate BOOLEAN DEFAULT true
) RETURNS INTEGER
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
DECLARE
    v_key_id INTEGER;
    v_pgcrypto_schema TEXT;
    v_wrapped_key BYTEA;
BEGIN
    -- Automatic log masking
    PERFORM @extschema@.pgstat_actv_mask();
    SET LOCAL track_activities = off;

    -- Validation
    IF dek IS NULL OR dek = '' THEN
        RAISE EXCEPTION 'encryption key cannot be null or empty'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF octet_length(dek) < 16 THEN
        RAISE EXCEPTION 'encryption key must be at least 16 bytes'
            USING ERRCODE = 'invalid_parameter_value',
            HINT = 'Use a 32-byte key for AES-256 security';
    END IF;

    IF passphrase IS NULL OR passphrase = '' THEN
        RAISE EXCEPTION 'passphrase cannot be null or empty'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Look up pgcrypto schema dynamically to avoid hardcoding
    v_pgcrypto_schema := @extschema@._pgcrypto_schema();
    IF v_pgcrypto_schema IS NULL THEN
        RAISE EXCEPTION 'pgcrypto extension is not installed'
            USING ERRCODE = 'feature_not_supported';
    END IF;

    -- Lock first to prevent concurrent registration race
    LOCK TABLE @extschema@.cipher_key_table IN EXCLUSIVE MODE;

    -- Get next key ID (after lock to prevent race condition)
    SELECT COALESCE(MAX(key_version), 0) + 1 INTO v_key_id FROM @extschema@.cipher_key_table;

    IF v_key_id > 32767 THEN
        RAISE EXCEPTION 'maximum key version (32767) exceeded'
            USING ERRCODE = 'program_limit_exceeded';
    END IF;

    IF activate THEN
        UPDATE @extschema@.cipher_key_table
           SET key_state = 'retired', state_changed_at = now()
         WHERE key_state = 'active';
    END IF;

    -- Use dynamic SQL to call pgcrypto in its actual schema (prevents search_path hijacking)
    EXECUTE format('SELECT %I.pgp_sym_encrypt($1, $2, $3)', v_pgcrypto_schema)
       INTO v_wrapped_key
      USING dek, passphrase, 'cipher-algo=aes256, s2k-mode=3';

    INSERT INTO @extschema@.cipher_key_table(key_version, wrapped_key, algorithm, key_state, state_changed_at)
    VALUES(
        v_key_id,
        v_wrapped_key,
        'aes',
        CASE WHEN activate THEN 'active' ELSE 'pending' END,
        now()
    );

    RETURN v_key_id;
END;
$$;

-- generate_key: CSPRNG DEK generator (see fresh-install script for rationale)
CREATE OR REPLACE FUNCTION generate_key(num_bytes INTEGER DEFAULT 32) RETURNS TEXT
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
DECLARE
    v_pgcrypto_schema TEXT;
    v_key TEXT;
BEGIN
    IF num_bytes IS NULL OR num_bytes < 16 THEN
        RAISE EXCEPTION 'key length must be at least 16 bytes'
            USING ERRCODE = 'invalid_parameter_value',
            HINT = 'Use 32 bytes for AES-256 security';
    END IF;

    -- Look up pgcrypto schema dynamically to avoid hardcoding
    v_pgcrypto_schema := @extschema@._pgcrypto_schema();
    IF v_pgcrypto_schema IS NULL THEN
        RAISE EXCEPTION 'pgcrypto extension is not installed'
            USING ERRCODE = 'feature_not_supported';
    END IF;

    -- Dynamic SQL to call pgcrypto in its actual schema (prevents search_path hijacking)
    EXECUTE format('SELECT pg_catalog.encode(%I.gen_random_bytes($1), ''hex'')', v_pgcrypto_schema)
       INTO v_key
      USING num_bytes;

    RETURN v_key;
END;
$$;

-- generate_key is new in v4.0, so it has no inherited grants to preserve:
-- set least-privilege access explicitly to match the fresh-install script.
REVOKE EXECUTE ON FUNCTION generate_key(INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION generate_key(INTEGER) TO column_encrypt_user;

CREATE OR REPLACE FUNCTION load_key(
    passphrase TEXT,
    all_versions BOOLEAN DEFAULT false
) RETURNS BOOLEAN
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
DECLARE
    v_key_version INTEGER;
    v_count INTEGER := 0;
    v_prev_key_version TEXT;
    v_pgcrypto_schema TEXT;
    v_wrapped_key BYTEA;
    v_algorithm TEXT;
    v_decrypted_key TEXT;
    rec RECORD;
BEGIN
    PERFORM @extschema@.pgstat_actv_mask();
    SET LOCAL track_activities = off;

    -- Validate input BEFORE clearing the session keyring, so a bad call
    -- (e.g. empty passphrase) does not destroy the caller's loaded keys.
    IF passphrase IS NULL OR passphrase = '' THEN
        RAISE EXCEPTION 'passphrase cannot be null or empty'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Save previous GUC value for restore on failure
    v_prev_key_version := current_setting('encrypt.key_version', true);

    PERFORM @extschema@.enc_rm_key();

    -- Look up pgcrypto schema dynamically to avoid hardcoding
    v_pgcrypto_schema := @extschema@._pgcrypto_schema();
    IF v_pgcrypto_schema IS NULL THEN
        RAISE EXCEPTION 'pgcrypto extension is not installed'
            USING ERRCODE = 'feature_not_supported';
    END IF;

    IF all_versions THEN
        FOR rec IN
            SELECT key_version, wrapped_key, algorithm
              FROM @extschema@.cipher_key_table
             WHERE key_state <> 'revoked' ORDER BY key_version
        LOOP
            BEGIN
                PERFORM set_config('encrypt.key_version', rec.key_version::text, true);
                -- Use dynamic SQL to call pgcrypto in its actual schema (prevents search_path hijacking)
                EXECUTE format('SELECT %I.pgp_sym_decrypt($1, $2)', v_pgcrypto_schema)
                   INTO v_decrypted_key
                  USING rec.wrapped_key, passphrase;
                PERFORM @extschema@.enc_store_key(v_decrypted_key, rec.algorithm);
                v_count := v_count + 1;
            EXCEPTION WHEN OTHERS THEN
                PERFORM @extschema@.enc_rm_key();
                -- Restore previous GUC value (encrypt.key_version is INTEGER with min=1)
                IF v_prev_key_version IS NOT NULL AND v_prev_key_version <> '' THEN
                    PERFORM set_config('encrypt.key_version', v_prev_key_version, false);
                ELSE
                    -- Reset to default (1) since empty string is invalid for integer GUC
                    EXECUTE 'RESET encrypt.key_version';
                END IF;
                RAISE EXCEPTION 'failed to decrypt key version %', rec.key_version
                    USING ERRCODE = 'invalid_password';
            END;
        END LOOP;

        SELECT key_version INTO v_key_version
          FROM @extschema@.cipher_key_table WHERE key_state = 'active';
        IF FOUND THEN
            PERFORM set_config('encrypt.key_version', v_key_version::text, false);
        END IF;
    ELSE
        SELECT key_version, wrapped_key, algorithm
          INTO v_key_version, v_wrapped_key, v_algorithm
          FROM @extschema@.cipher_key_table WHERE key_state = 'active';

        IF NOT FOUND THEN
            RETURN false;
        END IF;

        BEGIN
            PERFORM set_config('encrypt.key_version', v_key_version::text, false);
            -- Use dynamic SQL to call pgcrypto in its actual schema (prevents search_path hijacking)
            EXECUTE format('SELECT %I.pgp_sym_decrypt($1, $2)', v_pgcrypto_schema)
               INTO v_decrypted_key
              USING v_wrapped_key, passphrase;
            PERFORM @extschema@.enc_store_key(v_decrypted_key, v_algorithm);

            UPDATE @extschema@.cipher_key_table
               SET last_used_at = now(), use_count = use_count + 1
             WHERE key_version = v_key_version;
            v_count := 1;
        EXCEPTION WHEN OTHERS THEN
            PERFORM @extschema@.enc_rm_key();
            -- Restore previous GUC value (encrypt.key_version is INTEGER with min=1)
            IF v_prev_key_version IS NOT NULL AND v_prev_key_version <> '' THEN
                PERFORM set_config('encrypt.key_version', v_prev_key_version, false);
            ELSE
                -- Reset to default (1) since empty string is invalid for integer GUC
                EXECUTE 'RESET encrypt.key_version';
            END IF;
            RAISE EXCEPTION 'incorrect passphrase'
                USING ERRCODE = 'invalid_password';
        END;
    END IF;

    RETURN v_count > 0;
END;
$$;

CREATE OR REPLACE FUNCTION unload_key() RETURNS VOID
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
BEGIN
    PERFORM @extschema@.enc_rm_key();
END;
$$;

CREATE OR REPLACE FUNCTION activate_key(key_id INTEGER) RETURNS BOOLEAN
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
BEGIN
    -- Serialize concurrent activations to prevent unique index race
    LOCK TABLE @extschema@.cipher_key_table IN EXCLUSIVE MODE;

    IF NOT EXISTS (
        SELECT 1 FROM @extschema@.cipher_key_table
        WHERE key_version = key_id AND key_state <> 'revoked'
    ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1 FROM @extschema@.cipher_key_table
        WHERE key_version = key_id AND expires_at IS NOT NULL AND expires_at <= now()
    ) THEN
        RAISE EXCEPTION 'cannot activate expired key'
            USING ERRCODE = 'data_exception';
    END IF;

    UPDATE @extschema@.cipher_key_table
       SET key_state = CASE
               WHEN key_version = key_id THEN 'active'
               WHEN key_state = 'active' THEN 'retired'
               ELSE key_state
           END,
           state_changed_at = CASE
               WHEN key_version = key_id OR key_state = 'active' THEN now()
               ELSE state_changed_at
           END
     WHERE key_state <> 'revoked';

    PERFORM set_config('encrypt.key_version', key_id::text, false);
    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION revoke_key(key_id INTEGER) RETURNS BOOLEAN
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
BEGIN
    UPDATE @extschema@.cipher_key_table
       SET key_state = 'revoked', state_changed_at = now()
     WHERE key_version = key_id;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION rotate(
    schema_name TEXT,
    table_name TEXT,
    column_name TEXT,
    batch_size INTEGER DEFAULT 10000
) RETURNS BIGINT
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
DECLARE
    v_col_type TEXT;
    v_col_type_qualified TEXT;
    v_sql TEXT;
    v_count BIGINT := 0;
    v_batch BIGINT;
    -- Effective role: honors SET ROLE if used, otherwise falls back to session_user.
    -- This ensures privilege checks respect role-switching while preventing escalation.
    -- Note: COALESCE/NULLIF are SQL constructs, not pg_catalog functions.
    v_effective_role NAME := COALESCE(
        NULLIF(NULLIF(pg_catalog.current_setting('role', true), ''), 'none'),
        pg_catalog.session_user()
    );
BEGIN
    -- Use IS DISTINCT FROM to handle NULL when GUC is missing (missing_ok=true)
    IF current_setting('encrypt.enable', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'encryption must be enabled'
            USING ERRCODE = 'feature_not_supported';
    END IF;

    IF batch_size IS NULL OR batch_size <= 0 THEN
        RAISE EXCEPTION 'batch_size must be greater than 0'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF schema_name !~ '^[a-zA-Z_][a-zA-Z0-9_]*$' OR
       table_name  !~ '^[a-zA-Z_][a-zA-Z0-9_]*$' OR
       column_name !~ '^[a-zA-Z_][a-zA-Z0-9_]*$' THEN
        RAISE EXCEPTION 'invalid identifier' USING ERRCODE = 'invalid_name';
    END IF;

    -- Get both typname (for comparison) and safely-quoted schema-qualified name (for dynamic SQL)
    SELECT t.typname, pg_catalog.format('%I.%I', tn.nspname, t.typname)
      INTO v_col_type, v_col_type_qualified
      FROM pg_catalog.pg_attribute a
      JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
      JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
     WHERE n.nspname = schema_name AND c.relname = table_name
       AND a.attname = column_name AND a.attnum > 0 AND NOT a.attisdropped;

    IF v_col_type IS NULL THEN
        RAISE EXCEPTION 'column not found' USING ERRCODE = 'undefined_column';
    END IF;

    IF v_col_type NOT IN ('encrypted_text', 'encrypted_bytea') THEN
        RAISE EXCEPTION 'not an encrypted column' USING ERRCODE = 'wrong_object_type';
    END IF;

    -- Verify effective role has UPDATE privilege (honors SET ROLE, prevents escalation)
    IF NOT pg_catalog.has_table_privilege(
        v_effective_role,
        pg_catalog.format('%I.%I', schema_name, table_name),
        'UPDATE'
    ) THEN
        RAISE EXCEPTION 'permission denied for table %.%', schema_name, table_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NOT pg_catalog.has_column_privilege(
        v_effective_role,
        pg_catalog.format('%I.%I', schema_name, table_name),
        column_name,
        'UPDATE'
    ) THEN
        RAISE EXCEPTION 'permission denied for column %', column_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    LOOP
        -- Re-encrypt rows whose key version differs from the active version OR
        -- whose ciphertext is still in the legacy (pre-flag) header format, so a
        -- single rotate() also migrates legacy data to the unambiguous flagged
        -- format ahead of the legacy decode path being removed in a future major.
        v_sql := format(
            'WITH batch AS (
                SELECT ctid FROM %I.%I
                WHERE %I IS NOT NULL
                  AND (@extschema@.enc_key_version(%I) <> current_setting(''encrypt.key_version'')::integer
                       OR NOT @extschema@.is_flagged(%I))
                LIMIT %s
            )
            UPDATE %I.%I AS t SET %I = t.%I::text::%s
            FROM batch WHERE t.ctid = batch.ctid',
            schema_name, table_name, column_name, column_name, column_name, batch_size,
            schema_name, table_name, column_name, column_name, v_col_type_qualified
        );
        EXECUTE v_sql;
        GET DIAGNOSTICS v_batch = ROW_COUNT;
        EXIT WHEN v_batch = 0;
        v_count := v_count + v_batch;
    END LOOP;

    RETURN v_count;
END;
$$;

CREATE OR REPLACE FUNCTION verify(
    schema_name TEXT,
    table_name TEXT,
    column_name TEXT,
    sample_size INTEGER DEFAULT 100
) RETURNS TABLE(status TEXT, total_rows BIGINT, sampled_rows BIGINT, decrypted_ok BIGINT, message TEXT)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
DECLARE
    v_total BIGINT;
    v_sampled BIGINT := 0;
    v_ok BIGINT := 0;
    v_col_type TEXT;
    rec RECORD;
    -- Effective role: honors SET ROLE if used, otherwise falls back to session_user.
    -- Note: COALESCE/NULLIF are SQL constructs, not pg_catalog functions.
    v_effective_role NAME := COALESCE(
        NULLIF(NULLIF(pg_catalog.current_setting('role', true), ''), 'none'),
        pg_catalog.session_user()
    );
BEGIN
    IF sample_size IS NULL OR sample_size <= 0 THEN
        RAISE EXCEPTION 'sample_size must be greater than 0'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT t.typname INTO v_col_type
      FROM pg_catalog.pg_attribute a
      JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
     WHERE n.nspname = schema_name AND c.relname = table_name
       AND a.attname = column_name AND a.attnum > 0 AND NOT a.attisdropped;

    -- Structural / precondition failures raise (consistent with rotate()).
    -- Result rows are reserved for actual verification outcomes below.
    IF v_col_type IS NULL THEN
        RAISE EXCEPTION 'column not found' USING ERRCODE = 'undefined_column';
    END IF;

    IF v_col_type NOT IN ('encrypted_text', 'encrypted_bytea') THEN
        RAISE EXCEPTION 'not an encrypted column' USING ERRCODE = 'wrong_object_type';
    END IF;

    -- Verify effective role has SELECT privilege (honors SET ROLE, prevents escalation)
    IF NOT pg_catalog.has_table_privilege(
        v_effective_role,
        pg_catalog.format('%I.%I', schema_name, table_name),
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'permission denied for table %.%', schema_name, table_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NOT pg_catalog.has_column_privilege(
        v_effective_role,
        pg_catalog.format('%I.%I', schema_name, table_name),
        column_name,
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'permission denied for column %', column_name
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    EXECUTE format('SELECT count(*) FROM %I.%I WHERE %I IS NOT NULL',
        schema_name, table_name, column_name) INTO v_total;

    FOR rec IN EXECUTE format(
        'SELECT ctid FROM %I.%I WHERE %I IS NOT NULL LIMIT %s',
        schema_name, table_name, column_name, sample_size
    ) LOOP
        v_sampled := v_sampled + 1;
        BEGIN
            EXECUTE format('SELECT %I::text FROM %I.%I WHERE ctid = $1',
                column_name, schema_name, table_name) USING rec.ctid;
            v_ok := v_ok + 1;
        EXCEPTION
            -- Let statement cancellation propagate; only genuine decryption
            -- failures should be counted as failed rows.
            WHEN query_canceled THEN RAISE;
            WHEN OTHERS THEN NULL;
        END;
    END LOOP;

    total_rows := v_total;
    sampled_rows := v_sampled;
    decrypted_ok := v_ok;

    IF v_sampled = 0 THEN
        status := 'ok'; message := 'no data to verify';
    ELSIF v_ok = v_sampled THEN
        status := 'ok'; message := format('all %s sampled rows decrypted', v_sampled);
    ELSE
        status := 'error'; message := format('%s of %s rows failed', v_sampled - v_ok, v_sampled);
    END IF;
    RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION keys() RETURNS TABLE(
    key_id INTEGER, key_state TEXT, algorithm TEXT,
    created_at TIMESTAMPTZ, last_used TIMESTAMPTZ, use_count BIGINT
)
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
    SELECT key_version, key_state, algorithm, created_at, last_used_at, use_count
      FROM @extschema@.cipher_key_table ORDER BY key_version;
$$;

CREATE OR REPLACE FUNCTION status() RETURNS TABLE(
    key_loaded BOOLEAN, active_key_version INTEGER,
    session_keys INTEGER[], encrypted_column_count INTEGER
)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
DECLARE
    v_loaded INTEGER[];
    v_active INTEGER;
    v_columns INTEGER;
BEGIN
    v_loaded := @extschema@.loaded_cipher_key_versions();
    SELECT key_version INTO v_active FROM @extschema@.cipher_key_table WHERE key_state = 'active';
    SELECT count(*) INTO v_columns
      FROM pg_catalog.pg_attribute a
      JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
      JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
     WHERE t.typname IN ('encrypted_text', 'encrypted_bytea')
       AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped;

    key_loaded := array_length(v_loaded, 1) IS NOT NULL;
    active_key_version := v_active;
    session_keys := v_loaded;
    encrypted_column_count := v_columns;
    RETURN NEXT;
END;
$$;

-- Add SECURITY DEFINER to access internal _pgcrypto_schema() helper
CREATE OR REPLACE FUNCTION blind_index(value TEXT, hmac_key TEXT) RETURNS TEXT
    LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER
    SET search_path TO pg_catalog
AS $$
DECLARE
    v_pgcrypto_schema TEXT;
    v_result TEXT;
BEGIN
    -- Use centralized helper for pgcrypto schema lookup
    v_pgcrypto_schema := @extschema@._pgcrypto_schema();

    IF v_pgcrypto_schema IS NULL THEN
        RAISE EXCEPTION 'pgcrypto extension is not installed'
            USING ERRCODE = 'feature_not_supported';
    END IF;

    -- Use dynamic SQL to call hmac in its actual schema
    EXECUTE format('SELECT pg_catalog.encode(%I.hmac(pg_catalog.convert_to($1, ''UTF8''), pg_catalog.convert_to($2, ''UTF8''), ''sha256''), ''hex'')', v_pgcrypto_schema)
       INTO v_result
      USING value, hmac_key;

    RETURN v_result;
END;
$$;

/*
 * =============================================================================
 * UPDATE COMMENTS
 * =============================================================================
 */

COMMENT ON SCHEMA encrypt IS
    'Column encryption API - register keys, load, rotate, verify';

COMMENT ON TYPE encrypted_text IS
    'Encrypted text type. Use encrypt.load_key() before accessing data.';

COMMENT ON TYPE encrypted_bytea IS
    'Encrypted bytea type. Use encrypt.load_key() before accessing data.';

COMMENT ON TABLE cipher_key_table IS
    'Wrapped encryption keys. Access via encrypt.keys() function.';

-- Remove deprecation comments since functions are gone
COMMENT ON FUNCTION register_key(TEXT, TEXT, BOOLEAN) IS
    'Registers a new encryption key. Returns the assigned key ID.';

COMMENT ON FUNCTION generate_key(INTEGER) IS
    'Generates a hex-encoded random DEK (default 32 bytes) for register_key().';

COMMENT ON FUNCTION load_key(TEXT, BOOLEAN) IS
    'Loads encryption key(s) into session memory. Use all_versions=true for rotation.';

COMMENT ON FUNCTION unload_key() IS
    'Clears all encryption keys from session memory.';

COMMENT ON FUNCTION activate_key(INTEGER) IS
    'Makes the specified key version the active key for new encryptions.';

COMMENT ON FUNCTION revoke_key(INTEGER) IS
    'Revokes a key version, preventing it from being loaded.';

COMMENT ON FUNCTION rotate(TEXT, TEXT, TEXT, INTEGER) IS
    'Re-encrypts entire column with the active key. batch_size controls internal UPDATE chunk size. Returns total rows processed.';

COMMENT ON FUNCTION verify(TEXT, TEXT, TEXT, INTEGER) IS
    'Verifies encrypted data can be decrypted with loaded keys.';

COMMENT ON FUNCTION keys() IS
    'Lists all registered encryption keys with state and usage.';

COMMENT ON FUNCTION status() IS
    'Returns current encryption status: key loaded, active key, column count.';

COMMENT ON FUNCTION blind_index(TEXT, TEXT) IS
    'Creates HMAC-SHA256 blind index for searchable encryption.';
