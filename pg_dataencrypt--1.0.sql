-- Schema objects for pg_dataencrypt

CREATE TABLE pg_anon_rules (
    rule_id      SERIAL PRIMARY KEY,
    schema_name  TEXT NOT NULL DEFAULT 'public',
    table_name   TEXT NOT NULL,
    column_name  TEXT NOT NULL,
    who_can_see   TEXT[], -- Array of roles allowed to view UNMASKED data
    who_cannot_see TEXT[], -- Array of roles forced to view MASKED data
    UNIQUE (schema_name, table_name, column_name)
);

-- Grant read-only access to public so SPI can query it under user context
GRANT SELECT ON pg_anon_rules TO PUBLIC;

-- Optional diagnostic SQL function
CREATE FUNCTION pg_dataencrypt_version()
RETURNS text
AS 'MODULE_PATHNAME', 'pg_dataencrypt_version'
LANGUAGE C STRICT;
