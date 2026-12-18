"""Inspect a dedicated Neon sync credential without reading or writing app rows."""
import json
import sys

from .sync import connection_url

NEEDED = {
    "log_templates": ("SELECT", "INSERT"),
    "admin_log_events": ("SELECT", "INSERT"),
    "audit_receipts": ("SELECT", "INSERT"),
    "device_state": ("SELECT", "INSERT", "UPDATE"),
}
DATABASE_TABLES = (*NEEDED, "accounts", "devices", "sessions", "mounts", "permissions")
TABLE_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE",
                    "REFERENCES", "TRIGGER")


def inspect_rights(conn):
    """Return fixed error codes; never return role names, rows or connection info."""
    errors = set()
    schema_oid, = conn.execute("SELECT to_regnamespace('cluster_new')::oid").fetchone()
    if schema_oid is None:
        return ["SCHEMA_MISSING"]
    role_elevated, usable, creatable = conn.execute(
        """SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication,
                  has_schema_privilege(current_user,%s::oid,'USAGE'),
                  has_schema_privilege(current_user,%s::oid,'CREATE')
           FROM pg_roles WHERE rolname=current_user""", (schema_oid, schema_oid)).fetchone()
    if role_elevated or creatable:
        errors.add("ROLE_OVERPRIVILEGED")
    if not usable:
        errors.add("SYNC_GRANTS_MISSING")
    for table in DATABASE_TABLES:
        oid, = conn.execute("SELECT to_regclass(%s)::oid", ("cluster_new." + table,)).fetchone()
        if oid is None:
            errors.add("SCHEMA_MISSING")
            continue
        required = set(NEEDED.get(table, ()))
        for privilege in TABLE_PRIVILEGES:
            allowed, = conn.execute("SELECT has_table_privilege(current_user,%s::oid,%s)",
                                    (oid, privilege)).fetchone()
            if privilege in required and not allowed:
                errors.add("SYNC_GRANTS_MISSING")
            if privilege not in required and allowed:
                errors.add("ROLE_OVERPRIVILEGED")
    oid, = conn.execute("SELECT to_regclass('cluster_new.admin_log_events_sequence_seq')::oid").fetchone()
    if oid is None:
        errors.add("SCHEMA_MISSING")
    else:
        usage, update = conn.execute(
            """SELECT has_sequence_privilege(current_user,%s::oid,'USAGE'),
                      has_sequence_privilege(current_user,%s::oid,'UPDATE')""", (oid, oid)).fetchone()
        if not usage:
            errors.add("SYNC_GRANTS_MISSING")
        if update:
            errors.add("ROLE_OVERPRIVILEGED")
    return sorted(errors)


def main():
    try:
        dsn = connection_url()
    except ValueError:
        print(json.dumps({"status": "ERROR", "errors": ["NEON_NOT_CONFIGURED"]}), file=sys.stderr)
        return 2
    try:
        import psycopg
    except ImportError:
        print(json.dumps({"status": "ERROR", "errors": ["POSTGRES_DEPENDENCY_MISSING"]}), file=sys.stderr)
        return 2
    try:
        with psycopg.connect(dsn, connect_timeout=8, options="-c default_transaction_read_only=on -c statement_timeout=5000") as conn:
            errors = inspect_rights(conn)
    except Exception:
        errors = ["CONNECTION_OR_CATALOG_UNAVAILABLE"]
    print(json.dumps({"status": "ERROR" if errors else "OK", "errors": errors,
                      "check": "SYNC_ROLE_CATALOG_ONLY", "sync_verified": False}),
          file=sys.stderr if errors else sys.stdout)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
