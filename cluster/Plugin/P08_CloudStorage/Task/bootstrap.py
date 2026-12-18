"""Explicit operator-run schema bootstrap; never uploads local data or prints credentials."""
import os, sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

def main():
    dsn=os.environ.get("CLUSTER_NEON_DATABASE_URL","")
    try:
        uri=urlsplit(dsn)
        if uri.scheme not in ("postgresql","postgres") or not uri.hostname or not uri.hostname.endswith(".neon.tech") or parse_qs(uri.query).get("sslmode",[None])[0] not in ("verify-full",):
            print("Set CLUSTER_NEON_DATABASE_URL to a Neon PostgreSQL URL with sslmode=verify-full.",file=sys.stderr);return 2
        import psycopg
        path=Path(__file__).resolve().parents[4]/"db"/"neon"
        with psycopg.connect(dsn,autocommit=True,connect_timeout=10) as conn:
            for migration in sorted(path.glob("*.sql")):conn.execute(migration.read_text(),prepare=False)
            result=conn.execute("SELECT version FROM cluster_new.schema_migrations ORDER BY version DESC LIMIT 1").fetchone()
            if result!=(2,):raise RuntimeError("Unexpected migration version")
        print("Neon schema version 2 verified.");return 0
    except ImportError:
        print("Install the optional PostgreSQL dependency: pip install '.[neon]'",file=sys.stderr);return 2
    except Exception:
        print("Neon bootstrap failed. Review local connection and database permissions; credentials omitted.",file=sys.stderr);return 1
if __name__=="__main__":raise SystemExit(main())
