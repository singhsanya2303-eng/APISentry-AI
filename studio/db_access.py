"""Check effective traffic-table privileges without reading customer rows."""
import argparse
from getpass import getpass

READ = set("id request_id timestamp method path client_ip status_code response_time_ms actor_id user_agent".split())
WRITE = READ.difference({"id"}) | {"query_params"}


def inspect_access(dsn, capture=False):
    import psycopg
    problems = []
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.execute("SET TRANSACTION READ ONLY")
        db.execute("SET LOCAL statement_timeout='5s'")
        table = "public.api_traffic_logs"
        if not db.execute("SELECT has_schema_privilege('public','USAGE')").fetchone()[0]:
            return ["Missing public schema USAGE"]
        if not db.execute("SELECT to_regclass(%s)", (table,)).fetchone()[0]:
            return ["Missing traffic table. Check migrations."]
        rows = db.execute("""
            SELECT attname,
              has_column_privilege(attrelid,attnum,'SELECT'),
              has_column_privilege(attrelid,attnum,'INSERT'),
              has_column_privilege(attrelid,attnum,'UPDATE')
            FROM pg_catalog.pg_attribute
            WHERE attrelid='public.api_traffic_logs'::regclass
              AND attnum>0 AND NOT attisdropped
        """).fetchall()
        for index, operation, required in (
            (1, "SELECT", READ), (2, "INSERT", WRITE if capture else set()),
            (3, "UPDATE", set())
        ):
            granted = {row[0] for row in rows if row[index]}
            if required - granted:
                problems.append("Missing " + operation + " on " + ", ".join(sorted(required - granted)))
            if granted - required:
                problems.append("Excess " + operation + " on traffic columns")
        for op in ("DELETE", "TRUNCATE", "TRIGGER"):
            if db.execute("SELECT has_table_privilege(%s,%s)", (table, op)).fetchone()[0]:
                problems.append("Excess " + op + " on traffic table")
        seq = db.execute("SELECT pg_get_serial_sequence(%s,'id')", (table,)).fetchone()[0]
        if seq:
            usage, update = db.execute(
                "SELECT has_sequence_privilege(%s,'USAGE'), has_sequence_privilege(%s,'UPDATE')",
                (seq, seq)
            ).fetchone()
            if usage != capture:
                problems.append(("Missing" if capture else "Excess") + " sequence USAGE")
            if update:
                problems.append("Excess sequence UPDATE")
    return problems


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", action="store_true", help="Check SDK import grants")
    args = parser.parse_args()
    try:
        issues = inspect_access(getpass("Workspace psycopg DSN: "), args.capture)
    except Exception:
        raise SystemExit("Could not check database. Verify connection, TLS and schema.") from None
    if issues:
        raise SystemExit("\n".join(issues))
    print("Traffic permissions match the selected profile. Verify tenant isolation separately.")
