"""Only used by the disposable PostgreSQL integration harness."""
import secrets
import time

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from db_access import READ, WRITE, inspect_access
from monitor import postgres


def restricted(admin_url, suffix):
    settings = conninfo_to_dict(admin_url)
    database = settings["dbname"]
    if settings["host"] != "127.0.0.1" or database not in {"empty_trial", "apisentry_gateb_retry"}:
        raise RuntimeError("Expected local disposable fixture")
    urls = []
    with psycopg.connect(admin_url) as admin:
        seq = admin.execute("SELECT pg_get_serial_sequence('public.api_traffic_logs','id')").fetchone()[0]
        for capture in (False, True):
            name = ("writer_" if capture else "reader_") + suffix
            role = sql.Identifier(name)
            password = secrets.token_hex(24)
            admin.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(role, sql.Literal(password)))
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role))
            for cmd, columns in [("SELECT", READ)] + ([("INSERT", WRITE)] if capture else []):
                admin.execute(sql.SQL("GRANT {} ({}) ON public.api_traffic_logs TO {}").format(
                    sql.SQL(cmd), sql.SQL(",").join(map(sql.Identifier, sorted(columns))), role))
            if capture:
                admin.execute(sql.SQL("GRANT USAGE ON SEQUENCE {} TO {}").format(
                    sql.Identifier(*seq.split(".")), role))
            urls.append(make_conninfo(admin_url, user=name, password=password))
    assert inspect_access(admin_url, True)
    for capture, url in zip((False, True), urls):
        assert not inspect_access(url, capture)
        assert inspect_access(url, not capture)
        postgres(time.time(), url)
        denied = ["UPDATE public.api_traffic_logs SET status_code=200 WHERE false",
                  "DELETE FROM public.api_traffic_logs WHERE false",
                  "SELECT query_params FROM public.api_traffic_logs LIMIT 0",
                  "SELECT * FROM public.users LIMIT 0"]
        if not capture:
            denied.append("INSERT INTO public.api_traffic_logs(request_id) SELECT 'test' WHERE false")
        with psycopg.connect(url, autocommit=True) as db:
            for statement in denied:
                try:
                    db.execute(statement)
                except psycopg.errors.InsufficientPrivilege:
                    continue
                raise AssertionError("Forbidden operation accepted")
    print("Read-only and SDK grants verified. Excess grants and mode mismatch detected.", flush=True)
    return urls[1]
