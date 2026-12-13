"""Exercise schema upgrades and dump recovery in disposable Docker databases."""
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import secrets
import subprocess
import sys

from local_waf import running_waf


def docker(container, tool, *args, data=b""):
    return subprocess.run(
        ["docker", "exec", "-i", container, tool, "-U", "waf", *args],
        input=data, stdout=subprocess.PIPE, check=True, timeout=45,
    ).stdout


@contextmanager
def database(container):
    name = "migration_test_" + secrets.token_hex(10)
    docker(container, "createdb", name)
    try:
        yield name
    finally:
        docker(container, "dropdb", "--force", name)


def sql(container, name, query):
    data = query.encode() if isinstance(query, str) else query
    return docker(container, "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", name,
                  data=data).decode().strip()


def baseline():
    migrations = Path(__file__).resolve().parents[1] / "apps/engine/migrations"
    yield """BEGIN;
        CREATE TABLE waf_rust_migrations (
            version bigint PRIMARY KEY, checksum bytea NOT NULL,
            applied_at timestamptz, duration_ms bigint
        );"""
    for version in range(1, 10):
        if version == 7:
            script = "DROP TABLE IF EXISTS waf_runtime_state;"
        else:
            path, = migrations.glob(f"{version:04}_*.sql")
            script = path.read_text(encoding="utf-8")
        yield script
        digest = sha256(script.encode()).hexdigest()
        yield f"""INSERT INTO waf_rust_migrations (version, checksum)
                  VALUES ({version}, decode('{digest}', 'hex'));"""
    yield """INSERT INTO waf_events (ts, site, ip, category, action, status, body)
        VALUES (now(), 'test', '192.0.2.1', 'fixture', 'blocked', 403, 'sample');
        COMMIT;"""


def check(container, name, last):
    assert sql(container, name, "SELECT array_agg(version ORDER BY version) FROM waf_rust_migrations") == (
        "{" + ",".join(map(str, range(1, last + 1))) + "}")
    assert sql(container, name, "SELECT site, status, body FROM waf_events") == "test|403|sample"
    assert sql(container, name, "SELECT category, event_count FROM waf_event_stats") == "fixture|1"
    assert sql(container, name, "SELECT event_count FROM waf_ip_hour_stats") == "1"
    for version, table in [(10, "waf_site_ip_bans"), (11, "waf_management_audit")]:
        assert sql(container, name, f"SELECT to_regclass('{table}')") == (table if last >= version else "")


def main(binary, rules, container):
    address = subprocess.check_output(["docker", "port", container, "5432/tcp"], text=True)
    port = int(address.splitlines()[0].rsplit(":", 1)[1])

    def start(name):
        return running_waf(binary, rules, origin, mode="block", reputation={"enabled": True},
                           postgres={"url": f"postgres://waf:local-acceptance-only@127.0.0.1:{port}/{name}"})

    with HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as origin, database(container) as db:
        sql(container, db, "\n".join(baseline()))
        check(container, db, 9)
        backup = docker(container, "pg_dump", "--no-owner", "--no-acl", "-d", db)
        # Sequence increments survive rollback and prove the intended failure ran.
        sql(container, db, """
            CREATE SEQUENCE attempted_index;
            CREATE FUNCTION reject_index() RETURNS event_trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF to_regclass('waf_site_ip_bans') IS NOT NULL THEN
                    PERFORM nextval('attempted_index');
                    RAISE EXCEPTION 'fixture rejects index';
                END IF;
            END $$;
            CREATE EVENT TRIGGER reject_index ON ddl_command_start
                WHEN TAG IN ('CREATE INDEX') EXECUTE FUNCTION reject_index();
        """)
        try:
            with start(db):
                raise AssertionError("failed migration accepted")
        except RuntimeError as error:
            if "during startup" not in str(error):
                raise
        assert sql(container, db, "SELECT is_called FROM attempted_index") == "t"
        check(container, db, 9)
        sql(container, db, """DROP EVENT TRIGGER reject_index;
            DROP FUNCTION reject_index(); DROP SEQUENCE attempted_index;""")
        for _ in range(2):
            with start(db) as waf:
                assert waf.get("/v1/migrations")["status"]["clean"]
            check(container, db, 11)
        with database(container) as restored:
            sql(container, restored, backup)
            check(container, restored, 9)
            with start(restored) as waf:
                assert waf.get("/v1/migrations")["status"]["clean"]
            check(container, restored, 11)
    print("Verified migration failure rollback, 9 -> 11, restart, dump recovery and re-upgrade")


if __name__ == "__main__":
    main(*sys.argv[1:])
