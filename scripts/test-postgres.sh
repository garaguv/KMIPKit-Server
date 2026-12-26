#!/bin/sh
# The PostgreSQL of the tests of the catalogue, in a container.
#
#     eval "$(scripts/test-postgres.sh start)"    # starts it, sets KMIPKIT_SERVER_TEST_POSTGRES
#     cargo test --workspace
#     scripts/test-postgres.sh stop               # removes it, and its data
#
# It is the official image of PostgreSQL, pinned by its digest. It listens
# on 127.0.0.1 only, with a password made for this run, and with TLS on
# and a certificate for the name "localhost", made inside the container.
# The data lives in the container and goes with it. `start` replaces a
# container left by an earlier run; neither command touches any other.
# docs/catalogue.md, "Running the tests".
set -eu

name=kmipkit-server-test-postgres
# postgres:18.7 (docs/decisions/0010-postgresql-18-and-the-postgres-crate.md).
image=postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
# Under 32768: Linux gives those above to any connection that goes out.
port="${KMIPKIT_SERVER_TEST_POSTGRES_PORT:-15432}"

remove() {
    # With its volume: the data of the image is in one.
    docker rm --force --volumes "$name" >/dev/null 2>&1 || true
}

fail() {
    echo "test-postgres: $1" >&2
    docker logs "$name" 2>&1 | tail -20 >&2 || true
    remove
    exit 1
}

case "${1:-}" in
start)
    remove
    password="$(openssl rand -hex 16)"
    # The password travels in the environment, not in the command line.
    POSTGRES_PASSWORD="$password" docker run --detach --name "$name" \
        --memory 512m \
        --publish "127.0.0.1:$port:5432" \
        --env POSTGRES_USER=kmipkit --env POSTGRES_DB=kmipkit --env POSTGRES_PASSWORD \
        "$image" >/dev/null

    # Over TCP, inside the container: while the image prepares the
    # database, PostgreSQL listens on its socket only.
    tries=0
    until docker exec "$name" pg_isready --quiet --host 127.0.0.1 --username kmipkit --dbname kmipkit; do
        tries=$((tries + 1))
        [ "$tries" -lt 60 ] || fail "PostgreSQL did not start in 60 seconds"
        sleep 1
    done

    # TLS, for the test that reaches the server by name. The key is made
    # in the container and never leaves it; the test reads the certificate
    # from the server.
    docker exec --user postgres "$name" sh -c '
        set -eu
        cd "$PGDATA"
        openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
            -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
            -keyout server.key -out server.crt 2>/dev/null
        chmod 600 server.key
        psql --quiet --username kmipkit --dbname kmipkit --set ON_ERROR_STOP=1 \
            --command "ALTER SYSTEM SET ssl = on" --command "SELECT pg_reload_conf()" >/dev/null
    ' || fail "TLS could not be turned on"
    tries=0
    until [ "$(docker exec "$name" psql --username kmipkit --dbname kmipkit --tuples-only --no-align --command 'SHOW ssl')" = on ]; do
        tries=$((tries + 1))
        [ "$tries" -lt 20 ] || fail "PostgreSQL did not turn TLS on"
        sleep 1
    done

    echo "export KMIPKIT_SERVER_TEST_POSTGRES='postgresql://kmipkit:$password@127.0.0.1:$port/kmipkit'"
    # For the tests that copy a catalogue and restore it.
    echo "export KMIPKIT_SERVER_TEST_POSTGRES_TOOLS='docker exec --interactive $name'"
    ;;
stop)
    remove
    ;;
*)
    echo "usage: $0 start|stop" >&2
    exit 2
    ;;
esac
