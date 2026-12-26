#!/usr/bin/env bash
# A SQL Server in Docker for the live tests. Only this machine can reach it.
#   dev/sql-server.sh start          create it, or start it again
#   dev/sql-server.sh test [ARGS]    run the live tests, passing ARGS to `blood test`
#   dev/sql-server.sh stop           stop it, keeping its data
#   dev/sql-server.sh remove         delete it with its data, password and certificate
# `start` heeds MSSQL_TEST_IMAGE and MSSQL_TEST_PORT (14390). MSSQL_TEST_NAME, for every command,
# keeps a second server apart, such as an older version.
set -euo pipefail
cd "$(dirname "$0")/.."
name=${MSSQL_TEST_NAME:-mssql-blood-test}
image=${MSSQL_TEST_IMAGE:-mcr.microsoft.com/mssql/server:2025-latest}
state=dev/.sql-server/$name

password() { sed -n 's/^MSSQL_SA_PASSWORD=//p' "$state/env"; }

start() {
    if docker container inspect "$name" >/dev/null 2>&1; then
        docker start "$name" >/dev/null
    else
        # Only its owner may look into the folder. The files inside must be readable in the container.
        mkdir -p -m 700 "$state"
        # Strict encryption (TDS 8.0) works only with a certificate of one's own.
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=localhost \
            -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout "$state/key.pem" -out "$state/cert.pem" 2>/dev/null
        chmod 644 "$state/key.pem" "$state/cert.pem"
        printf '[network]\ntlscert = /etc/mssql-test-cert.pem\ntlskey = /etc/mssql-test-key.pem\n' >"$state/mssql.conf"
        chmod 644 "$state/mssql.conf"
        (umask 077 && printf 'ACCEPT_EULA=Y\nMSSQL_PID=Developer\nMSSQL_SA_PASSWORD=Aa1_%s\n' "$(openssl rand -hex 16)" >"$state/env")
        # There is no image for ARM, so a Mac has to emulate this one.
        docker create --name "$name" --platform linux/amd64 --memory 3g -p "127.0.0.1:${MSSQL_TEST_PORT:-14390}:1433" --env-file "$state/env" "$image" >/dev/null
        for f in cert.pem key.pem; do docker cp -q "$state/$f" "$name:/etc/mssql-test-$f"; done
        docker cp -q "$state/mssql.conf" "$name:/var/opt/mssql/mssql.conf"
        docker start "$name" >/dev/null
    fi
    # It announces itself before it lets anyone in, so try to log in.
    SQLCMDPASSWORD=$(password)
    export SQLCMDPASSWORD
    for _ in $(seq 90); do
        if docker exec -e SQLCMDPASSWORD "$name" /opt/mssql-tools18/bin/sqlcmd -C -b -l 2 -U sa -Q 'SELECT 1' >/dev/null 2>&1; then
            echo "SQL Server listens on $(docker port "$name" 1433)"
            return
        fi
        sleep 1
    done
    echo "SQL Server did not start; see: docker logs $name" >&2
    return 1
}

case ${1:-} in
start) start ;;
test)
    shift
    port=$(docker port "$name" 1433) || { echo "Run dev/sql-server.sh start first." >&2; exit 1; }
    export MSSQL_TEST_PORT=${port##*:}
    MSSQL_TEST_PASSWORD=$(password)
    MSSQL_TEST_CERT=$(cat "$state/cert.pem")
    export MSSQL_TEST_PASSWORD MSSQL_TEST_CERT
    exec blood test --tag live "$@"
    ;;
stop) docker stop "$name" >/dev/null ;;
remove)
    docker rm -f -v "$name" >/dev/null
    rm -rf "$state"
    ;;
*) sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
