#!/usr/bin/env bash
# Checks Always Encrypted against Microsoft's client for .NET, on the server of `dev/sql-server.sh start`.
#   dev/dotnet-interop.sh            each reads what the other wrote, in a column of every type
#   dev/dotnet-interop.sh fixtures   also write pkg/mssql/dotnet_values_tests.blood again
# .NET wraps the key and writes first. Then pkg/mssql/dotnet_live_tests.blood reads that and writes the same
# values with Blood, and .NET compares them. It runs in Docker, and nothing is left behind on the server.
set -euo pipefail
cd "$(dirname "$0")/.."
name=${MSSQL_TEST_NAME:-mssql-blood-test}
image=mcr.microsoft.com/dotnet/sdk:10.0
# Packages and the finished program, so that only the first run is slow.
cache=$PWD/dev/.sql-server/dotnet
fixtures=pkg/mssql/dotnet_values_tests.blood

[ "$(docker container inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ] || { echo "Run dev/sql-server.sh start first." >&2; exit 1; }
MSSQL_SA_PASSWORD=$(sed -n 's/^MSSQL_SA_PASSWORD=//p' "dev/.sql-server/$name/env")
MASTER_PEM=$(printf %b "$(sed -n 's/^priv const MASTER_PEM: str = "\(.*\)"$/\1/p' pkg/mssql/sealing_tests.blood)")
export MSSQL_SA_PASSWORD MASTER_PEM

dotnet() {
    docker run --rm --user "$(id -u):$(id -g)" --network "$1" -e HOME=/tmp -e NUGET_PACKAGES=/cache/packages -e DOTNET_NOLOGO=1 \
        -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e MSSQL_SA_PASSWORD -e MASTER_PEM -v "$PWD/dev/dotnet:/src:ro" -v "$cache:/cache" -w /tmp "$image" "${@:2}"
}
interop() { dotnet "container:$name" dotnet /cache/out/interop.dll "$1"; }

mkdir -p "$cache"
dotnet bridge sh -ec 'cp /src/* /tmp; dotnet publish interop.csproj -c Release -o /cache/out -p:RestoreLockedMode=true -v quiet'
trap 'docker exec -e SQLCMDPASSWORD="$MSSQL_SA_PASSWORD" "$name" /opt/mssql-tools18/bin/sqlcmd -C -b -U sa -Q "DROP DATABASE IF EXISTS blood_dotnet"' EXIT
interop write
if [ "${1:-}" = fixtures ]; then
    interop fixtures >"$cache/fixtures"
    mv "$cache/fixtures" "$fixtures"
fi
MSSQL_TEST_DOTNET=blood_dotnet dev/sql-server.sh test -k 'live: values from and for .NET'
interop read
