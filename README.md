# mssql-blood

[![Blood version](https://img.shields.io/badge/dynamic/regex?url=https%3A%2F%2Fraw.githubusercontent.com%2Fjohnbcodes%2Fmssql-blood%2Fmain%2F.github%2Factions%2Fsetup-blood%2FSHA256SUMS.txt&search=blood-%28%5B0-9.%5D%2B%29-linux&replace=%241&label=Blood&color=8b0000)](https://github.com/anomalyco/blood/releases)

A SQL Server client and mock server written in [Blood](https://blood-lang.org).

This project is heavily influenced by Microsoft's [mssql-rs](https://github.com/microsoft/mssql-rs). It began as an effort to recreate that project's `mssql-tds` and `mssql-mock-tds` crates in Blood, and their source code was the main reference for its features and protocol details. The code is written anew for Blood and the API is different, so it is not a drop-in replacement.

> [!WARNING]
> **This is a work in progress. Do not use it in production.**
>
> - The API will change without notice, features are missing, and nobody has reviewed its security.
> - Blood itself is early pre-alpha, with no backward compatibility before 1.0 and known gaps in its ownership checker. Its own authors say not to use it in production. A new version of Blood may break this code.
> - This project is not affiliated with Microsoft or with Blood.

## What's here

| Package | What it is |
|---|---|
| `pkg/tds` | The TDS 7.4 and 8.0 wire format, without any I/O |
| `pkg/mssql` | The client: queries, procedures, prepared statements, transactions, bulk copy, table-valued parameters, named instances, Microsoft Entra access tokens, connection pool, automatic reconnect, data classification, Always Encrypted |
| `pkg/mssql_sql` | An adapter for Blood's own [`sql`](https://github.com/anomalyco/blood/tree/HEAD/pkg/sql) package |
| `pkg/mssql_entra` | Gets [Microsoft Entra access tokens](#getting-tokens) for service principals and managed identities |
| `pkg/mssql_mock` | A mock SQL Server for tests |
| `pkg/mssql_tls`, `pkg/mssql_crypto` | What the client needs of TLS and cryptography, as services that a program can provide in [more than one way](#tls-and-cryptography) |
| `pkg/mssql_tls/awslc`, `pkg/mssql_crypto/awslc` | Both through AWS-LC, which is linked in |
| `apps/mssql-mock-tds` | The mock server as a command-line program |
| `fuzz` | Fuzz targets for libFuzzer |
| `bench` | Benchmarks of the client |

```blood
let c = mssql.connect(mssql.Config { host: "db.example.com", user: "app", password: std.Redacted.new(move secret) })?
defer c.close()

let r = c.query("SELECT name FROM people WHERE id = @id", [mssql.Param.int("id", 7)])?

let rows: Vec<Vec<tds.Value>> = [[.Int(8), .Text(.from_str("Ada"))]]
let _ = c.bulk_copy("dbo.people", .{ columns: ["id", "name"] }, rows)?

// CREATE TYPE dbo.id_list AS TABLE (id int)
let ids = c.table("dbo.id_list", [])?
ids.add([.Int(7)])?
let found = c.query("SELECT p.name FROM people p JOIN @ids i ON i.id = p.id", [mssql.Param.table("ids", ids)])?
```

### Large results

`query` and its like collect the whole answer. To read rows as they arrive, start the request and take them one by one. `next_row` puts each into the same `Vec`, and `next` returns everything else:

```blood
c.start_query("SELECT id, name FROM people", [])?
let row: Vec<tds.Value> = []
while true {
    while c.next_row(mut row)? { /* use row[0] and row[1] */ }
    if c.next()? is .None { break }
}
```

### Named instances

Give the name of the instance in place of a port:

```blood
let c = mssql.connect(mssql.Config { host: "db.example.com", instance: "SQLEXPRESS", user: "app", password: std.Redacted.new(move secret) })?
```

The client then asks SQL Server Browser on that machine for the port, over UDP 1434. It asks up to three times, a second apart, and fails with `Error.NoInstance` if there is no answer. It also asks before it restores a lost connection, since an instance may have another port after a restart. The server confirms its name before the login, so a stale port cannot lead to the wrong instance.

If a firewall blocks UDP 1434, or Browser is not running, use the instance's port instead. Named pipes are not supported.

This was tested with two instances of SQL Server 2025 Express on Windows.

### Connection pool

Tasks can share a pool. Everyone who gets a connection finds a fresh session on it: the login's own database and options, `READ COMMITTED`, and no transaction, temporary tables or prepared statements of whoever had it before.

```blood
let pool = mssql.Pool.open(move config, .{ max_size: 20 })?
defer pool.close()

let r = pool.with<mssql.Results, mssql.Error>() { mut c => c.batch("SELECT name FROM people")? }?
```

A connection asks for its new session as it comes back, so the next user seldom has to wait for that. Connections that the server closed meanwhile are replaced. One that is lost without a word, as behind some firewalls, only shows when it does not answer: those that were idle for `PoolOptions.check_after`, 30 seconds by default, have to answer before they are used again. Zero has every connection answer, which takes a round trip each time.

### Lost connections

If the server hung up between two requests, the next request logs in again and the server restores the session: database, language, `SET` options and isolation level. Prepared statements are prepared again. `Config.reconnects` and `Config.reconnect_wait` say how often to try, and zero turns it off.

- A request that was already sent is never repeated, because nobody can tell how far it got.
- A session with an open transaction, a temporary table, a cursor or a session lock cannot be restored. The request then fails with `Error.Lost` without having been sent.
- **Values from `sp_set_session_context` are lost without a word**, because the server does not report them. If you use them, for instance for row-level security, set `reconnects` to 0.
- Connections opened with `connect_with_token` are not restored, since their token is not kept.

### Blood's `sql` package

`mssql_sql` runs code written for Blood's [`sql`](https://github.com/anomalyco/blood/tree/HEAD/pkg/sql) package on SQL Server: queries, `@derive(sql.Row)` and `@derive(sql.Table)`, transactions, batches and migrations.

```blood
provide { mssql_sql.Open(move config, .{ max_size: 20 }) } {
    let found = sql"SELECT id, name FROM people WHERE id = $id".query_opt<Person>()?
    let added = sql"INSERT INTO people(name) VALUES($name) RETURNING id, name".returning_one<Person>()?
}
```

In your `package.blood`, `mssql_sql` needs `Dep { name: "mssql_sql", allow_ffi: true, caps: [.Clock] }`, and the package itself the capabilities `.Clock` and `.Net`.

`mssql_sql.Pooled` uses a `mssql_sql.Pool` that stays open. Since `sql.Error` only names the kind of error, `mssql_sql.Mssql.last_failure()` has the server's own words.

`sql` does not know SQL Server's dialect, so the adapter says that it is SQLite and translates what SQL Server would not understand: `?`, `RETURNING` with plain column names, and `CREATE TABLE IF NOT EXISTS` together with SQLite's column types, where `INTEGER` becomes `bigint`. Everything else is sent as you wrote it, so write T-SQL: `TOP` instead of `LIMIT`, for example. Some limits remain:

- **A statement takes at most 2098 values, and `VALUES` 1000 rows.** `sql` believes that more will fit, so `insert_many` and `load_many` fail with `Usage` when they have many rows. Use `insert_many_chunked` and `load_many_chunked` with a `max_binds` that keeps to both.
- `sql.Update.set_default` is refused, because SQLite does not have it.
- `RETURNING` becomes `OUTPUT`, which SQL Server refuses on tables with triggers.
- `INTEGER PRIMARY KEY` does not number rows by itself. Use `bigint IDENTITY PRIMARY KEY`.
- `TxMode.ReadOnly` refuses `exec` and `returning_*`, and always rolls back. A write inside a query call is undone without a word.
- `decimal`, `money`, dates, times and GUIDs arrive as text. Access tokens work only if they are set in the `Config`.
- Encrypted columns can be read. To write them or search in them, use `mssql` itself: the adapter sends numbers as `bigint` and text as `nvarchar(4000)`, which most of them refuse.

### Data classification

SQL Server 2019 and later can say which results hold sensitive data, if the database's owner declared that with `ADD SENSITIVITY CLASSIFICATION`. The client asks for it when `Config.classification` is on:

```blood
config.classification = true
let c = mssql.connect(config)?
defer c.close()

let set = c.batch("SELECT id, name FROM people")?.sets[0]
if set.classification is .Some(d) {
    for x in d.of_column(1) { if x.rank >= tds.RANK_HIGH { hide(set.columns[1].name) } }
}
```

Declarations follow a column into expressions, but not into a temporary table. `Client.classifies` says whether the server takes part at all.

### Always Encrypted

With [Always Encrypted](https://learn.microsoft.com/sql/relational-databases/security/encryption/always-encrypted-database-engine), only clients can read certain columns. The server stores their values without having the keys. Give the client the master key, and it encrypts and decrypts by itself:

```blood
config.master_keys = [mssql.MasterKey { path: "CurrentUser/My/A1B2...", pem: std.Redacted.new(move pem) }]
let c = mssql.connect(config)?
defer c.close()

// ssn char(11) and name nvarchar(50) are encrypted.
let ssn = mssql.Param.varchar("ssn", "123-45-6789", c.collation)?.sized(11).encrypted()
let r = c.query("SELECT name FROM people WHERE ssn = @ssn", [move ssn])?
let _ = c.query("UPDATE people SET name = @name WHERE id = @id", [mssql.Param.text("name", "Ada").sized(50).encrypted(), mssql.Param.int("id", 7)])?
```

`path` is the `KEY_PATH` of the server's `COLUMN MASTER KEY`, and `pem` the RSA private key that belongs to it. For a certificate in a PFX file, `openssl pkcs12 -in key.pfx -nodes -nocerts` writes that. `MasterKey.new_column_key` makes the `ENCRYPTED_VALUE` for a new `COLUMN ENCRYPTION KEY`, and `MasterKey.wrap_again` the one for changing the master key.

- Before it sends a statement with parameters for the first time, the client asks the server which of them to encrypt. Mark those that must be with `Param.encrypted`, and columns with `BulkOptions.encrypted`. Without that, a server that was taken over could ask for them as they are.
- The server does not convert encrypted values. A parameter needs the column's type, or a smaller one of its kind: `int` for `bigint`, or `varchar(11)` for `char(11)`, but not `Param.text` for a `varchar`. `Param.sized` sets the size. Values can only be compared for equality, and only in `DETERMINISTIC` columns.
- If the table's encryption changes, the next statement can fail once. The client then asks again.
- A value that was changed, or whose key is missing, fails with `Error.Encryption`. The connection stays usable. A server that does not support Always Encrypted fails the login.
- Values have the same format as in Microsoft's .NET client, which is [tested](#always-encrypted-and-net). Its Rust client, which this project otherwise follows, writes times with fewer than 7 fraction digits in another way.
- `Client.always_encrypted` turns it off for a while, to get the encrypted bytes as they are.

Keys in Azure Key Vault or a Windows certificate store have to be exported first, and secure enclaves are not supported.

### Microsoft Entra tokens

> [!NOTE]
> Logins with access tokens have only been tested against this project's mock server, which accepts any token. They have not been tried on a live Azure SQL database yet.

Pass a token for `https://database.windows.net/` that you already have, for example from `az account get-access-token --resource https://database.windows.net/`:

```blood
let c = mssql.connect(mssql.Config { host: "example.database.windows.net", database: "app", access_token: .Some(std.Redacted.new(move token)) })?
```

Or fetch one when the server asks. It says what the token is for (`info.spn`) and who issues it (`info.sts_url`):

```blood
let c = mssql.connect_with_token<MyError>(mssql.Config { host: "example.database.windows.net", database: "app" }) { info => fetch_token(info.spn, info.sts_url)? }?
```

#### Getting tokens

`mssql` itself does not talk to Entra. `mssql_entra` does, for service principals with a client secret and for managed identities:

```blood
let tokens = mssql_entra.Tokens.new(.Secret { tenant: "contoso.com", client_id: "...", secret: std.Redacted.new(move secret) }, .Public)?
defer tokens.close()

let c = mssql.connect_with_token<mssql_entra.Error>(mssql.Config { host: "example.database.windows.net", database: "app" }) { _info => tokens.get()? }?
```

`Pool.acquire_with_token` takes the same callback. `Tokens` keeps a token until five minutes before its end, so this does not ask Entra for every connection.

- `mssql_entra.Credential.managed_identity("")` is the managed identity of wherever the program runs: a virtual machine, an App Service, a Function or a Container App. Pass the client ID of a user-assigned identity, or "" for the system-assigned one.
- The secret goes only to the login server of the `Cloud` you name: `.Public`, `.UsGovernment` or `.China`. What the SQL server says about that, `info.sts_url`, is not used.
- Certificates, federated credentials (such as AKS workload identity) and Azure Arc are not supported.

It asks through Blood's `http.Client`, which your program provides. Blood calls its own HTTP and TLS packages early and unaudited; `tls.awslc` leaves the cryptography to AWS-LC.

```blood
provide { std.tasks.PoolTasks, http.DnsLookup, tls.awslc.Sys, tls.awslc.Live, mssql_tls.awslc.Native, mssql_crypto.awslc.Native } {
    provide { http.Client.Live } { run() }
}
```

Azure gives out the tokens of managed identities over plain HTTP, from an address inside the machine. `http.Client.Live` refuses that, so provide `http.ClientFetch(.{ allow_http: true, allow_private_ips: true })` in its place.

In your `package.blood`, `mssql_entra` needs `Dep { name: "mssql_entra", allow_ffi: true, caps: [.Clock, .Env, .Fs, .Net, .Process, .Random, .Scheduler] }`, because `http` asks for all of these. `http` needs the same without `.Env`, and `tls.awslc` needs `allow_ffi: true, caps: [.Fs, .Random]`, both with `source: .Blood`. The `grants` are those in this project's `workspace.blood`.

## Develop

So far this has been built and tested only with Blood 0.0.30, on Linux x86-64, Windows Server 2025 x86-64, and macOS 26 on Apple silicon. On Linux it needs Clang. For the others, see [macOS](#macos) and [Windows](#windows).

```sh
blood check
blood test                 # live tests pass without doing anything when there is no server
dev/sql-server.sh start    # SQL Server 2025 in Docker; this accepts Microsoft's license terms
dev/sql-server.sh test     # the live tests
dev/sql-server.sh stop
```

### TLS and cryptography

`mssql` only says what it needs: the services `mssql_tls.Tls` and `mssql_crypto.Crypto`, which are plain Blood. Your program picks who provides them, usually AWS-LC:

```blood
pub fn main() -> u8 needs { std.sys.Host } {
    provide { mssql_tls.awslc.Native, mssql_crypto.awslc.Native } { run() }
}
```

Its `package.blood` needs `Dep { name: "mssql_tls.awslc", allow_ffi: true, caps: [.Fs] }` and `Dep { name: "mssql_crypto.awslc", allow_ffi: true }`.

- To use something else, write a `layer` for one of the services. `pkg/mssql_tls/tls_tests.blood` has a small one in plain Blood. TDS 7.4 needs TLS 1.2, and TDS 8.0 needs TLS 1.3 with ALPN. Always Encrypted needs RSA with OAEP and PKCS #1 signatures, and AES-256 in CBC mode.
- A program that never encrypts can provide `mssql_tls.Disabled`, and one without Always Encrypted `mssql_crypto.Disabled`. Neither needs any C.
- Blood downloads AWS-LC as a finished library, checks it against the SHA-256 in `package.blood`, and links it in. Nothing has to be installed, neither to build nor to run. These are the files that Blood's own `tls.awslc` and `crypto.awslc` use. Those two packages cannot take the place of ours, since they lack TLS 1.2, AES-CBC and RSA-OAEP.
- `mssql_tls.Trust.System`, the default, asks the operating system for its trusted certificates once, when the first connection needs them. A program notices later changes after a restart. `SSL_CERT_FILE` and `SSL_CERT_DIR` have no effect; use `Trust.Pem` for certificates of your own.
- Servers that ask for new keys in the middle of a TLS 1.2 connection are refused, since AWS-LC does not do that.

### macOS

This needs Apple's command line tools: `xcode-select --install`. After that, the commands above work as they are.

- Microsoft has no SQL Server image for ARM, so `dev/sql-server.sh` asks Docker to emulate x86-64. The live tests pass that way.
- Fuzzing needs another Clang than Apple's, and the memory checks do not look for leaks. See below.

### Windows

Blood's own support for Windows is experimental. Besides [Blood](https://github.com/anomalyco/blood/blob/HEAD/docs/windows-bootstrap.md#install-it), this needs PowerShell 7, LLVM, and the Visual Studio C++ Build Tools with a Windows SDK:

```powershell
winget install LLVM.LLVM
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Then, in every new PowerShell window:

```powershell
. dev/windows-env.ps1
blood pkg fetch            # only needed once
blood check
blood test
```

- `dev/sql-server.sh`, fuzzing and the memory checks need Linux, for which WSL will do. The live tests also run from Windows against a server in WSL: set `MSSQL_TEST_PORT`, `MSSQL_TEST_PASSWORD` and `MSSQL_TEST_CERT`, as described in `pkg/mssql/live_tests.blood`, and run `blood test --tag live`.
- The live tests of named instances need two instances of SQL Server on Windows. `dev/named-instances.ps1 install` installs them, which accepts Microsoft's license terms. They run only between `dev/named-instances.ps1 start` and `dev/named-instances.ps1 stop`, never by themselves, and `dev/named-instances.ps1 test` runs the tests. For instances of your own, see `pkg/mssql/instance_live_tests.blood`.
- Connecting to `localhost` takes about a quarter of a second longer if the server listens only on IPv4, because Windows tries IPv6 first and is slow to say that nobody listens there. Use `127.0.0.1` for such a server.
- Use PowerShell, not Git Bash. There, Blood finds a `tar` that cannot unpack AWS-LC, and says that it "failed to inspect native archive".
- Windows fetches some trusted roots only when they are first needed, which AWS-LC does not ask it to do, so a valid certificate from a less common authority may be refused.

### Continuous integration

GitHub checks every pull request and every push to `main`: `blood check` and `blood test` on Linux, macOS and Windows, and on Linux also the live tests, the memory checks and 20 seconds of fuzzing per target. Pull requests get warnings on changed lines that no test would miss.

On Tuesdays and Fridays, `.github/workflows/deep.yml` fuzzes each target for 15 minutes, tests named instances on Windows, and runs the mutation tests. Those stop after a number of changes, and the next run goes on from there. [zizmor](https://docs.zizmor.sh) looks for security holes in the workflows. To check them yourself, run `zizmor --persona pedantic .`

To use a new version of Blood, see `.github/actions/setup-blood/action.yml`.

### Always Encrypted and .NET

```sh
dev/sql-server.sh start
dev/dotnet-interop.sh             # about 15 seconds, after the first run
dev/dotnet-interop.sh fixtures    # also saves what .NET wrote
```

This checks that Microsoft's client for .NET and this one can read each other's encrypted values. .NET wraps a key and writes a column of every type. Blood reads and finds those values, and writes the same ones with a key of its own. Then .NET reads and finds them, and compares the bytes of the deterministic ones. All of it runs in Docker, so .NET need not be installed.

`blood test` compares Blood with the values in `pkg/mssql/dotnet_values_tests.blood`, which needs neither a server nor .NET.

### Fuzzing

```sh
fuzz/run.sh list                # names the targets
fuzz/run.sh tds_client 300      # fuzzes one of them for 5 minutes
fuzz/run.sh all                 # fuzzes each for a minute
fuzz/run.sh tds_client FILE     # runs an input again
fuzz/run.sh shrink              # drops inputs that reach nothing new
```

The targets follow those of mssql-rs and start from its seeds, which are the unchanged `fuzz/corpus-*.tar.gz`, and from messages of our own. A server in memory takes the place of the network. An input that ends the program is saved in `fuzz/artifacts`; once fixed, it belongs in `fuzz/fuzz_tests.blood`.

This needs libFuzzer, which comes with Clang. On Debian and Ubuntu it is in a package of its own, such as `libclang-rt-21-dev` for Clang 21. Apple's Clang does not have it: on macOS, run `brew install llvm` and set `CC=$(brew --prefix llvm)/bin/clang`.

### Benchmarks

`pkg/tds/bench_tests.blood` measures how fast rows, long values, text, calls, bulk loads and packets are read and written, without a network.

```sh
blood bench pkg/tds --hw --save before       # before a change; --hw counts instructions, on Linux only
blood bench pkg/tds --hw --compare before    # after it; exits 2 if it takes more instructions, memory or copies
blood bench pkg/tds -k read_text             # only some
```

`bench` measures the client itself, from its methods to the calls to the system: requests, the pool, logins, rows, long values, bulk copy, table-valued parameters, TLS and Always Encrypted. The server is in memory and only repeats answers made before. It is a program, because `blood bench` runs nothing that needs services.

```sh
blood run bench.main --release -- --save before.jsonl       # before a change
blood run bench.main --release -- --compare before.jsonl    # after it; shows the difference, but does not judge it
blood run bench.main --release -- rows tls                  # only those with one of these in their names
```

The last three columns count the calls to the system in one pass. Behind TLS, about half of the encryption is the server's.

Compare only runs from the same machine and version of Blood. Times vary by a few percent, those of `bench` by up to 10, from run to run, instructions hardly at all.

### Mutation testing

[Pathogen](https://github.com/drj613/pathogen) changes the code in small ways and checks that a test notices. It is a program of its own, which this project does not depend on. It covers `pkg/tds`, with the settings in `pathogen.json`, and `pkg/mssql`, `pkg/mssql_mock`, `pkg/mssql_sql`, `pkg/mssql_entra`, `pkg/mssql_tls` and `pkg/mssql_crypto`, each with a settings file of its own.

```sh
pathogen                                          # tests every change to tds; allow half an hour or more
pathogen --config pathogen-mssql.json             # the same for mssql
pathogen --config pathogen-mssql_mock.json        # and for the mock server, in a few minutes
pathogen --config pathogen-mssql_sql.json         # for the adapter to sql
pathogen --config pathogen-mssql_entra.json       # for getting tokens from Entra
pathogen --config pathogen-mssql_tls.json         # and for TLS, where leaks count too
pathogen --config pathogen-mssql_crypto.json      # and for cryptography, the same
pathogen pkg/tds/rpc.blood:60-80                  # only some lines
pathogen pkg/tds/rpc.blood:67 --accept "REASON"   # the change does no harm, so stop counting it
```

What was accepted, and why, is in `pathogen-accepted.json`. Many tests of `mssql`, and a few of `mssql_mock`, use real sockets and the real clock. On an overloaded machine they can fail by themselves, which looks as if they had noticed a change, so leave some processors free with `-j`. The live tests and the fault injection below take no part.

### Memory checks

`tls_shim.c` and `crypto_shim.c`, in the `awslc` folders, are C, which Blood's own checks and Pathogen do not cover.

```sh
dev/memory-checks.sh      # a minute or two
```

This runs the tests with AddressSanitizer, which on Linux also finds leaks, and with UBSan. Then it lets memory run out at every single allocation, AWS-LC's included. It needs a C compiler with both sanitizers.

### Fault injection

[crip](https://github.com/drj613/crip) makes calls to the network, the name service, the poller and the clock go wrong: connections are refused or cut, reads and writes come up short, an hour goes missing. `pkg/mssql/fault_tests.blood` has scenes for connecting, sessions, time limits, the pool, bulk copy and TLS. Each runs once undisturbed, then once for every failure that crip knows and for every send that never arrives, and all but the TLS scene also for every two failures in a row. The servers are those of `mssql_mock`, but in memory, and note what they really did. The scenes compare that with what the client said: nothing is done twice, what was reported as done is done, `Error.Lost` means not sent, no answer goes to the wrong request, and nothing is left open.

These are ordinary tests, so `blood test` runs them. The scene for the pool is shared out over eight tests, because it takes by far the most runs. After a failure, `only: "..."` in the options of `crip.assault` runs just the attack that the report names. AWS-LC itself is not made to fail.

## TODO

**Client**

- [x] Wire format, mock server, SQL logins, TLS, queries, transactions
- [x] Collations and code pages
- [x] Bulk copy
- [x] Table-valued parameters
- [x] Microsoft Entra access tokens (tested only against the mock server)
- [x] Getting Entra tokens for service principals with a secret, and for managed identities (not tested with real ones)
- [ ] Getting Entra tokens with certificates, federated credentials and Azure Arc
- [x] Always Encrypted, with master keys that the program has itself
- [ ] Always Encrypted with keys in Azure Key Vault, and with secure enclaves
- [ ] Kerberos
- [ ] MARS (several active queries on one connection)
- [x] Connection reset and pooling
- [x] Automatic reconnect
- [x] Data classification
- [x] An adapter for Blood's `sql` package
- [x] Named instances
- [x] Windows
- [x] macOS

**Integration**

- [ ] SQL Server as a dialect of Blood's `sql` package, which needs a change to Blood. Until then the adapter poses as SQLite, with the limits listed above.

**Testing**

- [x] Test named instances with a real SQL Server Browser
- [ ] Test Entra tokens on a live Azure SQL database, passed in, fetched on request, and from `mssql_entra`. This needs a logical server with a Microsoft Entra admin, a firewall rule for the test machine, and a token for `https://database.windows.net/`.
- [x] Fuzz testing with libFuzzer
- [x] Test Always Encrypted against Microsoft's client for .NET, in both directions
- [x] Fault-injection testing with [crip](https://github.com/drj613/crip)
- [x] Mutation testing with [pathogen](https://github.com/drj613/pathogen)
- [x] Memory checks of the C code with AddressSanitizer and UBSan

## License

[MIT](LICENSE). The license also carries Microsoft's copyright notice, because this project follows their MIT-licensed mssql-rs so closely.
