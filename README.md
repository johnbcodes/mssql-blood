# mssql-blood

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
| `pkg/mssql` | The client: queries, procedures, prepared statements, transactions, bulk copy, table-valued parameters |
| `pkg/mssql_mock` | A mock SQL Server for tests |
| `pkg/ossl` | TLS through the system's OpenSSL 3 |
| `apps/mssql-mock-tds` | The mock server as a command-line program |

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

## Develop

So far this has been built and tested only with Blood 0.0.23 on Linux x86-64. It needs Clang and the OpenSSL 3 headers.

```sh
blood check
blood test                 # live tests pass without doing anything when there is no server
dev/sql-server.sh start    # SQL Server 2025 in Docker; this accepts Microsoft's license terms
dev/sql-server.sh test     # the live tests
dev/sql-server.sh stop
```

## TODO

**Client**

- [x] Wire format, mock server, SQL logins, TLS, queries, transactions
- [x] Collations and code pages
- [x] Bulk copy
- [x] Table-valued parameters
- [ ] Microsoft Entra tokens
- [ ] Always Encrypted
- [ ] Kerberos
- [ ] MARS (several active queries on one connection)
- [ ] Connection reset and pooling, automatic reconnect, named instances, data classification
- [ ] macOS and Windows

**Integration**

- [ ] An adapter for Blood's own [`sql`](https://github.com/anomalyco/blood/tree/HEAD/pkg/sql) package, so that code written for `sql.Db` runs on SQL Server. Its list of dialects has no SQL Server yet, so this probably needs a change to Blood too.

**Testing**

- [ ] Fuzz testing: extend the existing seeded property tests to every parser, and run them for longer
- [ ] Fault-injection testing with [crip](https://github.com/drj613/crip)
- [ ] Mutation testing with [pathogen](https://github.com/drj613/pathogen)

## License

[MIT](LICENSE). The license also carries Microsoft's copyright notice, because this project follows their MIT-licensed mssql-rs so closely.
