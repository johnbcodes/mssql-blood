// The .NET side of dev/dotnet-interop.sh, which explains it.
//   write     makes the database, a key, and a table of each type with values that this client encrypts
//   fixtures  prints those values as the source of pkg/mssql/dotnet_values_tests.blood
//   read      checks what pkg/mssql/dotnet_live_tests.blood wrote next to them
using System.Data;
using System.Data.SqlTypes;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Data.SqlClient;

// Otherwise SqlClient takes time(0) for time(7).
AppContext.SetSwitch("Switch.Microsoft.Data.SqlClient.LegacyVarTimeZeroScaleBehaviour", false);

const string Database = "blood_dotnet";
const string Algorithm = "AEAD_AES_256_CBC_HMAC_SHA_256";

// The type, a value as SQL, and how to declare the parameter. `Given` is the type that the value has before
// it goes into a column of a fixed length, to see what becomes of short ones.
Case[] cases = [
    new("bit", "1", SqlDbType.Bit), new("tinyint", "255", SqlDbType.TinyInt), new("smallint", "-32768", SqlDbType.SmallInt),
    new("int", "-2147483648", SqlDbType.Int), new("bigint", "-9223372036854775808", SqlDbType.BigInt),
    new("real", "-1.5", SqlDbType.Real), new("float", "1e300", SqlDbType.Float),
    new("decimal(5, 2)", "-123.45", SqlDbType.Decimal, Precision: 5, Scale: 2),
    new("decimal(5, 2)", "1.5", SqlDbType.Decimal, Precision: 5, Scale: 2, Given: "decimal(4, 1)"),
    new("decimal(38, 10)", "1234567890123456789012345678.0123456789", SqlDbType.Decimal, Precision: 38, Scale: 10),
    new("numeric(18, 0)", "-999999999999999999", SqlDbType.Decimal, Precision: 18),
    new("smallmoney", "-214748.3648", SqlDbType.SmallMoney), new("smallmoney", "214748.3647", SqlDbType.SmallMoney),
    new("money", "922337203685477.5807", SqlDbType.Money), new("money", "-0.0001", SqlDbType.Money),
    new("date", "'9999-12-31'", SqlDbType.Date),
    new("time(0)", "'23:59:59'", SqlDbType.Time), new("time(3)", "'12:34:56.789'", SqlDbType.Time, Scale: 3), new("time(7)", "'23:59:59.9999999'", SqlDbType.Time, Scale: 7),
    new("datetime2(0)", "'2024-02-29 12:34:56'", SqlDbType.DateTime2), new("datetime2(3)", "'2024-02-29 12:34:56.789'", SqlDbType.DateTime2, Scale: 3),
    new("datetime2(7)", "'9999-12-31 23:59:59.9999999'", SqlDbType.DateTime2, Scale: 7),
    new("datetimeoffset(0)", "'2024-02-29 12:34:56 +05:45'", SqlDbType.DateTimeOffset), new("datetimeoffset(5)", "'2024-02-29 12:34:56.78901 -08:30'", SqlDbType.DateTimeOffset, Scale: 5),
    new("smalldatetime", "'2079-06-06 23:59'", SqlDbType.SmallDateTime), new("datetime", "'9999-12-31 23:59:59.997'", SqlDbType.DateTime), new("datetime", "'1753-01-01 00:00:00.003'", SqlDbType.DateTime),
    new("uniqueidentifier", "'6F9619FF-8B86-D011-B42D-00C04FC964FF'", SqlDbType.UniqueIdentifier),
    new("nvarchar(20)", "N'żółć 🦀'", SqlDbType.NVarChar, 20), new("nvarchar(20)", "N''", SqlDbType.NVarChar, 20), new("nvarchar(max)", "N'ż'", SqlDbType.NVarChar, -1),
    new("nvarchar(max)", "REPLICATE(CAST(N'ż' AS nvarchar(max)), 9000)", SqlDbType.NVarChar, -1),
    new("nchar(6)", "N'ab'", SqlDbType.NChar, 6), new("nchar(6)", "N'ab'", SqlDbType.NChar, 6, Given: "nvarchar(6)"),
    new("varchar(20)", "'caf' + CHAR(233) + CHAR(128)", SqlDbType.VarChar, 20), new("varchar(max)", "'x'", SqlDbType.VarChar, -1),
    new("varchar(max)", "REPLICATE(CAST('x' AS varchar(max)), 9000)", SqlDbType.VarChar, -1),
    new("char(6)", "'ab'", SqlDbType.Char, 6), new("char(6)", "'ab'", SqlDbType.Char, 6, Given: "varchar(6)"),
    new("varbinary(20)", "0x00FF", SqlDbType.VarBinary, 20), new("varbinary(20)", "0x", SqlDbType.VarBinary, 20), new("varbinary(max)", "0x0102", SqlDbType.VarBinary, -1),
    new("varbinary(max)", "CAST(REPLICATE(CAST('y' AS varchar(max)), 20000) AS varbinary(max))", SqlDbType.VarBinary, -1),
    new("binary(4)", "0x0102", SqlDbType.Binary, 4), new("binary(4)", "0x0102", SqlDbType.Binary, 4, Given: "varbinary(4)"),
];

// Microsoft's provider for a certificate in the user's store. The certificate is the same each time, since its
// thumbprint is in the key's path, which the wrapped key is signed with.
using var rsa = RSA.Create();
rsa.ImportFromPem(Env("MASTER_PEM"));
var from = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
var name = new X500DistinguishedName("CN=mssql-blood tests");
using var bare = new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    .Create(name, X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1), from, from.AddYears(100), [1]);
using var certificate = bare.CopyWithPrivateKey(rsa);
using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser)) {
    store.Open(OpenFlags.ReadWrite);
    store.Add(X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet));
}
var path = $"CurrentUser/My/{certificate.Thumbprint}";

switch (args) {
    case ["write"]: Write(); return 0;
    case ["fixtures"]: Fixtures(); return 0;
    case ["read"]: return Read();
    default: Console.Error.WriteLine("write, fixtures or read?"); return 2;
}

void Write() {
    using (var master = Open("master", false))
        Run(master, $"DROP DATABASE IF EXISTS {Database}; CREATE DATABASE {Database} COLLATE Latin1_General_BIN2");
    using var plain = Open(Database, false);
    Run(plain, $"CREATE COLUMN MASTER KEY m1 WITH (KEY_STORE_PROVIDER_NAME = '{SqlColumnEncryptionCertificateStoreProvider.ProviderName}', KEY_PATH = '{path}')");
    // 1 to 32, like `root` in sealing_tests.blood, so that deterministic values are the same each time.
    var wrapped = new SqlColumnEncryptionCertificateStoreProvider().EncryptColumnEncryptionKey(path, "RSA_OAEP", [.. Enumerable.Range(1, 32).Select(i => (byte)i)]);
    Run(plain, $"CREATE COLUMN ENCRYPTION KEY k1 WITH VALUES (COLUMN_MASTER_KEY = m1, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{Convert.ToHexString(wrapped)})");
    Run(plain, "CREATE TABLE cases (n int PRIMARY KEY, type varchar(40))");
    using var sealing = Open(Database, true);
    for (var n = 0; n < cases.Length; n++) {
        var c = cases[n];
        // `v` has the column's type, and `given` is what both clients encrypt.
        Run(plain, $"INSERT cases VALUES ({n}, '{c.Type}'); CREATE TABLE plain_{n} (v {c.Type}, given {c.Given ?? c.Type}); INSERT plain_{n} VALUES ({c.Literal}, {c.Literal})");
        Run(plain, $"CREATE TABLE theirs_{n} (d {c.Type} {Sealed("DETERMINISTIC")}, r {c.Type} {Sealed("RANDOMIZED")}, n int)");
        var given = One(plain, $"SELECT given FROM plain_{n}");
        // Once as parameters, once as NULL, and once in bulk.
        foreach (var (row, value) in new[] { (1, given), (2, DBNull.Value) }) {
            using var insert = new SqlCommand($"INSERT theirs_{n} VALUES (@d, @r, {row})", sealing);
            insert.Parameters.Add(c.Parameter("@d", value));
            insert.Parameters.Add(c.Parameter("@r", value));
            insert.ExecuteNonQuery();
        }
        // A table keeps SqlDecimal, where a reader would make it a `decimal` of only 28 digits.
        var source = new DataTable { Columns = { { "d", given.GetType() }, { "r", given.GetType() }, { "n", typeof(int) } } };
        source.Rows.Add(given, given, 3);
        using var bulk = new SqlBulkCopy(sealing) { DestinationTableName = $"theirs_{n}" };
        bulk.WriteToServer(source);
    }
    Console.WriteLine($".NET wrote {cases.Length} tables");
}

void Fixtures() {
    using var plain = Open(Database, false);
    Console.Write($"""
        /// Written by dev/dotnet-interop.sh with Microsoft's client for .NET, Microsoft.Data.SqlClient {typeof(SqlConnection).Assembly.GetName().Version!.ToString(3)}. Do not edit.
        namespace mssql

        /// Where .NET finds the certificate with MASTER_PEM.
        priv const DOTNET_PATH: str = "{path}"

        /// `root`, as .NET wrapped it.
        priv const DOTNET_WRAPPED: str = "{Hex(One(plain, "SELECT encrypted_value FROM sys.column_encryption_key_values v JOIN sys.column_encryption_keys k ON k.column_encryption_key_id = v.column_encryption_key_id WHERE k.name = 'k1'", raw: true))}"

        /// A type, and the same value of it in a deterministic and in a randomized column.
        priv fn dotnet_values() -> Vec<(str, str, str)> {"{"} [

        """);
    for (var n = 0; n < cases.Length; n++) {
        using var r = new SqlCommand($"SELECT d, r FROM theirs_{n} WHERE n = 1", plain).ExecuteReader();
        r.Read();
        // The long ones are for the live test alone.
        if (r.GetSqlBinary(0).Length > 200) continue;
        Console.WriteLine($"    (\"{cases[n].Type}\", \"{Hex(r.GetValue(0))}\", \"{Hex(r.GetValue(1))}\"),");
    }
    Console.WriteLine("] }");
}

int Read() {
    using var plain = Open(Database, false);
    using var sealing = Open(Database, true);
    var wrong = new List<string>();
    for (var n = 0; n < cases.Length; n++) {
        var c = cases[n];
        try {
            var (v, given) = (One(plain, $"SELECT v FROM plain_{n}"), One(plain, $"SELECT given FROM plain_{n}"));
            var theirs = Rows(sealing, $"SELECT d, r FROM theirs_{n} ORDER BY n");
            var ours = Rows(sealing, $"SELECT d, r FROM ours_{n} ORDER BY n");
            if (ours.Count != 3) { wrong.Add($"{c.Type}: {ours.Count} rows"); continue; }
            for (var row = 0; row < 3; row++)
                for (var i = 0; i < 2; i++) {
                    if (!Same(theirs[row][i], row == 1 ? DBNull.Value : v)) wrong.Add($"{c.Type}: .NET wrote {v}, but reads {theirs[row][i]}");
                    if (!Same(ours[row][i], theirs[row][i])) wrong.Add($"{c.Type}: row {row + 1}, column {i + 1} is {ours[row][i]} instead of {theirs[row][i]}");
                }
            // All deterministic values have the same bytes, whoever wrote them.
            var bytes = Rows(plain, $"SELECT d FROM theirs_{n} WHERE n <> 2 UNION ALL SELECT d FROM ours_{n} WHERE n <> 2", raw: true);
            var looks = bytes.Select(r => Hex(r[0])).Distinct().Count();
            if (bytes.Count != 4 || looks != 1) wrong.Add($"{c.Type}: {looks} different deterministic values in {bytes.Count} rows");
            using var find = new SqlCommand($"SELECT COUNT(*) FROM ours_{n} WHERE d = @d", sealing);
            find.Parameters.Add(c.Parameter("@d", given));
            if ((int)find.ExecuteScalar()! != 2) wrong.Add($"{c.Type}: .NET does not find the value");
        } catch (Exception e) { wrong.Add($"{c.Type}: {e.Message}"); }
    }
    foreach (var w in wrong) Console.Error.WriteLine(w);
    Console.WriteLine(wrong.Count == 0 ? $".NET read {cases.Length} tables from Blood" : $"{wrong.Count} things are wrong");
    return wrong.Count == 0 ? 0 : 1;
}

string Sealed(string kind) => $"ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = k1, ENCRYPTION_TYPE = {kind}, ALGORITHM = '{Algorithm}') NULL";

static string Env(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"{name} is not set");

static string Hex(object bytes) => Convert.ToHexStringLower((byte[])bytes);

// SqlDecimal and the like hold what .NET's own types cannot. Text has to be the same to the letter.
static bool Same(object a, object b) => (a, b) switch {
    (SqlString x, SqlString y) when !x.IsNull && !y.IsNull => string.Equals(x.Value, y.Value, StringComparison.Ordinal),
    (INullable { IsNull: true } or DBNull, INullable { IsNull: true } or DBNull) => true,
    _ => a.Equals(b),
};

static SqlConnection Open(string database, bool sealing) {
    var c = new SqlConnection(new SqlConnectionStringBuilder {
        DataSource = "127.0.0.1,1433", UserID = "sa", Password = Env("MSSQL_SA_PASSWORD"), InitialCatalog = database, TrustServerCertificate = true,
        ColumnEncryptionSetting = sealing ? SqlConnectionColumnEncryptionSetting.Enabled : SqlConnectionColumnEncryptionSetting.Disabled,
    }.ConnectionString);
    c.Open();
    return c;
}

static void Run(SqlConnection c, string sql) { using var q = new SqlCommand(sql, c); q.ExecuteNonQuery(); }

static object One(SqlConnection c, string sql, bool raw = false) => Rows(c, sql, raw)[0][0];

static List<object[]> Rows(SqlConnection c, string sql, bool raw = false) {
    using var r = new SqlCommand(sql, c).ExecuteReader();
    var rows = new List<object[]>();
    while (r.Read()) rows.Add([.. Enumerable.Range(0, r.FieldCount).Select(i => raw ? r.GetValue(i) : r.GetSqlValue(i))]);
    return rows;
}

record Case(string Type, string Literal, SqlDbType Kind, int Size = 0, byte Precision = 0, byte Scale = 0, string? Given = null) {
    public SqlParameter Parameter(string name, object value) =>
        new(name, Kind) { Size = Size, Precision = Precision, Scale = Scale, Value = value, ForceColumnEncryption = true };
}
