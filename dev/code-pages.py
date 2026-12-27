#!/usr/bin/env python3
"""Writes pkg/tds/code_page_tables.blood from what SQL Server itself makes of every byte.

Needs the server that `dev/sql-server.sh start` runs. The live tests compare the result with it.
"""
import pathlib, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAME = "mssql-blood-test"
# A collation for each code page. The order is that of `page_index` in code_page.blood.
DOUBLE = {932: "Japanese_90_BIN2", 936: "Chinese_PRC_90_BIN2", 949: "Korean_100_BIN2", 950: "Chinese_Hong_Kong_Stroke_90_BIN2"}
SINGLE = {
    437: "SQL_Latin1_General_CP437_BIN2", 850: "SQL_Latin1_General_CP850_BIN2", 874: "Thai_100_BIN2",
    1250: "Albanian_100_BIN2", 1251: "Azeri_Cyrillic_100_BIN2", 1252: "Breton_100_BIN2", 1253: "Greek_100_BIN2",
    1254: "Azeri_Latin_100_BIN2", 1255: "Hebrew_100_BIN2", 1256: "Arabic_100_BIN2", 1257: "Estonian_100_BIN2",
    1258: "Vietnamese_100_BIN2",
}
FIRST_LEAD, LEADS, FIRST_TRAIL, TRAILS = 0x81, 126, 0x40, 191
DIGITS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_"
NUMBERS = "WITH d AS (SELECT TOP 65536 CAST(ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS int) - 1 n FROM sys.all_columns a CROSS JOIN sys.all_columns b) "


def ask(sql):
    env = (ROOT / "dev/.sql-server" / NAME / "env").read_text()
    password = next(l.split("=", 1)[1] for l in env.splitlines() if l.startswith("MSSQL_SA_PASSWORD="))
    cmd = ["docker", "exec", "-i", "-e", "SQLCMDPASSWORD", NAME, "/opt/mssql-tools18/bin/sqlcmd", "-C", "-b", "-U", "sa", "-W", "-s|", "-h-1", "-i/dev/stdin"]
    out = subprocess.run(cmd, input="SET NOCOUNT ON;\n" + sql, env={"SQLCMDPASSWORD": password, "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
    if out.returncode:
        sys.exit(out.stdout + out.stderr)
    return [line.split("|") for line in out.stdout.splitlines() if line]


def page(item):
    """What each byte or pair means, and the bytes the server picks for each character."""
    number, collation = item
    pairs = NUMBERS + "INSERT #t SELECT n, CAST(n AS binary(2)), 2 FROM d WHERE n >= 0x8000;" if number in DOUBLE else ""
    rows = ask(f"""CREATE TABLE #t (n int, c varchar(4) COLLATE {collation}, k int);
{NUMBERS}INSERT #t SELECT n, CAST(n AS binary(1)), 1 FROM d WHERE n < 256;
{pairs}
SELECT n, UNICODE(CAST(c AS nvarchar(4))) FROM #t
WHERE LEN(CAST(c AS nvarchar(4)) + N'.') = 2 AND CAST(c AS varbinary(4)) = CASE k WHEN 1 THEN CAST(n AS binary(1)) ELSE CAST(n AS binary(2)) END;""")
    back = ask(f"""CREATE TABLE #u (n int, c varchar(8) COLLATE {collation});
{NUMBERS}INSERT #u SELECT n, NCHAR(n) FROM d WHERE n NOT BETWEEN 0xD800 AND 0xDFFF;
SELECT n, CAST(CAST(c AS varbinary(2)) AS int) FROM #u;""")
    chosen = {int(n): int(code) for n, code in back}
    meaning = {int(n): int(char) for n, char in rows}
    assert all(meaning[n] == n for n in range(128)), number
    # The server reads a pair that means nothing as `?` or a katakana dot. Leave those out.
    return number, {n: u for n, u in meaning.items() if u not in (0x3F, 0x30FB) or chosen[u] == n}, chosen


def number_text(n):
    """Five bits per digit, lowest first; 32 is added to all but the last."""
    out = ""
    while n >= 32:
        out += DIGITS[32 + n % 32]
        n //= 32
    return out + DIGITS[n]


def pack(chars):
    """0 n: n more characters in sequence. 1 n: n gaps. Else the zigzag step from the next in sequence, plus 1."""
    out, i, last = "", 0, 0
    while i < len(chars):
        start = i
        while i < len(chars) and chars[i] == 0:
            i += 1
        if i > start:
            out += number_text(1) + number_text(i - start)
            continue
        step = chars[i] - last - 1
        if step:
            out += number_text((step * 2 if step > 0 else -step * 2 - 1) + 1)
            last = chars[i]
            i += 1
        else:
            while i < len(chars) and chars[i] == last + 1:
                last += 1
                i += 1
            out += number_text(0) + number_text(i - start)
    return out


def main():
    with ThreadPoolExecutor(6) as pool:
        pages = list(pool.map(page, [*DOUBLE.items(), *SINGLE.items()]))
    singles = [meaning.get(b, 0) for _, meaning, _ in pages for b in range(128, 256)]
    doubles, passed_over, blocks = [], [], set()
    for at, (number, meaning, chosen) in enumerate(pages[: len(DOUBLE)]):
        for lead in range(FIRST_LEAD, FIRST_LEAD + LEADS):
            for trail in range(FIRST_TRAIL, FIRST_TRAIL + TRAILS):
                code = lead << 8 | trail
                char = meaning.get(code, 0)
                doubles.append(char)
                if char:
                    blocks.add((at, char >> 8))
                    if chosen[char] != code:
                        passed_over.append((at << 16) | code)
        assert len([n for n in meaning if n > 255]) == sum(c != 0 for c in doubles[-LEADS * TRAILS :]), number
    blocks.update((at // 128, char >> 8) for at, char in enumerate(singles) if char)
    ranges = []
    for code in passed_over:
        if ranges and ranges[-1][1] + 1 == code:
            ranges[-1][1] = code
        else:
            ranges.append([code, code])
    listed = "".join(f"    (0x{a:05X}, 0x{b:05X}),\n" for a, b in ranges)
    (ROOT / "pkg/tds/code_page_tables.blood").write_text(f'''/// Written by dev/code-pages.py from SQL Server's own conversions. Do not edit.
namespace tds

/// What bytes 128 to 255 mean, for each page in turn. See `unpack`.
priv const PACKED_SINGLES: str = "{pack(singles)}"

/// What the pairs of the double-byte pages mean, for each page and first byte in turn.
priv const PACKED_PAIRS: str = "{pack(doubles)}"

/// Pairs that share their character with one that the server prefers: the page's index, then the pair.
priv const PASSED_OVER: [(u32, u32); {len(ranges)}] = [
{listed}]

/// How many different high bytes the characters of each page have, all pages together.
priv const BLOCKS: u64 = {len(blocks)}
''')


main()
