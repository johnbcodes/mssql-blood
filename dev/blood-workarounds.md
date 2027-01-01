# Workarounds for Blood

Code that is written in a certain way only because of a bug in Blood. `AGENTS.md` says when to add, check and remove entries.

## `find_place` matches in two steps

- **Where:** `find_place` in `pkg/mssql/pool.blood`
- **Issue:** [anomalyco/blood#14063](https://github.com/anomalyco/blood/issues/14063)
- **Needed since:** 0.0.29. The original code works with 0.0.28.
- **Last checked:** 0.0.30, still needed

Blood refuses to build a `match move` with a nested pattern if the value holds a `std.sys.Poller`, as every `Client` does. The error is `BorrowedDef`, and `blood check` does not show it. So the code first takes the outcome out of the `Result`, and then matches it.

The original code, without the `let .Ok(outcome)` before it:

```blood
match move found {
    .Ok(.Create { ticket }) => return .Vacant(move ticket),
    .Ok(.Reused { value: idle, ticket }) => {
        // the same as now
    }
    // There are no more permits than places.
    .Err(_) => fail .Exhausted,
}
```

To check, run `blood test -k 'a pool uses connections again'` with the original code. The workaround is still needed if the test is refused. If it passes, run all tests before removing the workaround.
