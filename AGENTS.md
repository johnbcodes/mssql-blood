This is a Blood workspace (`workspace.blood` lists member packages).
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.
Run `blood check` and `blood test` after edits (both auto-sync disk).

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `<type>(<scope>): <description>`, for example `perf(tds): read tokens without moving the rest`.

- Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`.
- Scope: the package the change is in (a directory name under `pkg/`). Leave it out if the change isn't specific to one package.
- Description: imperative mood, starting in lower case, with no full stop at the end.
- Mark a breaking change with `!` before the colon, and explain it in a `BREAKING CHANGE:` footer.

Older commits don't follow this format. Don't copy their style, and don't rewrite commits on `main` to match.

## Merging pull requests

Commits are signed, and `main` keeps a linear history. Merge only when asked to, and only once the checks have passed.
Do not use GitHub's merge button or `gh pr merge`: "Rebase and merge" rewrites the commits, which makes their signatures invalid. Fast-forward `main` to the pull request's own commits instead:

```sh
gh pr checks <number> && gh api -X PATCH repos/johnbcodes/mssql-blood/git/refs/heads/main \
  -f sha="$(gh pr view <number> --json headRefOid --jq .headRefOid)" -F force=false
```

GitHub then marks the pull request as merged. Never set `force=true`: if GitHub refuses because this is not a fast-forward, `main` has moved on. Then rebase the branch locally (`git fetch origin && git rebase origin/main <branch>`, which signs the commits again), push it with `git push --force-with-lease origin <branch>`, wait for the checks, and run the command again.
