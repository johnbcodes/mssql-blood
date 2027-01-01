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

### Documentation skips CI

Changes to nothing but Markdown files get a branch and pull request of their own, with `[skip ci]` on a line of its own in the body of every commit, above the trailers.

Never use `[skip ci]` on a branch with other changes: GitHub looks only at the newest commit of a push, and would skip CI for all of them. Documentation that belongs to a code change goes on the branch with the code, without `[skip ci]`.

## Blood versions and workarounds

`.github/actions/setup-blood/action.yml` says how to move to a new version of Blood.

`dev/blood-workarounds.md` lists the code that is written in a certain way only because a version of Blood needs it.

- When an upgrade makes you work around a bug in Blood, add it to the list in the same change, with a link to the issue on `anomalyco/blood`, and put a comment with that link at the code. If there is no issue, ask before opening one. Code that follows an intended change in Blood is not a workaround.
- Whenever you test this project against another version of Blood, check every entry: put the original code back in a copy of the repository, and run the entry's check with that version. `blood check` alone is not enough, since some code is refused only when it is built.
- If the original code works again, restore it, and remove the entry and the comment. Otherwise, update "Last checked".
- Say in your report which workarounds are still needed and which are not.

## Merging pull requests

Commits are signed, and `main` keeps a linear history. Merge only when asked to, and only once the checks have passed.
Do not use GitHub's merge button or `gh pr merge`: "Rebase and merge" rewrites the commits, which makes their signatures invalid. Fast-forward `main` to the pull request's own commits instead:

```sh
gh pr checks <number> && gh api -X PATCH repos/johnbcodes/mssql-blood/git/refs/heads/main \
  -f sha="$(gh pr view <number> --json headRefOid --jq .headRefOid)" -F force=false
```

A pull request with only documentation has no checks, so `gh pr checks` fails. Run only the `gh api` part of the command.

GitHub then marks the pull request as merged. Never set `force=true`: if GitHub refuses because this is not a fast-forward, `main` has moved on. Then rebase the branch locally (`git fetch origin && git rebase origin/main <branch>`, which signs the commits again), push it with `git push --force-with-lease origin <branch>`, wait for the checks, and run the command again.
