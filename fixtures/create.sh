#!/bin/sh
# Only create an explicitly named, unused destination. No checkout is reused.
set -eu
if [ "$#" -ne 1 ]; then
  echo 'Usage: sh fixtures/create.sh NEW_DIRECTORY' >&2
  exit 2
fi
case "$1" in /*) path="$1" ;; *) path="$(pwd -P)/$1" ;; esac
case "$path" in */. | */.. | */) echo 'Use a new directory name.' >&2; exit 2 ;; esac
umask 077
mkdir "$path"
root=$(cd "$path" && pwd -P)
mkdir "$root/home" "$root/empty-template" "$root/no-repository"
fixture_git() {
  env -i PATH="$PATH" HOME="$root/home" LC_ALL=C TZ=UTC GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME='Synthetic Fixture' GIT_AUTHOR_EMAIL='fixture@example.invalid' \
    GIT_COMMITTER_NAME='Synthetic Fixture' GIT_COMMITTER_EMAIL='fixture@example.invalid' \
    GIT_AUTHOR_DATE='2001-01-01T00:00:00Z' GIT_COMMITTER_DATE='2001-01-01T00:00:00Z' \
    git -c core.hooksPath="$root/empty-template" -c gc.auto=0 "$@"
}
init_repo() {
  repo="$1"
  fixture_git init -q -b main --template="$root/empty-template" "$repo"
  printf '%s\n' "$2" > "$repo/fixture.txt"
  fixture_git -C "$repo" add fixture.txt
  fixture_git -C "$repo" commit -q -m 'Synthetic fixture repository'
}
init_repo "$root/project" 'Main and linked worktrees share this history.'
fixture_git -C "$root/project" worktree add -q -b fixture-linked "$root/project-linked"
init_repo "$root/unrelated" 'A separate repository with different synthetic history.'
for repo in project project-linked unrelated; do
  mkdir -p "$root/$repo/src/assets"
done
printf '%s\n' "$root"
