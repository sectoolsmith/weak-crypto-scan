#!/usr/bin/env bash
set -eu
cp -R "$(dirname "$0")/files/." .

# Turn the copied sources (_src/) into two git clones under repos/, each with a remote under remotes/:
#   platform-auth  the team's shared library. main is at 2.5.0, with the tags v2.3.0, v2.4.0 and v2.5.0, and the
#                  clone carries an uncommitted edit
#   bookings-api   the service. Its lock file pins platform-auth at the commit of v2.3.0
export GIT_AUTHOR_NAME="Fixture" GIT_AUTHOR_EMAIL="fixture@example.invalid"
export GIT_COMMITTER_NAME="Fixture" GIT_COMMITTER_EMAIL="fixture@example.invalid"
g() { git -c commit.gpgsign=false -c tag.gpgsign=false -c core.hooksPath=/dev/null -c core.autocrlf=false "$@"; }

mkdir -p remotes repos
for name in platform-auth bookings-api; do
  g init -q --bare "remotes/$name.git"
  git --git-dir="remotes/$name.git" symbolic-ref HEAD refs/heads/main
  g clone -q "remotes/$name.git" "repos/$name" 2>/dev/null
  g -C "repos/$name" symbolic-ref HEAD refs/heads/main
done

# release VERSION DATE MESSAGE: put _src/platform-auth/vVERSION on top of main, commit and tag it
release() {
  export GIT_AUTHOR_DATE="$2" GIT_COMMITTER_DATE="$2"
  cp -R "_src/platform-auth/v$1/." repos/platform-auth/
  g -C repos/platform-auth add -A
  g -C repos/platform-auth commit -q -m "$3"
  g -C repos/platform-auth tag "v$1"
}
release 2.3.0 "2025-01-14T10:00:00Z" "Request IDs on internal calls (2.3.0)"
pinned="$(g -C repos/platform-auth rev-parse HEAD)"
release 2.4.0 "2025-04-02T10:00:00Z" "Hash passwords with scrypt (2.4.0)"
release 2.5.0 "2025-05-20T10:00:00Z" "API keys for partner integrations (2.5.0)"
g -C repos/platform-auth push -q -u origin main
g -C repos/platform-auth push -q origin --tags

# the service was last released between 2.3.0 and 2.4.0 of the library. Its lock file names the commit of v2.3.0,
# the way npm writes it for a git dependency
export GIT_AUTHOR_DATE="2025-02-03T09:00:00Z" GIT_COMMITTER_DATE="2025-02-03T09:00:00Z"
cp -R _src/bookings-api/main/. repos/bookings-api/
sed "s/__PLATFORM_AUTH_COMMIT__/$pinned/" repos/bookings-api/package-lock.json > package-lock.tmp
mv package-lock.tmp repos/bookings-api/package-lock.json
g -C repos/bookings-api add -A
g -C repos/bookings-api commit -q -m "Initial import"
g -C repos/bookings-api push -q -u origin main

# with the real clock: this writes the time the clone last heard from its remote, and a fixed date in the past
# would make both sample clones look long out of date
for name in platform-auth bookings-api; do
  ( unset GIT_AUTHOR_DATE GIT_COMMITTER_DATE; g -C "repos/$name" remote set-head origin main )
done

# work in progress in the library clone, not committed
cp -R _src/platform-auth/wip/. repos/platform-auth/

rm -rf _src
