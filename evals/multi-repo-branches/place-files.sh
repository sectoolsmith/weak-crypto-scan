#!/usr/bin/env bash
set -eu
cp -R "$(dirname "$0")/files/." .

# Turn the copied sources (_src/) into three git clones under services/, each with a remote under remotes/:
#   billing-api    checked out on a local feature branch that fixes one weakness, plus an uncommitted edit
#   gateway        clean checkout of main
#   notifications  main holds only a README, the code is on origin/develop
export GIT_AUTHOR_NAME="Fixture" GIT_AUTHOR_EMAIL="fixture@example.invalid"
export GIT_COMMITTER_NAME="Fixture" GIT_COMMITTER_EMAIL="fixture@example.invalid"
export GIT_AUTHOR_DATE="2025-03-01T10:00:00Z" GIT_COMMITTER_DATE="2025-03-01T10:00:00Z"
g() { git -c commit.gpgsign=false -c core.hooksPath=/dev/null -c core.autocrlf=false "$@"; }

mkdir -p remotes services
for name in billing-api gateway notifications; do
  g init -q --bare "remotes/$name.git"
  git --git-dir="remotes/$name.git" symbolic-ref HEAD refs/heads/main
  g clone -q "remotes/$name.git" "services/$name" 2>/dev/null
  g -C "services/$name" symbolic-ref HEAD refs/heads/main
  cp -R "_src/$name/main/." "services/$name/"
  g -C "services/$name" add -A
  g -C "services/$name" commit -q -m "Initial import"
  g -C "services/$name" push -q -u origin main
  # with the real clock: this writes the time the clone last heard from its remote, and a fixed date in the past
  # would make every sample clone look long out of date
  ( unset GIT_AUTHOR_DATE GIT_COMMITTER_DATE; g -C "services/$name" remote set-head origin main )
done

export GIT_AUTHOR_DATE="2025-03-10T09:00:00Z" GIT_COMMITTER_DATE="2025-03-10T09:00:00Z"
g -C services/billing-api checkout -q -b feature/password-hashing
cp -R _src/billing-api/feature/. services/billing-api/
g -C services/billing-api commit -q -am "Hash passwords with scrypt"
cp -R _src/billing-api/wip/. services/billing-api/

g -C services/notifications checkout -q -b develop
cp -R _src/notifications/develop/. services/notifications/
g -C services/notifications add -A
g -C services/notifications commit -q -m "Notification service"
g -C services/notifications push -q -u origin develop
g -C services/notifications checkout -q main
g -C services/notifications branch -q -D develop

rm -rf _src
