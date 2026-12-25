#!/usr/bin/env bash
# Run a command (default: make e2e) against a copy of this checkout inside an offline
# Linux container. For Windows hosts or anyone who wants zero contact with their HOME.
#   bash e2e/docker.sh                 # make e2e
#   bash e2e/docker.sh 'go test ./...' # any other command
# Files written to e2e/out/ in the container are copied back to e2e/out/ here.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash must not rewrite container paths
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
docker image inspect taintwatch-e2e >/dev/null 2>&1 || docker build -q -t taintwatch-e2e -f e2e/Dockerfile .
name="taintwatch-e2e-$$"
docker run -d --rm --name "$name" --network none --cpus "${E2E_CPUS:-4}" --memory 4g taintwatch-e2e sleep 7200 >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - | docker exec -i "$name" tar xf - -C /work
status=0
docker exec -w /work "$name" bash -c "git init -q . 2>/dev/null; ${1:-make e2e}" || status=$?
mkdir -p e2e/out
docker exec -w /work "$name" bash -c 'mkdir -p e2e/out && tar cf - -C e2e/out .' | tar xf - -C e2e/out
exit "$status"
