#!/usr/bin/env bash
#
# Docker-based local validation for the Twingate gateway fork.
#
# This host has no native Go toolchain (only Docker), so `make lint` / `make test`
# cannot run directly. This wrapper reproduces them via containers:
#   - go build + go test -race  in golang:1.26.4
#   - golangci-lint run ./...    in golang:1.26.4 (to match CI's Go version)
#
# Windows note: with core.autocrlf=true and no .gitattributes, the working tree is
# checked out with CRLF line endings. gofmt/gci flag CRLF as a formatting error even
# though the LF blobs stored in git (and checked out on CI's Linux runners) are clean.
# To get an accurate lint result we copy the tree into the container and strip CR
# before linting; the host files are never modified. Tests run directly (Go tolerates CRLF).
#
# Usage:
#   .claude/scripts/validate.sh            # build + test + lint (default)
#   .claude/scripts/validate.sh test       # build + test only
#   .claude/scripts/validate.sh lint       # lint only
#
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GO_IMAGE="golang:1.26.4"
LINT_VERSION="v2.11.1"
UNIT_PKGS="./cmd/... ./internal/..."

# Docker Desktop on Windows accepts the Git-Bash /c/... path; disable MSYS path mangling.
export MSYS_NO_PATHCONV=1

CACHES="-v gateway-gomod:/go/pkg/mod -v gateway-gocache:/root/.cache/go-build -v gateway-lintcache:/root/.cache/golangci-lint"

run_test() {
  echo "=== build + test (go test -race) ==="
  docker run --rm -v "${REPO}:/app" -w /app ${CACHES} "${GO_IMAGE}" \
    sh -c "go build ./... && go test -race ${UNIT_PKGS}"
}

run_lint() {
  echo "=== golangci-lint ${LINT_VERSION} (LF-normalized copy) ==="
  docker run --rm -v "${REPO}:/src:ro" ${CACHES} "${GO_IMAGE}" sh -c '
    cp -a /src /build && cd /build
    find . -name "*.go" -exec sed -i "s/\r$//" {} +
    curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh \
      | sh -s -- -b "$(go env GOPATH)/bin" '"${LINT_VERSION}"' >/dev/null 2>&1
    golangci-lint run ./...
  '
}

case "${1:-all}" in
  test) run_test ;;
  lint) run_lint ;;
  all)  run_test && run_lint ;;
  *) echo "usage: validate.sh [all|test|lint]" >&2; exit 2 ;;
esac

echo "✅ validation passed"
