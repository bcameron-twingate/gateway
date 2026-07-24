#!/usr/bin/env bash
# Containerized validation for the gateway fork on hosts without a native Go
# toolchain (see CLAUDE.md "Local validation on this host").
#
#   validate.sh test [pkg...]   go build ./... + go test -race (golang:1.26.4)
#   validate.sh lint            golangci-lint v2.11.1 on an LF-normalized copy
#
# The Windows working tree is CRLF; gofmt/gci would flag every file, so lint
# copies the tree inside the container and strips CR before running. Test
# results are unaffected by CRLF and run against the mounted tree directly.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
REPO_DIR="$(pwd -W 2>/dev/null || pwd)"
GO_IMAGE="golang:1.26.5"
LINT_IMAGE="golangci/golangci-lint:v2.11.1"

# Named volumes keep module/build caches warm between runs.
CACHE_ARGS=(-v gw-gomodcache:/go/pkg/mod -v gw-gobuildcache:/root/.cache)

cmd="${1:-test}"
shift || true

case "$cmd" in
test)
	pkgs=("$@")
	if [ ${#pkgs[@]} -eq 0 ]; then
		# Mirror `make test` UNIT_TEST_PACKAGES; integration/e2e need kind/docker
		# and network and run via make test-integration / test-e2e.
		pkgs=("./cmd/..." "./internal/...")
	fi
	MSYS_NO_PATHCONV=1 docker run --rm "${CACHE_ARGS[@]}" \
		-v "$REPO_DIR:/src" -w /src \
		-e GOFLAGS=-buildvcs=false \
		"$GO_IMAGE" \
		bash -c "go build ./... && go test -race ${pkgs[*]}"
	;;
lint)
	MSYS_NO_PATHCONV=1 docker run --rm "${CACHE_ARGS[@]}" \
		-v "$REPO_DIR:/src:ro" \
		-e GOFLAGS=-buildvcs=false \
		"$LINT_IMAGE" \
		bash -c "cp -r /src /work && cd /work \
			&& find . -type f \( -name '*.go' -o -name 'go.mod' -o -name 'go.sum' -o -name '.golangci.yml' -o -name '.golangci.yaml' \) -exec sed -i 's/\r\$//' {} + \
			&& golangci-lint run ./..."
	;;
*)
	echo "usage: validate.sh {test|lint} [packages...]" >&2
	exit 2
	;;
esac
