#!/usr/bin/env bash

set -euo pipefail

readonly LOGGING_UTILS="./scripts/log.sh"
readonly PUBLISHED_CRATES=(mboxturbo-headers mboxturbo)

main() {
  setup_environment

  local metadata crate version status
  metadata=$(cargo metadata --no-deps --format-version 1)

  for crate in "${PUBLISHED_CRATES[@]}"; do
    version=$(jq --raw-output --arg crate "${crate}" \
      '.packages[] | select(.name == $crate) | .version' <<<"${metadata}")
    if [[ -z "${version}" ]]; then
      panic "${crate} was not found in the workspace manifests."
    fi

    status=$(crates_io_status "${crate}" "${version}")
    case "${status}" in
      200)
        log::info "${crate} ${version} is already on crates.io, skipping."
        continue
        ;;
      404) ;;
      *) panic "crates.io returned HTTP ${status} for ${crate} ${version}." ;;
    esac

    cargo publish --locked --package "${crate}"
    log::info "Published ${crate} ${version} to crates.io"
  done
}

panic() {
  log::error "$*"
  exit 1
}

setup_environment() {
  local repository_root
  repository_root=$(git rev-parse --show-toplevel)
  cd "${repository_root}"

  # shellcheck disable=SC1090
  source "${LOGGING_UTILS}"
}

crates_io_status() {
  curl --silent --output /dev/null --write-out '%{http_code}' \
    --max-time 30 --retry 2 \
    --user-agent "${GITHUB_REPOSITORY:-mboxturbo} release workflow" \
    "https://crates.io/api/v1/crates/$1/$2"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
