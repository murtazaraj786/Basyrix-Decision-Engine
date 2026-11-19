#!/usr/bin/env bash
set -euo pipefail

checkout="${1:?Usage: run.sh /absolute/path/to/a/standalone/gods-eye-checkout [doctor|build|dev]}"
task="${2:-dev}"
case "$task" in doctor|build|dev) ;; *) exit 2 ;; esac
root="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
checkout="$(realpath -m "$checkout")"
case "$checkout/" in "$root/"*) echo "Use a checkout outside Basyrix." >&2; exit 2 ;; esac

upstream="https://github.com/bilawalsidhu/gods-eye-view.git"
revision="72eb3fdc739991a1286b7f1251de908e9744bb2a"
if [[ ! -e "$checkout" ]]; then
  git clone --branch v0.3.0 --depth 1 "$upstream" "$checkout"
fi
if [[ "$(git -C "$checkout" rev-parse --show-toplevel)" != "$checkout" ]] ||
   [[ "$(git -C "$checkout" remote get-url origin)" != "$upstream" ]] ||
   [[ "$(git -C "$checkout" rev-parse HEAD)" != "$revision" ]] ||
   [[ -n "$(git -C "$checkout" status --porcelain --untracked-files=no)" ]]; then
  echo "Use a clean checkout of the pinned upstream v0.3.0 release." >&2
  exit 2
fi

cd "$checkout"
mkdir -p .gev-local
isolated=(env -i "PATH=$PATH" "HOME=$checkout/.gev-local" "PUPPETEER_SKIP_DOWNLOAD=true")
network=()
for variable in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy NODE_EXTRA_CA_CERTS; do
  if [[ -v "$variable" ]]; then network+=("$variable=${!variable}"); fi
done
"${isolated[@]}" "${network[@]}" npm ci --ignore-scripts --no-fund --fetch-retries=1 --fetch-timeout=30000
if [[ "$task" == dev ]]; then
  exec "${isolated[@]}" npm run dev -- --host 127.0.0.1
fi
exec "${isolated[@]}" npm run "$task"
