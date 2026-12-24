#!/usr/bin/env bash
# Run a command with a dotenv file in its environment, and resolve pass://
# references on the way.
#
#   run-env.sh <env-file> <command> [args...]
#
# Use it for a script that runs on this machine and reads a secret from
# .env. The command gets every variable of <env-file> in its environment,
# with each reference resolved, and must not read <env-file> again: that
# would put the pass:// text back over the resolved value. A script re-enters
# itself through this one, with an argument as the guard:
#
#   if [ "${1:-}" != --env-loaded ]; then
#       ./run-env.sh .env "$0" --env-loaded "$@"; exit $?
#   fi
#   shift
#
# The guard is an argument, never an environment variable: `pass-cli run` may
# build the child's environment from scratch.
#
# What it does:
#   1. If the file holds no pass:// value, it sources the file and runs the
#      command, with no login.
#   2. Otherwise it logs in to pass-cli (a browser window) and runs the
#      command under `pass-cli run --env-file`, which resolves each reference
#      and masks the values in the command's output.
#   3. Under `pass-cli run`, it checks that each reference resolved before
#      it starts the command (--verify, an internal mode).
#
# The plain branch sources the file with bash. A file that bash cannot source
# (an unquoted value with a space) needs its script to call this one only
# when a value it reads is a reference.
#
# The logout runs on every exit path, and it ends a pass-cli session that
# was open before this script ran. That is deliberate: the script cannot tell
# whose session it found, and an open vault session left on this machine is
# the worse failure. A browser login costs seconds.
set -uo pipefail

die() { printf 'run-env: %s\n' "$*" >&2; exit 1; }

# Prints the name of each key whose value is a reference. A reference that
# is not a whole value (inside a URL, say) is refused before the login,
# because the command would otherwise get the pass:// text. Errors name the
# line number, never a value.
KEYS_PY='
import re, sys
REF = re.compile(r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(["\x27]?)pass://[^"\x27\n{}]*?\2\s*$""")
bad = False
for n, line in enumerate(open(sys.argv[1]), 1):
    line = line.rstrip("\n")
    if "pass://" not in line or line.lstrip().startswith("#"):
        continue
    m = REF.match(line)
    if m:
        print(m.group(1))
    else:
        print(f"run-env: line {n}: pass:// in a form this script cannot resolve", file=sys.stderr); bad = True
sys.exit(1 if bad else 0)
'

# The inner run, under `pass-cli run`: check that each reference resolved,
# then run the command. pass-cli passes a value it does not read as a
# reference through as text, so a quoting it does not expect would otherwise
# reach the command as the pass:// string. Errors name the key, never a value.
if [ "${1:-}" = --verify ]; then
  shift
  SRC=$1; shift
  keys=$(python3 -I -c "$KEYS_PY" "$SRC") || exit 1
  for key in $keys; do
    case "${!key-}" in
      ''|*pass://*) die "$key: pass-cli did not resolve the reference" ;;
    esac
  done
  exec "$@"
fi

[ $# -ge 2 ] || { echo "usage: run-env.sh <env-file> <command> [args...]" >&2; exit 2; }
SRC=$1; shift
[ -f "$SRC" ] || die "$SRC not found"
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

if ! grep -vE '^[[:space:]]*#' "$SRC" | grep -q 'pass://'; then
  set -a
  # shellcheck disable=SC1090
  . "$SRC" || die "could not source $SRC"
  set +a
  exec "$@"
fi

command -v pass-cli >/dev/null || die "pass-cli is not installed. Run: brew install protonpass/tap/pass-cli"
python3 -I -c "$KEYS_PY" "$SRC" >/dev/null || die "$SRC has references this script cannot resolve"

# pass-cli prints the login URL, then blocks until the browser flow ends.
# This is ship-env.sh's pass_login; see the comments there.
LOGIN_TIMEOUT=300
pass_login() {
  local line url opened=0
  while IFS= read -r line; do
    line=${line#^D$'\b\b'}
    line=${line%$'\r'}
    [ -n "$line" ] || continue
    printf '%s\n' "$line" >&2
    if [ "$opened" = 0 ]; then
      url=$(printf '%s' "$line" | grep -oE 'https://account\.proton\.me/[^[:space:]]+' || true)
      [ -n "$url" ] && { open "$url" >/dev/null 2>&1 || true; opened=1; }
    fi
  done < <(script -q /dev/null perl -e 'alarm shift; exec @ARGV' "$LOGIN_TIMEOUT" \
             pass-cli login 2>&1 </dev/null)
}

trap 'pass-cli logout >/dev/null 2>&1 || true' EXIT
echo "run-env: $SRC holds pass:// references. Log in to resolve them." >&2
pass_login
# No exec: it would replace this shell and take the logout trap with it.
pass-cli run --env-file "$SRC" -- bash "$SELF" --verify "$SRC" "$@"
exit $?
