#!/usr/bin/env bash
# Copy a dotenv file to a server, and resolve pass:// references on the way.
#
#   ship-env.sh <local-env-file> <ssh-host> <remote-file>
#
# The local file keeps references (KEY=pass://Vault/Item/field). The server
# gets literal values, because a service that restarts unattended cannot
# unlock a vault. No token lives on the server: Docker saves a container's
# environment on disk, so a token there would keep no secret off the disk.
#
# What it does:
#   1. If the file holds no pass:// value, it ships the file as it is, with
#      no login.
#   2. Otherwise it turns each reference line into KEY='{{ pass://… }}',
#      logs in to pass-cli (a browser window), and runs `pass-cli inject`.
#      The resolved text goes through a pipe to ssh, so no literal value is
#      written on this machine and none crosses a command line.
#   3. It writes a temp file beside <remote-file> with umask 077, then moves
#      it into place. If any part fails, the old remote file stays as it was.
#
# The logout runs on every exit path, and it ends a pass-cli session that
# was open before this script ran. That is deliberate: the script cannot tell
# whose session it found, and an open vault session left on this machine is
# the worse failure. A browser login costs seconds.
set -uo pipefail

die() { printf 'ship-env: %s\n' "$*" >&2; exit 1; }

[ $# -eq 3 ] || { echo "usage: ship-env.sh <local-env-file> <ssh-host> <remote-file>" >&2; exit 2; }
SRC=$1 HOST=$2 DEST=$3
[ -f "$SRC" ] || die "$SRC not found"
case $DEST in /*) ;; *) die "the remote file must be an absolute path: $DEST" ;; esac

# The temp name is unique per run, and printf %q quotes both paths for the
# remote shell, so a space in a path cannot split the command.
TMP_REMOTE="$DEST.ship-env.$$"
Q_DEST=$(printf %q "$DEST")
Q_TMP=$(printf %q "$TMP_REMOTE")

# Turns reference lines into inject placeholders. Any other line is copied
# as it is. A reference that holds a quote or braces would break the
# template, so it is refused. Errors name the line number, never a value.
TEMPLATE_PY='
import re, sys
REF = re.compile(r"""^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=)(["\x27]?)(pass://[^"\x27\n]*?)\2\s*$""")
bad = False
for n, line in enumerate(open(sys.argv[1]), 1):
    line = line.rstrip("\n")
    m = REF.match(line)
    if m:
        ref = m.group(3)
        if "{" in ref or "}" in ref:
            print(f"ship-env: line {n}: the reference holds a brace", file=sys.stderr); bad = True; continue
        print(f"{m.group(1)}\x27{{{{ {ref} }}}}\x27")
    else:
        if "pass://" in line and not line.lstrip().startswith("#"):
            print(f"ship-env: line {n}: pass:// in a form this script cannot resolve", file=sys.stderr); bad = True
        print(line)
sys.exit(1 if bad else 0)
'

# Checks the resolved text before it reaches the server. A placeholder left
# in, an empty value, or a value holding a single quote or a line break is
# refused, because Compose would read it wrongly. Errors name the key only.
CHECK_PY='
import re, sys
keys = []
for line in open(sys.argv[1]):
    m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=\x27\{\{ pass://", line)
    keys.append(m.group(1) if m else None)
out = sys.stdin.read()
lines = out.split("\n")
if out.endswith("\n"):
    lines.pop()
bad = []
if len(lines) != len(keys):
    bad.append(f"inject returned {len(lines)} lines for a {len(keys)}-line template (a value with a line break?)")
else:
    for key, line in zip(keys, lines):
        if key is None:
            continue
        val = line.split("=", 1)[1] if "=" in line else ""
        inner = val[1:-1] if len(val) >= 2 and val[0] == val[-1] == "\x27" else None
        if "pass://" in line or "{{" in line:
            bad.append(f"{key}: not resolved")
        elif inner is None or "\x27" in inner:
            bad.append(f"{key}: the value holds a single quote")
        elif inner == "":
            bad.append(f"{key}: the value is empty")
if bad:
    for b in bad:
        print(f"ship-env: {b}", file=sys.stderr)
    sys.exit(1)
sys.stdout.write(out)
'

# pass-cli prints the login URL, then blocks until the browser flow ends.
# It never opens the URL itself, so read its output as it arrives and open
# the first Proton URL. `script` gives it a pty, so it does not hold the URL
# in a buffer. stdin is /dev/null, because `script` would otherwise read the
# caller's stdin; the pty then echoes ^D and two backspaces at the start of
# the first line, which are stripped, not the line. perl's alarm
# ends a login that nobody approves. An existing session prints no URL, and
# nothing opens.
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

# Any pass:// outside a comment takes this branch, so a reference in a form
# the template cannot resolve is refused, never shipped as a literal string.
if grep -vE '^[[:space:]]*#' "$SRC" | grep -q 'pass://'; then
  command -v pass-cli >/dev/null || die "pass-cli is not installed. Run: brew install protonpass/tap/pass-cli"
  TMPL=$(mktemp) || die "mktemp failed"
  trap 'rm -f "$TMPL"; pass-cli logout >/dev/null 2>&1 || true' EXIT
  python3 -I -c "$TEMPLATE_PY" "$SRC" > "$TMPL" || die "$SRC has references this script cannot resolve"
  echo "ship-env: $SRC holds pass:// references. Log in to resolve them." >&2
  pass_login
  send() { pass-cli inject -f -i "$TMPL" | python3 -I -c "$CHECK_PY" "$TMPL"; }
else
  send() { cat "$SRC"; }
fi

if ! send | ssh "$HOST" "umask 077 && cat > $Q_TMP"; then
  ssh "$HOST" "rm -f $Q_TMP" >/dev/null 2>&1 || true
  die "could not write $DEST on $HOST. The old file there is unchanged"
fi
ssh "$HOST" "chmod 600 $Q_TMP && mv -f $Q_TMP $Q_DEST" \
  || die "wrote $TMP_REMOTE on $HOST, but could not move it to $DEST"
echo "ship-env: wrote $DEST on $HOST (mode 600)" >&2
