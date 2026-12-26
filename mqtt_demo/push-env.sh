#!/usr/bin/env bash
# Copy a dotenv file to a server as mode 600, through an optional resolver.
#
#   push-env.sh <local-env-file> <ssh-host> <remote-file>
#
# If the file sets MQTT_DEMO_ENV_RESOLVER, its value is a command. The
# command reads the file on stdin and writes it on stdout with each secret
# resolved, for example a password manager's template command. Then the
# local file can hold references in place of secrets. The resolved text goes
# to ssh through a pipe, so it is never written on this machine. If the key
# is unset or empty, the file is copied as it is.
#
# The command runs from the current folder (the repo root, under deploy.sh),
# so a relative path is relative to that. It runs on deploy only: a local run
# of the bridge reads .env directly.
#
# The server keeps literal values, because the container must start
# unattended. The copy is written to a temp file beside <remote-file> with
# umask 077, then moved into place, so a failed run leaves the old file as
# it was. Errors name the step, never a value.
set -uo pipefail

die() { printf 'push-env: %s\n' "$*" >&2; exit 1; }

[ $# -eq 3 ] || { echo "usage: push-env.sh <local-env-file> <ssh-host> <remote-file>" >&2; exit 2; }
SRC=$1 HOST=$2 DEST=$3
[ -f "$SRC" ] || die "$SRC not found"
case $DEST in /*) ;; *) die "the remote file must be an absolute path: $DEST" ;; esac
case $DEST in */) die "the remote file is a folder path: $DEST" ;; esac

# The temp name is unique per run, and printf %q quotes both paths for the
# remote shell, so a space in a path cannot split the command.
TMP_REMOTE="$DEST.push-env.$$"
Q_DEST=$(printf %q "$DEST")
Q_TMP=$(printf %q "$TMP_REMOTE")

# Read the one key without sourcing the file: an unquoted value with a space
# would run as a command. The last assignment wins. A carriage return and the
# spaces around the value are removed. A quoted value is what lies between its
# quotes. A value that starts with # is empty; a comment after an unquoted
# value needs no handling, because bash -c ignores it.
RESOLVER=$(grep -E '^[[:space:]]*MQTT_DEMO_ENV_RESOLVER=' "$SRC" | tail -1 | cut -d= -f2- | tr -d '\r')
RESOLVER=${RESOLVER#"${RESOLVER%%[![:space:]]*}"}
case $RESOLVER in
  \"*\"*) RESOLVER=${RESOLVER#\"}; RESOLVER=${RESOLVER%%\"*} ;;
  \'*\'*) RESOLVER=${RESOLVER#\'}; RESOLVER=${RESOLVER%%\'*} ;;
  \#*) RESOLVER= ;;
  *) RESOLVER=${RESOLVER%"${RESOLVER##*[![:space:]]}"} ;;
esac

if [ -n "$RESOLVER" ]; then
  # Held in memory only. An empty result means the resolver failed quietly,
  # and shipping it would blank the server's file.
  OUT=$(bash -c "$RESOLVER" < "$SRC") || die "the resolver failed. The file on $HOST is unchanged"
  [ -n "$OUT" ] || die "the resolver wrote nothing. The file on $HOST is unchanged"
  send() { printf '%s\n' "$OUT"; }
else
  send() { cat "$SRC"; }
fi

if ! send | ssh "$HOST" "umask 077 && cat > $Q_TMP"; then
  ssh "$HOST" "rm -f $Q_TMP" >/dev/null 2>&1 || true
  die "could not write $DEST on $HOST. The old file there is unchanged"
fi
if ! ssh "$HOST" "chmod 600 $Q_TMP && mv -f $Q_TMP $Q_DEST"; then
  # The temp file holds the same secrets as the target, so remove it too.
  ssh "$HOST" "rm -f $Q_TMP" >/dev/null 2>&1 || true
  die "could not move the new file into place at $DEST on $HOST. The old file there is unchanged"
fi
echo "push-env: wrote $DEST on $HOST (mode 600)" >&2
