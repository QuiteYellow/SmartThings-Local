#!/bin/bash
# Sync source + .env to the remote and rebuild the container.
#
# Two host paths are used, both read from .env:
#   REMOTE_DIR — compose project (source code, .env, docker-compose.yml)
#                Convention: /mnt/user/compose/smartthings-local/
#   SMARTTHINGS_LOCAL_APPDATA_DIR — bind-mount source for /config inside
#                the container (client cert + key live here).
#                Convention: /mnt/user/appdata/smartthings-local/
#                Prefixed because docker-compose.yml interpolates it and
#                Compose prefers a shell-exported variable over .env.
#
# The remote must already have the certs there. Run once before the
# first deploy:
#
#   set -a; source .env; set +a
#   ssh "$SSH_HOST" mkdir -p "$SMARTTHINGS_LOCAL_APPDATA_DIR"
#   scp certs/client_fullchain.pem certs/client.key \
#       "$SSH_HOST:$SMARTTHINGS_LOCAL_APPDATA_DIR/"
#
# Subsequent deploys (this script) ship source code + .env only; the
# certs already there are preserved.
#
# .env goes through push-env.sh. If .env sets MQTT_DEMO_ENV_RESOLVER to a
# command, push-env.sh pipes .env through that command first, so .env can
# hold references that the command resolves to secrets. The command runs from
# the repo root, and on deploy only: a local run reads .env directly. See
# push-env.sh.
set -e

# This script lives in mqtt_demo/ but the build context is the repo
# root (mqtt_demo/docker-compose.yml uses `context: ..`, since the
# image needs the smartthings_local library package alongside
# mqtt_demo/). Run everything from the repo root so the tar allowlist
# and remote layout line up with that context.
cd "$(dirname "$0")/.."

if [ ! -f mqtt_demo/.env ]; then
    echo "Error: mqtt_demo/.env file not found. Copy mqtt_demo/.env.example to mqtt_demo/.env and configure it."
    exit 1
fi

# Pull only the keys deploy.sh actually needs, without sourcing .env.
# Sourcing would tokenize unquoted spaces in values (e.g.
# `APPLIANCE_1_NAME=Samsung Dryer`) as shell commands.
get_env() {
    grep -E "^${1}=" mqtt_demo/.env | head -1 | cut -d= -f2-
}
SSH_HOST=$(get_env SSH_HOST)
REMOTE_DIR=$(get_env REMOTE_DIR)
APPDATA_DIR=$(get_env SMARTTHINGS_LOCAL_APPDATA_DIR)

: "${SSH_HOST:?SSH_HOST not set in .env}"
: "${REMOTE_DIR:?REMOTE_DIR not set in .env}"
: "${APPDATA_DIR:?SMARTTHINGS_LOCAL_APPDATA_DIR not set in .env}"

# push-env.sh refuses a relative remote path, but only after the tar below
# has unpacked. Check here, before anything reaches the server. A path that
# starts with ~ is refused too: the remote shell expands it, and push-env.sh
# quotes it.
case $REMOTE_DIR in
    /*) ;;
    *) echo "Error: REMOTE_DIR must be an absolute path on the server: ${REMOTE_DIR}" >&2; exit 1 ;;
esac

echo "Deploying to ${SSH_HOST}:${REMOTE_DIR}…"
ssh "${SSH_HOST}" mkdir -p "${REMOTE_DIR}" "${APPDATA_DIR}"

# Source code — explicit allowlist instead of an excludelist. Anything
# else in the repo (research files, certs, logs, the .git dir) stays
# local. smartthings_local/ is the library package mqtt_demo/ imports
# from; it needs to land as REMOTE_DIR's sibling of mqtt_demo/ so the
# compose file's `context: ..` resolves the same way it does locally.
# .env is left out here because push-env.sh below ships it. In a worktree it
# is a symlink to the primary tree, and unpacking that link over the remote
# .env would leave a dangling link there.
COPYFILE_DISABLE=1 tar cz \
    --exclude mqtt_demo/.env \
    smartthings_local/ \
    mqtt_demo/ \
    README.md \
    .gitignore \
    .dockerignore \
  | ssh "${SSH_HOST}" "cd ${REMOTE_DIR} && tar xz && find . -name '._*' -delete"

# Ship .env separately, as mode 600, through the optional resolver.
mqtt_demo/push-env.sh mqtt_demo/.env "${SSH_HOST}" "${REMOTE_DIR%/}/mqtt_demo/.env"

# Verify certs are present on the remote — they have to be uploaded
# once before the first build.
if ! ssh "${SSH_HOST}" "test -s ${APPDATA_DIR}/client_fullchain.pem && test -s ${APPDATA_DIR}/client.key"; then
    echo
    echo "WARNING: ${APPDATA_DIR}/client_fullchain.pem and client.key not"
    echo "found on the remote. The container will start but fail to"
    echo "connect to the appliance until you upload them, e.g.:"
    echo "  ssh ${SSH_HOST} mkdir -p ${APPDATA_DIR}"
    echo "  scp certs/client_fullchain.pem certs/client.key ${SSH_HOST}:${APPDATA_DIR}/"
    echo
fi

echo "Rebuilding container…"
ssh "${SSH_HOST}" "cd ${REMOTE_DIR}/mqtt_demo && docker compose up -d --build"

echo "Done."
echo "Logs:  ssh ${SSH_HOST} 'cd ${REMOTE_DIR}/mqtt_demo && docker compose logs -f'"
