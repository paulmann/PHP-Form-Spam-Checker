#!/usr/bin/env bash
#
# Initialise per-site runtime state for the shared spam checker.
#
# Each site runs PHP under its own Unix user (ISPmanager pool user), while the
# module lives in /var/www/lib and is owned by root:www-data. State and verdict
# logs therefore have to be owned by the *site* user, otherwise the guard fails
# open (correctly, but without protection).
#
# Usage: init-site-state.sh <site-slug> <unix-user> [module-dir]

set -euo pipefail

SITE="${1:?usage: init-site-state.sh <site-slug> <unix-user> [module-dir]}"
USER_NAME="${2:?usage: init-site-state.sh <site-slug> <unix-user> [module-dir]}"
MODULE_DIR="${3:-/var/www/lib/PHP-Form-Spam-Checker}"
ALLOWED_GROUP="${ALLOWED_GROUP:-www-data}"

if [[ ! "$SITE" =~ ^[a-z0-9][a-z0-9._-]*$ ]] || [[ "$SITE" == *".."* ]] || (( ${#SITE} > 64 )); then
    echo "ERROR: invalid site slug: $SITE" >&2
    exit 2
fi

if [[ ! -d "$MODULE_DIR" ]]; then
    echo "ERROR: module directory not found: $MODULE_DIR" >&2
    exit 1
fi

if ! id "$USER_NAME" >/dev/null 2>&1; then
    echo "ERROR: unknown unix user: $USER_NAME" >&2
    exit 1
fi

if [[ -n "$ALLOWED_GROUP" ]] && ! id -nG "$USER_NAME" | tr ' ' '\n' | grep -qx "$ALLOWED_GROUP"; then
    echo "ERROR: user $USER_NAME is not in the allowed group $ALLOWED_GROUP" >&2
    exit 1
fi

SITES_DIR="$MODULE_DIR/var/sites"
STATE_DIR="$SITES_DIR/$SITE"
LOG_DIR="$MODULE_DIR/var/log/sites"
LOG_FILE="$LOG_DIR/$SITE.jsonl"

if [[ ! -d "$SITES_DIR" ]]; then
    install -d -m 1775 -o root -g "$ALLOWED_GROUP" "$SITES_DIR"
fi
if [[ ! -d "$STATE_DIR" ]]; then
    install -d -m 775 -o "$USER_NAME" -g "$USER_NAME" "$STATE_DIR"
fi
if [[ ! -d "$LOG_DIR" ]]; then
    install -d -m 1775 -o root -g "$ALLOWED_GROUP" "$LOG_DIR"
fi

if [[ ! -e "$LOG_FILE" ]]; then
    install -m 640 -o "$USER_NAME" -g "$USER_NAME" /dev/null "$LOG_FILE"
fi

echo "OK: $SITE -> user $USER_NAME"
echo "    state: $STATE_DIR"
echo "    log:   $LOG_FILE"
