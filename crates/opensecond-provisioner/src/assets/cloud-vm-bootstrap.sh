#!/bin/sh
# Runs once from cloud-init for a zero-open-ports managed cloud VM: validates the encrypted data
# volume policy, installs opensecond-server without any inbound listener or reusable secret in user
# data, executes a one-time claim handshake over stdin, and enables optional runner and localhost
# display units. The non-secret settings file and any ephemeral claim secret file are deleted on
# exit regardless of outcome.
#
# The opensecond-provisioner crate renders this script and embeds it in its cloud-init.
set -eu
umask 077

settings=/etc/opensecond/cloud-vm.env
status=/var/lib/opensecond-bootstrap.status
lib=/usr/local/lib/opensecond
bin=/usr/local/bin/opensecond-server

fail() {
  printf 'cloud-vm-bootstrap: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  rm -f "$settings"
  if [ -n "${OPENSECOND_CLAIM_SECRET_FILE:-}" ]; then
    rm -f "$OPENSECOND_CLAIM_SECRET_FILE"
  fi
}

trap cleanup EXIT INT TERM

# shellcheck disable=SC1090
. "$settings"

verify_volume() {
  mount_path="${OPENSECOND_DATA_MOUNT:-/var/lib/opensecond}"
  case "${OPENSECOND_STORAGE_ENCRYPTION:-}" in
    luks2_local_keyfile)
      "$lib/setup-data-volume.sh" || return $?
      ;;
    luks2_kms_unwrap)
      [ -n "${OPENSECOND_KMS_KEY_REF:-}" ] || fail "missing KMS key reference"
      awk -v m="$mount_path" '$2 == m && $1 ~ /^\/dev\/mapper\// { found = 1 } END { exit(found ? 0 : 1) }' /proc/mounts ||
        fail "encrypted mapper volume is not mounted at $mount_path"
      ;;
    kms_managed)
      [ -n "${OPENSECOND_KMS_KEY_REF:-}" ] || fail "missing KMS key reference"
      if [ "${OPENSECOND_VERIFY_VOLUME_ENCRYPTION:-0}" = 1 ]; then
        awk -v m="$mount_path" '$2 == m { found = 1 } END { exit(found ? 0 : 1) }' /proc/mounts ||
          fail "managed encrypted volume is not mounted at $mount_path"
      fi
      ;;
    *)
      fail "unknown storage encryption policy"
      ;;
  esac
}

run_claim() {
  [ -n "${OPENSECOND_CLAIM_ID:-}" ] || fail "missing one-time claim id"
  [ -n "${OPENSECOND_CLAIM_TTL_SECS:-}" ] || fail "missing claim TTL"
  case "${OPENSECOND_CLAIM_DELIVERY:-}" in
    stdin)
      runuser -u opensecond -- "$bin" claim --id "$OPENSECOND_CLAIM_ID" --ttl-secs "$OPENSECOND_CLAIM_TTL_SECS" --stdin
      ;;
    secret_file)
      [ -n "${OPENSECOND_CLAIM_SECRET_FILE:-}" ] || fail "missing claim secret file path"
      [ -f "$OPENSECOND_CLAIM_SECRET_FILE" ] || fail "claim secret file is not present"
      runuser -u opensecond -- "$bin" claim --id "$OPENSECOND_CLAIM_ID" --ttl-secs "$OPENSECOND_CLAIM_TTL_SECS" --stdin < "$OPENSECOND_CLAIM_SECRET_FILE"
      rm -f "$OPENSECOND_CLAIM_SECRET_FILE"
      ;;
    one_time_endpoint)
      [ -n "${OPENSECOND_CLAIM_ENDPOINT:-}" ] || fail "missing one-time claim endpoint"
      curl -fsSL --proto '=https' --tlsv1.2 "$OPENSECOND_CLAIM_ENDPOINT" |
        runuser -u opensecond -- "$bin" claim --id "$OPENSECOND_CLAIM_ID" --ttl-secs "$OPENSECOND_CLAIM_TTL_SECS" --stdin
      ;;
    *)
      fail "unknown claim delivery mode"
      ;;
  esac
}

run() {
  verify_volume
  "$lib/install-server.sh"
  run_claim
  systemctl daemon-reload
  systemctl enable opensecond-server.service
  systemctl restart opensecond-server.service
  if [ "${OPENSECOND_ENABLE_RUNNER:-0}" = 1 ] && [ -e /etc/systemd/system/opensecond-runner.service ]; then
    systemctl enable --now opensecond-runner.service
  fi
  if [ "${OPENSECOND_DISPLAY_ENABLED:-0}" = 1 ]; then
    systemctl enable --now opensecond-display.service
  fi
}

rc=0
run || rc=$?
cleanup
if [ "$rc" = 0 ]; then
  echo ok > "$status"
else
  echo "failed $rc" > "$status"
fi
exit "$rc"
