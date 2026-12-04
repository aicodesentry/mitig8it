#!/usr/bin/env bash
# Writes /opt/mitig8it/env/<svc>.env from SSM SecureStrings under /mitig8it/prod/<svc>/.
# Values never touch argv, stdout or logs. Run as root on the host (instance role).
#
# Usage: render-env.sh [svc ...]   (default: api github analysis remediation caddy)
set -euo pipefail

REGION="${AWS_REGION:-us-east-2}"
PREFIX="${SSM_PREFIX:-/mitig8it/prod}"
ENV_DIR="${ENV_DIR:-/opt/mitig8it/env}"

# Names each service must have. A missing one fails the deploy.
required_for() {
  case "$1" in
    caddy) echo "ORIGIN_VERIFY_SECRET" ;;
    api) echo "JWT_SECRET ENCRYPTION_KEY DATABASE_URL GITHUB_APP_ID GITHUB_APP_PRIVATE_KEY GITHUB_WEBHOOK_SECRET GITHUB_CLIENT_ID GITHUB_CLIENT_SECRET GITHUB_SERVICE_INTERNAL_SECRET ANALYSIS_SERVICE_INTERNAL_SECRET REMEDIATION_SERVICE_INTERNAL_SECRET" ;;
    github) echo "GITHUB_APP_ID GITHUB_APP_PRIVATE_KEY GITHUB_SERVICE_INTERNAL_SECRET WEBHOOK_SECRET" ;;
    analysis) echo "GEMINI_API_KEY ANALYSIS_SERVICE_INTERNAL_SECRET" ;;
    remediation) echo "REMEDIATION_SERVICE_INTERNAL_SECRET" ;;  # REPAIR_LLM_* optional: unset means the repair loop abstains
    *) echo "unknown service: $1" >&2; return 1 ;;
  esac
}

# Names read from SSM but kept out of the runtime env file.
excluded_for() {
  case "$1" in
    # The migration credential is only for deploy.sh, never the running API.
    api) echo "DATABASE_MIGRATION_URL" ;;
    *) echo "" ;;
  esac
}

# Reads get-parameters-by-path JSON on stdin and writes a compose env_file.
# Values are single-quoted so compose does not interpolate "$" in them.
# Newlines become a literal \n (the PEM key loaders in both Node services undo it).
WRITER="$(cat <<'PY'
import json, os, re, sys
out, svc, prefix, required, excluded = sys.argv[1:6]
required = required.split()
excluded = set(excluded.split())
params = json.load(sys.stdin).get("Parameters", [])
base = prefix.rstrip("/") + "/" + svc + "/"
values = {}
for p in params:
    key = p["Name"][len(base):] if p["Name"].startswith(base) else None
    if key is None:
        continue
    if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key):
        sys.exit(f"{svc}: parameter name is not an env var name: {key}")
    if key not in excluded:
        values[key] = p["Value"]
missing = [k for k in required if not values.get(k)]
if missing:
    sys.exit(f"{svc}: missing or empty SSM parameters: {' '.join(missing)}")
lines = []
for key in sorted(values):
    v = values[key].replace("\r\n", "\n").rstrip("\n").replace("\n", "\\n")
    if "'" in v:
        sys.exit(f"{svc}: value of {key} contains a single quote, which the env file cannot carry")
    lines.append(f"{key}='{v}'\n")
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.writelines(lines)
print(f"{svc}: wrote {len(values)} variables: {' '.join(sorted(values))}")
PY
)"

render() {
  local svc="$1" required excluded tmp out
  required="$(required_for "$svc")"
  excluded="$(excluded_for "$svc")"
  out="${ENV_DIR}/${svc}.env"
  tmp="$(mktemp "${ENV_DIR}/.${svc}.env.XXXXXX")"
  # shellcheck disable=SC2064
  trap "rm -f '$tmp'" RETURN
  aws ssm get-parameters-by-path \
    --region "$REGION" \
    --path "${PREFIX}/${svc}/" \
    --recursive \
    --with-decryption \
    --output json \
    | python3 -c "$WRITER" "$tmp" "$svc" "$PREFIX" "$required" "$excluded"
  chown root:root "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$out"
}

main() {
  local services=("$@")
  if [ "${#services[@]}" -eq 0 ]; then
    services=(api github analysis remediation caddy)
  fi
  umask 077
  install -d -m 700 -o root -g root "$ENV_DIR"
  for svc in "${services[@]}"; do
    render "$svc"
  done
}

main "$@"
