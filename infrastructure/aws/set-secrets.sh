#!/usr/bin/env bash
# One-time: put every mitig8it production secret into SSM Parameter Store.
#
# Run it yourself in a terminal: values are typed at hidden prompts and go
# straight to SSM. Nothing is echoed, logged, or passed on a command line.
#
#   bash infrastructure/aws/set-secrets.sh                # skip parameters that already exist
#   bash infrastructure/aws/set-secrets.sh --force        # overwrite everything
#   bash infrastructure/aws/set-secrets.sh --only NAME    # rotate one secret, e.g.
#                                                         # --only GITHUB_WEBHOOK_SECRET
# After a rotation, redeploy so the containers read the new value.
#
# Generated here (no input needed): JWT secret, encryption key, the two
# internal service secrets, and the restricted runtime database login.
# You paste: Neon owner URL, GitHub App id / client id / client secret /
# private key file / webhook secret, Gemini API key.
set -euo pipefail

REGION="${AWS_REGION:-us-east-2}"
PREFIX="/mitig8it/prod"
FORCE=0
ONLY=""
case "${1:-}" in
  "") ;;
  --force) FORCE=1 ;;
  --only) ONLY="${2:?--only needs a parameter name}" ;;
  *) echo "usage: $0 [--force | --only NAME]" >&2; exit 2 ;;
esac

need() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }
need aws; need python3; need openssl

account="$(aws sts get-caller-identity --query Account --output text)"
[ "$account" = "219244752688" ] || { echo "wrong AWS account: $account" >&2; exit 1; }

exists() {
  aws ssm get-parameter --region "$REGION" --name "$1" --query Parameter.Name --output text >/dev/null 2>&1
}

# Private scratch dir (0700) for request files; removed on any exit.
WORK="$(umask 077; mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# put NAME (value on stdin). Builds the request JSON in python so the value
# never appears in argv. The AWS CLI on macOS cannot read --cli-input-json
# from /dev/stdin, so the request goes through a 0600 file that is deleted
# right after the call.
put() {
  local name="$1" req="$WORK/req.json"
  (umask 077; python3 -c '
import json, sys
name = sys.argv[1]
value = sys.stdin.read()
if value.endswith("\n"):
    value = value[:-1]
if not value:
    sys.exit("empty value for " + name)
print(json.dumps({"Name": name, "Value": value, "Type": "SecureString", "Overwrite": True}))
' "$name" > "$req")
  aws ssm put-parameter --region "$REGION" --cli-input-json "file://$req" >/dev/null
  rm -f "$req"
  echo "  set $name"
}

# put_all VALUE_VAR NAME... : same value to several parameters.
put_all() {
  local var="$1"; shift
  local n
  for n in "$@"; do printf '%s' "${!var}" | put "$n"; done
}

ask_secret() { # ask_secret VAR "prompt"
  local __v
  read -r -s -p "$2: " __v; echo
  [ -n "$__v" ] || { echo "a value is required" >&2; exit 1; }
  printf -v "$1" '%s' "$__v"
}

skip_if_set() { # returns 0 (skip) when every named parameter exists and not --force
  local n
  if [ -n "$ONLY" ]; then # --only: handle just the section that holds that name
    for n in "$@"; do [ "${n##*/}" = "$ONLY" ] && return 1; done
    return 0
  fi
  [ "$FORCE" = 1 ] && return 1
  for n in "$@"; do exists "$n" || return 1; done
  echo "  exists, skipping: $*"
  return 0
}

echo "Writing to SSM $PREFIX in $REGION (account $account)"

echo "[generated] JWT secret and encryption key"
if ! skip_if_set "$PREFIX/api/JWT_SECRET"; then
  JWT="$(openssl rand -hex 48)"; put_all JWT "$PREFIX/api/JWT_SECRET"
fi
if ! skip_if_set "$PREFIX/api/ENCRYPTION_KEY"; then
  # 64 hex chars (32 bytes). A new key means users sign in with GitHub again.
  ENC="$(openssl rand -hex 32)"; put_all ENC "$PREFIX/api/ENCRYPTION_KEY"
fi

echo "[generated] internal service secrets"
if ! skip_if_set "$PREFIX/api/GITHUB_SERVICE_INTERNAL_SECRET" "$PREFIX/api/ANALYSIS_SERVICE_INTERNAL_SECRET" \
     "$PREFIX/github/GITHUB_SERVICE_INTERNAL_SECRET" "$PREFIX/analysis/ANALYSIS_SERVICE_INTERNAL_SECRET"; then
  INTERNAL="$(openssl rand -hex 32)"
  put_all INTERNAL "$PREFIX/api/GITHUB_SERVICE_INTERNAL_SECRET" "$PREFIX/api/ANALYSIS_SERVICE_INTERNAL_SECRET" \
    "$PREFIX/github/GITHUB_SERVICE_INTERNAL_SECRET" "$PREFIX/analysis/ANALYSIS_SERVICE_INTERNAL_SECRET"
fi
if ! skip_if_set "$PREFIX/api/REMEDIATION_SERVICE_INTERNAL_SECRET" "$PREFIX/remediation/REMEDIATION_SERVICE_INTERNAL_SECRET"; then
  REMED="$(openssl rand -hex 32)"
  put_all REMED "$PREFIX/api/REMEDIATION_SERVICE_INTERNAL_SECRET" "$PREFIX/remediation/REMEDIATION_SERVICE_INTERNAL_SECRET"
fi

echo "[Neon] database"
if ! skip_if_set "$PREFIX/api/DATABASE_MIGRATION_URL" "$PREFIX/api/DATABASE_URL"; then
  echo "  Neon console > your project > Connect: copy the connection string for the role that owns the database."
  ask_secret MIGRATION_URL "  Neon owner connection string (postgresql://...)"
  # Runtime login: same host and database, new restricted role codesentry_runtime.
  # deploy.sh runs db:provision-runtime, which creates the role (or resets its password).
  RUNTIME_URL="$(MIGRATION_URL="$MIGRATION_URL" python3 -c '
import os, secrets, sys
from urllib.parse import urlsplit, urlunsplit
u = urlsplit(os.environ["MIGRATION_URL"])
if u.scheme not in ("postgres", "postgresql") or not u.hostname:
    sys.exit("not a postgres URL")
host = u.hostname + (":%d" % u.port if u.port else "")
pw = secrets.token_hex(24)
print(urlunsplit((u.scheme, "codesentry_runtime:%s@%s" % (pw, host), u.path, u.query, "")))
')"
  put_all MIGRATION_URL "$PREFIX/api/DATABASE_MIGRATION_URL"
  put_all RUNTIME_URL "$PREFIX/api/DATABASE_URL"
fi

echo "[GitHub App] github.com/settings/apps (or the org's apps) > your app"
if ! skip_if_set "$PREFIX/api/GITHUB_APP_ID" "$PREFIX/github/GITHUB_APP_ID"; then
  read -r -p "  App ID (number on the General page): " APP_ID
  [[ "$APP_ID" =~ ^[0-9]+$ ]] || { echo "App ID must be a number" >&2; exit 1; }
  put_all APP_ID "$PREFIX/api/GITHUB_APP_ID" "$PREFIX/github/GITHUB_APP_ID"
fi
if ! skip_if_set "$PREFIX/api/GITHUB_CLIENT_ID"; then
  read -r -p "  Client ID: " CLIENT_ID
  [ -n "$CLIENT_ID" ] || exit 1
  put_all CLIENT_ID "$PREFIX/api/GITHUB_CLIENT_ID"
fi
if ! skip_if_set "$PREFIX/api/GITHUB_CLIENT_SECRET"; then
  ask_secret CLIENT_SECRET "  Client secret (Generate a new client secret if you do not have one)"
  put_all CLIENT_SECRET "$PREFIX/api/GITHUB_CLIENT_SECRET"
fi
if ! skip_if_set "$PREFIX/api/GITHUB_APP_PRIVATE_KEY" "$PREFIX/github/GITHUB_APP_PRIVATE_KEY"; then
  read -r -p "  Path to the app private key .pem (Generate a private key if needed): " PEM_PATH
  PEM_PATH="${PEM_PATH/#\~/$HOME}"
  grep -q 'PRIVATE KEY-----' "$PEM_PATH" || { echo "that file is not a PEM private key" >&2; exit 1; }
  PEM="$(cat "$PEM_PATH")"
  put_all PEM "$PREFIX/api/GITHUB_APP_PRIVATE_KEY" "$PREFIX/github/GITHUB_APP_PRIVATE_KEY"
fi
if ! skip_if_set "$PREFIX/api/GITHUB_WEBHOOK_SECRET" "$PREFIX/github/WEBHOOK_SECRET"; then
  read -r -s -p "  Webhook secret (Enter to generate a new one): " HOOK; echo
  if [ -z "$HOOK" ]; then
    HOOK="$(openssl rand -hex 24)"
    echo "  New webhook secret, paste it into the GitHub App webhook settings now:"
    echo "    $HOOK"
  fi
  put_all HOOK "$PREFIX/api/GITHUB_WEBHOOK_SECRET" "$PREFIX/github/WEBHOOK_SECRET"
fi

echo "[Gemini] aistudio.google.com > API keys"
if ! skip_if_set "$PREFIX/analysis/GEMINI_API_KEY"; then
  ask_secret GEMINI "  Gemini API key"
  put_all GEMINI "$PREFIX/analysis/GEMINI_API_KEY"
fi

echo "Done. Parameter names (no values):"
aws ssm get-parameters-by-path --region "$REGION" --path "$PREFIX" --recursive \
  --query 'Parameters[].Name' --output text | tr '\t' '\n' | sort
