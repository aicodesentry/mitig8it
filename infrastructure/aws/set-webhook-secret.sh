#!/usr/bin/env bash
# Rotate the GitHub App webhook secret: writes one new value to both SSM
# parameters the API and github service read, and prints it once so you can
# paste it into the GitHub App (Webhook secret field). Redeploy afterwards.
set -euo pipefail
REGION="${AWS_REGION:-us-east-2}"
[ "$(aws sts get-caller-identity --query Account --output text)" = "219244752688" ] || { echo "wrong AWS account" >&2; exit 1; }

WORK="$(umask 077; mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
SECRET="$(openssl rand -hex 24)"

for name in /mitig8it/prod/api/GITHUB_WEBHOOK_SECRET /mitig8it/prod/github/WEBHOOK_SECRET; do
  printf '%s' "$SECRET" | python3 -c '
import json, sys
print(json.dumps({"Name": sys.argv[1], "Value": sys.stdin.read(), "Type": "SecureString", "Overwrite": True}))
' "$name" > "$WORK/req.json"
  aws ssm put-parameter --region "$REGION" --cli-input-json "file://$WORK/req.json" >/dev/null
  echo "set $name"
done

echo
echo "Paste this into the GitHub App > General > Webhook secret, then Save changes:"
echo
echo "    $SECRET"
echo
