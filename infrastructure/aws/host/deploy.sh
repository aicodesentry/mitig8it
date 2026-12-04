#!/usr/bin/env bash
# Deploys one release on the host. Run as root from anywhere.
#
# Usage: deploy.sh <image_tag>
#
# Steps: ECR login, render env files from SSM, pull, run migrations and the
# runtime-role provisioning from the release image (same as the Cloud Run API
# workflow), start the stack, wait for every container to be healthy, prune.
set -euo pipefail

IMAGE_TAG="${1:-}"
if [ -z "$IMAGE_TAG" ]; then
  echo "usage: $0 <image_tag>" >&2
  exit 2
fi
if ! [[ "$IMAGE_TAG" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
  echo "invalid image tag" >&2
  exit 2
fi

REGION="${AWS_REGION:-us-east-2}"
ECR_REGISTRY="${ECR_REGISTRY:-219244752688.dkr.ecr.${REGION}.amazonaws.com}"
APP_DIR="${APP_DIR:-/opt/mitig8it}"
SSM_PREFIX="${SSM_PREFIX:-/mitig8it/prod}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-300}"
SERVICES=(github analysis api caddy)  # remediation is an opt-in compose profile

export AWS_REGION="$REGION"
cd "$APP_DIR"

log() { printf '[deploy %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

if [ ! -f "$APP_DIR/host.env" ]; then
  echo "$APP_DIR/host.env is missing (see host.env.example)" >&2
  exit 1
fi

# The deploy workflow passes the public addresses; keep the rest of host.env
# (AWS_REGION, DEPLOY_BUCKET, LOG_GROUP from user_data) as it is.
set_host_env() {
  local name="$1" value="$2" tmp
  tmp="$(mktemp "$APP_DIR/host.env.XXXXXX")"
  grep -v "^${name}=" "$APP_DIR/host.env" > "$tmp" || true
  printf '%s=%s\n' "$name" "$value" >> "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$APP_DIR/host.env"
}
if [ -n "${DEPLOY_API_HOST:-}" ]; then
  [[ "$DEPLOY_API_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "invalid DEPLOY_API_HOST" >&2; exit 2; }
  set_host_env API_HOST "$DEPLOY_API_HOST"
fi
for pair in "API_HOST_ALT:${DEPLOY_API_HOST_ALT:-}" "APEX_HOST:${DEPLOY_APEX_HOST:-}"; do
  name="${pair%%:*}"; value="${pair#*:}"
  if [ -n "$value" ]; then
    [[ "$value" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "invalid $name" >&2; exit 2; }
    set_host_env "$name" "$value"
  fi
done
if [ -n "${DEPLOY_FRONTEND_URL:-}" ]; then
  DEPLOY_FRONTEND_URL="${DEPLOY_FRONTEND_URL%/}"
  [[ "$DEPLOY_FRONTEND_URL" =~ ^https://[A-Za-z0-9.-]+$ ]] || { echo "invalid DEPLOY_FRONTEND_URL" >&2; exit 2; }
  set_host_env FRONTEND_URL "$DEPLOY_FRONTEND_URL"
fi

log "ECR login to $ECR_REGISTRY"
aws ecr get-login-password --region "$REGION" \
  | docker login --username AWS --password-stdin "$ECR_REGISTRY" >/dev/null

log "rendering env files from SSM"
bash "$APP_DIR/render-env.sh"

# Interpolation values for compose. Kept on disk so a later manual
# "docker compose up" uses the same release.
umask 077
cat > "$APP_DIR/release.env" <<EOF
ECR_REGISTRY=$ECR_REGISTRY
IMAGE_TAG=$IMAGE_TAG
EOF
chmod 600 "$APP_DIR/release.env"

compose() {
  docker compose \
    --project-directory "$APP_DIR" \
    -f "$APP_DIR/docker-compose.yml" \
    --env-file "$APP_DIR/host.env" \
    --env-file "$APP_DIR/release.env" \
    "$@"
}

log "validating compose file"
compose config --quiet

log "pulling images for $IMAGE_TAG"
compose pull --quiet

API_IMAGE="${ECR_REGISTRY}/mitig8it/api-service:${IMAGE_TAG}"

ssm_value() {
  aws ssm get-parameter --region "$REGION" --with-decryption \
    --name "$1" --query Parameter.Value --output text
}

# Same order as deploy-api-cloudrun.yml: migrate with the owner credential,
# provision and verify the least-privilege runtime role, then start the app.
log "loading migration and runtime database credentials"
DATABASE_MIGRATION_URL="$(ssm_value "${SSM_PREFIX}/api/DATABASE_MIGRATION_URL" | tr -d '\n')"
DATABASE_URL="$(ssm_value "${SSM_PREFIX}/api/DATABASE_URL" | tr -d '\n')"
if [ -z "$DATABASE_MIGRATION_URL" ] || [ -z "$DATABASE_URL" ]; then
  echo "the migration or runtime database credential resolved to an empty value" >&2
  exit 1
fi
export DATABASE_MIGRATION_URL DATABASE_URL
export NODE_ENV=production

log "asserting migrations are in the release image"
docker run --rm "$API_IMAGE" sh -c 'ls migrations/*.sql' >/dev/null

log "running database migrations"
DATABASE_URL="$DATABASE_MIGRATION_URL" \
  docker run --rm -e DATABASE_URL -e NODE_ENV "$API_IMAGE" npm run db:migrate

log "provisioning the runtime database role"
docker run --rm -e DATABASE_MIGRATION_URL -e DATABASE_URL -e NODE_ENV \
  "$API_IMAGE" npm run db:provision-runtime

log "verifying the runtime database role"
docker run --rm -e DATABASE_URL -e NODE_ENV \
  "$API_IMAGE" npm run db:verify-runtime

unset DATABASE_MIGRATION_URL DATABASE_URL

log "starting the stack"
compose up -d --remove-orphans

log "waiting up to ${HEALTH_TIMEOUT}s for containers to be healthy"
deadline=$(( $(date +%s) + HEALTH_TIMEOUT ))
while :; do
  pending=()
  for svc in "${SERVICES[@]}"; do
    cid="$(compose ps -q "$svc")"
    if [ -z "$cid" ]; then
      pending+=("$svc:missing")
      continue
    fi
    status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid")"
    if [ "$status" != "healthy" ]; then
      pending+=("$svc:$status")
    fi
  done
  if [ "${#pending[@]}" -eq 0 ]; then
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "not healthy after ${HEALTH_TIMEOUT}s: ${pending[*]}" >&2
    compose ps >&2 || true
    exit 1
  fi
  sleep 5
done
log "all containers healthy"

log "pruning unused images"
docker image prune -af >/dev/null

log "deployed $IMAGE_TAG"
