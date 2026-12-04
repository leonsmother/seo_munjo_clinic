#!/usr/bin/env bash
# Runs ON the EC2 instance (GitHub Actions triggers it through SSM Run Command).
# Usage: deploy.sh [image-tag]     default tag: latest
set -euo pipefail

IMAGE_TAG="${1:-latest}"

# Written by Terraform user_data: AWS_REGION, ECR_REPO_URL, PARAM_PREFIX, LOG_GROUP
source /etc/clinic/config.env

REPO_DIR=/opt/clinic/repo
cd "$REPO_DIR/devops"

# Committed switches (ENABLE_TLS)
source ./deploy-settings.conf

COMPOSE=(docker compose -f docker-compose.aws.yml)
if [ "${ENABLE_TLS:-false}" = "true" ]; then
  COMPOSE+=(-f docker-compose.tls.yml)
  echo ">> TLS is ON (Caddy on port 443)"
fi

# Public IP of this server, from the instance metadata service (IMDSv2)
IMDS_TOKEN=$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
PUBLIC_IP=$(curl -fsS -H "X-aws-ec2-metadata-token: $IMDS_TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 || echo "")

get_param() {
  aws ssm get-parameter --region "$AWS_REGION" \
    --name "$PARAM_PREFIX/$1" --with-decryption \
    --query Parameter.Value --output text
}

echo ">> Reading settings from SSM Parameter Store ($PARAM_PREFIX)"
DB_USER="$(get_param db_user)"
DB_NAME="$(get_param db_name)"
DB_PASSWORD="$(get_param db_password)"
SESSION_SECRET="$(get_param session_secret)"
PSEUDONYM_KEY="$(get_param pseudonym_key)"
SEED_ADMIN_PASSWORD="$(get_param seed_admin_password)"
SEED_RECEPTION_PASSWORD="$(get_param seed_reception_password)"

# .env is only readable by root and never leaves the instance
umask 077
cat > .env <<ENV
APP_IMAGE=${ECR_REPO_URL}:${IMAGE_TAG}
AWS_REGION=${AWS_REGION}
LOG_GROUP=${LOG_GROUP}
DB_HOST=db
DB_PORT=5432
DB_USER=${DB_USER}
DB_PASSWORD=${DB_PASSWORD}
DB_NAME=${DB_NAME}
SESSION_SECRET=${SESSION_SECRET}
PSEUDONYM_KEY=${PSEUDONYM_KEY}
PUBLIC_IP=${PUBLIC_IP}
ALLOWED_ORIGINS=https://${PUBLIC_IP},http://localhost:3000
SEED_ADMIN_PASSWORD=${SEED_ADMIN_PASSWORD}
SEED_RECEPTION_PASSWORD=${SEED_RECEPTION_PASSWORD}
ENABLE_TLS=${ENABLE_TLS:-false}
ENV

echo ">> Logging in to ECR"
aws ecr get-login-password --region "$AWS_REGION" \
  | docker login --username AWS --password-stdin "${ECR_REPO_URL%%/*}"

echo ">> Starting containers with image tag $IMAGE_TAG"
"${COMPOSE[@]}" pull
"${COMPOSE[@]}" up -d --remove-orphans
if [ "${ENABLE_TLS:-false}" = "true" ]; then "${COMPOSE[@]}" restart caddy; fi
docker image prune -f >/dev/null

echo ">> Waiting for /api/health"
for _ in $(seq 1 30); do
  if curl -fsS http://localhost/api/health; then
    echo
    echo ">> Deploy OK"
    exit 0
  fi
  sleep 2
done

echo ">> Health check failed, last logs:"
"${COMPOSE[@]}" ps
"${COMPOSE[@]}" logs --tail 50 --no-color || true
exit 1
