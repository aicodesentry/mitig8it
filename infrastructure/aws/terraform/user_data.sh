#!/bin/bash
# First-boot setup for the mitig8it backend host (Amazon Linux 2023, x86_64).
# Rendered by Terraform templatefile(); runs once as root via cloud-init.
set -euxo pipefail

COMPOSE_VERSION="${compose_version}"
AWS_REGION="${region}"

# Docker engine from the AL2023 repository.
dnf -y install docker
systemctl enable --now docker
usermod -aG docker ec2-user

# Docker Compose v2 plugin. AL2023 does not package it, so install the pinned
# release from GitHub and verify its published checksum.
PLUGIN_DIR=/usr/local/lib/docker/cli-plugins
mkdir -p "$PLUGIN_DIR"
BASE_URL="https://github.com/docker/compose/releases/download/$${COMPOSE_VERSION}"
curl -fsSL -o /tmp/docker-compose "$${BASE_URL}/docker-compose-linux-x86_64"
curl -fsSL -o /tmp/docker-compose.sha256 "$${BASE_URL}/docker-compose-linux-x86_64.sha256"
echo "$(cut -d' ' -f1 /tmp/docker-compose.sha256)  /tmp/docker-compose" | sha256sum -c -
install -m 0755 /tmp/docker-compose "$PLUGIN_DIR/docker-compose"
rm -f /tmp/docker-compose /tmp/docker-compose.sha256
docker compose version

# 2 GB swapfile: t3.small has 2 GB RAM for four services plus Caddy.
if [ ! -f /swapfile ]; then
  dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
sysctl -w vm.swappiness=10
echo 'vm.swappiness=10' > /etc/sysctl.d/90-mitig8it-swap.conf

# App directory. The deploy workflow syncs host files from S3 into it.
mkdir -p /opt/mitig8it
cat > /opt/mitig8it/host.env <<ENVEOF
AWS_REGION=$${AWS_REGION}
DEPLOY_BUCKET=${deploy_bucket}
LOG_GROUP=${log_group}
ENVEOF
chmod 0644 /opt/mitig8it/host.env

# The SSM agent ships with AL2023; make sure it is running.
systemctl enable --now amazon-ssm-agent
