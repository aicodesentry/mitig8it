data "aws_ssm_parameter" "al2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }

  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

resource "aws_security_group" "host" {
  name        = "${var.name}-host"
  description = "${var.name} backend host: HTTP and HTTPS in, no SSH"
  vpc_id      = data.aws_vpc.default.id

  tags = {
    Name = "${var.name}-host"
  }
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  security_group_id = aws_security_group.host.id
  description       = "HTTP (Caddy ACME challenge and redirect)"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.host.id
  description       = "HTTPS (Caddy)"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.host.id
  description       = "All outbound (ECR, SSM, Neon, GitHub, LLM APIs)"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_instance" "host" {
  ami                    = nonsensitive(data.aws_ssm_parameter.al2023_ami.value)
  instance_type          = var.instance_type
  subnet_id              = sort(data.aws_subnets.default.ids)[0]
  vpc_security_group_ids = [aws_security_group.host.id]
  iam_instance_profile   = aws_iam_instance_profile.host.name

  user_data = templatefile("${path.module}/user_data.sh", {
    compose_version = var.docker_compose_version
    region          = var.region
    deploy_bucket   = aws_s3_bucket.deploy.bucket
    log_group       = aws_cloudwatch_log_group.app.name
  })

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
    # 1 hop: containers on the docker bridge cannot reach IMDS, so code running
    # in a container (including remediation sandboxes) never gets the role.
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_size_gb
    encrypted             = true
    delete_on_termination = true
  }

  credit_specification {
    cpu_credits = "standard"
  }

  tags = {
    Name = "${var.name}-host"
  }

  volume_tags = merge(local.tags, {
    Name = "${var.name}-host-root"
  })

  lifecycle {
    # A new AL2023 release must not silently replace the running host.
    # Replace deliberately with: terraform apply -replace=aws_instance.host
    ignore_changes = [ami]
  }
}

resource "aws_eip" "host" {
  domain   = "vpc"
  instance = aws_instance.host.id

  tags = {
    Name = "${var.name}-host"
  }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = local.log_group_name
  retention_in_days = var.log_retention_days
}
