# Latest Amazon Linux 2023 (comes with the AWS CLI and SSM agent).
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "app" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.app.name

  # IMDSv2 only, hop limit 1: containers cannot reach the instance
  # metadata service, so an SSRF bug in the app cannot steal AWS keys.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 20
    encrypted   = true
    kms_key_id  = aws_kms_key.app.arn
  }

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    region       = var.aws_region
    ecr_repo_url = aws_ecr_repository.app.repository_url
    param_prefix = local.param_prefix
    log_group    = aws_cloudwatch_log_group.app.name
    git_url      = "https://github.com/${var.github_repo}.git"
    git_branch   = var.git_branch
  })
  user_data_replace_on_change = true

  tags = { Name = "${var.project}-app" }
}

# Fixed public IP so the URL does not change when the instance restarts.
resource "aws_eip" "app" {
  domain   = "vpc"
  instance = aws_instance.app.id
  tags     = { Name = "${var.project}-eip" }

  depends_on = [aws_internet_gateway.main]
}
