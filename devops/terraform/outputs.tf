output "app_url" {
  value = "http://${aws_eip.app.public_ip}"
}

output "public_ip" {
  value = aws_eip.app.public_ip
}

output "aws_region" {
  value = var.aws_region
}

output "ec2_instance_id" {
  value = aws_instance.app.id
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "github_deploy_role_arn" {
  value = aws_iam_role.github_deploy.arn
}

output "shell_into_server" {
  description = "Needs the Session Manager plugin for the AWS CLI"
  value       = "aws ssm start-session --region ${var.aws_region} --target ${aws_instance.app.id}"
}

output "log_groups" {
  value = {
    app       = aws_cloudwatch_log_group.app.name
    flow_logs = aws_cloudwatch_log_group.flow.name
  }
}

output "cloudtrail_bucket" {
  value = aws_s3_bucket.trail.id
}
