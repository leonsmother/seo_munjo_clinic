# Our own KMS key. It encrypts the secrets, the EBS disk and the images.
# Every use of it is recorded in CloudTrail.
resource "aws_kms_key" "app" {
  description             = "${var.project} secrets, disk and image encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "app" {
  name          = "alias/${var.project}"
  target_key_id = aws_kms_key.app.key_id
}

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "session" {
  length  = 48
  special = false
}

resource "random_password" "pseudonym" {
  length  = 64
  special = false
}

# Plain settings
resource "aws_ssm_parameter" "db_user" {
  name  = "${local.param_prefix}/db_user"
  type  = "String"
  value = var.db_user
}

resource "aws_ssm_parameter" "db_name" {
  name  = "${local.param_prefix}/db_name"
  type  = "String"
  value = var.db_name
}

# Secrets (encrypted with the KMS key above)
resource "aws_ssm_parameter" "db_password" {
  name   = "${local.param_prefix}/db_password"
  type   = "SecureString"
  key_id = aws_kms_key.app.arn
  value  = random_password.db.result
}

# The leaky app still uses its hard-coded 'clinic123'. The hardening member
# can switch server.js to process.env.SESSION_SECRET, which deploy.sh provides.
resource "aws_ssm_parameter" "session_secret" {
  name   = "${local.param_prefix}/session_secret"
  type   = "SecureString"
  key_id = aws_kms_key.app.arn
  value  = random_password.session.result
}

# Key for pseudonymising patient identifiers (Marihan's key anonymity part).
# The app reads it as process.env.PSEUDONYM_KEY.
resource "aws_ssm_parameter" "pseudonym_key" {
  name   = "${local.param_prefix}/pseudonym_key"
  type   = "SecureString"
  key_id = aws_kms_key.app.arn
  value  = random_password.pseudonym.result
}
