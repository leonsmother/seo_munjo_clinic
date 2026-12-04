variable "aws_region" {
  description = "Region to deploy into. Frankfurt is close to Egypt and does not need opting in."
  type        = string
  default     = "eu-central-1"
}

variable "project" {
  description = "Name used for every resource."
  type        = string
  default     = "seo-munjo-clinic"
}

variable "instance_type" {
  description = "t3.small is free-tier eligible for accounts created on or after 15 July 2025. Use t3.micro on older accounts."
  type        = string
  default     = "t3.small"
}

variable "allowed_cidrs" {
  description = "Who may open the website. Put your team's public IPs here as x.x.x.x/32. Never 0.0.0.0/0: the app is vulnerable on purpose."
  type        = list(string)

  validation {
    condition     = !contains(var.allowed_cidrs, "0.0.0.0/0")
    error_message = "Do not open the deliberately insecure clinic app to the whole internet."
  }
}

variable "github_repo" {
  description = "owner/name of the GitHub repo allowed to deploy."
  type        = string
  default     = "leonsmother/seo_munjo_clinic"
}

variable "git_branch" {
  description = "Branch that is deployed."
  type        = string
  default     = "main"
}

variable "create_github_oidc_provider" {
  description = "Set to false if this AWS account already has the token.actions.githubusercontent.com provider."
  type        = bool
  default     = true
}

variable "alert_email" {
  description = "Email for budget and alarm notifications (you must click the confirmation link AWS sends)."
  type        = string
}

variable "budget_limit_usd" {
  description = "Monthly budget. You get an email at 80% and when the forecast passes 100%."
  type        = number
  default     = 10
}

variable "log_retention_days" {
  description = "Logs can contain patient data, so keep them short (data minimisation)."
  type        = number
  default     = 7
}

variable "enable_guardduty" {
  description = "GuardDuty threat detection. 30-day free trial, then paid."
  type        = bool
  default     = false
}

variable "db_user" {
  type    = string
  default = "clinic_app"
}

variable "db_name" {
  type    = string
  default = "dental_clinic"
}
variable "github_oidc_subject" {
  description = "Exact OIDC sub GitHub sends when it uses the ID format. Empty = classic format."
  type        = string
  default     = ""
}
