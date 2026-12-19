variable "resource_group_name" {
  type        = string
  description = "Existing Azure resource group assigned to the team."
  default     = "rg-equipe-hssasbi"
}

variable "team" {
  type        = string
  description = "Team name applied to resource tags."
  default     = "equipe-hssasbi"
}

variable "project_slug" {
  type        = string
  description = "Short alphanumeric prefix for Storage Account and Key Vault naming."
  default     = "hssasbi"

  validation {
    condition     = can(regex("^[a-z0-9]{3,12}$", var.project_slug))
    error_message = "project_slug must be 3 to 12 lowercase alphanumeric characters."
  }
}
