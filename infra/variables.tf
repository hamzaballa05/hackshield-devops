variable "resource_group_name" {
  type        = string
  description = "Existing Azure resource group assigned to the team."
  default     = "rg-equipe-hssasbi"
}

variable "team" {
  type        = string
  description = "Requesting team name from the Azure Boards ticket."
  default     = "equipe-hssasbi"
}

variable "app_name" {
  type        = string
  description = "Application slug used as resource naming prefix."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,23}$", var.app_name))
    error_message = "app_name must start with a lowercase letter and be 3 to 24 chars of [a-z0-9-]."
  }
}

variable "admin_username" {
  type        = string
  description = "Admin SSH user on the VM."
  default     = "azureuser"
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key installed on the VM for Ansible access."
}

variable "expose_api_port_8000" {
  type        = bool
  description = "When false (default), Nginx proxies /api and /health on port 80 and port 8000 stays closed."
  default     = false
}

variable "ssh_allowed_cidr" {
  type        = string
  description = "Source CIDR allowed for inbound SSH (port 22)."
  default     = "*"
}
