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

variable "environment" {
  type        = string
  description = "Deployment environment label (dev, staging, or prod)."
  default     = "prod"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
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
  description = "Source IPv4 CIDR allowed for inbound SSH (port 22), e.g. runner_ip/32. Required: no open default."

  validation {
    condition     = !endswith(var.ssh_allowed_cidr, "/0")
    error_message = "ssh_allowed_cidr must not open SSH to the whole Internet (/0)."
  }

  validation {
    condition     = can(cidrhost(var.ssh_allowed_cidr, 0)) && can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$", var.ssh_allowed_cidr))
    error_message = "ssh_allowed_cidr must be a valid IPv4 CIDR block (for example 203.0.113.10/32)."
  }
}
