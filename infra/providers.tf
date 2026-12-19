terraform {
  required_version = ">= 1.6"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }

  # Configured dynamically via -backend-config with one state key per app (apps/<app_name>.tfstate).
  backend "azurerm" {}
}

provider "azurerm" {
  features {}
}
