output "resource_group_name" {
  description = "Resource group hosting the shared state Storage Account."
  value       = data.azurerm_resource_group.rg.name
}

output "storage_account_name" {
  description = "Storage Account name for remote Terraform states."
  value       = azurerm_storage_account.tfstate.name
}

output "container_name" {
  description = "Blob container name storing Terraform state files."
  value       = azurerm_storage_container.tfstate.name
}

output "key_vault_name" {
  description = "Team Key Vault name."
  value       = azurerm_key_vault.kv.name
}

output "key_vault_uri" {
  description = "Team Key Vault URI."
  value       = azurerm_key_vault.kv.vault_uri
}

output "backend_init_hint" {
  description = "Command to initialize infra/ with this remote backend."
  value       = <<-EOT
    cd ../ && terraform init -migrate-state \
      -backend-config="resource_group_name=${data.azurerm_resource_group.rg.name}" \
      -backend-config="storage_account_name=${azurerm_storage_account.tfstate.name}" \
      -backend-config="container_name=${azurerm_storage_container.tfstate.name}" \
      -backend-config="key=apps/inventaire-demo.tfstate"
  EOT
}
