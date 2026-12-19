output "public_ip" {
  description = "Static public IP of the VM."
  value       = azurerm_public_ip.pip.ip_address
}

output "front_url" {
  description = "Public frontend URL served by Nginx on port 80."
  value       = "http://${azurerm_public_ip.pip.ip_address}"
}

output "api_url" {
  description = "Public API base URL (port 80 via Nginx proxy by default, or port 8000 if exposed)."
  value       = var.expose_api_port_8000 ? "http://${azurerm_public_ip.pip.ip_address}:8000" : "http://${azurerm_public_ip.pip.ip_address}"
}

output "ssh_host" {
  description = "SSH target string for Ansible."
  value       = "${var.admin_username}@${azurerm_public_ip.pip.ip_address}"
}
