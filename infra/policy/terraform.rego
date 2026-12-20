package main

# =============================================================================
# Policy-as-Code (OPA/Rego v1) for conftest, run on a Terraform plan in JSON:
#   terraform plan -out=tfplan
#   terraform show -json tfplan > tfplan.json
#   conftest test tfplan.json --policy infra/policy
#
# Any deny message => conftest exits non-zero => the pipeline refuses to apply.
# These rules encode the HackShield constraints on the VM resource. Delete
# actions have a null `after`, so the lookups are undefined and never deny.
# =============================================================================

import rego.v1

# 1) SSH only: password auth must be disabled.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_linux_virtual_machine"
	rc.change.after.disable_password_authentication != true
	msg := sprintf("%s: disable_password_authentication must be true (SSH-only).", [rc.address])
}

# 2) Imposed VM size (cost / quota control).
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_linux_virtual_machine"
	rc.change.after.size != "Standard_D2als_v6"
	msg := sprintf("%s: size must be Standard_D2als_v6 (got %v).", [rc.address, rc.change.after.size])
}

# 3) Imposed region.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_linux_virtual_machine"
	rc.change.after.location != "germanywestcentral"
	msg := sprintf("%s: location must be germanywestcentral (got %v).", [rc.address, rc.change.after.location])
}

# 4) FinOps tags must be present on the VM.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_linux_virtual_machine"
	some tag in {"equipe", "evenement", "numero"}
	not rc.change.after.tags[tag]
	msg := sprintf("%s: missing required FinOps tag '%s'.", [rc.address, tag])
}

# 5) Least-privilege SSH: port 22 must not be open to wildcard/Internet CIDRs.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_network_security_group"
	rc.change.after != null
	some rule in rc.change.after.security_rule
	rule.destination_port_range == "22"
	rule.source_address_prefix in {"*", "0.0.0.0/0", "Internet"}
	msg := sprintf("%s: SSH rule '%s' must not allow source_address_prefix '%s' (use a /32 runner CIDR).", [rc.address, rule.name, rule.source_address_prefix])
}
