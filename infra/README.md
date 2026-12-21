# Infrastructure (`infra/`)

Terraform modules for deploying the `Inventaire` application inside `rg-equipe-hssasbi` (`germanywestcentral`).

## Structure

- `infra/bootstrap/`: One-time team resources (1 Storage Account for remote Terraform state + 1 Key Vault for SSH and DB secrets). State stays local.
- `infra/`: Per-application stack (VNet, subnet, NSG with ports 22/80 and optional 8000, Static Standard Public IP, NIC, `Standard_D2als_v6` Ubuntu 22.04 Gen2 VM without availability zone). Uses remote Azure state keyed by `apps/<app_name>.tfstate`.

## Usage

Export `ARM_CLIENT_ID`, `ARM_CLIENT_SECRET`, `ARM_TENANT_ID`, and `ARM_SUBSCRIPTION_ID` in the shell (never commit secrets).

```bash
cd infra
terraform init -reconfigure \
  -backend-config="resource_group_name=rg-equipe-hssasbi" \
  -backend-config="storage_account_name=<TF_STATE_SA>" \
  -backend-config="container_name=tfstate" \
  -backend-config="key=apps/<app_name>.tfstate"

terraform apply -var "app_name=<app_name>" -var "ssh_public_key=$(cat ~/.ssh/inventaire.pub)" -var "ssh_allowed_cidr=<your_ip>/32"
terraform destroy -var "app_name=<app_name>" -var "ssh_public_key=$(cat ~/.ssh/inventaire.pub)" -var "ssh_allowed_cidr=<your_ip>/32"
```

`ssh_allowed_cidr` has no default and refuses `/0`, so SSH is never opened to the whole Internet by mistake.
