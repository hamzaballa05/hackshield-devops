# Ansible (`Inventaire`)

Deploys PostgreSQL (localhost), FastAPI (`systemd`, 2 workers), and Nginx (`:80`) on Ubuntu 22.04/24.04 using `ansible.builtin` only.

## Usage (from repo root)

```bash
ANSIBLE_HOST_KEY_CHECKING=False ansible-playbook \
  -i "${PUBLIC_IP}," \
  -u azureuser \
  --private-key "${SSH_PRIVATE_KEY_PATH}" \
  ansible/site.yml \
  -e "app_name=${APP_NAME}" \
  -e "public_ip=${PUBLIC_IP}" \
  -e "db_password=${DB_PASSWORD}" \
  -e "expose_api_port_8000=false"
```

## Check

```bash
ansible-playbook --syntax-check -i "127.0.0.1," ansible/site.yml \
  -e "app_name=demo" -e "public_ip=127.0.0.1" -e "db_password=TestPassword1234!"
python3 -m unittest discover -s ansible/tests -v
```
