# Ansible (`Inventaire`)

Deploys PostgreSQL (localhost), FastAPI (`systemd`, 2 workers), and Nginx (`:80`) on Ubuntu 22.04/24.04 using `ansible.builtin` only.

## Usage (from repo root)

```bash
# ansible_vars.json: {"db_password": "..."}, created with chmod 600, so the password never reaches the command line
ANSIBLE_HOST_KEY_CHECKING=True ansible-playbook \
  -i "${PUBLIC_IP}," \
  -u azureuser \
  --private-key "${SSH_PRIVATE_KEY_PATH}" \
  --ssh-common-args="-o StrictHostKeyChecking=accept-new" \
  ansible/site.yml \
  -e "app_name=${APP_NAME}" \
  -e "public_ip=${PUBLIC_IP}" \
  -e "@ansible_vars.json" \
  -e "expose_api_port_8000=false"
```

## Check

```bash
ansible-playbook --syntax-check -i "127.0.0.1," ansible/site.yml \
  -e "app_name=demo" -e "public_ip=127.0.0.1" -e "db_password=TestPassword1234!"
python3 -m unittest discover -s ansible/tests -v
```
