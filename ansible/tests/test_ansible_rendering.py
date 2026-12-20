"""Automated static and template rendering tests for Crud-app/ansible.

Run from repo root inside WSL/Linux (where ansible-core is installed):
    python3 -m unittest discover -s ansible/tests -v
"""

import subprocess
import unittest
from pathlib import Path

import yaml
from ansible.template import Templar

try:
    # ansible-core >= 2.19 : le templating ne s'applique qu'aux chaines marquees
    # "de confiance". Une chaine lue d'un fichier doit etre marquee explicitement.
    from ansible.template import trust_as_template
except ImportError:  # ansible-core <= 2.18 : pas de notion de confiance
    def trust_as_template(value):
        return value

ANSIBLE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ANSIBLE_DIR.parent


def _render_template(rel_path: str, variables: dict) -> str:
    template_text = (ANSIBLE_DIR / rel_path).read_text(encoding="utf-8")
    templar = Templar(loader=None, variables=variables)
    return templar.template(trust_as_template(template_text))


def _load_defaults() -> dict:
    return yaml.safe_load((ANSIBLE_DIR / "group_vars" / "all.yml").read_text(encoding="utf-8"))


class TestAnsibleStructureAndTemplates(unittest.TestCase):
    def test_all_yaml_files_parse_cleanly(self):
        yaml_files = sorted(ANSIBLE_DIR.rglob("*.yml"))
        self.assertGreaterEqual(len(yaml_files), 8)
        for path in yaml_files:
            with self.subTest(path=str(path.relative_to(ANSIBLE_DIR))):
                parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertIsNotNone(parsed)

    def test_only_ansible_builtin_modules_are_used(self):
        """Ensures zero external ansible-galaxy collections are required on the pipeline agent."""
        allowed_keys = {
            "name", "become", "become_user", "delegate_to", "when", "notify", "listen",
            "register", "changed_when", "failed_when", "retries", "delay", "until",
            "loop", "environment", "no_log", "args", "vars", "tags", "block", "rescue", "always",
        }
        task_files = list(ANSIBLE_DIR.glob("roles/*/tasks/*.yml")) + list(
            ANSIBLE_DIR.glob("roles/*/handlers/*.yml")
        )
        for path in task_files:
            tasks = yaml.safe_load(path.read_text(encoding="utf-8"))
            for task in tasks:
                module_keys = [k for k in task.keys() if k not in allowed_keys]
                self.assertEqual(len(module_keys), 1, f"Unexpected keys in {path}: {module_keys}")
                self.assertTrue(
                    module_keys[0].startswith("ansible.builtin."),
                    f"Non-builtin module {module_keys[0]} found in {path}",
                )

    def test_sensitive_tasks_enforce_no_log(self):
        pg_tasks = yaml.safe_load(
            (ANSIBLE_DIR / "roles" / "postgresql" / "tasks" / "main.yml").read_text(encoding="utf-8")
        )
        role_task = [t for t in pg_tasks if "password" in t["name"].lower()][0]
        self.assertTrue(role_task.get("no_log"))

        be_tasks = yaml.safe_load(
            (ANSIBLE_DIR / "roles" / "backend" / "tasks" / "main.yml").read_text(encoding="utf-8")
        )
        env_task = [t for t in be_tasks if "environment file" in t["name"].lower()][0]
        self.assertTrue(env_task.get("no_log"))

    def test_referenced_repo_source_files_exist(self):
        self.assertTrue((REPO_ROOT / "backend" / "requirements.txt").is_file())
        self.assertTrue((REPO_ROOT / "backend" / "app" / "main.py").is_file())
        for asset in ("index.html", "app.js", "style.css"):
            self.assertTrue((REPO_ROOT / "frontend" / asset).is_file())

    def test_proxy_mode_templates_with_cli_string_false_and_special_password(self):
        # Simulates passing -e expose_api_port_8000=false as a CLI string
        base = _load_defaults()
        base.update(
            {
                "app_name": "inventaire-demo",
                "public_ip": "20.113.10.5",
                "db_password": "P@ss/w:o'rd?#%123!",
                "expose_api_port_8000": "false",
            }
        )
        # Resolve nested defaults first
        templar = Templar(loader=None, variables=base)
        resolved = {
            k: templar.template(trust_as_template(v) if isinstance(v, str) else v)
            for k, v in base.items()
        }

        env_out = _render_template("roles/backend/templates/backend.env.j2", resolved)
        self.assertIn(
            "DATABASE_URL=postgresql://inventaire:P%40ss%2Fw%3Ao%27rd%3F%23%25123%21@127.0.0.1:5432/inventaire",
            env_out,
        )
        self.assertIn("ALLOWED_ORIGINS=http://20.113.10.5", env_out)

        svc_out = _render_template("roles/backend/templates/inventaire-api.service.j2", resolved)
        self.assertIn("--host 127.0.0.1 --port 8000 --workers 2", svc_out)
        self.assertIn("User=inventaire", svc_out)

        cfg_out = _render_template("roles/frontend/templates/config.js.j2", resolved)
        self.assertIn('window.API_URL = "";', cfg_out)
        self.assertIn('window.APP_ENV = "inventaire-demo";', cfg_out)

        nginx_out = _render_template("roles/frontend/templates/nginx-inventaire.conf.j2", resolved)
        self.assertIn("proxy_pass http://127.0.0.1:8000/health;", nginx_out)
        self.assertIn("proxy_pass http://127.0.0.1:8000/api/;", nginx_out)
        self.assertNotIn("limit_req_zone", nginx_out)

    def test_direct_port_8000_mode_when_enabled(self):
        base = _load_defaults()
        base.update(
            {
                "app_name": "inventaire-direct",
                "public_ip": "20.113.10.9",
                "db_password": "StrongPassword1234!",
                "expose_api_port_8000": "true",
            }
        )
        templar = Templar(loader=None, variables=base)
        resolved = {
            k: templar.template(trust_as_template(v) if isinstance(v, str) else v)
            for k, v in base.items()
        }

        svc_out = _render_template("roles/backend/templates/inventaire-api.service.j2", resolved)
        self.assertIn("--host 0.0.0.0 --port 8000 --workers 2", svc_out)

        cfg_out = _render_template("roles/frontend/templates/config.js.j2", resolved)
        self.assertIn('window.API_URL = "http://20.113.10.9:8000";', cfg_out)

    def test_systemd_unit_hardening_directives(self):
        base = _load_defaults()
        base.update(
            {
                "app_name": "inventaire-sec",
                "public_ip": "20.113.10.12",
                "db_password": "StrongPassword1234!",
                "expose_api_port_8000": "false",
            }
        )
        templar = Templar(loader=None, variables=base)
        resolved = {
            k: templar.template(trust_as_template(v) if isinstance(v, str) else v)
            for k, v in base.items()
        }

        svc_out = _render_template("roles/backend/templates/inventaire-api.service.j2", resolved)
        lines = [line.strip() for line in svc_out.splitlines()]

        expected_directives = [
            "NoNewPrivileges=true",
            "PrivateTmp=true",
            "ProtectSystem=strict",
            "ProtectHome=true",
            "ReadOnlyPaths=/opt/inventaire",
            "PrivateDevices=true",
            "ProtectKernelTunables=true",
            "ProtectKernelModules=true",
            "ProtectKernelLogs=true",
            "ProtectControlGroups=true",
            "ProtectClock=true",
            "RestrictSUIDSGID=true",
            "LockPersonality=true",
            "RestrictNamespaces=true",
            "RestrictRealtime=true",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "UMask=0077",
            "SystemCallArchitectures=native",
        ]
        for directive in expected_directives:
            with self.subTest(directive=directive):
                self.assertIn(directive, lines)

        self.assertNotIn("MemoryDenyWriteExecute=true", svc_out)
        self.assertFalse(
            any(line.startswith("MemoryDenyWriteExecute=") for line in lines),
            "MemoryDenyWriteExecute must not be enabled for Python/uvicorn compatibility",
        )

    def test_site_yml_pure_builtin_and_systemd_security_audit(self):
        allowed_keys = {
            "name", "become", "become_user", "delegate_to", "when", "notify", "listen",
            "register", "changed_when", "failed_when", "retries", "delay", "until",
            "loop", "environment", "no_log", "args", "vars", "tags", "block", "rescue", "always",
        }
        doc = yaml.safe_load((ANSIBLE_DIR / "site.yml").read_text(encoding="utf-8"))
        self.assertIsInstance(doc, list)
        self.assertGreaterEqual(len(doc), 1)

        play = doc[0]
        for section in ("pre_tasks", "tasks", "post_tasks"):
            for task in play.get(section, []):
                module_keys = [k for k in task.keys() if k not in allowed_keys]
                self.assertEqual(len(module_keys), 1, f"Unexpected keys in site.yml ({section}): {module_keys}")
                self.assertTrue(
                    module_keys[0].startswith("ansible.builtin."),
                    f"Non-builtin module {module_keys[0]} found in site.yml ({section})",
                )

        post_tasks = play.get("post_tasks", [])
        audit_tasks = [
            t for t in post_tasks
            if isinstance(t.get("ansible.builtin.shell"), dict)
            and "systemd-analyze" in t["ansible.builtin.shell"].get("cmd", "")
        ]
        self.assertEqual(len(audit_tasks), 1, "Expected one systemd-analyze audit task in site.yml post_tasks")
        audit_task = audit_tasks[0]
        self.assertEqual(audit_task["ansible.builtin.shell"].get("executable"), "/bin/sh")
        self.assertIn("inventaire-api.service", audit_task["ansible.builtin.shell"]["cmd"])
        self.assertIn("tail -n 1", audit_task["ansible.builtin.shell"]["cmd"])
        self.assertIs(audit_task.get("changed_when"), False)
        self.assertIs(audit_task.get("failed_when"), False)
        registered_var = audit_task.get("register")
        self.assertTrue(registered_var, "systemd-analyze audit task must register its output")

        debug_tasks = [
            t for t in post_tasks
            if "ansible.builtin.debug" in t
            and registered_var in str(t["ansible.builtin.debug"])
        ]
        self.assertGreaterEqual(
            len(debug_tasks), 1, "Expected an ansible.builtin.debug task printing the systemd security score"
        )

    def test_all_shell_tasks_pass_posix_sh_syntax_check(self):
        """Runs `sh -n` on every ansible.builtin.shell script to prevent runtime heredoc/quoting bugs."""
        files = [ANSIBLE_DIR / "site.yml"] + list(ANSIBLE_DIR.glob("roles/*/tasks/*.yml"))
        checked = 0
        checked_cmds = []
        for path in files:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            task_lists = []
            if isinstance(doc, list) and doc and "pre_tasks" in doc[0]:
                for section in ("pre_tasks", "tasks", "post_tasks"):
                    task_lists.append(doc[0].get(section, []))
            else:
                task_lists.append(doc)
            for tasks in task_lists:
                for task in tasks:
                    shell_spec = task.get("ansible.builtin.shell")
                    if isinstance(shell_spec, dict) and "cmd" in shell_spec:
                        checked += 1
                        checked_cmds.append(shell_spec["cmd"])
                        res = subprocess.run(
                            ["/bin/sh", "-n"],
                            input=shell_spec["cmd"],
                            text=True,
                            capture_output=True,
                            check=False,
                        )
                        self.assertEqual(
                            res.returncode,
                            0,
                            f"POSIX sh syntax error in {path} ({task['name']}): {res.stderr}",
                        )
        self.assertGreaterEqual(checked, 4)
        self.assertTrue(any("systemd-analyze" in cmd for cmd in checked_cmds))


if __name__ == "__main__":
    unittest.main()
