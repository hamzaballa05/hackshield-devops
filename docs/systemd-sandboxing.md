# systemd Sandboxing for FastAPI Backend (E4)

## 1. Objective

Enforce least-privilege OS confinement on `inventaire-api.service` (FastAPI + uvicorn + psycopg3 on Ubuntu 22.04 LTS) in `ansible/roles/backend/templates/inventaire-api.service.j2`.
Even if the Python application process is compromised, kernel and filesystem boundaries restrict lateral movement, privilege escalation, device access, and host tampering.

## 2. Hardening Directives

| Directive | Value | Attack Class Blocked |
| --- | --- | --- |
| `NoNewPrivileges` | `true` | Blocks privilege escalation via `execve` (setuid/setgid binaries or file capabilities). |
| `PrivateTmp` | `true` | Prevents `/tmp` symlink races and temp-file disclosure across services. |
| `ProtectSystem` | `strict` | Mounts the entire OS filesystem hierarchy read-only, preventing persistence or binary tampering. |
| `ProtectHome` | `true` | Makes `/home`, `/root`, and `/run/user` inaccessible to the service. |
| `ReadOnlyPaths` | `{{ backend_root }}` | Explicitly locks the application directory and virtualenv as read-only at runtime. |
| `PrivateDevices` | `true` | Hides physical device nodes (`/dev/*`) and blocks raw disk/device access. |
| `ProtectKernelTunables` | `true` | Prevents runtime writes to `/proc/sys` and `/sys` kernel parameters. |
| `ProtectKernelModules` | `true` | Blocks loading or unloading kernel modules (rootkit installation). |
| `ProtectKernelLogs` | `true` | Blocks reading `dmesg` / `/dev/kmsg` kernel ring buffer (KASLR/info leaks). |
| `ProtectControlGroups` | `true` | Mounts cgroup hierarchy read-only to prevent resource-limit escapes. |
| `ProtectClock` | `true` | Prevents altering system or hardware clocks (log/certificate/token manipulation). |
| `RestrictSUIDSGID` | `true` | Blocks creating new setuid or setgid files on any writable mount. |
| `LockPersonality` | `true` | Locks execution domain (`personality(2)`) to block legacy ABI exploitation. |
| `RestrictNamespaces` | `true` | Blocks creating user/mount/network namespaces used in kernel container-escape chains. |
| `RestrictRealtime` | `true` | Prevents acquiring realtime scheduling priorities (CPU starvation DoS). |
| `RestrictAddressFamilies` | `AF_INET AF_INET6 AF_UNIX` | Blocks raw, packet, netlink, and exotic socket families while allowing HTTP/DB/DNS traffic. |
| `CapabilityBoundingSet` | *(empty)* | Drops all Linux capabilities from the process bounding set. |
| `AmbientCapabilities` | *(empty)* | Ensures no ambient capabilities are inherited across `execve`. |
| `UMask` | `0077` | Restricts default permissions on any newly created files to owner-only. |
| `SystemCallArchitectures` | `native` | Blocks non-native syscall ABIs (for example 32-bit compat syscalls on x86_64) to cut kernel attack surface. |

## 3. Compatibility Notes (Ubuntu 22.04 + Python)

- **`MemoryDenyWriteExecute` is intentionally omitted**: Python C-extensions and `libffi` (used by `ctypes` and native wheels) can allocate writable+executable memory pages for trampolines/closures on Ubuntu 22.04. Enabling `MemoryDenyWriteExecute=true` risks intermittent startup crashes or runtime segfaults under uvicorn workers.
- **`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`**: `AF_INET` and `AF_INET6` are required for uvicorn TCP listeners and TCP connections to PostgreSQL; `AF_UNIX` is required for local PostgreSQL sockets and systemd-resolved / libc DNS resolution.

## 4. Empirical Security Score Audit

After the end-to-end HTTP and CRUD smoke tests in `ansible/site.yml` (`post_tasks`), a non-failing diagnostic task runs:

```sh
systemd-analyze --no-pager security inventaire-api.service | tail -n 1
```

The task runs with `changed_when: false` and `failed_when: false` so it never breaks idempotency or fails deployments on hosts without systemd, and prints the summary line via `ansible.builtin.debug`:

```text
SYSTEMD_SECURITY_SCORE=-> Overall exposure level for inventaire-api.service: ...
```

This ensures every live pipeline execution logs the empirical systemd exposure score directly in the deployment output for audit and reporting.

## 5. Verification Commands

Run locally from the repository root (Linux / WSL):

```sh
ansible-playbook --syntax-check -i "127.0.0.1," ansible/site.yml \
  -e app_name=demo -e public_ip=127.0.0.1 -e db_password=ExampleOnlyNotASecret123

python3 -m unittest discover -s ansible/tests -v
```
