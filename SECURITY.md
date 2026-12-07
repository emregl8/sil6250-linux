# Security Policy

## Supported versions

Security fixes are applied to `main`.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub Security Advisories:

https://github.com/emregl8/sil6250-linux/security/advisories/new

Do not open a public issue for an unpatched vulnerability. Include the affected
component, reproduction steps or proof of concept, and kernel/distribution
versions.

## Scope

In scope:

- Kernel module (`kernel/`): `/dev/sil6250` permissions, `ioctl`/`mmap`
  validation, IRQ/PM lifecycle, and MMIO scrubbing.
- Userspace core and FFI (`sil6250/`, `sil6250-ffi/`): TLS-PSK negotiation,
  secret memory handling, frame/template parsing, and matcher bypasses.
- `libfprint` integration and packaging (`integrations/`, `install.sh`,
  `packaging/`): replay/lockout enforcement, D-Bus/Polkit boundaries, and
  systemd/AppArmor confinement.

Out of scope (known hardware and host limits documented in `README.md`):

- Sensor protocol limitations caused by the absence of a hardware root of trust
  (no SDCP; EC mailbox traffic can be observed or modified by an attacker with
  bus/firmware access).
- Physical capacitive presentation attacks against a 64×80 partial sensor.
- Compromised host root or insecure host PAM stacks (for example, letting
  `pam_fprintd.so` bypass 2FA).
