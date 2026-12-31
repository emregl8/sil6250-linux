# sil6250-linux

Linux driver and native `libfprint` backend for the Silead SIL6250 / Petaic
64×80 capacitive fingerprint sensor (Huawei MateBook X Pro 2024, ACPI HID
`SIL6250`).

Forked from [AlexDaichendt/sil6250-linux](https://github.com/AlexDaichendt/sil6250-linux).
Upstream uses a standalone `sil6250d` / `open-fprintd` daemon; this fork
replaces it with a patched `libfprint` driver and C ABI bridge (`sil6250-ffi`)
for standard `fprintd`, plus kernel, memory, and matcher hardening. Because
those architectural changes diverge from upstream, this fork is maintained
independently here.

For the original ACPI, EC mailbox, and TLS-PSK protocol research, see
upstream's [REVERSE_ENGINEERING_DETAILS.md](https://github.com/AlexDaichendt/sil6250-linux/blob/main/REVERSE_ENGINEERING_DETAILS.md).

## Architecture

```text
GNOME / PAM  --D-Bus-->  standard fprintd  -->  patched libfprint (sil6250.c)
                                                      | C ABI (sil6250-ffi)
                                                Rust core (sil6250)
                                                      | mmap / ioctl (/dev/sil6250)
                                                sil6250.ko  -->  EC mailbox  -->  sensor
```

- `kernel/`: minimal ACPI platform broker (`sil6250.ko`) exposing `/dev/sil6250`
  (`0600 root:root`), MMIO window `mmap`, and two GPIO/IRQ ioctls.
- `sil6250/`: Rust transport, TLS 1.2 PSK provisioning (`cmd 0x27`), frame
  destriping, and SIFT-128 geometric matcher (`SILF` v1).
- `sil6250-ffi/`: LGPL-2.1-or-later C ABI (`libsil6250_ffi.so.0`, see `sil6250-ffi/ABI`).
- `integrations/libfprint/`: patches against pinned upstream `libfprint` with
  native suspend/resume handling.

## Build and install

Build and test the patched `libfprint` runtime and Rust FFI library as a regular
user (no system files are touched):

```sh
./install.sh build stage
```

Staged files are placed under `build/native/stage` (`libfprint-2.so.2.0.0`,
`libsil6250_ffi.so.0`, `fprintd.service.d/60-sil6250.conf`, and an AppArmor
profile at `etc/apparmor.d/usr.libexec.fprintd`) only after passing ELF
hardening and symbol checks (`tools/check_runtime.py`).

Build and install the kernel module with DKMS (requests `sudo`; supports Secure
Boot MOK signing and does not unload a running module):

```sh
./install.sh kernel
```

Build a reproducible Debian package from a completed `./install.sh build`:

```sh
python3 packaging/debian/build.py
```

For GNOME lock screens, configure `pam_fprintd.so timeout=-1` in
`/etc/pam.d/gdm-fingerprint` so the default 30-second PAM timeout does not
disable fingerprint unlock while idle. See `kernel/README.md` and
`packaging/aur/README.md` for kernel and Arch Linux details.

## Security model and hardware limits

Software mitigations implemented in this fork:

- **Kernel:** `0600` device node, `FMODE_WRITE` required on mutating ioctls and
  `mmap`, non-executable / `VM_DONTCOPY` / `VM_DONTEXPAND` / `VM_DONTDUMP`
  page-aligned MMIO mappings, and TX MMIO (`+0x000..+0x200`) zeroing on last
  close, suspend, and driver removal.
- **Transport & memory:** TLS 1.2 `PSK-AES256-GCM-SHA384` with fresh random
  per-session PSK provisioning by default (`AT_SECURE` ignores `SIL6250_PSK_MODE`
  downgrades), full 32-byte wire identity verification, and `MADV_DONTDUMP` +
  best-effort `mlock` secret pages (`SecretBox`) for ephemeral PSKs, TLS state,
  TX frames, and capture staging buffers.
- **Matching & driver:** 2D span and collinearity checks (`SE(2)` inliers),
  full-gallery evaluation without early exit, 32-frame constant-time SHA-256
  replay cache, 5-failure 30-second lockout across verify and identify, ambiguous
  identify tie rejection (`MAX_IDENTIFY_PRINTS = 64`), and zero-oracle debug
  logging.
- **Runtime:** Full RELRO (`BIND_NOW`), NX stack, no `TEXTREL`/`RPATH`,
  restricted `fprintd.service` systemd sandboxing, and an AppArmor confinement
  profile (`packaging/apparmor/usr.libexec.fprintd.in`).

Hardware limits that software cannot fix:

- The sensor protocol has no hardware root of trust (no SDCP). The `cmd 0x27`
  key blob is only obfuscated on the EC mailbox and can be recovered by an
  attacker who can observe or control that bus.
- A 64×80 partial capacitive sensor cannot defend against physical conductive
  spoofs or live-root compromise. Do not let `pam_fprintd.so` bypass 2FA (avoid
  `[success=done]` ahead of TOTP/FIDO2 modules), prefer lock-screen-only unlock
  over passwordless `sudo`/Polkit, and pair it with `pam_faillock`, LUKS2
  encrypted root/swap, and Secure Boot MOK signing.

## Testing

```sh
cargo test --workspace --all-targets --locked
make -C sil6250-ffi check
PYTHONPATH=tests python3 -m unittest tests/test_install.py tests/test_kernel_install.py tests/test_runtime.py tests/test_package.py tests/test_verification_report.py
```

CI runs full native builds (Debian 13 GCC, Ubuntu 24.04 GCC/Clang, Fedora 44
GCC) with ASan/UBSan, `fprintd` D-Bus/Polkit permission tests, multi-distro
kernel builds (`W=1 -Werror`), QEMU kernel positive/mutation tests, and three
`libFuzzer` targets.

`tests/vm` boots the installed Debian packages in QEMU against a simulated
sensor and replays hardware faults: late or lost responses, a mailbox left one
response behind, blind finger detection after power-up, and suspend. See
`tests/vm/run.py`. On real hardware, `fingerdiag` (`cargo build --release -p
sil6250 --example fingerdiag`) tells blind detection from a broken image path.

## Credits and license

- Based on [AlexDaichendt/sil6250-linux](https://github.com/AlexDaichendt/sil6250-linux)
  by Alexander Daichendt.
- Mailbox transport references [Void755/gxfp_linux_driver](https://github.com/Void755/gxfp_linux_driver).
- Root `LICENSE` is LGPL-2.1; `sil6250-ffi` and the `libfprint` patches are
  LGPL-2.1-or-later; `kernel/` and `sil6250/` retain GPL-2.0 notices (with
  Apache-2.0 OpenSSL dependency). Clarify combined-binary licensing before
  redistributing built binaries.
