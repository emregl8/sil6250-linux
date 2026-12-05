# Tests

Run the Rust and installer tests without administrator privileges:

```sh
cargo test --workspace --locked
cargo test --workspace --locked --release
cargo clippy -p sil6250-ffi --all-targets --no-deps -- -D warnings
python3 tests/test_install.py
python3 tests/test_kernel_install.py
python3 tests/test_runtime.py
python3 tests/test_package.py
python3 tests/test_verification_report.py
./install.sh build
```

The native build runs libfprint's available tests, including SIL6250's mocked
capture, cancellation, enrollment and identification tests. A skipped device
replay test is not a hardware test pass.

## Distribution coverage

The CI native matrix covers Debian 13 and Fedora 44 with GCC, and Ubuntu 24.04
with both GCC and Clang. Each configuration runs debug and release Rust tests,
the FFI Clippy check, installer tests, C/C++ ABI checks, the libfprint tests,
private-bus fprintd permission checks, and C AddressSanitizer/UndefinedBehaviorSanitizer
tests. Debian and Ubuntu also build the development Debian package. Logs are
retained as CI artifacts; packages and biometric data are not uploaded.
The patch set corrects callback signatures in libfprint's test helpers so
Clang's function-type sanitizer checks can remain enabled.
Dependency auditing checks both the workspace and fuzzing lockfiles.

The SIL6250 suite runs ten additional times on one CPU to exercise asynchronous
cleanup. Set `SIL6250_TEST_REPEATS` to 1..999 to change the repetition count.
Production-library checks reject unexpected SONAMEs, embedded runtime search
paths, sanitizer dependencies or symbols, executables, and mismatched ELF class,
byte order or processor. The architecture reference defaults to the Python
interpreter; `tools/check_runtime.py --reference /path/to/target/fprintd LIBDIR`
allows explicit inspection against another target without executing its code.
Debian packaging is native-only and rejects a different `DEB_HOST_ARCH`.
The guard tests use compiled ELF
fixtures with those defects. The same guard checks the copied libraries before
staging or Debian packaging publishes its output; rejection removes the
temporary output. Package guard tests require Debian's packaging tools and
skip when those tools are unavailable.

With build dependencies and a current Rust toolchain installed, run the same
native checks as a regular user in a disposable checkout:

```sh
BUILD_ROOT="$PWD/build/compatibility" bash tests/ci/native.sh
```

Use a fresh `BUILD_ROOT`: the final test step enables C sanitizers in that
build directory. `tests/ci/install-deps.sh` installs distribution packages and
is intended only for disposable CI containers or test VMs.

A separate CI matrix compiles the kernel module against each distribution's
packaged headers with extra warnings treated as errors. To use installed
headers locally, without installing or loading a module:

```sh
bash tests/ci/kernel.sh
bash tests/ci/kernel.sh /path/to/configured/kernel/headers
```

The helper copies module sources to a temporary directory and saves build logs
and module metadata under `build/kernel-logs`. Distribution containers share the
runner's kernel; header compilation does not test the resulting module at
runtime. These checks do not establish desktop integration, suspend/resume,
Secure Boot enrollment, or reliability on another physical sensor.

## Kernel runtime regressions

The kernel runtime CI job boots a packaged kernel under QEMU using a small
BusyBox initramfs. It loads all three regression modules only inside that guest.
The IRQ test requires a copy without `IRQF_NO_AUTOEN` to fail with `EPROTO`.
The lifetime test includes the production kernel source and schedules the
last file close against device removal in both orders, with one and four open
files. It requires separate copies without either half of the close/removal
synchronization to fail with `EPROTO`.
The PM test exercises suspend/resume IRQ masking and GPIO quiescing, last-close
versus non-last-close quiescing, concurrent multi-handle closes, and signal
interruption of `SIL6250_WAIT_IRQ`. It requires separate copies without IRQ
masking in suspend or last close to fail with `EPROTO`. To run the same checks
locally as a regular user, install QEMU, static BusyBox, fakeroot, cpio, Python 3
and matching kernel headers:

```sh
bash tests/ci/irq-vm.sh /path/to/vmlinuz /path/to/configured/kernel/headers
```

This uses CPU emulation without requiring KVM, network access, a guest disk,
or privileged host module loading. Logs are saved under `build/kernel-runtime`.

The kernel build helper also compiles all three regression modules. To execute
any of them, use a disposable VM with headers matching its running kernel and
no SIL6250 device attached:

```sh
make -C tests/kernel
sudo bash tests/kernel/run.sh "$PWD/tests/kernel/irq_startup_test.ko"
sudo bash tests/kernel/run.sh "$PWD/tests/kernel/lifetime_test.ko"
sudo bash tests/kernel/run.sh "$PWD/tests/kernel/pm_test.ko"
```

The IRQ test reproduces the original double-disable startup race, then exercises
the driver's masked IRQ registration and rearming through the real kernel IRQ
core 64 times. It checks that early notifications stay pending until the first
enable, that the controller starts once, and that subsequent notifications
remain deliverable. The wrapper refuses execution outside a VM or when
`/dev/sil6250` exists. This synthetic controller does not test physical GPIO,
ACPI routing, or sensor behavior.

The lifetime test uses a synthetic platform device and no physical sensor.
It checks that removal cannot finish while the last close is still using the
device state. It does not unbind the host device or measure physical sensor
behavior.

## DKMS lifecycle

In a fresh disposable VM without a SIL6250 device or existing SIL6250 DKMS
registrations, install DKMS and headers for two kernels, then run as a regular
user with sudo available:

```sh
bash tests/kernel/dkms-lifecycle.sh kernel-version-1 kernel-version-2
```

This installs real modules inside the VM. It checks repeated installation,
changed sources, automatic selection for a second kernel, preservation of older
sources, and restoration after an injected installation failure. Failure is
injected both after a real replacement installation and after corrupting the
on-disk module; the restored file must match the original hash. It also corrupts
and removes installed files, removes a cached build artifact, and checks repair
when installing the same sources again. Two additional cases kill the installer
with SIGKILL before installation and after an installation followed by a torn
module copy; rerunning the installer must produce a consistent installation.
These controlled process interruptions do not simulate filesystem damage or
prove automatic recovery or continuous availability after a power failure.
The test leaves DKMS state in the disposable VM. Never use the host as this
test environment.

## Temporary memory

Rust uses `zeroize` for owned PSK plans, callback keys, mailbox transmit and
receive buffers, decrypted capture buffers, intermediate image buffers and
parsed features. The native worker clears its
temporary image and feature arrays on normal, cancellation and error exits.
Enrollment arrays reserve their maximum size to avoid leaving copies behind
during growth. Staged service overrides set `LimitCORE=0` and
`CoredumpFilter=0x0`; existing deployments require an explicit update.
These measures do not guarantee that compiler temporaries, external-library
allocations, abrupt process termination or previously written swap are cleared.

## Permissions

Install the build dependencies and Python's dbus and GI modules, then run:

```sh
FPRINTD=/path/to/standard/fprintd tests/run_permissions.sh
```

This builds a separate virtual-device library and runs the actual fprintd
executable on a private D-Bus with a mock authorization service and temporary
storage. It tests denied claims, cross-user access, separation of verification
and enrollment permissions, ownership of a device claim, permission revocation,
and cleanup after a client disconnects during enrollment. It never uses the
system bus or a physical reader. The mock policy must not be installed as a
system service.

## Fuzzing

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
python3 tools/seed_fuzz.py
cargo +nightly fuzz run parsers -- -max_total_time=60 -max_len=131072
cargo +nightly fuzz run gallery -- -max_total_time=60 -max_len=131072
cargo +nightly fuzz run images -- -max_total_time=60 -max_len=5120
```

These targets exercise mailbox and TLS identity parsers, feature and gallery
decoding, prepared gallery ownership, and image processing. Seeds contain
synthetic data only. Keep real biometric images and enrollment data out of the
corpus and crash reports. A bounded fuzz run does not prove the absence of bugs.

## Hardware validation

Use an isolated fprintd instance and a protected copy of enrollment records
before updating a working authentication service. Check registered fingers,
unregistered fingers, repeated placement, cancellation, client disconnect and
service reactivation. Test reboot and suspend separately with the user's consent.
For a new kernel, record the installed module's path, vermagic and srcversion
before reboot; after explicit reboot consent, compare the running kernel and
`/sys/module/sil6250/srcversion`, then repeat genuine and impostor checks.
For suspend/resume, record the same information and functional results before
and after a user-approved cycle. Include cancellation during a pending scan and
subsequent service reactivation. Compilation and VM IRQ tests do not count as
physical suspend, hibernation or new-kernel boot validation.

Record first-attempt and final results separately: one verification can accept
up to three distinct placements. Measure latency from both request and finger
placement, and report timeouts separately. Matching thresholds and retry counts
must remain fixed when comparing performance.

Wrong-finger tests on one reader are functional checks, not a population false
acceptance estimate or a spoof-resistance certification. A wider evaluation
requires consented independent participants, separate enrollment and probe
samples, and a stated number of genuine and impostor comparisons. Do not tune
and evaluate a threshold using the same samples.

Summarize consented trial results without storing raw biometric data in reports:

```sh
python3 tools/summarize_verification.py /protected/path/trials.csv --threshold 5
```

The CSV columns are `trial_id,kind,result,first_result,attempts,latency_ms`.
Use pseudonymous unique trial IDs, `genuine` or `impostor` for kind, and `match`,
`no-match`, `timeout`, `error` or `cancelled` for results. Record the first
placement separately and use zero attempts if no placement was captured.
Latency is measured from the verification request to its final result.
The threshold argument records the threshold used; it does not change it.
The report separates first-placement and final error rates, reports timeouts,
errors and cancellations separately, and gives median/p95 latency by outcome.
FAR/FRR denominators include completed match/no-match comparisons only; review
the other outcome counts alongside them. Wilson intervals assume independent
trials; repeated placements from one person do not establish population rates.
Zero observed false accepts is not proof of zero risk. No trial IDs or images
are included in the generated aggregate report.

## Local Debian packages

```sh
python3 packaging/debian/build.py --maintainer 'Name <email>'
```

The package timestamp uses `SOURCE_DATE_EPOCH` when set, otherwise the current
commit's timestamp. Builds from source archives require an explicit
`--maintainer` and `SOURCE_DATE_EPOCH` because Git metadata is unavailable.

The development package contains private runtime libraries and an override for
standard fprintd; it does not include a replacement fprintd daemon or kernel
module. It conflicts with the legacy daemons. Install the kernel module
separately. Runtime dependencies are calculated from the build host, so build
for each supported distribution release and architecture.

The packaged override is under `/usr/lib/systemd/system`; local overrides in
`/etc` take precedence. Review existing `LD_LIBRARY_PATH` overrides before
installing over a custom deployment. Package removal removes its own override
without leaving a configuration file pointing to removed libraries.

Package scripts only reload systemd unit definitions. They do not restart an
active scan, modify PAM, change enrollment records, or reboot. Idle activation
will use the updated libraries. Keep the previous package for rollback with
the package manager. This builder is for local development; the combined-binary
licensing question in README must be resolved before redistribution.
