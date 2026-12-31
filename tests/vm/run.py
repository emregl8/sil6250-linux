#!/usr/bin/env python3
"""Run fprintd scenarios in a VM against the simulated SIL6250 sensor.

run.py WORK_DIR [NAME ...] [--jobs N]

WORK_DIR holds img/ (build-image.sh), ko/ (simdev), the sensorsim example and
the libraries to compare in libs/old and libs/new. The host must have the
native stack installed: the guest reuses its fprintd drop-in.
A base disk with one finger enrolled through libs/old is created once.
"""

import argparse
import concurrent.futures
import pathlib
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent

ENROLL = """
use_lib {lib}
sensor
echo "tap 1" > "$finger"
timeout 200 fprintd-enroll -f right-middle-finger tester | sort | uniq -c
echo none > "$finger"
sleep 1
expect match "enrolled finger" 1
expect no-match "other finger" 2 25
"""

HEALTHY = """
for i in $(seq 1 5); do expect match "touch $i" 1; done
expect no-match "wrong finger" 2 25
"""

SCENARIOS = {
    "healthy": "use_lib {lib}\nsensor\n" + HEALTHY,
    "login-after-power-on": "use_lib {lib}\nsensor blind=poa\nexpect match 'first login' 1\nexpect match 'second' 1",
    "blind-until-image": """use_lib {lib}
while [[ $(cut -d. -f1 /proc/uptime) -lt 250 ]]; do sleep 1; done
sensor blind=stuck
expect match "first touch" 1
systemctl restart fprintd
expect match "after service restart" 1""",
    "slow-ec": "use_lib {lib}\nsensor delay=25\n" + HEALTHY,
    "one-behind": "use_lib {lib}\nsensor stale=1\n" + HEALTHY + "sensor stale=3\nexpect match 'three behind' 1",
    "lossy": "use_lib {lib}\nsensor drop=40\n" + HEALTHY,
    "killed-service": """use_lib {lib}
sensor
for i in 1 2 3 4 5; do
    timeout 20 fprintd-verify tester > /dev/null 2>&1 & sleep "0.$((i * 17 % 10))"
    systemctl kill -s KILL fprintd; sleep 0.3
    expect match "after kill $i" 1
done""",
    "sleep": """use_lib {lib}
sensor {faults}
for i in 1 2 3 4 5 6; do sleep_cycle "sleep $i"; done
expect no-match "wrong finger after sleep" 2 25""",
}


def variants():
    for lib in ("old", "new"):
        for name in SCENARIOS:
            if name != "sleep":
                yield f"{lib}/{name}", SCENARIOS[name].format(lib=lib)
        for label, faults in (("plain", ""), ("blind", "sleep_blind=1"),
                              ("slow", "sleep_blind=1 sleep_silent=1500 delay=20")):
            yield f"{lib}/sleep-{label}", SCENARIOS["sleep"].format(lib=lib, faults=faults)
    yield "new/enroll", ENROLL.format(lib="new")
    yield "new/enroll-slow", ENROLL.format(lib="new").replace("\nsensor\n", "\nsensor delay=25\n")


def supervise(vm, result, timeout):
    """Press the power button SECONDS after each `@wake SECONDS` line."""
    deadline = time.monotonic() + timeout
    handled, presses = 0, []
    while vm.poll() is None:
        now = time.monotonic()
        if now > deadline:
            vm.kill()
            return
        lines = result.read_text(errors="replace").splitlines() if result.exists() else []
        wakes = [float(line.split()[1]) for line in lines if line.startswith("@wake ") and len(line.split()) == 2]
        presses += [now + seconds for seconds in wakes[handled:]]
        handled = max(handled, len(wakes))
        for press in [p for p in presses if p <= now]:
            presses.remove(press)
            vm.stdin.write("system_powerdown\n")
            vm.stdin.flush()
        time.sleep(0.05)


def boot(work, name, scenario, base, timeout):
    run = work / "runs" / name.replace("/", "_")
    shutil.rmtree(run, ignore_errors=True)
    share = run / "share"
    share.mkdir(parents=True)
    shutil.copytree(work / "libs", share / "libs", symlinks=True)
    for source in (work / "sensorsim", work / "ko/sil6250_sim.ko", HERE / "guest.sh"):
        shutil.copy(source, share)
    (share / "scenario").write_text(scenario)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    subprocess.run(["fakeroot", "sh", "-c", 'chown -R 0:0 "$1"; mke2fs -q -t ext4 -d "$1" "$2" 48M',
                    "-", share, run / "share.img"], check=True, env=env)
    disk = run / "root.qcow2"
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", base, "-F",
                    "raw" if base.suffix == ".img" else "qcow2", disk], check=True)
    kernel = pathlib.Path("/boot/vmlinuz-" + subprocess.check_output(["uname", "-r"], text=True).strip())
    command = [
        "qemu-system-x86_64", "-no-user-config", "-nodefaults", "-machine", "q35,hpet=off", "-accel", "kvm",
        "-cpu", "host", "-smp", "2", "-m", "512", "-display", "none", "-net", "none", "-no-reboot",
        "-kernel", kernel, "-initrd", work / "img/initramfs.gz", "-append",
        "console=ttyS0 loglevel=7 no_console_suspend memmap=4K$0x10000000 mem_sleep_default=s2idle "
        "systemd.unit=simtest.target systemd.mask=systemd-networkd.service panic=-1",
        "-drive", f"file={disk},if=virtio,format=qcow2",
        "-drive", f"file={run / 'share.img'},if=virtio,format=raw,readonly=on",
        "-serial", f"file:{run / 'console.log'}", "-serial", f"file:{run / 'result.log'}",
        "-monitor", "stdio",
    ]
    result = run / "result.log"
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True) as vm:
        supervise(vm, result, timeout)
    text = result.read_text(errors="replace").replace("\r", "") if result.exists() else ""
    if "RESULT" not in text:
        text += "RESULT no result (timeout or crash)\n"
    (run / "share.img").unlink()
    shutil.rmtree(share)
    return disk, text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=pathlib.Path)
    parser.add_argument("names", nargs="*")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    work = args.work.resolve()
    base = work / "img/enrolled.qcow2"
    if not base.exists():
        disk, text = boot(work, "enroll", ENROLL.format(lib="old"), work / "img/base.img", 300)
        print(text, flush=True)
        if "fail=0" not in text:
            sys.exit("enrolment failed")
        shutil.move(disk, base)
    chosen = [(n, s) for n, s in variants() if not args.names or any(w in n for w in args.names)]
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        jobs = {pool.submit(boot, work, n, s, base, 900): n for n, s in chosen}
        for job in concurrent.futures.as_completed(jobs):
            disk, text = job.result()
            disk.unlink()
            bad += "fail=0" not in text
            print(f"=== {jobs[job]}\n{text}", flush=True)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
