#!/bin/bash
# Runs inside the test VM as root: loads the simulated mailbox, starts the
# sensor model, and drives the installed fprintd through /share/scenario.
libdir=$(sed -n 's/^Environment=LD_LIBRARY_PATH=//p' /etc/systemd/system/fprintd.service.d/*.conf)
finger=/run/finger
pass=0
fail=0

note() { echo "    $*"; }
ok() { pass=$((pass + 1)); echo "  PASS $*"; }
bad() { fail=$((fail + 1)); echo "  FAIL $*"; }

use_lib() {
    systemctl stop fprintd.service 2>/dev/null
    mkdir -p "$libdir"
    cp -a "/share/libs/$1/." "$libdir/"
    echo "library: $1 $(sha256sum "$libdir/libsil6250_ffi.so.0" | cut -c1-12)"
}

# Sensor power cycle with the given faults.
sensor() {
    systemctl stop fprintd.service sensorsim.service 2>/dev/null
    systemctl reset-failed 2>/dev/null
    for _ in 1 2 3 4 5 6 7 8; do
        grep -q '^sil6250_sim ' /proc/modules || break
        rmmod sil6250_sim 2>/dev/null || sleep 0.5
    done
    insmod /share/sil6250_sim.ko window_phys=0x10000000 || { bad "module load"; return 1; }
    echo none > "$finger"
    systemd-run -q --unit=sensorsim -p LimitCORE=0 /share/sensorsim run /dev/sil6250-sim "$finger" "$@"
    udevadm settle
    echo "sensor: ${*:-healthy} (uptime $(cut -d. -f1 /proc/uptime)s)"
}

# verify SEED [BUDGET]: touch starts 1 s in; prints match, no-match or an error.
verify() {
    local seed=$1 budget=${2:-15} out
    (sleep 1; echo "tap $seed" > "$finger") &
    out=$(timeout "$budget" fprintd-verify -f right-middle-finger tester 2>&1)
    wait $!
    echo none > "$finger"
    case $out in
        *'verify-match'*) echo match ;;
        *'verify-no-match'*) echo no-match ;;
        *) echo "none: $(tail -n 1 <<<"$out")" ;;
    esac
}

expect() {
    local want=$1 label=$2 start got
    shift 2
    start=$(date +%s%N)
    got=$(verify "$@")
    start=$((($(date +%s%N) - start) / 1000000))
    if [[ $got == "$want" ]]; then ok "$label ($got, $start ms)"; else bad "$label: wanted $want, got $got ($start ms)"; fi
    sleep 0.5
}

# sleep_cycle LABEL [SECONDS]: the lock screen is already asking for a finger
# when the machine goes to sleep; the finger comes after resume.
sleep_cycle() {
    local label=$1 seconds=${2:-3} out after
    out=$(mktemp)
    timeout 60 fprintd-verify -f right-middle-finger tester > "$out" 2>&1 &
    local client=$!
    sleep "$(awk -v r=$RANDOM 'BEGIN {print 0.2 + r / 32768 * 2.5}')"
    echo "@wake $((seconds + 1))"
    systemctl suspend || bad "$label: suspend refused"
    until journalctl -b -q -o cat -u systemd-suspend.service | grep -c 'System returned from sleep' | grep -qx "$((cycles + 1))"; do sleep 0.2; done
    cycles=$((cycles + 1))
    after=$(date +%s%N)
    sleep 1
    echo "tap 1" > "$finger"
    if kill -0 "$client" 2>/dev/null; then
        for _ in $(seq 1 140); do kill -0 "$client" 2>/dev/null || break; sleep 0.1; done
        kill "$client" 2>/dev/null && note "$label: request still pending 15 s after resume"
    fi
    wait "$client" 2>/dev/null
    echo none > "$finger"
    after=$((($(date +%s%N) - after) / 1000000))
    if grep -q verify-match "$out"; then
        ok "$label: request from before sleep matched ($after ms after resume)"
    else
        bad "$label: request from before sleep lost: $(tail -n 1 "$out" | cut -c1-90)"
        sleep 0.5
        expect match "$label: new request after resume" 1
    fi
    rm -f "$out"
    sleep 1
}
cycles=0

until [[ $(systemctl is-active systemd-logind.service) == active ]]; do sleep 0.2; done
# shellcheck disable=SC1091
. /share/scenario
echo "--- sensor log"
journalctl -b -q -o cat -u sensorsim.service | grep -vE '^(poll|image: )|^Started' | sort | uniq -c | tail -n 15
[[ -z ${SHOW_LOG:-} ]] || journalctl -b -q -o short-monotonic -u fprintd -u sensorsim -u systemd-suspend | tail -n "$SHOW_LOG"
echo "--- kernel"
dmesg | grep -E 'sil6250|BUG|WARNING|Oops' | tail -n 8
journalctl -b -q -o cat -u fprintd.service | grep -iE 'failed|error|dumped|killed|undefined' | sort | uniq -c | head
echo "RESULT pass=$pass fail=$fail"
sync
systemctl poweroff --force
