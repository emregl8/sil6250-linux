#!/usr/bin/env bash
# Build the test VM's root disk and initramfs from the host's installed Debian
# packages. No root, no network, and no host account or user data.
# Usage: build-image.sh OUTPUT_DIR
set -euo pipefail

out=$(realpath -m -- "${1:?output directory}")
kernel=${KERNEL:-$(uname -r)}
seeds=(systemd udev dbus polkitd fprintd bash coreutils util-linux mount kmod grep sed procps login passwd mawk libpam-runtime libpam-modules)
export PATH="$PATH:/usr/sbin:/sbin"
root=$out/root
rm -rf -- "$root" "$out/initramfs"
mkdir -p -- "$root"/{etc,var/lib,run,proc,sys,dev,tmp,root,home/tester,usr/{bin,sbin,lib,lib64}} "$out/initramfs"
for name in bin sbin lib lib64; do ln -s "usr/$name" "$root/$name"; done

python3 -I - "${seeds[@]}" > "$out/packages" <<'PY'
import re, subprocess, sys
fields = '${Package}\x1f${Provides}\x1f${Pre-Depends}, ${Depends}\x1f${db:Status-Status}\x1e'
raw = subprocess.run(['dpkg-query', '-W', '-f', fields], check=True, capture_output=True, text=True).stdout
depends, provider = {}, {}
for record in raw.split('\x1e'):
    if not record:
        continue
    name, provides, needs, status = record.split('\x1f')
    if status != 'installed':
        continue
    depends[name] = [re.split(r'[\s:(]', d.strip())[0] for g in needs.split(',') if g.strip(' ,') for d in g.split('|')]
    for item in provides.split(','):
        if item.strip():
            provider.setdefault(item.split()[0], name)
todo, seen = sys.argv[1:], set()
while todo:
    name = todo.pop()
    name = name if name in depends else provider.get(name)
    if name and name not in seen:
        seen.add(name)
        todo += depends[name]
print('\n'.join(sorted(seen)))
PY
xargs dpkg -L < "$out/packages" 2>/dev/null | sort -u \
    | grep -E '^/(etc|usr|lib|lib64|bin|sbin)/' \
    | grep -vE '^/usr/share/(doc|man|info|locale|lintian|i18n|icons|bash-completion|zsh)/' \
    | sed -E 's#^/(bin|sbin|lib|lib64)/#/usr/\1/#' | sort -u > "$out/files"
while IFS= read -r path; do
    if [[ ( -f $path || -L $path ) && -r $path ]]; then printf '%s\0' "${path#/}"; fi
done < "$out/files" > "$out/files.readable"
tar -C / --null --no-recursion -T "$out/files.readable" -cf - | tar -C "$root" -xf -
cp -a /etc/ld.so.conf /etc/ld.so.conf.d /etc/alternatives "$root/etc/"
ln -sf mawk "$root/usr/bin/awk"
ldconfig -r "$root" 2>/dev/null || true

# Fresh identity: system accounts only, plus a passwordless test user.
awk -F: '$3 < 1000 || $1 == "nobody"' /etc/passwd > "$root/etc/passwd"
awk -F: '$3 < 1000 || $1 == "nogroup" {print $1 FS "x" FS $3 FS}' /etc/group > "$root/etc/group"
echo 'tester:x:1000:1000::/home/tester:/bin/bash' >> "$root/etc/passwd"
echo 'tester:x:1000:' >> "$root/etc/group"
awk -F: '{print $1 ":*:20000:0:99999:7:::"}' "$root/etc/passwd" > "$root/etc/shadow"
echo simvm > "$root/etc/hostname"
echo 'passwd: files
group: files
hosts: files' > "$root/etc/nsswitch.conf"
printf '%032d\n' 6250 > "$root/etc/machine-id"
printf '[storage]\ntype=file\n' > "$root/etc/fprintd.conf"
rm -rf -- "$root"/etc/systemd/system/*.wants
mkdir -p "$root/etc/systemd/logind.conf.d"
printf '[Login]\nHandlePowerKey=ignore\n' > "$root/etc/systemd/logind.conf.d/simtest.conf"

units=$root/etc/systemd/system
mkdir -p -- "$units"
cp -r /etc/systemd/system/fprintd.service.d "$units/"
cat > "$units/simtest.target" <<'U'
[Unit]
Requires=basic.target dbus.service
After=basic.target dbus.service
Wants=simtest.service systemd-logind.service
AllowIsolate=yes
U
cat > "$units/simtest.service" <<'U'
[Unit]
After=basic.target dbus.service systemd-logind.service
[Service]
Type=oneshot
ExecStart=/bin/bash /share/guest.sh
StandardOutput=file:/dev/ttyS1
StandardError=file:/dev/ttyS1
TimeoutStartSec=infinity
U
cat > "$units/share.mount" <<'U'
[Unit]
Before=basic.target
[Mount]
What=/dev/vdb
Where=/share
Type=ext4
Options=ro
U
mkdir -p "$units/basic.target.wants" "$root/share"
ln -s ../share.mount "$units/basic.target.wants/share.mount"
for unit in systemd-networkd systemd-resolved systemd-timesyncd systemd-firstboot systemd-homed e2scrub_reap; do
    ln -sf /dev/null "$units/$unit.service"
done

moddir=/lib/modules/$kernel/kernel
for name in ext4 virtio_blk button; do
    modprobe -S "$kernel" --show-depends "$name" 2>/dev/null | awk '$1 == "insmod" {print $2}'
done | awk '!seen[$0]++' > "$out/modules"
init=$out/initramfs
mkdir -p "$init"/{bin,lib,lib64,modules,proc,dev,sys,root}
cp -L /usr/bin/busybox "$init/bin/"
ldd /usr/bin/busybox | grep -oE '/[^ ]+' | while read -r lib; do cp -L "$lib" "$init${lib%/*}/" 2>/dev/null || { mkdir -p "$init${lib%/*}"; cp -L "$lib" "$init${lib%/*}/"; }; done
i=10
while read -r module; do
    case $module in
        *.xz) xz -dc "$module" > "$init/modules/$i.ko" ;;
        *) cp "$module" "$init/modules/$i.ko" ;;
    esac
    i=$((i + 1))
done < "$out/modules"
cat > "$init/init" <<'I'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t devtmpfs dev /dev
for m in /modules/*.ko; do /bin/busybox insmod $m; done
while ! [ -b /dev/vda ]; do /bin/busybox sleep 0.1; done
/bin/busybox mount -t ext4 /dev/vda /root || exec /bin/busybox sh
/bin/busybox umount /proc
exec /bin/busybox switch_root /root /usr/lib/systemd/systemd
I
chmod 755 "$init/init"
(cd "$init" && find . | cpio -o -H newc -R 0:0 --quiet | gzip -1) > "$out/initramfs.gz"

helper=usr/lib/dbus-1.0/dbus-daemon-launch-helper
bus_gid=$(getent group messagebus | cut -d: -f3)
polkit_uid=$(id -u polkitd)
fakeroot bash -c '
    set -e; cd "$1"; chown -R 0:0 .; chown -R 1000:1000 home/tester; chmod 1777 tmp
    chown 0:"$2" "$3"; chmod 4754 "$3"
    mkdir -p etc/polkit-1/rules.d; chown 0:"$4" etc/polkit-1/rules.d
    chmod 600 etc/shadow
    rm -f "$5"; mke2fs -q -t ext4 -d . -L root "$5" 1500M
' -- "$root" "$bus_gid" "$helper" "$polkit_uid" "$out/base.img"
echo "packages=$(wc -l < "$out/packages") files=$(tr -cd '\0' < "$out/files.readable" | wc -c) size=$(du -sh "$root" | cut -f1) modules=$(tr '\n' ' ' < "$out/modules")"
