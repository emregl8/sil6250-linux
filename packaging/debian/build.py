#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def output(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def main():
    repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-root', type=Path, default=repo / 'build/native')
    parser.add_argument('--output', type=Path, default=repo / 'build/packages')
    parser.add_argument('--version', default='0.3.0~dev1')
    parser.add_argument('--maintainer')
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('Build packages as your regular user')
    if not re.fullmatch(r'[0-9][A-Za-z0-9.+~:-]*', args.version):
        parser.error('Invalid Debian version')
    maintainer = args.maintainer
    if maintainer is None:
        name = output('git', '-C', str(repo), 'config', 'user.name')
        email = output('git', '-C', str(repo), 'config', 'user.email')
        maintainer = f'{name} <{email}>'
    if '\n' in maintainer or '\r' in maintainer or not re.fullmatch(r'[^<>]+ <[^<>\s]+@[^<>\s]+>', maintainer):
        parser.error('Set a valid --maintainer "Name <email>"')
    epoch = os.environ.get('SOURCE_DATE_EPOCH')
    if epoch is None:
        try:
            epoch = output('git', '-C', str(repo), 'show', '-s', '--format=%ct', 'HEAD',
                           stderr=subprocess.DEVNULL)
        except (FileNotFoundError, subprocess.CalledProcessError):
            parser.error('Set SOURCE_DATE_EPOCH when building without Git history')
    if not re.fullmatch(r'[0-9]+', epoch):
        parser.error('SOURCE_DATE_EPOCH must be a non-negative integer')
    arch = output('dpkg-architecture', '-qDEB_HOST_ARCH')
    if arch != output('dpkg-architecture', '-qDEB_BUILD_ARCH'):
        parser.error('Cross packaging is not supported; build on the target architecture')
    triplet = output('dpkg-architecture', '-qDEB_HOST_MULTIARCH')
    package = 'sil6250-libfprint'
    args.output.mkdir(parents=True, exist_ok=True)
    destination = args.output.resolve() / f'{package}_{args.version}_{arch}.deb'
    if destination.exists():
        parser.error('Output already exists; choose a new version or output directory')
    with tempfile.TemporaryDirectory(prefix='.sil6250-package-', dir=args.output.resolve()) as temp:
        root = Path(temp)
        debian = root / 'debian'
        debian.mkdir()
        stage = debian / package
        library_path = Path('usr/lib') / triplet / 'sil6250'
        libraries = stage / library_path
        libraries.mkdir(parents=True)
        names = ['libfprint-2.so.2.0.0', 'libsil6250_ffi.so.0']
        for name in names:
            source = args.build_root / 'prefix/lib' / name
            shutil.copyfile(source, libraries / name)
            (libraries / name).chmod(0o644)
        subprocess.run([sys.executable, str(repo / 'tools/check_runtime.py'), str(libraries)],
                       check=True)
        (libraries / 'libfprint-2.so.2').symlink_to('libfprint-2.so.2.0.0')
        dropin = stage / 'usr/lib/systemd/system/fprintd.service.d/60-sil6250.conf'
        dropin.parent.mkdir(parents=True)
        dropin.write_text(
            '[Service]\n'
            'Environment=LD_LIBRARY_PATH=/' + str(library_path) + '\n'
            'Environment=LD_BIND_NOW=1\n'
            'Environment=SIL6250_PSK_MODE=provision\n'
            'NoNewPrivileges=yes\n'
            'MemoryDenyWriteExecute=yes\n'
            'ProtectSystem=strict\n'
            'ProtectHome=yes\n'
            'PrivateTmp=yes\n'
            'PrivateMounts=yes\n'
            'PrivateIPC=yes\n'
            'KeyringMode=private\n'
            'DevicePolicy=closed\n'
            'DeviceAllow=/dev/sil6250 rw\n'
            'CapabilityBoundingSet=\n'
            'AmbientCapabilities=\n'
            'ProtectKernelTunables=yes\n'
            'ProtectKernelModules=yes\n'
            'ProtectKernelLogs=yes\n'
            'ProtectControlGroups=yes\n'
            'ProtectClock=yes\n'
            'ProtectProc=invisible\n'
            'ProcSubset=pid\n'
            'ProtectHostname=yes\n'
            'RestrictNamespaces=yes\n'
            'RestrictRealtime=yes\n'
            'RestrictSUIDSGID=yes\n'
            'LockPersonality=yes\n'
            'SystemCallArchitectures=native\n'
            'SystemCallFilter=~@privileged @resources\n'
            'RestrictAddressFamilies=AF_UNIX AF_NETLINK\n'
            'IPAddressDeny=any\n'
            'UMask=0077\n'
            'LimitCORE=0\n'
            'CoredumpFilter=0x0\n'
        )
        units = stage / 'usr/lib/systemd/system'
        shutil.copyfile(repo / 'packaging/systemd/sil6250-sleep.service', units / 'sil6250-sleep.service')
        (units / 'sleep.target.wants').mkdir()
        (units / 'sleep.target.wants/sil6250-sleep.service').symlink_to('../sil6250-sleep.service')
        apparmor = stage / 'etc/apparmor.d/usr.libexec.fprintd'
        apparmor.parent.mkdir(parents=True)
        apparmor_template = (repo / 'packaging/apparmor/usr.libexec.fprintd.in').read_text()
        apparmor.write_text(apparmor_template.replace('@LIBRARY_DIR@', '/' + str(library_path)))
        docs = stage / 'usr/share/doc' / package
        docs.mkdir(parents=True)
        shutil.copyfile(repo / 'LICENSE', docs / 'LICENSE')
        (docs / 'NOTICE').write_text(
            'SIL6250 core sources retain GPL-2.0 notices; the C interface and\n'
            'libfprint driver are LGPL-2.1-or-later. Root LICENSE contains LGPL-2.1.\n'
            'Dependencies retain their respective licenses. Combined-binary\n'
            'redistribution permissions require clarification; this development\n'
            'package does not grant a license exception. See repository README.\n')
        (docs / 'build-info').write_text('libfprint=' + (repo / 'integrations/libfprint/revision').read_text() +
            ''.join(hashlib.sha256((libraries / name).read_bytes()).hexdigest() + '  ' + name + '\n'
                    for name in names))
        (debian / 'control').write_text('Source: ' + package + '\n\nPackage: ' + package +
                                       '\nArchitecture: any\nDescription: SIL6250 libfprint driver\n')
        (debian / 'shlibs.local').write_text('libsil6250_ffi 0 ' + package + ' (= ' + args.version + ')\n')
        dependencies = output('dpkg-shlibdeps', '-O', '-x' + package, '-l' + str(libraries),
                              *[str(libraries / name) for name in names], cwd=root)
        if not dependencies.startswith('shlibs:Depends='):
            raise RuntimeError('Could not determine runtime dependencies')
        metadata = stage / 'DEBIAN'
        metadata.mkdir()
        (metadata / 'control').write_text(
            f'Package: {package}\nVersion: {args.version}\nArchitecture: {arch}\n'
            f'Maintainer: {maintainer}\nSection: admin\nPriority: optional\n'
            'Depends: fprintd (>= 1.94), ' + dependencies.split('=', 1)[1] + '\n'
            'Suggests: sil6250-dkms\nConflicts: open-fprintd, sil6250d\n'
            'Description: Native SIL6250 driver for standard fprintd\n'
            ' Private libfprint runtime and SIL6250 capture engine.\n'
            ' Existing enrollment records and PAM configuration are preserved.\n')
        (metadata / 'conffiles').write_text('/etc/apparmor.d/usr.libexec.fprintd\n')
        postinst = (
            '#!/bin/sh\nset -eu\n'
            'if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n'
            '    systemctl daemon-reload\nfi\n'
            'if [ "${1:-}" = configure ] && [ -f /etc/apparmor.d/usr.libexec.fprintd ]; then\n'
            '    if command -v aa-enabled >/dev/null 2>&1 && aa-enabled --quiet 2>/dev/null; then\n'
            '        apparmor_parser -r -T -W /etc/apparmor.d/usr.libexec.fprintd || true\n'
            '    fi\nfi\n'
        )
        postrm = (
            '#!/bin/sh\nset -eu\n'
            'if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n'
            '    systemctl daemon-reload\nfi\n'
            'if [ "${1:-}" = purge ] && [ ! -e /etc/apparmor.d/usr.libexec.fprintd ]; then\n'
            '    rm -f /etc/apparmor.d/disable/usr.libexec.fprintd || true\n'
            '    rm -f /etc/apparmor.d/force-complain/usr.libexec.fprintd || true\n'
            '    rm -f /etc/apparmor.d/local/usr.libexec.fprintd || true\n'
            '    rm -f /var/cache/apparmor/*/usr.libexec.fprintd || true\n'
            '    if command -v aa-enabled >/dev/null 2>&1 && aa-enabled --quiet 2>/dev/null; then\n'
            "        printf 'profile fprintd {}\\n' | apparmor_parser -R 2>/dev/null || true\n"
            '    fi\nfi\n'
        )
        for name, script in [('postinst', postinst), ('postrm', postrm)]:
            (metadata / name).write_text(script)
            (metadata / name).chmod(0o755)
        for path in [stage, *stage.rglob('*')]:
            if not path.is_symlink():
                executable = path.parent == metadata and path.name in {'postinst', 'postrm'}
                path.chmod(0o755 if path.is_dir() or executable else 0o644)
        env = os.environ.copy()
        env['SOURCE_DATE_EPOCH'] = epoch
        archive = root / 'result.deb'
        subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(stage), str(archive)],
                       check=True, env=env)
        os.link(archive, destination)
    print(destination)


if __name__ == '__main__':
    main()
