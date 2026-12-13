"""Boot the built USB image or ISO under x64 UEFI with only a synthetic fixture.

This test never attaches physical devices, host paths as writable drives, or a
network adapter. Inspect the final PNG/PPM for the scan summary. QMP uses the
child's stdio, and the writable firmware vars belong to this run only.
"""
import argparse
import hashlib
import json
from pathlib import Path
import queue
import shutil
import subprocess
import threading
import time


def snapshot(folder):
    result = {}
    for p in sorted(folder.rglob('*')):
        if p.is_symlink() or getattr(p, 'is_junction', lambda: False)():
            raise SystemExit(f'Refusing a linked fixture path: {p}')
        if p.is_file():
            with p.open('rb') as f:
                result[p.relative_to(folder).as_posix()] = hashlib.file_digest(f, 'sha256').hexdigest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    media = parser.add_mutually_exclusive_group(required=True)
    media.add_argument('--iso', type=Path)
    media.add_argument('--boot-raw', type=Path)
    parser.add_argument('--run-dir', required=True, type=Path)
    parser.add_argument('--fixture-folder', type=Path,
                        help='Synthetic generated target-volume tree only; attached read-only')
    parser.add_argument('--fixture-raw', type=Path,
                        help='Synthetic generated raw fixture disk image only; attached read-only')
    parser.add_argument('--qemu-dir', type=Path, default=Path(r'C:\Program Files\qemu'))
    parser.add_argument('--seconds', type=int, default=300)
    a = parser.parse_args()
    if a.fixture_folder and a.fixture_raw:
        parser.error('Use at most one fixture source')
    if not 20 <= a.seconds <= 600:
        parser.error('--seconds must be 20..600')
    source_media = (a.iso or a.boot_raw).resolve(strict=True)
    run = a.run_dir.absolute()
    if a.iso and (not source_media.is_file() or source_media.suffix.lower() != '.iso'):
        parser.error('--iso must be a local ISO file')
    if a.boot_raw and (not source_media.is_file() or source_media.suffix.lower() not in ('.img', '.raw')):
        parser.error('--boot-raw must be a local raw disk image file')
    fixture = None
    raw = None
    if a.fixture_folder:
        fixture = a.fixture_folder.resolve(strict=True)
        if not (fixture / 'Windows' / 'System32' / 'config' / 'SYSTEM').is_file():
            parser.error('--fixture-folder must be a generated offline test fixture')
        if fixture == Path(fixture.anchor) or fixture.name != 'target-volume' or not (fixture.parent / 'efi-root').is_dir():
            parser.error('Only the synthetic fixture layout is accepted; do not pass a real Windows volume')
    if a.fixture_raw:
        raw = a.fixture_raw.resolve(strict=True)
        if not raw.is_file() or raw.suffix.lower() not in ('.raw', '.img'):
            parser.error('--fixture-raw must be a regular raw disk image file')
    paths = [p for p in (source_media,run,fixture,raw,a.qemu_dir) if p]
    if any(not p.drive or p.anchor.startswith('\\\\') or ',' in str(p) for p in paths):
        parser.error('Use local drive-letter file paths without commas')
    if fixture and (run == fixture or fixture in run.parents):
        parser.error('Run directory must be outside the fixture')
    check = snapshot(fixture) if fixture else None
    if raw:
        with raw.open('rb') as file:
            check = hashlib.file_digest(file, 'sha256').hexdigest()
    run.mkdir(parents=True, exist_ok=False)
    qemu = a.qemu_dir / 'qemu-system-x86_64.exe'
    firmware = a.qemu_dir / 'share'
    code = firmware / 'edk2-x86_64-code.fd'
    varcopy = run / 'ovmf-vars.fd'
    shutil.copyfile(firmware / 'edk2-i386-vars.fd', varcopy)
    argv = [str(qemu), '-machine', 'q35', '-accel', 'tcg,thread=multi', '-cpu', 'max',
            '-smp', '4', '-m', '3072', '-nic', 'none', '-display', 'none', '-qmp', 'stdio',
            '-monitor', 'none', '-serial', f'file:{run.as_posix()}/guest-serial.log', '-no-reboot',
            '-drive', f'if=pflash,format=raw,readonly=on,file={code.as_posix()}',
            '-drive', f'if=pflash,format=raw,file={varcopy.as_posix()}']
    if not a.iso or fixture or raw:
        argv.extend(['-device', 'qemu-xhci,id=auditusb'])
    if a.iso:
        argv.extend(['-drive', f'if=none,id=bootcd,media=cdrom,format=raw,readonly=on,file={source_media.as_posix()}',
                     '-device', 'ide-cd,bus=ide.0,drive=bootcd,bootindex=1'])
    else:
        usb_source = source_media.as_posix()
        argv.extend(['-drive', f'if=none,id=bootusb,format=raw,readonly=on,file={usb_source}', '-device',
                     'usb-storage,bus=auditusb.0,drive=bootusb,removable=true,bootindex=1'])
    if fixture or raw:
        source = 'fat:ro:' + fixture.as_posix() if fixture else raw.as_posix()
        argv.extend(['-drive', f'if=none,id=fixture,format=raw,readonly=on,file={source}', '-device',
                     'usb-storage,bus=auditusb.0,drive=fixture,removable=true'])
    with (run / 'argv.json').open('w', encoding='utf-8') as f:
        json.dump(argv, f, indent=2)
    start = time.monotonic()
    with (run / 'qemu-stderr.log').open('wb') as err, (run / 'qmp.jsonl').open('w', encoding='utf-8') as log:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                             encoding='utf-8', errors='replace')
        replies = queue.Queue()

        def reader():
            for line in p.stdout:
                log.write(line)
                log.flush()
                try:
                    replies.put(json.loads(line))
                except ValueError:
                    pass
            replies.put(None)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        next_id = 0

        def command(name, **arguments):
            nonlocal next_id
            next_id += 1
            p.stdin.write(json.dumps({'execute': name, 'arguments': arguments, 'id': next_id}) + '\n')
            p.stdin.flush()
            while True:
                answer = replies.get(timeout=30)
                if answer is None:
                    raise RuntimeError('QEMU quit; see qemu-stderr.log.')
                if answer.get('id') == next_id:
                    if 'error' in answer:
                        raise RuntimeError(answer['error'])
                    return answer.get('return')

        try:
            greeting = replies.get(timeout=25)
            if not greeting or 'QMP' not in greeting:
                raise RuntimeError('QMP did not start; see qemu-stderr.log.')
            command('qmp_capabilities')
            print('UEFI VM running; no guest NIC or physical disks.', flush=True)
            delay = min(a.seconds, 12)
            while True:
                time.sleep(max(0, min(delay, a.seconds) - (time.monotonic() - start)))
                elapsed = int(time.monotonic() - start)
                try:
                    command('screendump', filename=(run / f'screen-{elapsed:03d}.png').as_posix(), format='png')
                except RuntimeError:
                    command('screendump', filename=(run / f'screen-{elapsed:03d}.ppm').as_posix())
                print(f'Saved display at {elapsed}s', flush=True)
                if elapsed >= a.seconds or (run / 'stop').exists():
                    break
                delay = max(elapsed + 1, min(a.seconds, delay + 12))
            command('quit')
            p.wait(timeout=15)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            thread.join(timeout=5)
    if fixture and snapshot(fixture) != check:
        raise SystemExit('FAIL: synthetic source files changed')
    if raw:
        with raw.open('rb') as file:
            if hashlib.file_digest(file, 'sha256').hexdigest() != check:
                raise SystemExit('FAIL: synthetic source disk changed')
    if fixture or raw:
        print('Synthetic source hash(es) unchanged.', flush=True)
    print('Inspect the captured display for scan completion and fixture findings.', flush=True)


if __name__ == '__main__':
    main()
