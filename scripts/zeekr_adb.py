#!/usr/bin/env python3
"""Small ADB primitives for an agent-driven, visible-UI Zeekr workflow."""
import argparse
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo

PACKAGE = 'com.zeekrlife.mobile'
EXPECTED_DEVICE = '55c60149'
TZ = ZoneInfo('Asia/Shanghai')
STATES = set('run_start discovered done completed_pending_claim claimed_verified skipped blocked failed pending partial run_end'.split())


def now():
    return datetime.now(TZ)


def run_adb(*args, timeout=15, binary=False):
    try:
        p = subprocess.run(['adb', *map(str, args)], capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise RuntimeError('找不到 adb，请先安装 Android platform-tools')
    except subprocess.TimeoutExpired:
        raise RuntimeError('ADB 超时；动作结果未知。重新发现设备并核实页面，勿盲目重试')
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout).decode(errors='replace').strip()[:1200])
    return p.stdout if binary else p.stdout.decode(errors='replace').strip()


def verified(serial):
    if not serial:
        raise ValueError('需要 --serial；先执行 connect')
    actual = run_adb('-s', serial, 'shell', 'getprop', 'ro.serialno')
    if actual != EXPECTED_DEVICE:
        raise ValueError('设备身份不符；只操作已确认手机，不回退到其他设备')


def foreground(serial):
    out = run_adb('-s', serial, 'shell', 'dumpsys', 'activity', 'activities')
    lines = [line for line in out.splitlines() if re.search(r'mResumedActivity|topResumedActivity', line)]
    return '\n'.join(lines)


def check_app(serial):
    if not re.search(r'\b' + re.escape(PACKAGE) + r'/', foreground(serial)):
        raise ValueError('极氪不在前台；先查看屏幕并启动 App，不在未知页面注入输入')


def private_dir(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def json_write(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    path.chmod(0o600)


def connect(args):
    # Never probe unrelated endpoints: candidates must advertise this paired device.
    devices = run_adb('devices', '-l')
    candidates = []
    for line in devices.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 2 and cols[1] == 'device' and (
                cols[0] == EXPECTED_DEVICE or cols[0].startswith('adb-' + EXPECTED_DEVICE + '-')):
            candidates.append(cols[0])
    mdns = run_adb('mdns', 'services')
    endpoints = []
    for line in mdns.splitlines():
        cols = line.split()
        if len(cols) >= 3 and cols[0].startswith('adb-' + EXPECTED_DEVICE + '-') and cols[1] == '_adb-tls-connect._tcp':
            endpoints.append(cols[2])
    # An explicitly supplied endpoint is also checked against the pinned hardware identity.
    if args.serial:
        candidates.insert(0, args.serial)
    candidates += endpoints
    errors = []
    for serial in dict.fromkeys(candidates):
        try:
            if serial in endpoints or (args.serial == serial and ':' in serial):
                result = run_adb('connect', serial, timeout=10)
                if 'failed' in result.lower() or 'unable' in result.lower():
                    raise RuntimeError(result)
            verified(serial)
            run_adb('-s', serial, 'shell', 'input', 'keyevent', '0')
            return {'serial': serial, 'device': EXPECTED_DEVICE, 'input_permission': True}
        except (RuntimeError, ValueError) as e:
            errors.append(str(e))
            if 'INJECT_EVENTS' in str(e):
                raise RuntimeError('连接正常但输入权限未生效：检查 USB 调试（安全设置），已开启则重启手机后解锁')
    raise RuntimeError('未连接到已确认手机。保持同网络和无线调试开启；必要时提供当前连接地址。' + (' ' + '; '.join(errors) if errors else ''))


def capture(args):
    verified(args.serial)
    folder = private_dir(args.state_dir / 'captures' / now().date().isoformat())
    stem = now().strftime('%H%M%S') + '-' + uuid.uuid4().hex[:8]
    data = run_adb('-s', args.serial, 'exec-out', 'screencap', '-p', binary=True)
    if len(data) < 24 or data[:8] != b'\x89PNG\r\n\x1a\n' or data[12:16] != b'IHDR':
        raise RuntimeError('截图无有效 PNG；不能据此执行动作')
    width, height = struct.unpack('>II', data[16:24])
    screenshot = folder / (stem + '.png')
    screenshot.write_bytes(data)
    screenshot.chmod(0o600)
    result = {'serial': args.serial, 'device': EXPECTED_DEVICE,
              'captured_at': time.time(), 'time': now().isoformat(),
              'image': str(screenshot), 'width': width, 'height': height,
              'foreground': foreground(args.serial)}
    if args.xml:
        remote = '/data/local/tmp/zeekr-' + uuid.uuid4().hex + '.xml'
        try:
            run_adb('-s', args.serial, 'shell', 'uiautomator', 'dump', remote, timeout=25)
            xml = run_adb('-s', args.serial, 'exec-out', 'cat', remote)
            tree = ET.fromstring(xml)
            xml_path = folder / (stem + '.xml')
            xml_path.write_text(xml)
            xml_path.chmod(0o600)
            nodes = []
            for node in tree.iter('node'):
                a = node.attrib
                if a.get('text') or a.get('content-desc'):
                    nodes.append({k: a.get(k, '') for k in ('text', 'content-desc', 'resource-id', 'bounds', 'clickable', 'checked')})
            nodes_path = folder / (stem + '-nodes.json')
            json_write(nodes_path, nodes)
            result.update(xml=str(xml_path), nodes=str(nodes_path))
        except (RuntimeError, ET.ParseError) as e:
            result['xml_warning'] = str(e)
        finally:
            try:
                run_adb('-s', args.serial, 'shell', 'rm', '-f', remote)
            except RuntimeError:
                pass
    manifest = folder / (stem + '.json')
    result['manifest'] = str(manifest)
    json_write(manifest, result)
    return result


def validate_action(snapshot, serial, action, values, current=None):
    if snapshot.get('serial') != serial or snapshot.get('device') != EXPECTED_DEVICE:
        raise ValueError('截图与设备不匹配')
    age = (time.time() if current is None else current) - snapshot.get('captured_at', 0)
    if age < 0 or age > 120 or snapshot.get('used_at'):
        raise ValueError('截图过期或已经用于操作，请重新 capture 并查看')
    if not re.search(r'\b' + re.escape(PACKAGE) + r'/', snapshot.get('foreground', '')):
        raise ValueError('截图不是极氪前台；不在未知页面点击')
    arity = {'tap': 2, 'swipe': 5, 'back': 0}
    if action not in arity or len(values) != arity[action]:
        raise ValueError('tap需x y；swipe需x1 y1 x2 y2 毫秒；back不需要参数')
    points = values[:2] if action == 'tap' else values[:4] if action == 'swipe' else []
    for i, value in enumerate(points):
        limit = snapshot['width'] if i % 2 == 0 else snapshot['height']
        if not 0 <= value < limit:
            raise ValueError('坐标超出截图尺寸')
    if action == 'swipe' and not 50 <= values[4] <= 2000:
        raise ValueError('滑动时长需在50～2000毫秒')


def act(args):
    snapshot = json.loads(args.snapshot.read_text())
    validate_action(snapshot, args.serial, args.action, args.values)
    verified(args.serial)
    check_app(args.serial)
    # Consume before sending: a timeout must not lead to blindly replaying a mutation.
    snapshot['used_at'] = now().isoformat()
    json_write(args.snapshot, snapshot)
    command = ['keyevent', 'KEYCODE_BACK'] if args.action == 'back' else [args.action, *args.values]
    run_adb('-s', args.serial, 'shell', 'input', *command)
    return {'input_sent': True, 'reward_verified': False, 'next': '重新 capture，观察结果后记录状态'}


def record(args):
    data = json.loads(args.file.read_text())
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) and data[k].strip() for k in ('key', 'status', 'note')):
        raise ValueError('记录需要非空字符串 key/status/note')
    if data['status'] not in STATES:
        raise ValueError('未知记录状态')
    data['recorded_at'] = now().isoformat()
    folder = private_dir(args.state_dir / 'runs')
    path = folder / (now().date().isoformat() + '.jsonl')
    raw = (json.dumps(data, ensure_ascii=False) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    return {'recorded': True, 'path': str(path), 'key': data['key'], 'status': data['status']}


def history(args):
    cutoff = now().date() - timedelta(days=args.days - 1)
    events, warnings = [], []
    for path in sorted((args.state_dir / 'runs').glob('*.jsonl')):
        if path.stem < cutoff.isoformat():
            continue
        for index, line in enumerate(path.read_text().splitlines(), 1):
            try:
                events.append(json.loads(line))
            except ValueError:
                warnings.append(f'{path}:{index}: 无效记录行')
    return {'events': events, 'warnings': warnings}


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--serial')
    p.add_argument('--state-dir', type=Path, default=Path.home() / '.codex/skill-state/zeekr-daily-benefits')
    commands = p.add_subparsers(dest='command', required=True)
    commands.add_parser('connect')
    commands.add_parser('launch')
    snap = commands.add_parser('capture')
    snap.add_argument('--xml', action='store_true')
    action = commands.add_parser('act')
    action.add_argument('--snapshot', type=Path, required=True)
    action.add_argument('action', choices=['tap', 'swipe', 'back'])
    action.add_argument('values', type=int, nargs='*')
    rec = commands.add_parser('record')
    rec.add_argument('--file', type=Path, required=True)
    hist = commands.add_parser('history')
    hist.add_argument('--days', type=int, choices=range(1, 367), default=7)
    args = p.parse_args()
    args.state_dir = args.state_dir.expanduser().resolve()
    try:
        if args.command == 'launch':
            verified(args.serial)
            run_adb('-s', args.serial, 'shell', 'input', 'keyevent', 'KEYCODE_WAKEUP')
            run_adb('-s', args.serial, 'shell', 'monkey', '-p', PACKAGE, '-c', 'android.intent.category.LAUNCHER', '1')
            result = {'launched': True, 'next': 'capture 确认前台；如有安全锁屏请用户解锁'}
        else:
            result = globals()[args.command](args)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (RuntimeError, ValueError, OSError) as e:
        print(json.dumps({'error': str(e)}, ensure_ascii=False), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
