"""Build only this device with freshly generated synthetic secrets.

Never reads a source secrets.yaml, connects to hardware or uploads firmware.
"""
from pathlib import Path
import argparse
import base64
import os
import secrets
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[1]
ROOT = Path('/home/corrin/esphome-build')
ESPHOME = Path('/home/corrin/esphome-venv/bin/esphome')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--validate-only', action='store_true')
    parser.add_argument('--config', type=Path)
    args = parser.parse_args()
    target = Path(tempfile.mkdtemp(prefix='sense-owner-offline-', dir=ROOT))
    yaml = target / 'spare_bedroom_sense.yaml'
    shutil.copyfile(args.config or SOURCE / 'spare_bedroom_sense.yaml', yaml)
    api_block = yaml.read_text().split('api:', 1)[1].split('\nota:', 1)[0]
    for action in ('provision_sense_owner', 'change_sense_access'):
        body = api_block.split('- action: ' + action, 1)[1].split('- action:', 1)[0]
        auth = body.index('bool authorized = id(sense).authorize_admin(')
        arm = body.index('if (authorized) id(sense).arm_owner_operation();')
        request = body.index('if (authorized) id(sense).request_')
        if not auth < arm < request:
            raise RuntimeError('Owner operations require an authenticated admin request')
    shutil.copytree(SOURCE / 'components' / 'schlage_sense', target / 'components' / 'schlage_sense')
    secret_path = target / 'secrets.yaml'
    with secret_path.open('x') as output:
        os.chmod(secret_path, 0o600)
        output.write('sense_admin_token: ' + secrets.token_hex(32) + '\n')
        output.write('sense_api_key: ' + base64.b64encode(secrets.token_bytes(32)).decode() + '\n')
        output.write('sense_ota_password: ' + secrets.token_hex(24) + '\n')
        output.write('sense_ap_password: ' + secrets.token_hex(16) + '\n')
    env = dict(os.environ)
    env.pop('ESPHOME_BUILD_PATH', None)
    log_path = target / 'build.log'
    with log_path.open('w') as log:
        result = subprocess.run([str(ESPHOME), 'config' if args.validate_only else 'compile', str(yaml)], env=env, stdout=log, stderr=subprocess.STDOUT)
    print('Isolated offline build:', target)
    print('Build log:', log_path)
    if result.returncode:
        # Config/build diagnostics may include synthetic values; keep them in the isolated log.
        raise SystemExit(result.returncode)
    lines = log_path.read_text().replace('\r', '\n').splitlines()
    for line in lines:
        if line.startswith(('RAM:', 'Flash:', 'INFO Successfully compiled')):
            print(line)
    # All mutations below apply to copies containing synthetic keys only.
    config = yaml.read_text()
    checks = [
        ('plaintext', config.replace('  encryption:\n    key: !secret sense_api_key\n', ''), 'requires api.encryption.key'),
        ('ota', config.replace('    password: !secret sense_ota_password\n', ''), 'requires an ESPHome OTA password'),
        ('ap', config.replace('    password: !secret sense_ap_password\n', ''), 'requires a protected recovery AP'),
        ('logger', config.replace('  level: INFO', '  level: DEBUG'), 'requires INFO or lower'),
        ('clock', config.replace('platform: homeassistant', 'platform: sntp'), 'time must come from Home Assistant'),
    ]
    for name, text, reason in checks:
        path = target / ('invalid_' + name + '.yaml')
        path.write_text(text)
        outcome = subprocess.run([str(ESPHOME), 'config', str(path)], env=env, capture_output=True, text=True)
        if outcome.returncode == 0 or reason not in outcome.stdout + outcome.stderr:
            raise RuntimeError('security config rejection failed: ' + name)
    print('PASS: plaintext API, missing OTA/AP passwords, non-HA time and unsafe logging are rejected')
    print('Synthetic artifact only; production builds require the local ignored secrets.yaml.')

if __name__ == '__main__':
    main()
