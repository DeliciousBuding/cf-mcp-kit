"""Install both starter projects outside the workspace and run them in local workerd."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
VERSION = json.loads((ROOT / 'packages/core/package.json').read_text())['version']
RELEASE = f'https://github.com/DeliciousBuding/cf-mcp-kit/releases/download/v{VERSION}'
NPM = shutil.which('npm.cmd' if os.name == 'nt' else 'npm')
PNPM = shutil.which('pnpm.cmd' if os.name == 'nt' else 'pnpm')
INSTALL = ['install', '--no-audit', '--no-fund']
WORKER_CHECK = """
import assert from 'node:assert/strict';
import { unstable_dev } from 'wrangler';
const worker = await unstable_dev('src/index.ts', {
  local: true, port: 0, ip: '127.0.0.1', config: 'wrangler.jsonc',
  experimental: { disableExperimentalWarning: true, disableDevRegistry: true },
});
try {
  const res = await worker.fetch('/.well-known/oauth-protected-resource/mcp');
  assert.equal(res.status, 200);
  assert.equal((await res.json()).resource_name, process.argv[1]);
  assert.equal((await worker.fetch('/mcp', {method: 'POST'})).status, 401);
} finally {
  await worker.stop();
}
"""

SCOPE_CHECK = """
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import worker, { createRegistry } from './src/index.ts';
const [kind, prefix] = process.argv.slice(1);
const read = `${prefix}:read`, write = `${prefix}:write`;
const { vars } = JSON.parse(readFileSync('wrangler.example.jsonc', 'utf8'));
const metadata = await worker.fetch(new Request(`${vars.PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp`), vars);
assert.equal(metadata.status, 200);
assert.deepEqual((await metadata.json()).scopes_supported, [read, write, 'offline_access']);
const tools = createRegistry().visibleTools({ scopes: [read, write] }, true);
const expected = [['server_status', [read]]];
if (kind === 'basic') expected.push(['echo_note', [write]]);
assert.deepEqual(tools.map(tool => [tool.name, tool.requiredScopes]), expected);
"""


def run(cwd, *args):
    env = {**os.environ, 'WRANGLER_SEND_METRICS': 'false', 'CI': 'true'}
    # npm 11 exports this command-only option to lifecycle scripts. A separate
    # project's install must use its own package-level install-script policy.
    if os.environ.get('npm_lifecycle_event'):
        env = {k: v for k, v in env.items() if k.lower() != 'npm_config_allow_scripts'}
    subprocess.run(args, cwd=cwd, check=True, timeout=240,
                   env=env)


def test_packages(temp, packages, released):
    cli_name = f'cf-mcp-kit-cli-{VERSION}.tgz'
    core_name = f'cf-mcp-kit-core-{VERSION}.tgz'
    if released:
        cli_spec = f'{RELEASE}/{cli_name}'
    else:
        packages.mkdir(exist_ok=True, parents=True)
        for package in ('core', 'cli'):
            run(ROOT, PNPM, '--filter', f'@cf-mcp-kit/{package}', 'pack',
                '--pack-destination', str(packages))
        cli_spec = str(packages / cli_name)

    (temp / 'package.json').write_text('{"private":true}')
    run(temp, NPM, *INSTALL, cli_spec)
    bin_name = 'cf-mcp-kit.cmd' if os.name == 'nt' else 'cf-mcp-kit'
    cli = temp / 'node_modules/.bin' / bin_name
    for kind in ('basic', 'd1'):
        name = f'example-{kind}'
        worker = temp / name
        run(temp, cli, 'init', name, '--template', kind)
        package = worker / 'package.json'
        manifest = json.loads(package.read_text())
        assert manifest['dependencies']['@cf-mcp-kit/core'] == f'{RELEASE}/{core_name}'
        if not released:
            manifest['dependencies']['@cf-mcp-kit/core'] = (packages / core_name).as_uri()
            package.write_text(json.dumps(manifest))
        shutil.copyfile(worker / 'wrangler.example.jsonc', worker / 'wrangler.jsonc')
        run(worker, NPM, *INSTALL)
        # Fixtures share this starter's installed core, exactly as resolved from its tarball.
        for project, prefix, options in [
            (name, 'example', []),
            ('x-notes', 'x-notes', []),
            ('abcdefghijklmnopqrstuvwxyz-notes', 'abcdefghijklmnopqrstuvwxy', []),
            ('x-reports', 'reports_v2', ['--scope', 'reports_v2']),
        ]:
            fixture = worker if project == name else worker / project
            if fixture != worker:
                run(temp, cli, 'init', project, '--template', kind, '--dir', str(fixture), *options)
            run(fixture, 'node', '--experimental-strip-types', '--input-type=module', '-e', SCOPE_CHECK, kind, prefix)
        run(worker, NPM, 'run', 'typecheck')
        if kind == 'd1':
            run(worker, NPM, 'run', 'db:migrate:local')
        run(worker, 'node', '--input-type=module', '-e', WORKER_CHECK, name)
        print(f'{name}: packed install, typecheck and local HTTP passed', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pack-dir', type=Path, help='keep the verified tarballs for release')
    parser.add_argument('--released', action='store_true', help='install public release assets')
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='cf-mcp-packed-') as folder:
        temp = Path(folder).resolve()
        assert temp.parent == Path(tempfile.gettempdir()).resolve()
        test_packages(temp, options.pack_dir.resolve() if options.pack_dir else temp, options.released)
