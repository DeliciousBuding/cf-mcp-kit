import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
for (const name of ['basic-mcp-worker', 'd1-mcp-worker']) {
  const source = join(root, 'templates', name);
  const dest = join(root, 'packages/cli/dist/templates', name);
  // Templates are also development workspaces. Ship only scaffold inputs.
  const files = ['.dev.vars.example', 'wrangler.example.jsonc', 'src/index.ts'];
  if (name === 'd1-mcp-worker') files.push('migrations/0001_oauth_and_guards.sql');
  for (const file of files) {
    mkdirSync(dirname(join(dest, file)), { recursive: true });
    copyFileSync(join(source, file), join(dest, file));
  }
  const manifest = JSON.parse(readFileSync(join(source, 'package.json'), 'utf8'));
  const version = manifest.dependencies['@cf-mcp-kit/core'];
  manifest.dependencies['@cf-mcp-kit/core'] =
    `https://github.com/DeliciousBuding/cf-mcp-kit/releases/download/v${version}/cf-mcp-kit-core-${version}.tgz`;
  writeFileSync(join(dest, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
}
