import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';

const ROOT = resolve(import.meta.dirname, '../..');
const MAX_GZIP_BYTES = 25 * 1024; // 25 KiB hard ceiling

export function assertZeroRuntimeDependencies(pkg: {
  name?: string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}): void {
  const deps = Object.keys(pkg.dependencies ?? {});
  const optDeps = Object.keys(pkg.optionalDependencies ?? {});
  if (deps.length > 0 || optDeps.length > 0) {
    throw new Error(
      `${pkg.name ?? 'package'} must remain zero-runtime-dependency, found: ${[...deps, ...optDeps].join(', ')}`,
    );
  }
}

export async function measureGzippedBundleBytes(entryPoint: string): Promise<{
  minifiedBytes: number;
  gzipBytes: number;
}> {
  const res = await build({
    entryPoints: [entryPoint],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2023',
    minify: true,
    write: false,
    alias: {
      '@cf-mcp-kit/core': resolve(ROOT, 'packages/core/src/index.ts'),
    },
  });
  const contents = res.outputFiles[0]?.contents;
  if (!contents) {
    throw new Error(`esbuild produced no output for ${entryPoint}`);
  }
  return {
    minifiedBytes: contents.byteLength,
    gzipBytes: gzipSync(contents).byteLength,
  };
}

export function assertBundleBudget(label: string, gzipBytes: number, maxBytes = MAX_GZIP_BYTES): void {
  if (gzipBytes >= maxBytes) {
    throw new Error(
      `${label} gzipped bundle size (${gzipBytes} bytes / ${(gzipBytes / 1024).toFixed(2)} KiB) exceeded budget (< ${(maxBytes / 1024).toFixed(2)} KiB)`,
    );
  }
}

describe('Zero-dependency & bundle footprint guards', () => {
  it('enforces zero runtime dependencies in packages/core/package.json and source imports', () => {
    const pkgPath = resolve(ROOT, 'packages/core/package.json');
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as {
      name?: string;
      dependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
    };
    assertZeroRuntimeDependencies(pkg);

    // Also guard against accidental bare-specifier imports in packages/core/src
    const srcDir = resolve(ROOT, 'packages/core/src');
    const importRe = /(?:import|export)\s+[^'"]*?\s+from\s+['"]([^'"]+)['"]/g;
    for (const entry of readdirSync(srcDir)) {
      if (!entry.endsWith('.ts')) continue;
      const source = readFileSync(join(srcDir, entry), 'utf8');
      let match: RegExpExecArray | null;
      while ((match = importRe.exec(source)) !== null) {
        const specifier = match[1]!;
        expect(specifier.startsWith('./') || specifier.startsWith('../')).toBe(true);
      }
    }
  });

  it('keeps @cf-mcp-kit/core and starter templates strictly under 25 KiB gzipped', async () => {
    const targets: Array<[string, string]> = [
      ['@cf-mcp-kit/core', resolve(ROOT, 'packages/core/src/index.ts')],
      ['templates/basic-mcp-worker', resolve(ROOT, 'templates/basic-mcp-worker/src/index.ts')],
      ['templates/d1-mcp-worker', resolve(ROOT, 'templates/d1-mcp-worker/src/index.ts')],
    ];

    for (const [label, entry] of targets) {
      const { gzipBytes } = await measureGzippedBundleBytes(entry);
      assertBundleBudget(label, gzipBytes, MAX_GZIP_BYTES);
    }
  });

  it('red/break self-check: guards reject added runtime dependencies and over-budget bundles', () => {
    expect(() =>
      assertZeroRuntimeDependencies({
        name: '@cf-mcp-kit/core',
        dependencies: { jose: '^6.0.0' },
      }),
    ).toThrow(/zero-runtime-dependency/);

    expect(() =>
      assertZeroRuntimeDependencies({
        name: '@cf-mcp-kit/core',
        optionalDependencies: { zod: '^4.0.0' },
      }),
    ).toThrow(/zero-runtime-dependency/);

    expect(() => assertBundleBudget('bloated-bundle', 26 * 1024, MAX_GZIP_BYTES)).toThrow(
      /exceeded budget/,
    );
    expect(() => assertBundleBudget('boundary-bundle', MAX_GZIP_BYTES, MAX_GZIP_BYTES)).toThrow(
      /exceeded budget/,
    );
  });
});
