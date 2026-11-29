import { defineConfig } from 'vitest/config';
import { resolve } from 'node:path';

export default defineConfig({
  resolve: {
    alias: {
      '@cf-mcp-kit/core': resolve(import.meta.dirname, 'packages/core/src/index.ts'),
      '@cf-mcp-kit/cli': resolve(import.meta.dirname, 'packages/cli/src/index.ts'),
    },
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 30_000,
  },
});
