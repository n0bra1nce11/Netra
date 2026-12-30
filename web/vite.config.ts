import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Everything is served by Netra itself; data: URLs are not needed.
  build: { outDir: 'dist', assetsInlineLimit: 0, sourcemap: false, target: 'es2023' },
  test: { environment: 'jsdom', setupFiles: './src/test/setup.ts', include: ['src/**/*.test.{ts,tsx}'], restoreMocks: true },
});
