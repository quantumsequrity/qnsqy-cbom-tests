import { defineConfig } from '@playwright/test';

export default defineConfig({ testDir: './tests/strict-server', workers: 1, retries: 0, reporter: 'list' });
