import { defineConfig, devices } from '@playwright/test';
import base from './playwright.config';

export default defineConfig({
  ...base,
  testMatch: 'mail-pqc.spec.ts',
  projects: [
    { name: 'chromium-desktop', use: { ...devices['Desktop Chrome'], launchOptions: base.projects?.[0].use?.launchOptions } },
    { name: 'chromium-android-emulated', use: { ...devices['Pixel 7'], launchOptions: base.projects?.[0].use?.launchOptions } },
    { name: 'firefox-desktop', use: { ...devices['Desktop Firefox'] } },
    { name: 'webkit-ios-emulated', use: { ...devices['iPhone 13'] } },
  ],
});
