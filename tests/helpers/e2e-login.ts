import type { Browser, BrowserContext } from '@playwright/test';

const TRANSIENT_NETWORK_ERROR =
  /ERR_NETWORK_CHANGED|ERR_CONNECTION_RESET|ERR_CONNECTION_REFUSED|ERR_EMPTY_RESPONSE/i;

const MAX_ATTEMPTS = 4;

/**
 * Log into a standalone E2E instance (no shared storageState) and return its
 * context, retrying transient Chromium network errors caused by sibling specs
 * restarting Docker containers (e.g. caddy-slave).
 */
export async function loginContext(
  browser: Browser,
  baseURL: string,
  options?: { setBaseURL?: boolean }
): Promise<BrowserContext> {
  const context = await browser.newContext(options?.setBaseURL ? { baseURL } : undefined);
  try {
    const page = await context.newPage();
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      try {
        await page.goto(`${baseURL}/login`);
        break;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (attempt === MAX_ATTEMPTS || !TRANSIENT_NETWORK_ERROR.test(message)) {
          throw error;
        }
        await page.waitForTimeout(500 * attempt);
      }
    }
    await page.getByRole('textbox', { name: /username/i }).fill('testadmin');
    await page.getByRole('textbox', { name: /password/i }).fill('TestPassword2026!');
    await page.getByRole('button', { name: /sign in/i }).click();
    await page.waitForURL((url) => !url.pathname.includes('/login'), { timeout: 20_000 });
    await page.close();
    return context;
  } catch (error) {
    await context.close().catch(() => {});
    throw error;
  }
}
