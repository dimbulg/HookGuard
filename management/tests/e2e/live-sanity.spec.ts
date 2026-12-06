import { expect, test } from '@playwright/test';
import { expectNoSeriousA11yIssues, loginAsAdmin } from './helpers';

test('live management sanity without API mocking', async ({ page }) => {
  await loginAsAdmin(page);

  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole('heading', { name: /Delivery Control Plane/i })).toBeVisible();
  await expectNoSeriousA11yIssues(page);

  await page.getByRole('link', { name: /Open DLQ inbox/i }).first().click();
  await expect(page).toHaveURL(/\/dlq$/);
  await expect(page.getByRole('heading', { name: /DLQ Inbox/i })).toBeVisible();
  await expectNoSeriousA11yIssues(page);

  await page.goto('/');
  await expect(page.getByRole('button', { name: /sign out/i })).toBeVisible();
});
