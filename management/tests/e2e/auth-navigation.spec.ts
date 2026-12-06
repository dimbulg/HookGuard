import { expect, test } from '@playwright/test';
import { expectNoSeriousA11yIssues, loginAsAdmin, mockManagementApis } from './helpers';

test('login, route navigation, and logout flow', async ({ page }) => {
  await mockManagementApis(page);
  await loginAsAdmin(page);

  await expect(page.getByRole('heading', { name: /Delivery Control Plane/i })).toBeVisible();
  await expectNoSeriousA11yIssues(page);

  await page.getByRole('link', { name: /DLQ Inbox/i }).first().click();
  await expect(page).toHaveURL(/\/dlq$/);
  await expect(page.getByRole('heading', { name: 'DLQ Inbox' })).toBeVisible();
  await expectNoSeriousA11yIssues(page);

  await page.getByRole('link', { name: /Audit Trail/i }).first().click();
  await expect(page).toHaveURL(/\/audit$/);
  await expect(page.getByRole('heading', { name: 'Audit Trail' })).toBeVisible();
  await expectNoSeriousA11yIssues(page);

  await page.getByRole('button', { name: /sign out/i }).click();
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
});
