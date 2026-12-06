import { expect, test } from '@playwright/test';
import { expectNoSeriousA11yIssues, loginAsAdmin, mockManagementApis } from './helpers';

test('DLQ triage supports bulk selection and replay', async ({ page }) => {
  await mockManagementApis(page);
  page.on('dialog', (dialog) => dialog.accept());
  await loginAsAdmin(page);

  await page.goto('/dlq');
  await expect(page).toHaveURL(/\/dlq$/);
  await expect(page.getByRole('heading', { name: 'DLQ Inbox' })).toBeVisible();
  await expect(
    page.getByRole('cell', { name: /max_retries_exceeded_initial_delivery/i }).first(),
  ).toBeVisible();

  await page.getByRole('button', { name: /Select visible/i }).click();
  await expect(page.getByText('Selected: 2')).toBeVisible();

  const replayRequest = page.waitForRequest((request) => {
    return request.method() === 'POST' && request.url().includes('/api/v1/deliveries/replay-bulk');
  });
  await page.getByRole('button', { name: /Replay selected/i }).click();
  await replayRequest;

  await expect(page.getByText('Selected: 0')).toBeVisible();

  await page.getByPlaceholder('Search delivery id, event id, slug, reason').fill('alpha-endpoint');
  await expect(
    page.getByRole('cell', { name: /max_retries_exceeded_initial_delivery/i }).first(),
  ).toBeVisible();

  await expectNoSeriousA11yIssues(page);
});
