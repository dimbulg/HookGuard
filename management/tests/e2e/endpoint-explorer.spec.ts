import { expect, test } from '@playwright/test';
import {
  expectNoSeriousA11yIssues,
  FIXTURE_ENDPOINT_ID,
  loginAsAdmin,
  mockManagementApis,
} from './helpers';

test('endpoint explorer supports server filters, drill-down, preview, and replay', async ({ page }) => {
  await mockManagementApis(page);
  page.on('dialog', (dialog) => dialog.accept());
  await loginAsAdmin(page);

  await page.goto(`/endpoints/${FIXTURE_ENDPOINT_ID}`);
  await expect(page).toHaveURL(new RegExp(`/endpoints/${FIXTURE_ENDPOINT_ID}$`));
  await expect(page.getByRole('heading', { name: /Endpoint \/alpha-endpoint/i })).toBeVisible();
  await expect(page.getByText('Fanout targets: 3')).toBeVisible();
  await expect(
    page.getByText('https://example.com/webhooks/alpha-secondary', { exact: true }),
  ).toBeVisible();

  await page.getByRole('combobox').first().selectOption('failed');
  await expect(page.locator('tbody').getByText('FAILED').first()).toBeVisible();

  await page.getByRole('button', { name: /Load\/refresh preview/i }).click();
  await expect(page.getByText('{"order":"123","currency":"USD"}')).toBeVisible();
  const manualFanoutAttempt = page.locator('div', {
    hasText: 'target: https://example.com/webhooks/alpha-secondary',
  });
  await expect(manualFanoutAttempt.first()).toContainText('manual');

  await page.getByRole('button', { name: /^Replay$/ }).first().click();
  await expect(page.getByText('Replay accepted and queued.')).toBeVisible();

  await expectNoSeriousA11yIssues(page);
});
