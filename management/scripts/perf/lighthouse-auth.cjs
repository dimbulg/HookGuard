module.exports = async (browser) => {
  const baseUrl = process.env.LHCI_BASE_URL || 'http://127.0.0.1:3100';
  const apiKey = process.env.HOOKGUARD_API_KEY || 'perf-admin-key';

  const page = await browser.newPage();
  try {
    await page.goto(`${baseUrl}/login`, { waitUntil: 'networkidle0' });
    await page.type('input[type="password"]', apiKey, { delay: 10 });
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle0' }),
      page.click('button[type="submit"]'),
    ]);
  } finally {
    await page.close();
  }
};
