import { APIRequestContext, expect, test } from '@playwright/test';
import { loginAsAdmin } from './helpers';

const API_KEY = process.env.HOOKGUARD_API_KEY ?? 'e2e-admin-key';
const INGRESS_URL = process.env.NEXT_PUBLIC_INGRESS_URL ?? 'http://127.0.0.1:8080';

type EventDetails = {
  id: string;
  deliveries: Array<{
    id: string;
    status: string;
    is_manual: boolean;
    target_url?: string | null;
  }>;
};

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForEventDetails(
  request: APIRequestContext,
  endpointID: string,
  predicate: (details: EventDetails) => boolean,
  timeoutMs = 180_000,
): Promise<EventDetails> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const eventsResponse = await request.get(`/api/endpoints/${endpointID}/events?limit=20`, {
      headers: {
        Authorization: `Bearer ${API_KEY}`,
      },
    });
    if (eventsResponse.ok()) {
      const eventsPayload = (await eventsResponse.json()) as { items?: Array<{ id?: string }> };
      const items = Array.isArray(eventsPayload.items) ? eventsPayload.items : [];
      for (const item of items) {
        const eventID = typeof item.id === 'string' ? item.id : '';
        if (!eventID) {
          continue;
        }
        const detailsResponse = await request.get(`/api/events/${eventID}/details`, {
          headers: {
            Authorization: `Bearer ${API_KEY}`,
          },
        });
        if (!detailsResponse.ok()) {
          continue;
        }
        const details = (await detailsResponse.json()) as EventDetails;
        if (predicate(details)) {
          return details;
        }
      }
    }
    await sleep(1_000);
  }
  throw new Error(`timeout waiting event details for endpoint ${endpointID}`);
}

test('live fanout ui sanity without API mocking', async ({ page, request }) => {
  await loginAsAdmin(page);

  const createEndpointResponse = await request.post('/api/endpoints', {
    headers: {
      Authorization: `Bearer ${API_KEY}`,
      'Content-Type': 'application/json',
    },
    data: {
      target_url: 'http://mock-target:18080/success?target=live-primary',
      fanout_target_urls: [
        'http://mock-target:18080/success?target=live-secondary-1',
        'http://mock-target:18080/success?target=live-secondary-2',
      ],
    },
  });
  expect(createEndpointResponse.status()).toBe(201);
  const endpoint = (await createEndpointResponse.json()) as {
    id: string;
    slug: string;
    fanout_target_count?: number;
  };
  expect(endpoint.id).toMatch(/^[0-9a-f-]{36}$/i);
  expect(endpoint.slug.length).toBeGreaterThan(0);
  expect(endpoint.fanout_target_count).toBeGreaterThanOrEqual(3);

  const ingestResponse = await request.post(`${INGRESS_URL}/i/${endpoint.slug}`, {
    headers: {
      'Content-Type': 'application/json',
    },
    data: {
      scenario: 'live-fanout-ui',
      ts: Date.now(),
    },
  });
  expect(ingestResponse.status()).toBe(202);
  const ingestPayload = (await ingestResponse.json()) as { delivery_id?: string };
  expect(typeof ingestPayload.delivery_id).toBe('string');

  const initialEvent = await waitForEventDetails(
    request,
    endpoint.id,
    (details) =>
      details.deliveries.length >= 3 &&
      details.deliveries.every((delivery) => delivery.status === 'SUCCESS' && delivery.is_manual === false),
  );
  expect(initialEvent.deliveries.length).toBeGreaterThanOrEqual(3);

  await page.goto(`/endpoints/${endpoint.id}`);
  await expect(page).toHaveURL(new RegExp(`/endpoints/${endpoint.id}$`));
  await expect(page.getByRole('heading', { name: new RegExp(`Endpoint /${endpoint.slug}`) })).toBeVisible();
  await expect(page.getByText('Fanout targets: 3')).toBeVisible();
  await expect(page.getByText('http://mock-target:18080/success?target=live-secondary-1')).toBeVisible();

  await page.getByRole('button', { name: /^Replay$/ }).first().click();
  await expect(page.getByText('Replay accepted and queued.')).toBeVisible();

  const manualReplayEvent = await waitForEventDetails(
    request,
    endpoint.id,
    (details) =>
      details.deliveries.length >= 3 &&
      details.deliveries.every((delivery) => delivery.status === 'SUCCESS' && delivery.is_manual === true),
  );
  expect(manualReplayEvent.deliveries.length).toBeGreaterThanOrEqual(3);
  expect(
    manualReplayEvent.deliveries.filter((delivery) =>
      String(delivery.target_url ?? '').includes('live-secondary-1'),
    ).length,
  ).toBeGreaterThanOrEqual(1);

  const manualFilterResponse = await request.get(`/api/endpoints/${endpoint.id}/events?limit=20&status=manual`, {
    headers: {
      Authorization: `Bearer ${API_KEY}`,
    },
  });
  expect(manualFilterResponse.ok()).toBeTruthy();
  const manualFilterPayload = (await manualFilterResponse.json()) as { items?: unknown[] };
  expect(Array.isArray(manualFilterPayload.items)).toBeTruthy();
  expect((manualFilterPayload.items ?? []).length).toBeGreaterThan(0);
});
