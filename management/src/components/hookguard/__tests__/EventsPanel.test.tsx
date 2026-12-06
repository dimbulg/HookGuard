import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { EventsPanel } from '@/components/hookguard/EventsPanel';
import type { Endpoint } from '@/components/hookguard/types';

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    status: init?.status ?? 200,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
}

const endpointFixture: Endpoint = {
  id: '00000000-0000-0000-0000-000000000011',
  slug: 'alpha-endpoint',
  target_url: 'https://example.com/webhooks',
  is_active: true,
  hmac_enabled: true,
  ingress_signature_header: 'X-HookGuard-Signature-256',
  ingress_ip_allowlist: [],
  ingress_content_type_allowlist: ['application/json'],
  created_at: '2026-02-28T10:00:00.000Z',
};

const eventsPageFixture = {
  items: [
    {
      id: '00000000-0000-0000-0000-000000000111',
      http_method: 'POST',
      headers: {
        'content-type': ['application/json'],
      },
      query_params: {},
      payload_size_bytes: 17,
      payload_text: '{"ok":true}',
      payload_encoding: 'utf8',
      payload_truncated: false,
      payload_preview_bytes: 17,
      created_at: '2026-02-28T10:00:05.000Z',
      deliveries: [
        {
          id: '00000000-0000-0000-0000-000000000211',
          status: 'SUCCESS',
          response_status_code: 200,
          response_time_ms: 34,
          response_body: 'ok',
          is_manual: false,
          created_at: '2026-02-28T10:00:06.000Z',
        },
      ],
    },
  ],
  next_cursor: null,
};

describe('EventsPanel', () => {
  beforeEach(() => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes(`/api/endpoints/${endpointFixture.id}/events`)) {
          return Promise.resolve(jsonResponse(eventsPageFixture));
        }
        if (url.includes(`/api/endpoints/${endpointFixture.id}/test-delivery`)) {
          if (init?.method !== 'POST') {
            return Promise.resolve(jsonResponse({ error: 'method not allowed' }, { status: 405 }));
          }
          return Promise.resolve(
            jsonResponse(
              {
                message: 'Test delivery queued',
                event_id: '00000000-0000-0000-0000-000000000311',
                delivery_id: '00000000-0000-0000-0000-000000000311',
                status: 'QUEUED',
              },
              { status: 202 },
            ),
          );
        }
        return Promise.resolve(jsonResponse({ error: 'not found' }, { status: 404 }));
      }),
    );
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('queues endpoint test delivery from panel and renders feedback message', async () => {
    render(
      <EventsPanel
        isOpen
        canTriggerTest
        canReplay
        endpoint={endpointFixture}
        onClose={() => {}}
      />,
    );

    const sendTestButton = await screen.findByRole('button', { name: 'Send Test Event' });
    fireEvent.click(sendTestButton);

    await waitFor(() => {
      expect(fetch).toHaveBeenCalledWith(
        `/api/endpoints/${endpointFixture.id}/test-delivery`,
        expect.objectContaining({ method: 'POST' }),
      );
    });

    await waitFor(() => {
      expect(screen.getByText('Test delivery queued (QUEUED)')).toBeInTheDocument();
    });
  });

  it('disables test delivery action without endpoints:write permission', async () => {
    render(
      <EventsPanel
        isOpen
        canTriggerTest={false}
        canReplay
        endpoint={endpointFixture}
        onClose={() => {}}
      />,
    );

    const sendTestButton = await screen.findByRole('button', { name: 'Send Test Event' });
    expect(sendTestButton).toBeDisabled();
    expect(screen.getByText('Test delivery disabled by permissions')).toBeInTheDocument();
  });

  it('shows endpoint policy summary and supports safe webhook URL copy', async () => {
    render(
      <EventsPanel
        isOpen
        canTriggerTest
        canReplay
        endpoint={endpointFixture}
        onClose={() => {}}
      />,
    );

    await screen.findByText('Ingress Policies');
    expect(screen.getByText('HMAC: X-HookGuard-Signature-256')).toBeInTheDocument();
    expect(screen.getByText('Content-Type: 1')).toBeInTheDocument();
    expect(screen.getByText('/i/alpha-endpoint')).toBeInTheDocument();

    const copyButton = screen.getByRole('button', { name: 'Copy' });
    fireEvent.click(copyButton);

    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('/i/alpha-endpoint');
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
    });
  });

  it('requests server-side status filter when status selector changes', async () => {
    render(
      <EventsPanel
        isOpen
        canTriggerTest
        canReplay
        endpoint={endpointFixture}
        onClose={() => {}}
      />,
    );

    await screen.findByText('Ingress Policies');
    const statusSelect = screen.getByDisplayValue('All statuses');
    fireEvent.change(statusSelect, { target: { value: 'failed' } });

    await waitFor(() => {
      const fetchMock = global.fetch as unknown as ReturnType<typeof vi.fn>;
      const failedStatusCall = fetchMock.mock.calls.find(([input]) =>
        String(input).includes(`/api/endpoints/${endpointFixture.id}/events?`) &&
        String(input).includes('status=failed'),
      );
      expect(failedStatusCall).toBeDefined();
    });
  });
});
