import React from 'react';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DLQPanel } from '@/components/hookguard/DLQPanel';

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    status: init?.status ?? 200,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
}

describe('DLQPanel', () => {
  let bulkStatus = 202;
  let bulkQueuedCount = 2;
  let bulkFailedCount = 0;
  let bulkError = '';

  beforeEach(() => {
    bulkStatus = 202;
    bulkQueuedCount = 2;
    bulkFailedCount = 0;
    bulkError = '';
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === '/api/dlq/diagnose') {
          return Promise.resolve(
            jsonResponse({
              provider: 'xai',
              model: 'grok-3-mini',
              delivery_id: '00000000-0000-0000-0000-000000000101',
              event_id: '00000000-0000-0000-0000-000000000201',
              endpoint_slug: 'alpha-endpoint',
              diagnosis: {
                category: 'timeout_network',
                severity: 'high',
                summary: 'Target timed out after upstream saturation.',
                root_cause: 'Upstream receiver failed to respond within delivery timeout.',
                safe_to_replay: true,
                replay_guidance: 'Safe to replay after upstream latency recovers.',
                remediation_steps: [
                  'Check upstream receiver latency metrics.',
                  'Replay failed delivery from DLQ.',
                ],
              },
              redaction: {
                headers_redacted: 2,
                query_params_redacted: 0,
                sensitive_fields_scrubbed: 1,
                payload_truncated: false,
                payload_bytes_sent: 128,
                response_body_truncated: false,
              },
            }),
          );
        }
        if (url.startsWith('/api/dlq')) {
          return Promise.resolve(
            jsonResponse({
              items: [
                {
                  stream_id: '1740765000000-0',
                  failed_at: '2026-02-28T10:30:00.000Z',
                  reason: 'max_retries_exceeded_initial_delivery',
                  error: 'upstream timeout',
                  source_stream: 'events_queue',
                  source_consumer: 'forwarder_group',
                  message_id: '1740764999000-0',
                  target_url: 'https://example.com/alpha',
                  slug: 'alpha-endpoint',
                  delivery_id: '00000000-0000-0000-0000-000000000101',
                  event_id: '00000000-0000-0000-0000-000000000201',
                  replayable: true,
                },
                {
                  stream_id: '1740765000000-1',
                  failed_at: '2026-02-28T10:31:00.000Z',
                  reason: 'max_retries_exceeded_initial_delivery',
                  error: 'upstream timeout',
                  source_stream: 'events_queue',
                  source_consumer: 'forwarder_group',
                  message_id: '1740764999000-1',
                  target_url: 'https://example.com/beta',
                  slug: 'beta-endpoint',
                  delivery_id: '00000000-0000-0000-0000-000000000102',
                  event_id: '00000000-0000-0000-0000-000000000202',
                  replayable: true,
                },
              ],
              next_cursor: null,
            }),
          );
        }
        if (url === '/api/v1/deliveries/replay-bulk') {
          return Promise.resolve(
            jsonResponse(
              {
                requested_count: 2,
                queued_count: bulkQueuedCount,
                failed_count: bulkFailedCount,
                error: bulkError || undefined,
                results: [],
              },
              { status: bulkStatus },
            ),
          );
        }
        return Promise.resolve(jsonResponse({}, { status: 404 }));
      }),
    );
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('queues selected replay through bulk endpoint', async () => {
    render(<DLQPanel isOpen canReplay onClose={() => {}} />);

    await waitFor(() => {
      expect(screen.getByText('Dead-letter triage')).toBeInTheDocument();
      expect(screen.getAllByText('max_retries_exceeded_initial_delivery').length).toBeGreaterThan(0);
    });

    const selectVisibleButton = screen.getByRole('button', { name: /Select visible/i });
    fireEvent.click(selectVisibleButton);

    const replaySelectedButton = screen.getByRole('button', { name: /Replay selected/i });
    fireEvent.click(replaySelectedButton);

    await waitFor(() => {
      expect(screen.getByText('Queued replay for 2 deliveries.')).toBeInTheDocument();
    });

    const fetchMock = global.fetch as unknown as ReturnType<typeof vi.fn>;
    const bulkCall = fetchMock.mock.calls.find(
      ([input]) => String(input) === '/api/v1/deliveries/replay-bulk',
    );
    expect(bulkCall).toBeDefined();
    const body = JSON.parse(String((bulkCall?.[1] as RequestInit | undefined)?.body ?? '{}'));
    const sentIDs = Array.isArray(body.delivery_ids) ? body.delivery_ids : [];
    expect(sentIDs).toEqual([
      '00000000-0000-0000-0000-000000000101',
      '00000000-0000-0000-0000-000000000102',
    ]);
    const singleReplayCall = fetchMock.mock.calls.find(
      ([input]) =>
        /\/api\/v1\/deliveries\/[^/]+\/replay$/.test(String(input)) &&
        String(input) !== '/api/v1/deliveries/replay-bulk',
    );
    expect(singleReplayCall).toBeUndefined();
  });

  it('does not fallback to per-delivery replay when bulk endpoint denies request', async () => {
    bulkStatus = 429;
    bulkQueuedCount = 0;
    bulkFailedCount = 2;
    bulkError = 'Replay API rate limit exceeded';

    render(<DLQPanel isOpen canReplay onClose={() => {}} />);

    await waitFor(() => {
      expect(screen.getByText('Dead-letter triage')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Select visible/i }));
    fireEvent.click(screen.getByRole('button', { name: /Replay selected/i }));

    await waitFor(() => {
      expect(
        screen.getByText('Bulk replay failed: Replay API rate limit exceeded'),
      ).toBeInTheDocument();
    });

    const fetchMock = global.fetch as unknown as ReturnType<typeof vi.fn>;
    const singleReplayCall = fetchMock.mock.calls.find(
      ([input]) =>
        /\/api\/v1\/deliveries\/[^/]+\/replay$/.test(String(input)) &&
        String(input) !== '/api/v1/deliveries/replay-bulk',
    );
    expect(singleReplayCall).toBeUndefined();
  });

  it('runs Grok DLQ diagnosis and renders triage summary', async () => {
    render(<DLQPanel isOpen canReplay onClose={() => {}} />);

    await waitFor(() => {
      expect(screen.getAllByRole('button', { name: /Diagnose with Grok/i }).length).toBeGreaterThan(0);
    });

    fireEvent.click(screen.getAllByRole('button', { name: /Diagnose with Grok/i })[0]);

    await waitFor(() => {
      expect(screen.getByText('Target timed out after upstream saturation.')).toBeInTheDocument();
      expect(screen.getByText('safe to replay')).toBeInTheDocument();
      expect(screen.getByText('Check upstream receiver latency metrics.')).toBeInTheDocument();
    });
  });
});
