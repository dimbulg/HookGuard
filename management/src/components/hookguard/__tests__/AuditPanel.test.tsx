import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditPanel } from '@/components/hookguard/AuditPanel';

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    status: init?.status ?? 200,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
}

describe('AuditPanel', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/audit') && url.includes('outcome=denied')) {
          return Promise.resolve(
            jsonResponse({
              items: [
                {
                  id: 202,
                  created_at: '2026-02-28T12:11:00.000Z',
                  actor_key_id: 'readonly-key',
                  actor_role: 'readonly',
                  action: 'delivery.replay',
                  resource_type: 'delivery',
                  resource_id: '00000000-0000-0000-0000-000000000202',
                  outcome: 'denied',
                  metadata: {
                    reason: 'permission_denied',
                  },
                },
              ],
              next_cursor: null,
            }),
          );
        }
        if (url.includes('/api/audit')) {
          return Promise.resolve(
            jsonResponse({
              items: [
                {
                  id: 101,
                  created_at: '2026-02-28T10:32:00.000Z',
                  actor_key_id: 'admin-key',
                  actor_role: 'admin',
                  action: 'endpoint.create',
                  resource_type: 'endpoint',
                  resource_id: '00000000-0000-0000-0000-000000000101',
                  outcome: 'success',
                  metadata: {
                    target_url: 'https://example.com/hook',
                  },
                },
              ],
              next_cursor: null,
            }),
          );
        }
        return Promise.resolve(jsonResponse({}, { status: 404 }));
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it('loads audit entries, toggles metadata, and refetches for outcome filter', async () => {
    render(<AuditPanel isOpen onClose={() => {}} />);

    await waitFor(() => {
      expect(screen.getByText('endpoint.create')).toBeInTheDocument();
      expect(screen.getByText('success')).toBeInTheDocument();
    });

    const showMetadataButton = screen.getByRole('button', { name: 'Show metadata' });
    fireEvent.click(showMetadataButton);
    expect(screen.getByText(/target_url/)).toBeInTheDocument();

    const outcomeSelect = screen.getByRole('combobox');
    fireEvent.change(outcomeSelect, { target: { value: 'denied' } });

    await waitFor(() => {
      expect(screen.getByText(/readonly-key/)).toBeInTheDocument();
      expect(screen.getByText('delivery.replay')).toBeInTheDocument();
    });

    const showDeniedMetadataButton = screen.getByRole('button', { name: 'Show metadata' });
    fireEvent.click(showDeniedMetadataButton);
    expect(screen.getByText(/permission_denied/)).toBeInTheDocument();
  });
});
