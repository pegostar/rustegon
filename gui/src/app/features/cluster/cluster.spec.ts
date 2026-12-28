import { provideRouter } from '@angular/router';
import { render, screen, within } from '@testing-library/angular';
import userEvent from '@testing-library/user-event';
import { ApiClient } from '../../api/api-client';
import { ApiError } from '../../api/api-error';
import type { components } from '../../api/schema';
import { nodeStatus, NodesPage } from './nodes.page';
import { MAX_ROWS, RangesPage, shortKey } from './ranges.page';

type Member = components['schemas']['ClusterMemberJson'];
type Range = components['schemas']['ClusterRangeJson'];

const member = (nodeId: number, liveness: Partial<NonNullable<Member['liveness']>> | null) =>
  ({
    nodeId,
    name: `node${nodeId}`,
    peerAddress: `10.0.0.${nodeId}:7710`,
    role: 'voter',
    leader: nodeId === 1,
    local: nodeId === 1,
    locality: `zone=${nodeId}`,
    liveness: liveness && {
      epoch: 1,
      expiresAtUnixMs: 0,
      status: 'live',
      draining: false,
      membership: 'active',
      ...liveness,
    },
  }) as Member;
const range = (rangeId: number, leaseholderId: number | null) =>
  ({
    rangeId,
    generation: 1,
    startKey: rangeId === 1 ? '' : 'ab'.repeat(20),
    endKey: '',
    voters: [1, 2, 3],
    leaderId: leaseholderId,
    leaseholderId,
    localServes: false,
  }) as Range;

const renderPage = (page: unknown, answers: Record<string, unknown>) =>
  render(page as typeof NodesPage, {
    providers: [
      provideRouter([]),
      {
        provide: ApiClient,
        useValue: {
          get: vi.fn((path: string) => {
            const a = answers[path];
            return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
          }),
        },
      },
    ],
  });

const MEMBERS = '/api/v1/cluster/members';
const RANGES = '/api/v1/cluster/ranges';

describe('S19 and S20: nodes and ranges', () => {
  it('tc_gui_019_node_status_says_the_worst_first', () => {
    const label = (l: Partial<NonNullable<Member['liveness']>> | null) =>
      nodeStatus(member(2, l)).label;
    expect(label({})).toBe('Live');
    expect(label(null)).toBe('Unknown');
    expect(label({ draining: true })).toBe('Draining');
    expect(label({ draining: true, membership: 'decommissioning' })).toBe('Decommissioning');
    expect(label({ draining: true, status: 'dead' })).toBe('Dead');
    expect(label({ status: 'suspect' })).toBe('Suspect');
    expect(label({ status: 'dead', membership: 'decommissioned' })).toBe('Decommissioned');
  });

  it('tc_gui_019_lists_the_nodes_with_their_leases', async () => {
    await renderPage(NodesPage, {
      [MEMBERS]: {
        nodeId: 1,
        joint: false,
        members: [member(1, {}), member(2, { status: 'dead' })],
      },
      [RANGES]: { nodeId: 1, ranges: [], leaseCounts: [{ nodeId: 1, leases: 7 }] },
    });
    const first = within(await screen.findByRole('row', { name: /node1/ }));
    expect(first.getByText('Live')).toBeTruthy();
    expect(first.getByText('Leader')).toBeTruthy();
    expect(first.getByText('7')).toBeTruthy();
    const second = within(screen.getByRole('row', { name: /node2/ }));
    expect(second.getByText('Dead')).toBeTruthy();
    expect(second.getByText('0')).toBeTruthy();
  });

  it('tc_gui_020_ranges_without_a_leaseholder_come_first_and_can_be_shown_alone', async () => {
    await renderPage(RangesPage, {
      [RANGES]: { nodeId: 2, ranges: [range(1, 1), range(2, null), range(3, 3)], leaseCounts: [] },
    });
    expect(await screen.findByText('Ranges without a leaseholder: 1')).toBeTruthy();
    const ids = () => screen.getAllByRole('rowheader').map((h) => h.textContent.trim());
    expect(ids()).toEqual(['2', '1', '3']);
    await userEvent.click(screen.getByRole('checkbox'));
    expect(ids()).toEqual(['2']);
  });

  it('tc_gui_020_a_large_store_draws_a_bounded_table', async () => {
    const ranges = Array.from({ length: MAX_ROWS + 50 }, (_, i) => range(i + 1, 1));
    await renderPage(RangesPage, { [RANGES]: { nodeId: 1, ranges, leaseCounts: [] } });
    expect(await screen.findByText(/first 200 of 250 ranges/)).toBeTruthy();
    expect(screen.getAllByRole('rowheader')).toHaveLength(MAX_ROWS);
    expect(shortKey('ab'.repeat(20))).toHaveLength(33);
  });

  it.each([NodesPage, RangesPage])('tc_gui_019_a_single_node_is_no_error', async (page) => {
    const single = new ApiError(
      409,
      2009,
      'PreconditionFailed',
      'cluster membership',
      false,
      {
        reason: 'single_node',
      },
      't',
    );
    await renderPage(page, { [MEMBERS]: single, [RANGES]: single });
    expect(await screen.findByText('This node is not in a cluster')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
