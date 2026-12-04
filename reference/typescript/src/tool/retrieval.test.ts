import { describe, it, expect, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { AmcpAbortedError, AmcpSession, deterministicDeps } from './amcp.js';
import { AuditHost } from '../host/auditHost.js';
import { InProcessTransport } from '../transport/inProcess.js';
import type { ContentItem } from '../ledger/content.js';
import { verifyLedger } from '../verify/verify.js';

const CALL = '0198f3a2-5c1e-7000-8000-00000000c000';
const READ = '0198f3a2-5c1e-7000-8000-00000000c001';
const OTHER = '0198f3a2-5c1e-7000-8000-00000000c002';
const TARGET = { kind: 'resource', ref: 'doc-1' };
const ITEMS: ContentItem[] = [
  { uri: 'janus://answer/1', text: '査定標準' },
  { uri: 'janus://answer/1', blob: 'AAEC' },
];

function readHost(): AuditHost {
  const host = new AuditHost('t#r');
  host.openSession(READ, CALL);
  return host;
}

function session(host: AuditHost, origin: string | undefined = CALL): AmcpSession {
  return new AmcpSession(new InProcessTransport(host), READ, deterministicDeps(), undefined, undefined, false, 0, origin);
}

const sha256 = (data: string): string => `sha256:${createHash('sha256').update(data, 'utf8').digest('hex')}`;

describe('AmcpSession.retrieve (§6.6)', () => {
  it('records its origin on both events and the digest of each item on the success', async () => {
    const host = readHost();
    const served = await session(host).retrieve(TARGET, async () => ITEMS);
    host.closeSession(READ, served);

    const [attempt, outcome] = host.records().map((r) => r.event);
    expect(attempt).toMatchObject({ origin: CALL, action_type: 'resources.read', mutates: false });
    expect(outcome).toMatchObject({ origin: CALL, outcome: 'success' });
    expect(outcome?.contents).toEqual([
      { hash: sha256('査定標準'), size: 12 },
      { hash: sha256('AAEC'), size: 4 },
    ]);
    expect(host.getAnomalies()).toEqual([]);
  });

  it('does not read when the host refuses the attempt', async () => {
    const host = readHost();
    const read = vi.fn(async () => ITEMS);
    await expect(session(host, OTHER).retrieve(TARGET, read)).rejects.toBeInstanceOf(AmcpAbortedError);
    expect(read).not.toHaveBeenCalled();
  });

  it('needs the session of a read', async () => {
    const host = new AuditHost('t#r');
    host.openSession(READ);
    const call = new AmcpSession(new InProcessTransport(host), READ, deterministicDeps());
    await expect(call.retrieve(TARGET, async () => ITEMS)).rejects.toThrow(/origin/);
  });

  it('leaves a ledger the verifier reads as one retrieval', async () => {
    const host = readHost();
    await session(host).retrieve(TARGET, async () => ITEMS);
    expect(verifyLedger(host.records()).issues).toEqual([]);
  });
});
