import { z } from 'zod/v4';
import { SALTED_HASH_PATTERN } from '../ledger/saltedHash.js';

// Core audit event - one schema for L1 and L2. The trust-establishing fields
// (signer_seq/key_id/signature) are optional, so an L2 event also validates as an L1 event; an
// unsigned L1 event is rejected by an L2 host (§7.4).

export const SPEC_VERSION = 'auditable-mcp/0.5';

// Tool-internal events emit only attempted/success/failed/aborted; denied/expired are
// host tools/call-boundary outcomes.
export const OUTCOME = ['attempted', 'success', 'failed', 'aborted'] as const;
export type Outcome = (typeof OUTCOME)[number];

// A UUID in its lowercase output form ([RFC-9562] §4), compared as a string (§4). Version digits 1-8,
// or the nil UUID; a session id is never nil (§6.3).
export const UUID_PATTERN = /^([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000)$/;
export const SESSION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

// An RFC 3339 date-time [RFC-3339] in UTC with a `Z` suffix, seconds required (§4, §7.1). Spelled out
// rather than z.iso.datetime(), whose pattern makes seconds optional.
export const DATETIME_PATTERN =
  /^(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/;
export const dateTimeSchema = z.stringFormat('date-time', DATETIME_PATTERN);

export const targetResourceSchema = z.strictObject({
  kind: z.string().min(1), // e.g. "table" | "file" | "endpoint"
  ref: z.string().min(1), // e.g. "customers" | "/etc/hosts" | "https://api.stripe.com/..."
  scope_hint: z.string().optional(), // domain meaning, e.g. "row:consent_basis=marketing"
});

// One entry of a retrieval outcome's `contents`: the digest and size of one item served (§6.6).
export const contentEntrySchema = z.strictObject({
  hash: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  size: z.number().int().nonnegative(),
  uri_salted_hash: z.string().regex(SALTED_HASH_PATTERN).optional(),
});

export const auditEventSchema = z
  .strictObject({
    // --- identity / correlation ---
    id: z.string().regex(UUID_PATTERN), // idempotency, tool-generated
    spec_version: z.literal(SPEC_VERSION),
    ts: dateTimeSchema, // tool-observed time (advisory; host time is authoritative)
    session_id: z.string().regex(SESSION_ID_PATTERN), // the audit session the host issued for the parent tools/call (§6.3)
    traceparent: z.string().optional(), // W3C Trace Context

    // --- domain action ---
    // action_type is an opaque, non-empty identifier; its vocabulary is out of scope (§4.1).
    action_type: z.string().min(1),
    mutates: z.boolean(), // required effect axis, orthogonal to action_type
    egress: z.boolean(), // required effect axis
    target_resource: targetResourceSchema,
    outcome: z.enum(OUTCOME),
    // The Tier-1 abort code on an `aborted` outcome (§7.6). Pinned so the sealed reason vocabulary is
    // closed; domain-specific failure detail belongs in action_context, not here.
    // §7.6 Tier-1 abort codes, two of them from the countersignature axis: a record no distinct party
    // confirmed, and one whose countersignature did not verify (§5.2, §7.2).
    reason: z
      .enum(['hash-mismatch', 'host-rejected', 'host-unavailable', 'host-uncountersigned', 'host-signature-invalid'])
      .optional(),

    // --- audit context (confidentiality is the tool's choice; §4.3) ---
    // action_context: cleartext metadata about the internal operation, redacted at the tool's
    // discretion. action_context_hash: the unsalted hash of the exact internal context.
    // action_context_salted_hash: its salted hash (saltedHash.ts), for a host in another
    // organization or a context with few possible values. Independent and all optional; a host must
    // not require them to correspond.
    action_context: z.record(z.string(), z.unknown()).optional(),
    action_context_hash: z
      .string()
      .regex(/^sha256:[0-9a-f]{64}$/)
      .optional(),
    action_context_salted_hash: z.string().regex(SALTED_HASH_PATTERN).optional(),

    // --- Level 2 only (optional; a single schema covers both levels) ---
    signer_seq: z.number().int().nonnegative().optional(), // per (key_id, session_id), from 0 (§7.4)
    key_id: z.string().min(1).optional(), // non-empty; binds the signature algorithm via the registry (§5.1)
    signature: z
      .string()
      .regex(/^[A-Za-z0-9_-]+$/)
      .optional(), // base64url without padding, as JWS writes a signature (§5.1)

    // --- retrieval of a linked resource (§6.6) ---
    // The session of the call whose result named the resource, on the retrieval's attempt and outcome only.
    origin: z.string().regex(SESSION_ID_PATTERN).optional(),
    // The digest and size of each item served, on the retrieval's success outcome only.
    contents: z.array(contentEntrySchema).optional(),
  })
  // Presence rules JSON Schema carries as `allOf`/`dependentRequired` (schemaTargets.ts), which Zod
  // does not emit: an aborted outcome names its abort code (§7.2), and the Level-2 fields appear
  // together or not at all (§4).
  .superRefine((event, ctx) => {
    if (event.outcome === 'aborted' && event.reason === undefined) {
      ctx.addIssue({ code: 'custom', path: ['reason'], message: 'an aborted outcome carries a Tier-1 abort code (§7.2)' });
    }
    if (event.contents !== undefined && (event.origin === undefined || event.outcome !== 'success')) {
      ctx.addIssue({ code: 'custom', path: ['contents'], message: 'contents appear only on the success outcome of a retrieval (§6.6)' });
    }
    if (event.origin !== undefined && event.outcome === 'success' && event.contents === undefined) {
      ctx.addIssue({ code: 'custom', path: ['contents'], message: 'the success outcome of a retrieval carries contents (§6.6)' });
    }
    if (event.origin !== undefined && event.origin === event.session_id) {
      ctx.addIssue({ code: 'custom', path: ['origin'], message: "origin names another session than the event's own (§6.3)" });
    }
    const level2 = [event.signature, event.key_id, event.signer_seq].filter((v) => v !== undefined).length;
    if (level2 !== 0 && level2 !== 3) {
      ctx.addIssue({ code: 'custom', message: 'signature, key_id, and signer_seq appear together or not at all (§4)' });
    }
  });

export type AuditEvent = z.infer<typeof auditEventSchema>;
