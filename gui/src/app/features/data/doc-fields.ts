import type { Doc } from './documents.page';

/** Fields the server maintains and rejects as input (data-model.md §2.2, FR-DOC-005). */
export const SERVER_FIELDS = ['_rev', '_createdAt', '_updatedAt', '_conflict', '_origin'];

/** Splits a stored document into the editable part and the server-maintained metadata. */
export function splitDocument(doc: Doc): { body: Doc; meta: Doc } {
  const body: Doc = {};
  const meta: Doc = {};
  for (const [k, v] of Object.entries(doc)) (SERVER_FIELDS.includes(k) ? meta : body)[k] = v;
  return { body, meta };
}
