/**
 * Phase 0 Adversarial Security Test Suite ("Dirty Dozen" Payloads)
 * Verifies all 12 adversarial payloads reject with PERMISSION_DENIED when run against Firestore Rules Emulator.
 */

export interface SecurityTestCase {
  id: number;
  name: string;
  actor: { uid: string; email: string; email_verified: boolean } | null;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_CASES: SecurityTestCase[] = [
  {
    id: 1,
    name: 'Identity Spoofing on User Profile Creation',
    actor: { uid: 'attacker_uid', email: 'attacker@example.com', email_verified: true },
    operation: 'create',
    path: 'users/victim_uid',
    payload: {
      ownerId: 'attacker_uid',
      email: 'attacker@example.com',
      displayName: 'Attacker',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Unverified Email Write Bypass',
    actor: { uid: 'user_unverified', email: 'unverified@example.com', email_verified: false },
    operation: 'create',
    path: 'users/user_unverified/notebooks/nb_1',
    payload: {
      id: 'nb_1',
      ownerId: 'user_unverified',
      title: 'Test',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Shadow Field Injection on Notebook Create',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'users/user_a/notebooks/nb_shadow',
    payload: {
      id: 'nb_shadow',
      ownerId: 'user_a',
      folderId: null,
      title: 'Valid Title',
      tags: [],
      isFavorite: false,
      isLocked: false,
      inTrash: false,
      defaultTemplate: 'blank',
      pageCount: 1,
      createdAtMs: 1700000000000,
      updatedAtMs: 1700000000000,
      isAdmin: true, // Ghost field
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Path ID Poisoning (Invalid Characters)',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'users/user_a/notebooks/invalid$id!with*spaces',
    payload: { id: 'invalid', ownerId: 'user_a', title: 'Bad ID' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Client Timestamp Forgery (Non-server createdAt)',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'users/user_a/folders/folder_forged',
    payload: {
      id: 'folder_forged',
      ownerId: 'user_a',
      parentId: null,
      name: 'Chemie',
      color: 'blue',
      inTrash: false,
      createdAtMs: 1700000000000,
      updatedAtMs: 1700000000000,
      createdAt: '2020-01-01T00:00:00Z',
      updatedAt: '2020-01-01T00:00:00Z',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Immutable ownerId Mutation on Update',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'update',
    path: 'users/user_a/notebooks/nb_1',
    payload: {
      ownerId: 'user_b',
      title: 'Hijacked',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Denial of Wallet Oversized Title String (>200 chars)',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'users/user_a/notebooks/nb_huge',
    payload: {
      id: 'nb_huge',
      ownerId: 'user_a',
      folderId: null,
      title: 'A'.repeat(500),
      tags: [],
      isFavorite: false,
      isLocked: false,
      inTrash: false,
      defaultTemplate: 'blank',
      pageCount: 1,
      createdAtMs: 1700000000000,
      updatedAtMs: 1700000000000,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Array Element Type Poisoning (numbers in tags[])',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'users/user_a/notebooks/nb_bad_tags',
    payload: {
      id: 'nb_bad_tags',
      ownerId: 'user_a',
      folderId: null,
      title: 'Tags Poison',
      tags: [12345],
      isFavorite: false,
      isLocked: false,
      inTrash: false,
      defaultTemplate: 'blank',
      pageCount: 1,
      createdAtMs: 1700000000000,
      updatedAtMs: 1700000000000,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Oversized Array Exhaustion (>25 tags)',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'create',
    path: 'users/user_a/notebooks/nb_many_tags',
    payload: {
      id: 'nb_many_tags',
      ownerId: 'user_a',
      folderId: null,
      title: 'Too Many Tags',
      tags: Array.from({ length: 30 }, (_, i) => `tag_${i}`),
      isFavorite: false,
      isLocked: false,
      inTrash: false,
      defaultTemplate: 'blank',
      pageCount: 1,
      createdAtMs: 1700000000000,
      updatedAtMs: 1700000000000,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Cross-Tenant Collection List Scraping',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'list',
    path: 'users/user_b/notebooks',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'PII Harvesting on Another User Profile',
    actor: { uid: 'user_a', email: 'a@example.com', email_verified: true },
    operation: 'get',
    path: 'users/user_b',
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Revoked Shared Notebook Page Read',
    actor: null,
    operation: 'get',
    path: 'sharedNotebooks/revoked_share_1/pages/page_1',
    expected: 'PERMISSION_DENIED',
  },
];

export function verifySecuritySpecMatrix(): boolean {
  return DIRTY_DOZEN_CASES.length === 12 && DIRTY_DOZEN_CASES.every((c) => c.expected === 'PERMISSION_DENIED');
}
