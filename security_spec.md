# Security Specification — Notewise Offline Studio (Firestore)

## 1. Data Invariants
1. **Owner Isolation (`/users/{userId}` and subcollections)**:
   - Only an authenticated user with a verified email (`request.auth.token.email_verified == true`) whose `request.auth.uid == userId` may read or write their profile (`users/{userId}`) or any subcollection under `/users/{userId}/*` (`preferences`, `folders`, `notebooks`, `pages`, `schoolItems`, `timetable`).
   - All subcollection writes enforce the **Master Gate** (`get(/databases/$(database)/documents/users/$(userId)).data.ownerId == request.auth.uid`), preventing orphaned writes without a registered owner profile.
   - PII (`email`) is strictly isolated to `/users/{userId}` and readable/writable only by `isOwner(userId)` (`allow list: if false` prevents user enumeration).
2. **Identity Integrity & Immutability**:
   - Every document created under `/users/{userId}/*` and `/sharedNotebooks/*` MUST store `ownerId == request.auth.uid` on `create` and preserve `incoming().ownerId == existing().ownerId` on `update`.
   - Every document `create` enforces `createdAt == request.time` and `updatedAt == request.time`. Every `update` preserves `incoming().createdAt == existing().createdAt` and enforces `incoming().updatedAt == request.time`.
3. **Path ID & Payload Poisoning Guard**:
   - All single-document operations (`get`, `create`, `update`, `delete`) validate document path variables via `isValidId(id)` (`size() <= 128`, `^[a-zA-Z0-9_\-]+$`).
   - Every string field has an explicit `.size()` bound, every number has finite/range bounds, and every array/list (`tags`, `periodTimes`, `penColors`, `highlightColors`, `penWidths`, `highlighterWidths`, `strokes`, `textBoxes`, `images`, `stickyNotes`) has an explicit `.size() <= MAX` bound plus element-type checks on index `0` when non-empty.
4. **Anti-Update-Gap & Shadow Fields**:
   - `create` enforces exact required keys (`hasAll(...)`) and allowed keys (`hasOnly(...)`).
   - `update` invokes `isValid[Entity](incoming())` AND splits updates into named action branches using `incoming().diff(existing()).affectedKeys().hasOnly([...])`.
5. **Relational & Shared Notebook Gate (`/sharedNotebooks/{shareId}`)**:
   - `SharedNotebook` contains zero PII (no `email`). `SharedNotebook` can be fetched by exact `shareId` only when `existing().isActive == true`, or by its `ownerId`.
   - `SharedPage` under `/sharedNotebooks/{shareId}/pages/{pageId}` enforces Master Gate `get(/databases/$(database)/documents/sharedNotebooks/$(shareId))` for single-doc reads and all owner mutations. `allow list` validates `resource.data.isPublicShare == true || (isVerifiedUser() && resource.data.ownerId == request.auth.uid)` with zero `get()`/`exists()` calls inside `allow list`.

---

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Identity Spoofing on Profile Creation**: User `attacker_uid` writes `/users/victim_uid` with `ownerId: "attacker_uid"`. -> `PERMISSION_DENIED`.
2. **Unverified Email Bypass**: Authenticated user with `email_verified: false` attempts to create `/users/{uid}/notebooks/nb_1`. -> `PERMISSION_DENIED`.
3. **Shadow Field Injection ("Ghost Field")**: Verified owner creates `/users/{uid}/notebooks/nb_1` including an extra field `isAdmin: true`. -> `PERMISSION_DENIED` (`hasOnly` rejection).
4. **Path ID Poisoning**: Verified owner writes `/users/{uid}/notebooks/` with a 1.5KB junk ID or `../etc/passwd` characters. -> `PERMISSION_DENIED` (`isValidId` rejection).
5. **Client Timestamp Forgery**: Verified owner creates `/users/{uid}/folders/f_1` with `createdAt: Timestamp(2020-01-01)`. -> `PERMISSION_DENIED` (`createdAt == request.time` fails).
6. **Immutable `ownerId` / `createdAt` Mutation**: Verified owner updates `/users/{uid}/notebooks/nb_1` and alters `ownerId` or `createdAt`. -> `PERMISSION_DENIED`.
7. **Unbounded String / Denial of Wallet**: Verified owner writes a `title` of 5,000 characters or `userName` of 500 characters. -> `PERMISSION_DENIED`.
8. **Type Poisoning in Array**: Verified owner writes `tags: [123, 456]` instead of `string[]` on a `Notebook` document. -> `PERMISSION_DENIED` (`data.tags[0] is string`).
9. **Oversized Array Exhaustion**: Verified owner writes `tags` with 50 items (max 25) or `strokes` with 6,000 items. -> `PERMISSION_DENIED`.
10. **Cross-Tenant List Scraping**: Verified user `userA` runs `list` on `/users/userB/notebooks` without matching `ownerId`. -> `PERMISSION_DENIED`.
11. **PII Read by Non-Owner**: Verified user `userA` calls `get` on `/users/userB` to harvest `email`. -> `PERMISSION_DENIED`.
12. **Revoked Shared Notebook Page Access**: Unauthenticated or third-party user calls `get` on `/sharedNotebooks/share_1/pages/p_1` when parent `/sharedNotebooks/share_1` has `isActive: false`. -> `PERMISSION_DENIED`.
