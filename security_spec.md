# Security Specification (`security_spec.md`)

## 1. Data Invariants
1. **Identity Ownership**: Every document in `/lostItems/{itemId}` must belong to a verified authenticated user (`ownerId == request.auth.uid`) with `request.auth.token.email_verified == true`.
2. **Initial Status Enforcement**: A newly created `LostItem` must always initialize with `status == "보관중"`.
3. **Terminal State Locking**: Once `status` becomes `"반환 완료"`, no further updates to the document are allowed. Only `"보관중"` -> `"반환 완료"` transitions are permitted, modifying exclusively `['status', 'updatedAt']`.
4. **Strict Schema & Bounds**: All fields must match exact types and length bounds (`itemName` 1..100, `category` 1..50, `foundLocation` 1..150, optional `features` 0..300, `ownerId` 1..128 matching `^[a-zA-Z0-9_\-]+$`), with zero extra/ghost fields (`hasOnly`).
5. **Immutable Audit Fields & Server Time**: `ownerId` and `createdAt` cannot change after creation; `createdAt` (on create) and `updatedAt` (on create/update) must equal `request.time`.
6. **Scoped List Queries**: List queries are permitted only when evaluated against `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Create**: `auth == null` attempting to create `/lostItems/item1`.
2. **Unverified Email Create**: `auth.token.email_verified == false` attempting to create `/lostItems/item1`.
3. **Identity Spoofing on Create**: Signed-in user `uid_A` creating `/lostItems/item1` with `ownerId: "uid_B"`.
4. **Status Shortcutting on Create**: Creating `/lostItems/item1` with `status: "반환 완료"` instead of `"보관중"`.
5. **Shadow / Ghost Field Injection**: Creating `/lostItems/item1` with an extra field `{ isAdmin: true }`.
6. **Oversized String / Resource Poisoning**: Creating `/lostItems/item1` with `itemName` of length 500 chars (> 100) or `itemId` > 128 chars or containing invalid characters (`item$1`).
7. **Client-Spoofed Timestamp**: Creating `/lostItems/item1` with a backdated client `Timestamp` instead of `request.time`.
8. **Cross-Owner Read / List**: User `uid_B` calling `get` on `uid_A`'s item or `list` without `where('ownerId', '==', 'uid_B')`.
9. **Cross-Owner Update**: User `uid_B` trying to mark `uid_A`'s item as `"반환 완료"`.
10. **Terminal State Revert**: Updating a document whose `existing().status == "반환 완료"` back to `"보관중"`.
11. **Disallowed Field Mutation on Update**: Updating `itemName` or `ownerId` or `createdAt` during a status update (`affectedKeys().hasOnly(['status', 'updatedAt'])` violation).
12. **Type Poisoning on Update**: Updating `status` to a non-string (e.g., `true` or `123`) or invalid enum value (`"폐기"`).
