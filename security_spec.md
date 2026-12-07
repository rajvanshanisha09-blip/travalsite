# Security Specification & Payload-First TDD

## 1. Data Invariants

1. **PII Isolation**: Client bookings (`bookings`) and contact inquiries (`inquiries`) contain names, emails, and phone numbers. Unauthenticated users and non-owner users MUST NEVER read or list other clients' records. Only verified Travel Desk admins or the verified authenticated owner (`resource.data.ownerUid == request.auth.uid`) may read records.
2. **Initial Workflow Integrity**: Newly created bookings must start with `status == 'pending'`, newly created inquiries with `status == 'new'`, and newly created travel plans with `status in ['saved', 'requested']`.
3. **Immutable Ownership & Timestamps**: `createdAt` must equal `request.time` on creation and cannot change on update. `ownerUid` must be `''` for unauthenticated guest submissions or strictly equal to `request.auth.uid` when signed in, and is immutable after creation.
4. **No Shadow Fields & Bounded Strings**: Every document enforces exact `hasAll` + `hasOnly` key sets and strict `.size()` limits to prevent payload poisoning or Denial-of-Wallet exhaustion.
5. **Terminal State Locking**: Once a booking reaches `'cancelled'`, an inquiry reaches `'closed'`, or a plan reaches `'reviewed'`, updates are restricted exclusively to admins.

## 2. The "Dirty Dozen" Attack Payloads

1. **Unauthenticated PII Read**: Unauthenticated client calls `getDocs(collection(db, 'bookings'))` -> `PERMISSION_DENIED`.
2. **Cross-User PII Read**: Signed-in non-admin user A calls `getDoc(doc(db, 'inquiries', 'otherUserDoc'))` -> `PERMISSION_DENIED`.
3. **Shadow Field Injection on Create**: Client submits booking with extra field `isPaid: true` -> `PERMISSION_DENIED`.
4. **Status Escalation on Create**: Client submits booking with `status: 'confirmed'` instead of `'pending'` -> `PERMISSION_DENIED`.
5. **Client-Spoofed Timestamp**: Client submits inquiry with backdated `createdAt` instead of `serverTimestamp()` -> `PERMISSION_DENIED`.
6. **UID Spoofing on Create**: Signed-in user A submits booking with `ownerUid: 'victim-uid'` -> `PERMISSION_DENIED`.
7. **Unverified Admin Email Spoof**: User with `email_verified: false` tries to list `inquiries` -> `PERMISSION_DENIED`.
8. **1MB Resource Poisoning in ID**: Client writes `/bookings/<200-char-junk-id>` -> `PERMISSION_DENIED`.
9. **Oversized Message Payload**: Client submits inquiry with 5,000-character `message` (> 2000 limit) -> `PERMISSION_DENIED`.
10. **Unauthorized Status Mutation**: Non-admin user tries to update booking `status` from `'pending'` to `'confirmed'` -> `PERMISSION_DENIED`.
11. **Immutable Field Tampering**: Admin or owner attempts to alter `createdAt` or `ownerUid` during update -> `PERMISSION_DENIED`.
12. **Self-Assigned Admin Escalation**: Regular signed-in user tries to write `/admins/{myUid}` -> `PERMISSION_DENIED`.
