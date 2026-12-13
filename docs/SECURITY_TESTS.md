# Security Test Cases Matrix (Lectures 3–9)

All **24 automated security test cases** (minimum 3 per lecture across Lectures 3–9) execute directly against the real Express app, middlewares, services, SQLite database, and disk storage using Node.js's built-in `node:test` runner (`npm test`).

Each test file runs in an isolated Node process with its own temporary SQLite database, temporary `UPLOAD_DIR`, ephemeral HTTP port, and teardown cleanup.

## Run Command

```powershell
npm test
```

## Lecture-by-Lecture Traceability Matrix

### Lecture 3 — Input Validation & Injection Prevention (`tests/lecture3-validation-injection.test.js`)

| Test ID | Attack / Input Scenario | Expected Secure Behavior |
|---|---|---|
| `TC-L3-01` | SQL injection payloads (`' OR 1=1 --`, `DROP TABLE files`) in `/auth/login` and `/files/search?q=...` | Login rejected (`400`), search returns empty results (`200`), and existing `files` table remains intact. |
| `TC-L3-02` | Prototype pollution keys (`__proto__`, `constructor`) on JSON `/auth/login` and multipart `POST /files`, plus >5-level nested JSON body | Rejected with `400 INVALID_PAYLOAD` before reaching business logic. |
| `TC-L3-03` | Malformed JSON body, non-numeric `:id` param (`/files/not-a-number`), and disallowed search filter (`extension=.exe`) | Rejected cleanly with `400 INVALID_JSON` / `400 VALIDATION_ERROR`. |

### Lecture 4 — Authentication, MFA & Session Management (`tests/lecture4-auth-mfa-session.test.js`)

| Test ID | Attack / Input Scenario | Expected Secure Behavior |
|---|---|---|
| `TC-L4-01` | Weak password on `/auth/register`, followed by strong policy-compliant password | Weak password rejected (`400 VALIDATION_ERROR`); strong password stored in SQLite as salted `scrypt` hash (`salt:hash`), never plaintext. |
| `TC-L4-02` | Wrong MFA OTP repeated 5 times, followed by valid OTP on locked challenge; replay of already-used OTP | Lockout after 5 failed attempts (`401 INVALID_MFA`) and single-use enforcement rejecting OTP replay (`401`). |
| `TC-L4-03` | Calling `/auth/me` with a logged-out (revoked) token and with an expired session token | Both rejected with `401 UNAUTHORIZED`. |
| `TC-L4-04` | Burst of repeated `/auth/login` attempts exceeding `AUTH_RATE_LIMIT_MAX` | Blocked with `429 RATE_LIMITED` and a valid numeric `Retry-After` header. |

### Lecture 5 — Authorization, Ownership & RBAC (`tests/lecture5-authorization-rbac.test.js`)

| Test ID | Attack / Input Scenario | Expected Secure Behavior |
|---|---|---|
| `TC-L5-01` | Unauthenticated requests to `/auth/me`, `/auth/users`, `/files`, `/admin/security-logs` | All denied with `401 UNAUTHORIZED`. |
| `TC-L5-02` | Horizontal IDOR: User B attempts `GET`, `GET /download`, `PATCH`, `DELETE`, and `GET /files` targeting User A's file | Direct operations blocked with `403 FORBIDDEN`; User B's file listing excludes User A's files. |
| `TC-L5-03` | Vertical escalation: `USER` accesses `/auth/users` and `/admin/security-logs` vs. `ADMIN` accessing the same endpoints | `USER` denied with `403 FORBIDDEN`; `ADMIN` succeeds with `200`. |

### Lecture 6 — Secure File Handling & Path Safety (`tests/lecture6-file-safety-traversal.test.js`)

| Test ID | Attack / Input Scenario | Expected Secure Behavior |
|---|---|---|
| `TC-L6-01` | Uploading `.exe` file and `.pdf` with mismatched `text/plain` MIME type | Both rejected with `400 INVALID_FILE_TYPE`. |
| `TC-L6-02` | Uploading fake `.png`, fake `.pdf`, and malformed `.json` content | Rejected with `400 INVALID_FILE_CONTENT` via magic-byte / JSON signature validation. |
| `TC-L6-03` | Path traversal (`../`, `..\\`) in `resolveSafeFilePath()` and `PATCH /files/:id`; valid upload & download with `;` in display filename | Traversal rejected (`INVALID_FILE_PATH` / `400`); stored file uses 32-hex random name inside `UPLOAD_DIR`; download sets sanitized `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. |
| `TC-L6-04` | Uploading empty (`0 B`) file and file larger than `MAX_UPLOAD_BYTES` | Rejected with `400 EMPTY_FILE` and `413 FILE_TOO_LARGE` with zero files written to disk. |

### Lecture 7 — Cryptography & Sensitive Data Protection (`tests/lecture7-crypto-data-protection.test.js`)

| Test ID | Attack / Input Scenario | Expected Secure Behavior |
|---|---|---|
| `TC-L7-01` | Uploading two files with identical sensitive descriptions and checking raw SQLite rows (`files.description`, `security_logs.details`) | Stored as `enc:v1:...` AES-256-GCM ciphertexts with distinct random IVs (no plaintext in DB) and decrypted cleanly via API. |
| `TC-L7-02` | Modifying encrypted `files.description` ciphertext directly in SQLite | Integrity verification fails cleanly with `500 DECRYPTION_ERROR`. |
| `TC-L7-03` | Inspecting DB session/MFA token columns, `/auth/me` output, and booting with `NODE_ENV=production` | Only SHA-256 hashes stored in DB, no password hashes in API JSON, missing `FIELD_ENCRYPTION_KEY` fails closed in production, and `devOtp` is omitted in production. |

### Lecture 8 — Error Handling & Security Audit Logging (`tests/lecture8-errors-logging.test.js`)

| Test ID | Attack / Input Scenario | Expected Secure Behavior |
|---|---|---|
| `TC-L8-01` | Requesting unknown route (`404`) and triggering an unhandled error containing SQLite path details (`500`) | Uniform `{ error: { code, message } }` JSON returned with zero stack trace or internal path leakage. |
| `TC-L8-02` | Triggering failed login, forbidden admin access, file upload, and download, then querying `/admin/security-logs` with `severity` and `eventType` filters | Events recorded accurately and filterable by `ADMIN`. |
| `TC-L8-03` | Logging event containing `\r\n` and `\x00` injection sequences across `details`, `path`, and `actorEmail` | Control characters stripped before storage (CWE-117 mitigated). |

### Lecture 9 — Web Hardening, Security Headers, DoS Resilience & Cleanup (`tests/lecture9-hardening-dos-cleanup.test.js`)

| Test ID | Attack / Input Scenario | Expected Secure Behavior |
|---|---|---|
| `TC-L9-01` | Inspecting headers on `GET /` and `GET /auth/me` | `CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `COOP`, `CORP`, and API `Cache-Control: no-store` present; `X-Powered-By` absent. |
| `TC-L9-02` | Sending JSON body exceeding `JSON_BODY_LIMIT`; uploading `<script>alert(1)</script>` description and auditing `public/app.js` | Oversized JSON rejected (`413 PAYLOAD_TOO_LARGE`); frontend contains zero `innerHTML`/`outerHTML`/`document.write` sinks. |
| `TC-L9-03` | Slow route exceeding `createTimeoutMiddleware` threshold | Terminated with `408 REQUEST_TIMEOUT` and timer cleaned up. |
| `TC-L9-04` | Running `cleanupService.runCleanup()` with expired sessions/MFA, old logs, an orphaned disk file, and an active tracked file | Expired DB rows, stale logs, and orphaned upload are purged while the active tracked file remains intact. |
