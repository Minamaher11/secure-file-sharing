# STRIDE Threat Model — Secure File-Sharing Platform (CSS404)

## 1. System Scope & Assets

The platform is a layered Node.js + Express web application backed by SQLite (`node:sqlite`) and local file storage (`UPLOAD_DIR`), with a static browser dashboard (`public/`).

**Primary Assets**
- **User credentials & MFA state** (`users.password_hash`, `mfa_challenges.code_hash`)
- **Active bearer sessions** (`sessions.token_hash`)
- **Uploaded user files & metadata** (`data/uploads/<random>.<ext>`, `files` table, encrypted `description`)
- **Security audit trail** (`security_logs` table, encrypted `details`)
- **Field encryption key** (`FIELD_ENCRYPTION_KEY` in environment)

## 2. Actors & Trust Boundaries

- **Unauthenticated Client (Untrusted):** Can access static UI (`/`), `/health`, and rate-limited `/auth/register`, `/auth/login`, `/auth/mfa/verify`.
- **Authenticated `USER` (Semi-trusted):** Can upload, list, search, view, download, update, and delete **only their own** files, plus `/auth/me` and `/auth/logout`.
- **Authenticated `ADMIN` (Privileged):** Full file access plus `/auth/users` and `/admin/security-logs`.
- **Trust Boundaries:**
  1. **TB-1 (Network / Browser → Express):** All HTTP headers, query strings, JSON bodies, multipart uploads, and Bearer tokens cross from untrusted clients into Express security middlewares.
  2. **TB-2 (Application Service → SQLite & Disk Storage):** Parameterized SQL queries, AES-256-GCM field encryption, and canonicalized path resolution protect persistence layers.
  3. **TB-3 (Server Response → Browser DOM):** Strict CSP, `nosniff`, `Content-Disposition: attachment`, and `textContent`-only DOM rendering prevent client-side script execution.

```mermaid
flowchart LR
  Browser["Browser / API Client"] -->|TB-1: HTTP + Bearer Token| MW["Security Middlewares (Headers, Timeout, JSON Limit, Safe Parsing, Rate Limit, Auth/RBAC)"]
  MW --> Layers["Routes -> Controllers -> Services"]
  Layers -->|TB-2: Parameterized SQL + AES-256-GCM| DB[("SQLite DB")]
  Layers -->|TB-2: Random Hex Name + Path Canonicalization| Disk[("Upload Directory")]
  Layers -->|TB-3: Sanitized JSON / Attachment + CSP| Browser
```

## 3. STRIDE Threat Analysis & Controls

| Category | Threat Scenario | Affected Component | Implemented Mitigation | Residual Risk / Operational Note |
|---|---|---|---|---|
| **S — Spoofing** | Credential stuffing, weak passwords, password-only compromise, or stolen session replay. | `/auth/register`, `/auth/login`, `/auth/mfa/verify`, `middlewares/authMiddleware.js` | Strong password policy (10–128 chars, 4 classes), per-user salted `scrypt` hashing (`utils/crypto.js`), constant-time verification + dummy hash on unknown email, mandatory 6-digit MFA with 5-attempt lockout & single-use OTP, 256-bit random session tokens stored as SHA-256 hashes, TTL expiration, logout revocation, and auth rate limiting (`429`). | Deploy behind HTTPS/TLS in production so Bearer tokens are never sent in cleartext. Replace in-memory rate limiter with shared store if horizontally scaled. |
| **T — Tampering** | SQL injection in search/login, prototype pollution (`__proto__`), path traversal (`../`) overwriting server files, polyglot/spoofed file uploads, or database ciphertext modification. | `repositories/*`, `middlewares/safeParsing.js`, `utils/fileSafety.js`, `utils/crypto.js` | Parameterized SQLite queries exclusively; `safeParsingMiddleware` blocks `__proto__`/`constructor`/`prototype` and nesting depth >5 on JSON, query, and multipart bodies; upload allowlist (`.txt`, `.csv`, `.json`, `.pdf`, `.png`, `.jpg`, `.jpeg`) checks extension + MIME + magic bytes/UTF-8/JSON validity; random 32-hex storage names + `resolveSafeFilePath` + `wx` write flag; AES-256-GCM auth tag detects DB tampering (`500 DECRYPTION_ERROR`). | No antivirus/malware scanner in MVP scope; uploaded binaries (PDF/images) are strictly served as `Content-Disposition: attachment` with `nosniff`. |
| **R — Repudiation** | Users or attackers deny performing failed logins, unauthorized access attempts, uploads, downloads, edits, or deletions, or forge fake log lines via CRLF injection. | `services/securityLogService.js`, `repositories/securityLogRepository.js`, `/admin/security-logs` | Centralized audit logging records `AUTH_*`, `ACCESS_DENIED`, `RATE_LIMIT_EXCEEDED`, `REQUEST_TIMEOUT`, and `FILE_*` events with actor ID/email, IP, HTTP method, path, status code, UTC timestamp, and encrypted details. `sanitizeLogText()` strips control characters (`\r`, `\n`, `\x00`) on all fields to prevent CWE-117 log forging. Admin-only read access. | Logs live in local SQLite; production deployments should ship audit logs to append-only external SIEM storage. |
| **I — Information Disclosure** | Stack traces/DB paths leaked in errors, plaintext secrets/descriptions in DB, XSS stealing tokens, cached API responses, or `devOtp` exposure. | `middlewares/errorHandler.js`, `utils/crypto.js`, `middlewares/securityHeaders.js`, `public/app.js`, `services/authService.js` | Centralized `errorHandler` maps unexpected errors to generic `{ error: { code: "INTERNAL_ERROR", message: "Internal server error" } }`; AES-256-GCM encrypts `files.description` and `security_logs.details` at rest with random 12-byte IVs; password hashes never returned; `Cache-Control: no-store` on API routes; `X-Powered-By` disabled; `devOtp` omitted and `FIELD_ENCRYPTION_KEY` required when `NODE_ENV=production`; frontend uses `textContent` only + strict CSP (`script-src 'self'`). | Session token is stored in `sessionStorage` for the MVP browser UI; strict CSP and zero `innerHTML` mitigate XSS token theft. HttpOnly cookies can be adopted in future iterations. |
| **D — Denial of Service** | Oversized JSON/multipart payloads, slowloris/stalled requests, brute-force auth floods, or disk/DB exhaustion from orphaned uploads and expired rows. | `app.js`, `middlewares/uploadMiddleware.js`, `middlewares/timeoutMiddleware.js`, `middlewares/rateLimitMiddleware.js`, `services/cleanupService.js`, `config/db.js` | `express.json` body limit (`16kb`), Multer caps (`MAX_UPLOAD_BYTES`, 1 file, 5 fields, 6 parts, 50 header pairs), per-request timeout (`408 REQUEST_TIMEOUT`) + HTTP server timeouts (`requestTimeout`, `headersTimeout`, `keepAliveTimeout`), fixed-window auth rate limiting with bounded bucket pruning, periodic `cleanupService` purging expired sessions/MFA/old logs/orphaned disk files, and SQLite `busy_timeout = 5000`. | Reverse proxy / WAF rate limiting is recommended in production to absorb network-layer floods before Node.js. |
| **E — Elevation of Privilege** | Horizontal IDOR accessing another user's files, vertical access by `USER` to `ADMIN` routes, or renaming a file to an executable extension. | `routes/adminRoutes.js`, `routes/authRoutes.js`, `middlewares/authMiddleware.js`, `services/fileService.js` | Default-deny `requireAuth` on all `/files` and `/admin` routes; `requireRole('ADMIN')` enforced server-side on `/auth/users` and `/admin/security-logs`; `assertCanAccessFile()` verifies `actor.role === 'ADMIN' || file.owner_id === actor.id` on every single-file read/download/update/delete; list/search scoped by `owner_id`; rename enforces original extension match; registration hardcodes `role: 'USER'`. | Admin role assignment is restricted to startup seeding via env vars (`ADMIN_EMAIL` / `ADMIN_PASSWORD`). |
