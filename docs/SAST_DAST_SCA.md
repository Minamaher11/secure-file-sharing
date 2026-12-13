# SAST, DAST & SCA Security Assessment Report (CSS404)

## 1. Software Composition Analysis (SCA)

**Command Executed:**
```powershell
npm audit --json
npm ls --depth=0
```

**Dependency Footprint (Production Only — Zero Dev Dependencies):**
- `dotenv@16.6.1`
- `express@4.22.3`
- `multer@2.5.0`
- Total resolved packages: `73` (`dev: 0`, `optional: 0`)
- Test runner uses Node.js built-in `node:test`, `node:assert`, `node:sqlite`, and native `fetch`/`FormData` — eliminating third-party test framework attack surface.

**SCA Result:**
- `0` info, `0` low, `0` moderate, `0` high, `0` critical vulnerabilities (`total: 0`).
- No package upgrades or overrides were required.

---

## 2. Static Application Security Testing (SAST)

**Scope Inspected:**
All application source files (`app.js`, `server.js`, `config/`, `routes/`, `controllers/`, `services/`, `repositories/`, `middlewares/`, `utils/`, `public/`) and `c-memory-exercise/`.

**Automated Pattern & Manual Checks:**
1. **Dangerous sinks:** Searched for `eval(`, `new Function`, `innerHTML`, `outerHTML`, `document.write`, `child_process`, `exec(`, `spawn(`, `dangerouslySetInnerHTML`, `rejectUnauthorized: false`.
   - Result: Zero unsafe dynamic execution or DOM injection sinks in production JS/HTML. Only `db.exec(...)` for static SQLite PRAGMA/DDL statements in `config/db.js` and `config/schema.js`, and intentional `strcpy` in `c-memory-exercise/unsafe_buffer.c` (paired with bounds-checked `c-memory-exercise/safe_buffer.c`).
2. **SQL injection:** Verified every repository query in `repositories/*.js` uses parameterized `?` placeholders; no user input is concatenated into SQL strings.
3. **Secrets & cryptography:** Verified per-user salted `scrypt`, SHA-256 hashed session/MFA tokens, AES-256-GCM with random 12-byte IVs, constant-time `timingSafeEqual`, and fail-closed `FIELD_ENCRYPTION_KEY` check in production.
4. **Regex safety (ReDoS):** Reviewed all regular expressions in `utils/validation.js`, `utils/fileSafety.js`, `config/env.js`, and `services/securityLogService.js` — no catastrophic backtracking patterns; input lengths are bounded.
5. **Middleware ordering & header/log sanitization:** Identified 4 real hardening improvements (logged in Section 4 below).

---

## 3. Dynamic Application Security Testing (DAST)

**Method:**
Executed live HTTP requests against running Express instances covering:
- Security headers & CSP verification (`GET /`, `GET /health`, `GET /auth/me`)
- Registration password policy, login, MFA lockout & OTP replay, session logout/expiry, and rate-limit triggering (`429`)
- Unauthenticated access (`401`), horizontal IDOR (`403`), and vertical RBAC (`403` for `USER`, `200` for `ADMIN`)
- Malicious file uploads: disallowed extensions (`.exe`), MIME/extension mismatch, spoofed magic bytes (`.png`, `.pdf`, `.json`), empty (`0 B`) and oversized (`413`) files, path traversal (`../`, `..\\`), and download header verification
- Malformed JSON (`400`), oversized JSON (`413`), prototype pollution (`__proto__`, `constructor`) on JSON and multipart payloads, SQLi strings in login/search, request timeout (`408`), and error sanitization (`404`, `500`)

All DAST scenarios are codified and repeatable via `npm test` (24/24 passing) plus live endpoint probing against a running server.

---

## 4. Findings & Minimal Remediations

| ID | Source | Severity | Location | Finding | Minimal Fix Applied | Verification |
|---|---|---|---|---|---|---|
| **SAST-01** | SAST | Medium | `routes/fileRoutes.js` | Global `safeParsingMiddleware` ran before `multer` parsed multipart `req.body` on `POST /files`, leaving multipart form fields unchecked for `__proto__`/`constructor`/`prototype` keys and nesting depth. | Chained `safeParsingMiddleware` immediately after `uploadSingleFile` on `POST /files`. | Verified by `TC-L3-02` (`400 INVALID_PAYLOAD` on multipart `constructor` field). |
| **SAST-02** | SAST / DAST | Medium | `services/securityLogService.js` | `buildLogRecord()` relied on `extractRequestContext()` to sanitize `ipAddress`, `method`, and `path`, so direct `context` callers could pass unsanitized control characters/newlines (CWE-117 log injection). | Applied `sanitizeLogText()` to `ipAddress`, `method`, and `path` unconditionally inside `buildLogRecord()`. | Caught and re-verified by `TC-L8-03` (0 control chars stored). |
| **SAST-03** | SAST | Low | `utils/fileSafety.js` | `buildContentDisposition()` stripped only `"`, `\r`, `\n`, allowing `;`, `\`, or non-printable ASCII in download filename headers. | Updated regex to replace `["\\;\r\n]|[^\x20-\x7E]` with `_`. | Verified by `TC-L6-03` (`Content-Disposition: attachment; filename="report_v1.txt"`). |
| **SAST-04** | SAST | Low | `config/db.js` | SQLite connection did not configure `PRAGMA busy_timeout`, risking transient lock errors during concurrent writes and scheduled cleanup. | Added `db.exec('PRAGMA busy_timeout = 5000;');` in `initDb()`. | Verified across concurrent test suites (`npm test` 24/24 pass). |
| **INFO-01** | SAST | Info | `config/env.js`, `services/authService.js` | Development convenience defaults (`css404-dev-field-encryption-key` fallback and `devOtp` in login JSON) exist for local testing. | Confirmed fail-closed guard: when `NODE_ENV=production`, missing `FIELD_ENCRYPTION_KEY` aborts startup and `devOtp` is never returned. | Verified by `TC-L7-03` in an isolated `NODE_ENV=production` child process. |
| **INFO-02** | SAST | Info | `c-memory-exercise/unsafe_buffer.c` | Intentional `strcpy` buffer overflow & unchecked indexing for CSS404 Task 2 memory-safety demonstration. | Kept isolated outside runtime; paired with bounds-checked `c-memory-exercise/safe_buffer.c`. | Verified via static review (`strlen` / `index >= len` bounds checks + `snprintf`); build command in `c-memory-exercise/README.md`. |
