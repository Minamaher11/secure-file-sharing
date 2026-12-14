# Secure File-Sharing Platform (CSS404)

Minimum viable secure file-sharing platform built with **Node.js + Express + SQLite (`node:sqlite`)** following a strict layered architecture and defense-in-depth practices for **CSS404 Secure Programming**.

## Architecture

```text
routes/        -> Route definitions + auth, RBAC, rate-limit, and input validation middleware
controllers/   -> HTTP request parsing, single service call, clean HTTP responses
services/      -> Business logic, ownership/RBAC checks, field encryption, audit logging, cleanup
repositories/  -> Parameterized SQLite queries only
middlewares/   -> Auth, RBAC, rate limiting, security headers/CSP, safe parsing, timeouts, error handler
utils/         -> AppError, asyncHandler, crypto (scrypt/SHA-256/AES-256-GCM), validation, fileSafety
public/        -> CSP-safe 3-stage Auth + User & Admin browser dashboard
c-memory-exercise/ -> Standalone C memory/bounds safety comparison (Task 2)
tests/         -> 28 automated security test cases mapped to Lectures 3–9
docs/          -> STRIDE threat model, SAST/DAST/SCA report, and security test matrix
```

## Prerequisites

- **Node.js 22.5+** (verified on **Node.js v24.15.0** with built-in `node:sqlite` and `node:test`)
- **MinGW GCC** (optional, only for compiling `c-memory-exercise/`)

## Setup & Run

1. **Install dependencies:**
   ```powershell
   npm install
   ```
2. **Create `.env` from `.env.example`:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Configure `ADMIN_EMAIL` and `ADMIN_PASSWORD` (must be 10–128 chars with uppercase, lowercase, number, and special character) to seed an initial `ADMIN` account on startup.
3. **Start the server:**
   ```powershell
   npm start
   ```
4. **Open the browser dashboard:**
   Navigate to `http://localhost:3000` and follow the **3-stage authentication flow**:
   - **Stage 1 (Register / Login):** Register a user (with client- and server-side password policy checks) and submit credentials to request an MFA challenge.
   - **Stage 2 (MFA Verification):** Enter the 6-digit OTP code (in `development` mode, the code is shown as `devOtp` for local testing) or click **Back to Login** to reset to Stage 1.
   - **Stage 3 (User & Admin Dashboard):** Upload single or multiple files sequentially (with a **Clear** button and disallowed-extension guidance), search/filter, edit, download, or delete files. Sign in with the seeded `ADMIN` account to also view registered users and filterable security audit logs.

### Production Configuration Checklist
- Set `NODE_ENV=production` (disables `devOtp` exposure and enables HSTS).
- Provide a strong random 64-character hex `FIELD_ENCRYPTION_KEY` (startup fails closed if missing in production).
- Run behind an HTTPS/TLS reverse proxy.

## API Overview

| Method & Path | Access | Purpose |
|---|---|---|
| `GET /health` | Public | Health check + DB connectivity |
| `POST /auth/register` | Public (rate-limited) | Register `USER` account |
| `POST /auth/login` | Public (rate-limited) | Verify password & issue MFA challenge |
| `POST /auth/mfa/verify` | Public (rate-limited) | Verify 6-digit OTP & issue Bearer session token |
| `POST /auth/logout` | Authenticated | Revoke active session |
| `GET /auth/me` | Authenticated | Current user profile |
| `GET /auth/users` | `ADMIN` | List all registered users |
| `POST /files` | Authenticated | Upload validated file (`.txt`, `.csv`, `.json`, `.pdf`, `.png`, `.jpg`, `.jpeg`, `.docx`, `.xlsx`, `.pptx`, `.webp`, `.gif`, `.mp3`, `.wav`, `.mp4`) |
| `GET /files` | Authenticated | List own files (`ADMIN` lists all) |
| `GET /files/search` | Authenticated | Safe parameterized search & filter (`q`, `extension`, `mimeType`, `limit`, `offset`) |
| `GET /files/:id` | Owner / `ADMIN` | File metadata |
| `GET /files/:id/download` | Owner / `ADMIN` | Safe attachment download |
| `PATCH /files/:id` | Owner / `ADMIN` | Update filename (same extension) / encrypted description |
| `DELETE /files/:id` | Owner / `ADMIN` | Delete metadata & stored disk file |
| `GET /admin/security-logs` | `ADMIN` | Filterable security audit logs (`eventType`, `severity`, `limit`, `offset`) |

## Security Testing & Verification

Run all **28 automated security test cases** covering Lectures 3–9:
```powershell
npm test
```

Run dependency vulnerability audit (SCA):
```powershell
npm audit
```

## C Memory & Bounds Safety Exercise (`c-memory-exercise/`)

This standalone Task 2 exercise compares unsafe C memory handling against explicit bounds-checked C code:

| File | Pattern Demonstrated | Safety Behavior |
|---|---|---|
| `c-memory-exercise/unsafe_buffer.c` | Unchecked `strcpy(dest, input)` into `char dest[8]` and unchecked `arr[index]` read | Vulnerable to stack buffer overflow when input exceeds 7 characters and out-of-bounds memory read when `index >= 3` |
| `c-memory-exercise/safe_buffer.c` | Null-pointer checks, `strlen(src) >= dest_size` guard + `snprintf`, and `index >= len` check | Rejects oversized copies and out-of-bounds array reads cleanly without corrupting memory |

### Compile Both Programs (MinGW GCC)

```powershell
gcc -Wall -Wextra -o c-memory-exercise/safe_buffer.exe c-memory-exercise/safe_buffer.c
gcc -Wall -Wextra -o c-memory-exercise/unsafe_buffer.exe c-memory-exercise/unsafe_buffer.c
```

### Run & Compare

1. **Run the bounds-checked program (`safe_buffer.exe`):**
   ```powershell
   .\c-memory-exercise\safe_buffer.exe
   ```
   Expected output:
   ```text
   PASS valid copy: ok
   PASS oversized copy rejected safely
   PASS valid index[1]: 20
   PASS out-of-bounds index[5] rejected safely
   ```

2. **Run the unsafe program (`unsafe_buffer.exe`) for comparison:**
   - With a short input that fits inside `char dest[8]` (`<= 7` chars + NUL terminator):
     ```powershell
     .\c-memory-exercise\unsafe_buffer.exe safe
     ```
     Expected output:
     ```text
     unsafe_copy output: safe
     unsafe_read_index(0): 10
     ```
   - **Warning (Buffer Overflow Behavior):** Passing an argument longer than 7 characters (for example, `.\c-memory-exercise\unsafe_buffer.exe OVERFLOW_INPUT_STRING`) writes past the 8-byte stack buffer via `strcpy`, triggering **undefined behavior / stack corruption / crash**. Unlike `safe_buffer.c`, `unsafe_buffer.c` performs no length or bounds validation and must never be used in production.

See [c-memory-exercise/README.md](c-memory-exercise/README.md) for the standalone exercise notes.

## Security Documentation

- [STRIDE Threat Model](docs/STRIDE_THREAT_MODEL.md)
- [SAST, DAST & SCA Assessment Report](docs/SAST_DAST_SCA.md)
- [24 Security Test Cases Matrix (Lectures 3–9)](docs/SECURITY_TESTS.md)
- [C Memory & Bounds Safety Exercise](c-memory-exercise/README.md)
