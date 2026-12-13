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
public/        -> Minimal XSS-safe User & Admin browser dashboard
c-memory-exercise/ -> Standalone C memory/bounds safety comparison (Task 2)
tests/         -> 24 automated security test cases mapped to Lectures 3–9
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
   Navigate to `http://localhost:3000`.
   - Register a user, log in (in `development` mode, the 6-digit MFA code is shown as `devOtp` for local testing), and verify MFA to access the User Dashboard.
   - Sign in with the seeded `ADMIN` account to also view the Admin Dashboard (registered users & filterable security audit logs).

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
| `POST /files` | Authenticated | Upload validated file (`.txt`, `.csv`, `.json`, `.pdf`, `.png`, `.jpg`, `.jpeg`) |
| `GET /files` | Authenticated | List own files (`ADMIN` lists all) |
| `GET /files/search` | Authenticated | Safe parameterized search & filter (`q`, `extension`, `mimeType`, `limit`, `offset`) |
| `GET /files/:id` | Owner / `ADMIN` | File metadata |
| `GET /files/:id/download` | Owner / `ADMIN` | Safe attachment download |
| `PATCH /files/:id` | Owner / `ADMIN` | Update filename (same extension) / encrypted description |
| `DELETE /files/:id` | Owner / `ADMIN` | Delete metadata & stored disk file |
| `GET /admin/security-logs` | `ADMIN` | Filterable security audit logs (`eventType`, `severity`, `limit`, `offset`) |

## Security Testing & Verification

Run all **24 automated security test cases** covering Lectures 3–9:
```powershell
npm test
```

Run dependency vulnerability audit (SCA):
```powershell
npm audit
```

Compile and run the standalone C memory-safety exercise:
```powershell
gcc -Wall -Wextra -o c-memory-exercise/safe_buffer.exe c-memory-exercise/safe_buffer.c
.\c-memory-exercise\safe_buffer.exe
```

## Security Documentation

- [STRIDE Threat Model](docs/STRIDE_THREAT_MODEL.md)
- [SAST, DAST & SCA Assessment Report](docs/SAST_DAST_SCA.md)
- [24 Security Test Cases Matrix (Lectures 3–9)](docs/SECURITY_TESTS.md)
- [C Memory & Bounds Safety Exercise](c-memory-exercise/README.md)
