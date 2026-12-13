# Execution Plan (5 Phases - Minimum Viable Secure Build)

- **Phase 0 (Completed - Skeleton, Centralized Error Handling & C/C++ Exercise):**
  - Minimal Node.js + Express layered skeleton (`routes/`, `controllers/`, `services/`, `repositories/`, `middlewares/`, `utils/`), env loader, database connection setup, and `/health` endpoint.
  - Standalone centralized error handling (`utils/AppError.js` + `middlewares/errorHandler.js` + async wrapper) with zero duplicated error formatting.
  - Minimal standalone `c-memory-exercise/` example showing unsafe buffer/bounds access vs. bounds-checked safe handling.
  - Stop after Phase 0.

- **Phase 1 (Completed - Authentication, MFA, RBAC & Auth Rate Limiting):**
  - User registration, login, password policy + salted hashing, MFA verification, RBAC (`USER` / `ADMIN`), session/token expiration + logout, and auth rate limiting.

- **Phase 2 (Completed - Secure File Upload/Download, CRUD & Search):**
  - Safe file upload/download with extension, MIME type, and size validation, random storage filenames, path traversal protection, ownership/RBAC checks, file metadata CRUD, and safe search.

- **Phase 3 (Completed - Dashboards, Security Logs, Hardening & Headers):**
  - Minimal User & Admin browser dashboards connected to the backend, centralized security event logging, security headers + CSP, request/upload limits, timeouts, safe parsing, resource cleanup, sensitive field encryption, and tiny-function cleanup.

- **Phase 4 (Completed - STRIDE, SAST/DAST/SCA & 21+ Security Test Cases):**
  - STRIDE threat model, SAST/DAST/SCA checks + fixes, setup README, and 24 documented & automated security test cases (minimum 3 per lecture for Lectures 3–9).