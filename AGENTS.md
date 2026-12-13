# Project Rules: Secure File-Sharing Platform (CSS404)

## Stack & Layered Architecture
- Runtime & Framework: Node.js + Express.
- Strict Layered Structure (minimum viable only):
  - `routes/` -> Route definitions + auth/role/validation middleware only.
  - `controllers/` -> Parse HTTP input, call one service function, send clean response.
  - `services/` -> Core business logic, authorization checks, security event logging.
  - `repositories/` -> Database queries / ORM calls only (parameterized queries only).
  - `middlewares/` -> Auth, RBAC, rate limiting, security headers, and centralized error handler.
  - `utils/` -> Small reusable helpers (errors, crypto/hashing, validation, file safety).
- Supplementary Exercise: `c-memory-exercise/` (minimal standalone C/C++ example for Task 2 memory/bounds safety).

## Clean Code & Tiny Functions Rules (Mandatory)
1. **Tiny Single-Responsibility Functions:** Every function must be short, readable, and do one clear task. Never write large multi-purpose functions; split complex steps into small named helpers.
2. **Centralized Error Handling (Zero Duplication):** Keep custom error classes (`utils/AppError.js`) and global error middleware (`middlewares/errorHandler.js`) in standalone files. Never duplicate error-formatting `try/catch` blocks across routes, controllers, or services, and never leak stack traces, internal file paths, or secrets.
3. **Zero Code Duplication:** Extract repeated validation, crypto, or helper logic into `utils/` or `middlewares/`.
4. **Minimum Viable Scope Only:** Build strictly what is required to pass CSS404 minimum requirements and the active phase. No bloat, no extra features, no over-engineering.
5. **Phase Lock:** Work ONLY on the active phase in `PHASES.md`. Stop after completing and verifying the active phase.