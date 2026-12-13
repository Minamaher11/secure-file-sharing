const env = require('../config/env');
const AppError = require('../utils/AppError');
const {
  hashPassword,
  verifyPassword,
  generateToken,
  generateOtpCode,
  hashToken,
  safeEqualHex,
} = require('../utils/crypto');
const {
  normalizeEmail,
  validateEmail,
  validatePasswordPolicy,
} = require('../utils/validation');
const userRepository = require('../repositories/userRepository');
const mfaRepository = require('../repositories/mfaRepository');
const sessionRepository = require('../repositories/sessionRepository');

const MAX_MFA_ATTEMPTS = 5;
const DUMMY_PASSWORD_HASH = `${'0'.repeat(32)}:${'0'.repeat(128)}`;

async function registerUser({ email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const existing = userRepository.findByEmail(normalizedEmail);
  if (existing) {
    throw new AppError('Email already registered', 409, 'EMAIL_EXISTS');
  }

  const passwordHash = await hashPassword(password);
  return userRepository.createUser({
    email: normalizedEmail,
    passwordHash,
    role: 'USER',
  });
}

function createMfaChallengeForUser(userId) {
  const challengeId = generateToken(16);
  const otp = generateOtpCode();
  const expiresAt = Date.now() + env.mfaTtlMinutes * 60 * 1000;

  mfaRepository.createChallenge({
    id: challengeId,
    userId,
    codeHash: hashToken(otp),
    expiresAt,
  });

  return { challengeId, otp, expiresAt };
}

async function loginUser({ email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const user = userRepository.findByEmail(normalizedEmail);
  const candidateHash = user ? user.password_hash : DUMMY_PASSWORD_HASH;
  const isValid = await verifyPassword(password, candidateHash);

  if (!user || !isValid) {
    throw new AppError('Invalid email or password', 401, 'INVALID_CREDENTIALS');
  }

  const { challengeId, otp, expiresAt } = createMfaChallengeForUser(user.id);
  const payload = {
    mfaRequired: true,
    challengeId,
    expiresAt: new Date(expiresAt).toISOString(),
  };

  if (env.nodeEnv !== 'production') {
    payload.devOtp = otp;
  }

  return payload;
}

function assertChallengeUsable(challenge, now) {
  const isInvalid =
    !challenge ||
    challenge.used_at !== null ||
    challenge.expires_at <= now ||
    challenge.attempts >= MAX_MFA_ATTEMPTS;

  if (isInvalid) {
    throw new AppError('Invalid or expired MFA challenge', 401, 'INVALID_MFA');
  }
}

function issueSessionForUser(user) {
  const token = generateToken(32);
  const now = Date.now();
  const expiresAt = now + env.sessionTtlMinutes * 60 * 1000;

  sessionRepository.createSession({
    userId: user.id,
    tokenHash: hashToken(token),
    expiresAt,
    createdAt: now,
  });

  return {
    token,
    expiresAt: new Date(expiresAt).toISOString(),
    user: {
      id: user.id,
      email: user.email,
      role: user.role,
    },
  };
}

function verifyMfaChallenge({ challengeId, code }) {
  const now = Date.now();
  const challenge = mfaRepository.findById(challengeId.trim());
  assertChallengeUsable(challenge, now);

  const isCodeValid = safeEqualHex(hashToken(code.trim()), challenge.code_hash);
  if (!isCodeValid) {
    mfaRepository.incrementAttempts(challenge.id);
    throw new AppError('Invalid MFA code', 401, 'INVALID_MFA');
  }

  mfaRepository.markUsed(challenge.id, now);
  const user = userRepository.findById(challenge.user_id);
  if (!user) {
    throw new AppError('Account not found', 401, 'UNAUTHORIZED');
  }

  return issueSessionForUser(user);
}

function authenticateToken(rawToken) {
  if (!rawToken) {
    throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  }

  const tokenHash = hashToken(rawToken);
  const session = sessionRepository.findActiveByTokenHash(tokenHash, Date.now());
  if (!session) {
    throw new AppError('Invalid or expired session', 401, 'UNAUTHORIZED');
  }

  return {
    user: {
      id: session.userId,
      email: session.email,
      role: session.role,
    },
    tokenHash,
  };
}

function logoutSession(tokenHash) {
  sessionRepository.revokeByTokenHash(tokenHash, Date.now());
}

function listAllUsers() {
  return userRepository.listUsers();
}

async function seedInitialAdmin() {
  if (!env.adminEmail || !env.adminPassword) {
    return;
  }

  const email = validateEmail(env.adminEmail);
  if (userRepository.findByEmail(email)) {
    return;
  }

  validatePasswordPolicy(env.adminPassword);
  const passwordHash = await hashPassword(env.adminPassword);
  userRepository.createUser({
    email,
    passwordHash,
    role: 'ADMIN',
  });
}

module.exports = {
  registerUser,
  loginUser,
  verifyMfaChallenge,
  authenticateToken,
  logoutSession,
  listAllUsers,
  seedInitialAdmin,
};
