const authService = require('../services/authService');
const { extractRequestContext } = require('../services/securityLogService');

async function register(req, res) {
  const user = await authService.registerUser(req.body, extractRequestContext(req));
  res.status(201).json({ user });
}

async function login(req, res) {
  const challenge = await authService.loginUser(req.body, extractRequestContext(req));
  res.status(200).json(challenge);
}

function verifyMfa(req, res) {
  const session = authService.verifyMfaChallenge(req.body, extractRequestContext(req));
  res.status(200).json(session);
}

function logout(req, res) {
  authService.logoutSession(req.sessionTokenHash, req.user, extractRequestContext(req));
  res.status(200).json({ message: 'Logged out' });
}

function getMe(req, res) {
  res.status(200).json({ user: req.user });
}

function listUsers(req, res) {
  const users = authService.listAllUsers();
  res.status(200).json({ users });
}

module.exports = {
  register,
  login,
  verifyMfa,
  logout,
  getMe,
  listUsers,
};
