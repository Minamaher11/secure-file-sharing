const TOKEN_KEY = 'sfs_session_token';
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OTP_REGEX = /^\d{6}$/;
const REPEATED_CHAR_REGEX = /(.)\1{2,}/i;
const SEQUENTIAL_RUN_LENGTH = 4;
const KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
const ALLOWED_EXTENSIONS = new Set([
  '.txt',
  '.csv',
  '.json',
  '.pdf',
  '.png',
  '.jpg',
  '.jpeg',
  '.docx',
  '.xlsx',
  '.pptx',
  '.webp',
  '.gif',
  '.mp3',
  '.wav',
  '.mp4',
]);
const ALLOWED_EXT_SUMMARY = Array.from(ALLOWED_EXTENSIONS).join(', ');
const STAGES = Object.freeze({ AUTH: 'auth', MFA: 'mfa', DASHBOARD: 'dashboard' });

let currentUser = null;
let pendingMfaChallengeId = '';

function byId(id) {
  return document.getElementById(id);
}

function getToken() {
  return sessionStorage.getItem(TOKEN_KEY) || '';
}

function setToken(token) {
  if (token) {
    sessionStorage.setItem(TOKEN_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_KEY);
  }
}

function toggleHidden(el, shouldHide) {
  el.classList.toggle('hidden', shouldHide);
}

function showStatus(message, isError = false) {
  const el = byId('statusMessage');
  el.textContent = message;
  el.className = `status ${isError ? 'err' : 'ok'}`;
}

function clearStatus() {
  const el = byId('statusMessage');
  el.textContent = '';
  el.className = 'status hidden';
}

function setFieldError(id, message) {
  const el = byId(id);
  el.textContent = message;
  toggleHidden(el, !message);
}

function clearFieldErrors(ids) {
  for (const id of ids) {
    setFieldError(id, '');
  }
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function isAlphanumericStep(prev, curr, step) {
  const isDigits = prev >= 48 && prev <= 57 && curr >= 48 && curr <= 57;
  const isLetters = prev >= 97 && prev <= 122 && curr >= 97 && curr <= 122;
  return (isDigits || isLetters) && curr - prev === step;
}

function hasAlphanumericSequence(lower) {
  let asc = 1;
  let desc = 1;
  for (let i = 1; i < lower.length; i += 1) {
    const prev = lower.charCodeAt(i - 1);
    const curr = lower.charCodeAt(i);
    asc = isAlphanumericStep(prev, curr, 1) ? asc + 1 : 1;
    desc = isAlphanumericStep(prev, curr, -1) ? desc + 1 : 1;
    if (asc >= SEQUENTIAL_RUN_LENGTH || desc >= SEQUENTIAL_RUN_LENGTH) {
      return true;
    }
  }
  return false;
}

function hasKeyboardSequence(lower) {
  for (let i = 0; i <= lower.length - SEQUENTIAL_RUN_LENGTH; i += 1) {
    const slice = lower.slice(i, i + SEQUENTIAL_RUN_LENGTH);
    const reversed = slice.split('').reverse().join('');
    if (KEYBOARD_ROWS.some((row) => row.includes(slice) || row.includes(reversed))) {
      return true;
    }
  }
  return false;
}

function validateEmailValue(email) {
  if (!email) return 'Email is required.';
  if (email.length > 254 || !EMAIL_REGEX.test(email)) return 'Enter a valid email address.';
  return '';
}

function validateRegisterPasswordValue(password) {
  if (!password || password.length < 10 || password.length > 128) {
    return 'Password must be between 10 and 128 characters.';
  }
  const hasAllClasses =
    /[A-Z]/.test(password) &&
    /[a-z]/.test(password) &&
    /\d/.test(password) &&
    /[^A-Za-z0-9]/.test(password);
  if (!hasAllClasses) {
    return 'Include uppercase, lowercase, number, and special character.';
  }
  const lower = password.toLowerCase();
  if (REPEATED_CHAR_REGEX.test(password) || hasAlphanumericSequence(lower) || hasKeyboardSequence(lower)) {
    return 'Avoid repeated (e.g. aaa) or sequential (e.g. 1234, qwerty) patterns.';
  }
  return '';
}

function validateRegisterFields(email, password) {
  const emailErr = validateEmailValue(email);
  const passwordErr = validateRegisterPasswordValue(password);
  setFieldError('regEmailError', emailErr);
  setFieldError('regPasswordError', passwordErr);
  return !emailErr && !passwordErr;
}

function validateLoginFields(email, password) {
  const emailErr = validateEmailValue(email);
  const passwordErr = password.trim() ? '' : 'Password is required.';
  setFieldError('loginEmailError', emailErr);
  setFieldError('loginPasswordError', passwordErr);
  return !emailErr && !passwordErr;
}

function validateMfaCode(code) {
  const codeErr = OTP_REGEX.test(code) ? '' : 'Enter the exact 6-digit numeric OTP code.';
  setFieldError('mfaCodeError', codeErr);
  return !codeErr;
}

function isMfaSubmissionReady(code) {
  if (!pendingMfaChallengeId) {
    showStatus('MFA session missing. Return to Login to request a new code.', true);
    return false;
  }
  if (!validateMfaCode(code)) {
    showStatus('Fix the highlighted MFA field before verifying.', true);
    return false;
  }
  return true;
}

function getFileExtension(fileName) {
  const dotIndex = fileName.lastIndexOf('.');
  return dotIndex > 0 ? fileName.slice(dotIndex).toLowerCase() : '';
}

function isAllowedClientFile(fileName) {
  return ALLOWED_EXTENSIONS.has(getFileExtension(fileName));
}

function setPasswordVisibility(toggleBtn, shouldShow) {
  byId(toggleBtn.dataset.passwordTarget).type = shouldShow ? 'text' : 'password';
  toggleBtn.textContent = shouldShow ? 'Hide' : 'Show';
  toggleBtn.setAttribute('aria-pressed', String(shouldShow));
  toggleBtn.setAttribute('aria-label', shouldShow ? 'Hide password' : 'Show password');
}

function getPasswordToggles() {
  return document.querySelectorAll('.password-toggle');
}

function handlePasswordToggle(event) {
  const toggleBtn = event.currentTarget;
  setPasswordVisibility(toggleBtn, toggleBtn.getAttribute('aria-pressed') !== 'true');
}

function bindPasswordToggles() {
  for (const toggleBtn of getPasswordToggles()) {
    toggleBtn.addEventListener('click', handlePasswordToggle);
  }
}

function resetPasswordToggles() {
  for (const toggleBtn of getPasswordToggles()) {
    setPasswordVisibility(toggleBtn, false);
  }
}

function resetAuthForm(formId, errorIds) {
  byId(formId).reset();
  clearFieldErrors(errorIds);
  resetPasswordToggles();
}

function setStage(stage) {
  const isAuthed = stage === STAGES.DASHBOARD && Boolean(currentUser);
  const isAdmin = isAuthed && currentUser.role === 'ADMIN';

  toggleHidden(byId('stageAuth'), stage !== STAGES.AUTH);
  toggleHidden(byId('stageMfa'), stage !== STAGES.MFA);
  toggleHidden(byId('stageDashboard'), !isAuthed);
  toggleHidden(byId('sessionBar'), !isAuthed);
  toggleHidden(byId('adminDashboard'), !isAdmin);

  if (isAuthed) {
    byId('userBadge').textContent = `${currentUser.email} (${currentUser.role})`;
  }
}

function clearMfaState() {
  pendingMfaChallengeId = '';
  byId('mfaForm').reset();
  byId('mfaAccountNotice').textContent = '';
  byId('devOtpHint').textContent = '';
  toggleHidden(byId('devOtpHint'), true);
  setFieldError('mfaCodeError', '');
}

function clearUploadState() {
  byId('uploadForm').reset();
  setFieldError('uploadValidationError', '');
  const selected = byId('selectedFilesList');
  const results = byId('uploadResultsList');
  selected.textContent = '';
  results.textContent = '';
  toggleHidden(selected, true);
  toggleHidden(results, true);
}

function resetToLoggedOut(message = '') {
  setToken('');
  currentUser = null;
  resetPasswordToggles();
  clearMfaState();
  clearUploadState();
  toggleHidden(byId('editFileForm'), true);
  setStage(STAGES.AUTH);
  if (message) {
    showStatus(message, true);
  }
}

function buildAuthHeaders(extra = {}) {
  const token = getToken();
  return token ? { ...extra, Authorization: `Bearer ${token}` } : { ...extra };
}

async function parseErrorMessage(response) {
  try {
    const data = await response.json();
    if (data && data.error && data.error.message) {
      return data.error.message;
    }
  } catch {
    return `Request failed (${response.status})`;
  }
  return `Request failed (${response.status})`;
}

function handleUnauthorized(response) {
  if (response.status === 401 && getToken()) {
    resetToLoggedOut('Session expired. Please sign in again.');
    throw new Error('Session expired');
  }
}

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: buildAuthHeaders(options.headers || {}),
  });
  handleUnauthorized(response);
  if (!response.ok) {
    throw new Error(await parseErrorMessage(response));
  }
  return response.json();
}

function createTextCell(text, className = '') {
  const td = document.createElement('td');
  td.textContent = text === null || text === undefined ? '' : String(text);
  if (className) {
    td.className = className;
  }
  return td;
}

function createActionButton(label, className, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.textContent = label;
  if (className) {
    btn.className = className;
  }
  btn.addEventListener('click', onClick);
  return btn;
}

function renderEmptyRow(tbody, colSpan, message) {
  tbody.textContent = '';
  const tr = document.createElement('tr');
  const td = createTextCell(message);
  td.colSpan = colSpan;
  tr.appendChild(td);
  tbody.appendChild(tr);
}

function createUploadListItem(nameText, detailText, variantClass) {
  const li = document.createElement('li');
  li.className = `upload-item ${variantClass}`.trim();

  const nameSpan = document.createElement('span');
  nameSpan.textContent = nameText;

  const detailSpan = document.createElement('span');
  detailSpan.textContent = detailText;

  li.appendChild(nameSpan);
  li.appendChild(detailSpan);
  return li;
}

function renderSelectedFilesPreview(files) {
  const list = byId('selectedFilesList');
  list.textContent = '';
  if (!files || files.length === 0) {
    toggleHidden(list, true);
    return;
  }
  for (const file of files) {
    const allowed = isAllowedClientFile(file.name);
    const detail = allowed
      ? `${formatBytes(file.size)} — Ready`
      : `Disallowed type (${getFileExtension(file.name) || 'none'}). Allowed: ${ALLOWED_EXT_SUMMARY}`;
    list.appendChild(createUploadListItem(file.name, detail, allowed ? '' : 'item-warn'));
  }
  toggleHidden(list, false);
}

function renderUploadResults(results) {
  const list = byId('uploadResultsList');
  list.textContent = '';
  if (!results || results.length === 0) {
    toggleHidden(list, true);
    return;
  }
  for (const item of results) {
    list.appendChild(createUploadListItem(item.name, item.message, item.ok ? 'item-ok' : 'item-err'));
  }
  toggleHidden(list, false);
}

function renderFilesTable(files, filterLabel = '') {
  const count = files ? files.length : 0;
  byId('filesMeta').textContent = filterLabel ? `${count} shown (${filterLabel})` : `${count} total`;

  const tbody = byId('filesTableBody');
  if (count === 0) {
    renderEmptyRow(tbody, 7, filterLabel ? 'No files match the current filter.' : 'No files uploaded yet.');
    return;
  }

  tbody.textContent = '';
  for (const file of files) {
    const tr = document.createElement('tr');
    tr.appendChild(createTextCell(file.id));
    tr.appendChild(createTextCell(file.ownerId));
    tr.appendChild(createTextCell(file.originalName));
    tr.appendChild(createTextCell(file.extension));
    tr.appendChild(createTextCell(formatBytes(file.sizeBytes)));
    tr.appendChild(createTextCell(file.description));

    const actionsTd = document.createElement('td');
    actionsTd.className = 'actions-cell';
    actionsTd.appendChild(createActionButton('Download', '', () => handleDownload(file)));
    actionsTd.appendChild(createActionButton('Edit', 'btn-secondary', () => openEditForm(file)));
    actionsTd.appendChild(createActionButton('Delete', 'btn-danger', () => handleDelete(file.id)));
    tr.appendChild(actionsTd);

    tbody.appendChild(tr);
  }
}

function renderUsersTable(users) {
  const count = users ? users.length : 0;
  byId('usersMeta').textContent = `${count} registered`;

  const tbody = byId('usersTableBody');
  if (count === 0) {
    renderEmptyRow(tbody, 4, 'No users found.');
    return;
  }

  tbody.textContent = '';
  for (const user of users) {
    const tr = document.createElement('tr');
    tr.appendChild(createTextCell(user.id));
    tr.appendChild(createTextCell(user.email));
    tr.appendChild(createTextCell(user.role));
    tr.appendChild(createTextCell(user.created_at || user.createdAt || ''));
    tbody.appendChild(tr);
  }
}

function renderLogsTable(logs, filterLabel = '') {
  const count = logs ? logs.length : 0;
  byId('logsMeta').textContent = filterLabel ? `${count} shown (${filterLabel})` : `${count} recent`;

  const tbody = byId('logsTableBody');
  if (count === 0) {
    renderEmptyRow(tbody, 8, filterLabel ? 'No logs match the current filter.' : 'No security events logged.');
    return;
  }

  tbody.textContent = '';
  for (const log of logs) {
    const tr = document.createElement('tr');
    tr.appendChild(createTextCell(log.createdAt));
    tr.appendChild(createTextCell(log.severity, `sev-${log.severity}`));
    tr.appendChild(createTextCell(log.eventType));
    tr.appendChild(createTextCell(log.actorEmail || (log.actorId ? `#${log.actorId}` : 'anonymous')));
    tr.appendChild(createTextCell(log.ipAddress));
    tr.appendChild(createTextCell(`${log.method} ${log.path}`));
    tr.appendChild(createTextCell(log.statusCode ?? ''));
    tr.appendChild(createTextCell(log.details));
    tbody.appendChild(tr);
  }
}

function describeActiveFilters(entries) {
  return entries
    .filter(([, value]) => Boolean(value))
    .map(([key, value]) => `${key}: ${value}`)
    .join(', ');
}

async function loadFiles(params = null) {
  let url = '/files';
  let filterLabel = '';
  if (params && (params.q || params.extension)) {
    const search = new URLSearchParams();
    if (params.q) search.set('q', params.q);
    if (params.extension) search.set('extension', params.extension);
    url = `/files/search?${search.toString()}`;
    filterLabel = describeActiveFilters([
      ['query', params.q],
      ['type', params.extension],
    ]);
  }
  const data = await apiRequest(url);
  renderFilesTable(data.files, filterLabel);
}

async function loadAdminUsers() {
  const data = await apiRequest('/auth/users');
  renderUsersTable(data.users);
}

async function loadSecurityLogs() {
  const params = new URLSearchParams();
  const eventType = byId('logEventInput').value.trim().toUpperCase();
  const severity = byId('logSeveritySelect').value;
  if (eventType) params.set('eventType', eventType);
  if (severity) params.set('severity', severity);
  const query = params.toString();
  const filterLabel = describeActiveFilters([
    ['event', eventType],
    ['severity', severity],
  ]);
  const data = await apiRequest(query ? `/admin/security-logs?${query}` : '/admin/security-logs');
  renderLogsTable(data.logs, filterLabel);
}

async function refreshAuthenticatedData() {
  await loadFiles();
  if (currentUser && currentUser.role === 'ADMIN') {
    await Promise.all([loadAdminUsers(), loadSecurityLogs()]);
  }
}

async function handleRegister(event) {
  event.preventDefault();
  const email = byId('regEmail').value.trim();
  const password = byId('regPassword').value;
  if (!validateRegisterFields(email, password)) {
    showStatus('Fix the highlighted registration fields before submitting.', true);
    return;
  }
  try {
    await apiRequest('/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    resetAuthForm('registerForm', ['regEmailError', 'regPasswordError']);
    byId('loginEmail').value = email;
    showStatus('Account created. Sign in with your email and password to receive an MFA code.');
  } catch (err) {
    showStatus(err.message, true);
  }
}

function enterMfaStage(email, challengeData) {
  clearMfaState();
  pendingMfaChallengeId = challengeData.challengeId || '';
  byId('mfaAccountNotice').textContent = `MFA challenge issued for ${email}. Enter the 6-digit code to finish signing in.`;
  const hint = byId('devOtpHint');
  if (challengeData.devOtp) {
    hint.textContent = `Dev OTP: ${challengeData.devOtp}`;
    toggleHidden(hint, false);
  }
  setStage(STAGES.MFA);
  byId('mfaCode').focus();
}

async function handleLogin(event) {
  event.preventDefault();
  const email = byId('loginEmail').value.trim();
  const password = byId('loginPassword').value;
  if (!validateLoginFields(email, password)) {
    showStatus('Enter a valid email and password to continue.', true);
    return;
  }
  try {
    const data = await apiRequest('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    resetAuthForm('loginForm', ['loginEmailError', 'loginPasswordError']);
    enterMfaStage(email, data);
    showStatus('Password verified. Enter your MFA code to finish signing in.');
  } catch (err) {
    showStatus(err.message, true);
  }
}

function handleBackToAuth() {
  clearMfaState();
  clearStatus();
  setStage(STAGES.AUTH);
}

async function handleVerifyMfa(event) {
  event.preventDefault();
  const code = byId('mfaCode').value.trim();
  if (!isMfaSubmissionReady(code)) {
    return;
  }
  try {
    const data = await apiRequest('/auth/mfa/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId: pendingMfaChallengeId, code }),
    });
    setToken(data.token);
    currentUser = data.user;
    clearMfaState();
    setStage(STAGES.DASHBOARD);
    showStatus(`Signed in as ${currentUser.email} (${currentUser.role}).`);
    await refreshAuthenticatedData();
  } catch (err) {
    showStatus(err.message, true);
  }
}

async function handleLogout() {
  try {
    if (getToken()) {
      await apiRequest('/auth/logout', { method: 'POST' });
    }
  } catch {
    // Session cleared client-side regardless of server response.
  }
  resetToLoggedOut();
  showStatus('Logged out cleanly.');
}

function handleFileSelectionChange() {
  setFieldError('uploadValidationError', '');
  const results = byId('uploadResultsList');
  results.textContent = '';
  toggleHidden(results, true);
  renderSelectedFilesPreview(Array.from(byId('uploadFileInput').files || []));
}

async function uploadOneFile(file, description) {
  if (!isAllowedClientFile(file.name)) {
    const ext = getFileExtension(file.name) || 'no extension';
    return {
      ok: false,
      name: file.name,
      message: `Blocked (${ext} not allowed). Use: ${ALLOWED_EXT_SUMMARY}`,
    };
  }
  const formData = new FormData();
  formData.append('file', file);
  formData.append('description', description);
  try {
    await apiRequest('/files', { method: 'POST', body: formData });
    return { ok: true, name: file.name, message: 'Uploaded securely' };
  } catch (err) {
    if (err.message === 'Session expired') {
      throw err;
    }
    return { ok: false, name: file.name, message: err.message };
  }
}

function reportUploadBatchSummary(results) {
  const succeeded = results.filter((item) => item.ok).length;
  const failed = results.length - succeeded;
  if (failed === 0) {
    showStatus(`Uploaded ${succeeded} file${succeeded === 1 ? '' : 's'} securely.`);
    return;
  }
  if (succeeded === 0) {
    showStatus(`Upload failed for all ${failed} file${failed === 1 ? '' : 's'}. Review details below.`, true);
    return;
  }
  showStatus(`Uploaded ${succeeded} of ${results.length} files (${failed} skipped/failed). Review details below.`, true);
}

async function handleUpload(event) {
  event.preventDefault();
  const files = Array.from(byId('uploadFileInput').files || []);
  if (files.length === 0) {
    setFieldError('uploadValidationError', 'Select at least one file before uploading.');
    return;
  }

  setFieldError('uploadValidationError', '');
  const description = byId('uploadDescInput').value.trim();
  const submitBtn = byId('uploadSubmitBtn');
  submitBtn.disabled = true;

  try {
    const results = [];
    for (const file of files) {
      results.push(await uploadOneFile(file, description));
    }
    byId('uploadForm').reset();
    renderSelectedFilesPreview([]);
    renderUploadResults(results);
    reportUploadBatchSummary(results);
    if (results.some((item) => item.ok)) {
      await refreshAuthenticatedData();
    }
  } catch (err) {
    if (err.message !== 'Session expired') {
      showStatus(err.message, true);
    }
  } finally {
    submitBtn.disabled = false;
  }
}

async function handleSearch(event) {
  event.preventDefault();
  try {
    await loadFiles({
      q: byId('searchQueryInput').value.trim(),
      extension: byId('searchExtSelect').value,
    });
    clearStatus();
  } catch (err) {
    showStatus(err.message, true);
  }
}

async function handleResetSearch() {
  byId('searchForm').reset();
  try {
    await loadFiles();
    clearStatus();
  } catch (err) {
    showStatus(err.message, true);
  }
}

async function handleResetLogFilters() {
  byId('logFilterForm').reset();
  try {
    await loadSecurityLogs();
    clearStatus();
  } catch (err) {
    showStatus(err.message, true);
  }
}

function openEditForm(file) {
  byId('editFileId').value = String(file.id);
  byId('editFileName').value = file.originalName;
  byId('editFileDesc').value = file.description || '';
  toggleHidden(byId('editFileForm'), false);
}

async function handleEditSave(event) {
  event.preventDefault();
  const originalName = byId('editFileName').value.trim();
  if (!originalName) {
    showStatus('Filename cannot be empty.', true);
    return;
  }
  try {
    const id = byId('editFileId').value;
    await apiRequest(`/files/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        originalName,
        description: byId('editFileDesc').value.trim(),
      }),
    });
    toggleHidden(byId('editFileForm'), true);
    showStatus('File metadata updated.');
    await refreshAuthenticatedData();
  } catch (err) {
    showStatus(err.message, true);
  }
}

async function handleDownload(file) {
  try {
    const response = await fetch(`/files/${encodeURIComponent(file.id)}/download`, {
      headers: buildAuthHeaders(),
    });
    handleUnauthorized(response);
    if (!response.ok) {
      throw new Error(await parseErrorMessage(response));
    }
    const blob = await response.blob();
    const blobUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = blobUrl;
    link.download = file.originalName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(blobUrl);
    if (currentUser && currentUser.role === 'ADMIN') {
      await loadSecurityLogs();
    }
  } catch (err) {
    if (err.message !== 'Session expired') {
      showStatus(err.message, true);
    }
  }
}

async function handleDelete(fileId) {
  try {
    await apiRequest(`/files/${encodeURIComponent(fileId)}`, { method: 'DELETE' });
    showStatus('File deleted.');
    await refreshAuthenticatedData();
  } catch (err) {
    showStatus(err.message, true);
  }
}

function bindEvents() {
  bindPasswordToggles();
  byId('registerForm').addEventListener('submit', handleRegister);
  byId('loginForm').addEventListener('submit', handleLogin);
  byId('mfaForm').addEventListener('submit', handleVerifyMfa);
  byId('backToAuthBtn').addEventListener('click', handleBackToAuth);
  byId('logoutBtn').addEventListener('click', handleLogout);
  byId('uploadFileInput').addEventListener('change', handleFileSelectionChange);
  byId('uploadForm').addEventListener('submit', handleUpload);
  byId('clearUploadBtn').addEventListener('click', clearUploadState);
  byId('searchForm').addEventListener('submit', handleSearch);
  byId('resetSearchBtn').addEventListener('click', handleResetSearch);
  byId('editFileForm').addEventListener('submit', handleEditSave);
  byId('cancelEditBtn').addEventListener('click', () => toggleHidden(byId('editFileForm'), true));
  byId('refreshUsersBtn').addEventListener('click', () =>
    loadAdminUsers().catch((err) => showStatus(err.message, true))
  );
  byId('logFilterForm').addEventListener('submit', (event) => {
    event.preventDefault();
    loadSecurityLogs().catch((err) => showStatus(err.message, true));
  });
  byId('resetLogFilterBtn').addEventListener('click', handleResetLogFilters);
}

async function restoreSession() {
  if (!getToken()) {
    setStage(STAGES.AUTH);
    return;
  }
  try {
    const data = await apiRequest('/auth/me');
    currentUser = data.user;
    setStage(STAGES.DASHBOARD);
    await refreshAuthenticatedData();
  } catch {
    resetToLoggedOut();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  bindEvents();
  restoreSession();
});
