const TOKEN_KEY = 'sfs_session_token';
let currentUser = null;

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

function toggleHidden(el, shouldHide) {
  el.classList.toggle('hidden', shouldHide);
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

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: buildAuthHeaders(options.headers || {}),
  });

  if (response.status === 401 && getToken()) {
    resetToLoggedOut('Session expired. Please sign in again.');
    throw new Error('Session expired');
  }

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

function renderFilesTable(files) {
  const tbody = byId('filesTableBody');
  if (!files || files.length === 0) {
    renderEmptyRow(tbody, 7, 'No files found.');
    return;
  }

  tbody.textContent = '';
  for (const file of files) {
    const tr = document.createElement('tr');
    tr.appendChild(createTextCell(file.id));
    tr.appendChild(createTextCell(file.ownerId));
    tr.appendChild(createTextCell(file.originalName));
    tr.appendChild(createTextCell(file.extension));
    tr.appendChild(createTextCell(`${file.sizeBytes} B`));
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
  const tbody = byId('usersTableBody');
  if (!users || users.length === 0) {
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

function renderLogsTable(logs) {
  const tbody = byId('logsTableBody');
  if (!logs || logs.length === 0) {
    renderEmptyRow(tbody, 8, 'No security events logged.');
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

function updateDashboardVisibility() {
  const isAuthed = Boolean(currentUser);
  const isAdmin = Boolean(currentUser && currentUser.role === 'ADMIN');

  toggleHidden(byId('authSection'), isAuthed);
  toggleHidden(byId('sessionBar'), !isAuthed);
  toggleHidden(byId('userDashboard'), !isAuthed);
  toggleHidden(byId('adminDashboard'), !isAdmin);

  if (isAuthed) {
    byId('userBadge').textContent = `${currentUser.email} (${currentUser.role})`;
  }
}

function resetToLoggedOut(message = '') {
  setToken('');
  currentUser = null;
  toggleHidden(byId('editFileForm'), true);
  updateDashboardVisibility();
  if (message) {
    showStatus(message, true);
  }
}

async function loadFiles(params = null) {
  let url = '/files';
  if (params && (params.q || params.extension)) {
    const search = new URLSearchParams();
    if (params.q) search.set('q', params.q);
    if (params.extension) search.set('extension', params.extension);
    url = `/files/search?${search.toString()}`;
  }
  const data = await apiRequest(url);
  renderFilesTable(data.files);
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
  const data = await apiRequest(query ? `/admin/security-logs?${query}` : '/admin/security-logs');
  renderLogsTable(data.logs);
}

async function refreshAuthenticatedData() {
  await loadFiles();
  if (currentUser && currentUser.role === 'ADMIN') {
    await Promise.all([loadAdminUsers(), loadSecurityLogs()]);
  }
}

async function handleRegister(event) {
  event.preventDefault();
  try {
    const email = byId('regEmail').value.trim();
    const password = byId('regPassword').value;
    await apiRequest('/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    byId('registerForm').reset();
    showStatus('Account created. You can now log in.');
  } catch (err) {
    showStatus(err.message, true);
  }
}

async function handleLogin(event) {
  event.preventDefault();
  try {
    const email = byId('loginEmail').value.trim();
    const password = byId('loginPassword').value;
    const data = await apiRequest('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    byId('mfaChallengeId').value = data.challengeId;
    const hint = byId('devOtpHint');
    if (data.devOtp) {
      hint.textContent = `Dev OTP: ${data.devOtp}`;
      toggleHidden(hint, false);
    } else {
      toggleHidden(hint, true);
    }
    showStatus('Password verified. Enter your 6-digit MFA code to finish signing in.');
  } catch (err) {
    showStatus(err.message, true);
  }
}

async function handleVerifyMfa(event) {
  event.preventDefault();
  try {
    const challengeId = byId('mfaChallengeId').value.trim();
    const code = byId('mfaCode').value.trim();
    const data = await apiRequest('/auth/mfa/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId, code }),
    });
    setToken(data.token);
    currentUser = data.user;
    byId('loginForm').reset();
    byId('mfaForm').reset();
    toggleHidden(byId('devOtpHint'), true);
    updateDashboardVisibility();
    showStatus(`Signed in as ${currentUser.email}.`);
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

async function handleUpload(event) {
  event.preventDefault();
  const fileInput = byId('uploadFileInput');
  if (!fileInput.files || fileInput.files.length === 0) {
    showStatus('Select a file to upload.', true);
    return;
  }
  try {
    const formData = new FormData();
    formData.append('file', fileInput.files[0]);
    formData.append('description', byId('uploadDescInput').value.trim());
    await apiRequest('/files', { method: 'POST', body: formData });
    byId('uploadForm').reset();
    showStatus('File uploaded securely.');
    await refreshAuthenticatedData();
  } catch (err) {
    showStatus(err.message, true);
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
  try {
    const id = byId('editFileId').value;
    await apiRequest(`/files/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        originalName: byId('editFileName').value.trim(),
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
    showStatus(err.message, true);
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
  byId('registerForm').addEventListener('submit', handleRegister);
  byId('loginForm').addEventListener('submit', handleLogin);
  byId('mfaForm').addEventListener('submit', handleVerifyMfa);
  byId('logoutBtn').addEventListener('click', handleLogout);
  byId('uploadForm').addEventListener('submit', handleUpload);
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
}

async function restoreSession() {
  if (!getToken()) {
    updateDashboardVisibility();
    return;
  }
  try {
    const data = await apiRequest('/auth/me');
    currentUser = data.user;
    updateDashboardVisibility();
    await refreshAuthenticatedData();
  } catch {
    resetToLoggedOut();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  bindEvents();
  restoreSession();
});
