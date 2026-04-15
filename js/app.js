/**
 * app.js — SecureBoard application logic
 *
 * State model
 * ──────────────────────────────────────────────────
 *  session.user       { id, username }  stored in localStorage
 *  session.privateKey CryptoKey         imported from localStorage JWK on load
 *
 * localStorage keys used
 * ──────────────────────────────────────────────────
 *  sb_user        JSON  { id, username }
 *  sb_private_key JSON  JWK of RSA private key
 */

/* ── Server API wrappers ──────────────────────────────────── */

const API = {
  _json(res) {
    if (!res.ok && res.status !== 409 && res.status !== 404) {
      return res.json().then(d => { throw new Error(d.error || `HTTP ${res.status}`); });
    }
    return res.json();
  },

  register(username, publicKey) {
    return fetch('api/register.php', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ username, public_key: publicKey }),
    }).then(this._json);
  },

  login(username) {
    return fetch('api/login.php', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ username }),
    }).then(this._json);
  },

  getUsers() {
    return fetch('api/users.php').then(this._json);
  },

  postMessage(senderId, contentEncrypted, iv, keyBundle) {
    return fetch('api/post_message.php', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({
        sender_id:         senderId,
        content_encrypted: contentEncrypted,
        iv,
        key_bundle:        keyBundle,
      }),
    }).then(this._json);
  },

  getMessages(userId) {
    return fetch(`api/get_messages.php?user_id=${userId}`).then(this._json);
  },
};

/* ── Application state ───────────────────────────────────── */

let session = { user: null, privateKey: null };
let autoRefreshTimer = null;

/* ── Bootstrap ───────────────────────────────────────────── */

document.addEventListener('DOMContentLoaded', async () => {
  wireTabBar();
  wireAuthButtons();
  wireBoardButtons();

  // Restore session from localStorage
  const savedUser = localStorage.getItem('sb_user');
  const savedKey  = localStorage.getItem('sb_private_key');

  if (savedUser && savedKey) {
    try {
      session.user       = JSON.parse(savedUser);
      session.privateKey = await Crypto.importPrivateKey(savedKey);
      showBoard();
    } catch {
      clearSession();
      showAuth();
    }
  } else {
    showAuth();
  }
});

/* ── Tab bar ─────────────────────────────────────────────── */

function wireTabBar() {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
}

function switchTab(name) {
  document.querySelectorAll('.tab-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.tab === name)
  );
  document.querySelectorAll('.tab-panel').forEach(p =>
    p.classList.toggle('hidden', p.id !== `tab-${name}`)
  );
}

/* ── Auth wiring ─────────────────────────────────────────── */

function wireAuthButtons() {
  document.getElementById('register-btn').addEventListener('click', handleRegister);
  document.getElementById('login-btn').addEventListener('click', handleLogin);

  document.getElementById('register-username')
    .addEventListener('keydown', e => { if (e.key === 'Enter') handleRegister(); });
  document.getElementById('login-username')
    .addEventListener('keydown', e => { if (e.key === 'Enter') handleLogin(); });
}

/* ── Board wiring ────────────────────────────────────────── */

function wireBoardButtons() {
  document.getElementById('logout-btn').addEventListener('click', handleLogout);
  document.getElementById('post-btn').addEventListener('click', handlePost);
  document.getElementById('refresh-btn').addEventListener('click', () => loadMessages());
}

/* ── View switching ──────────────────────────────────────── */

function showAuth() {
  document.getElementById('auth-view').classList.remove('hidden');
  document.getElementById('board-view').classList.add('hidden');
  document.getElementById('header-user-chip').classList.add('hidden');
  stopAutoRefresh();
}

function showBoard() {
  document.getElementById('auth-view').classList.add('hidden');
  document.getElementById('board-view').classList.remove('hidden');

  const chip = document.getElementById('header-user-chip');
  chip.classList.remove('hidden');
  chip.querySelector('.logged-in-name').textContent = session.user.username;

  loadUsers();
  loadMessages();
  startAutoRefresh();
}

function clearSession() {
  session = { user: null, privateKey: null };
  localStorage.removeItem('sb_user');
  localStorage.removeItem('sb_private_key');
}

/* ── Auto-refresh ─────────────────────────────────────────── */

function startAutoRefresh() {
  stopAutoRefresh();
  autoRefreshTimer = setInterval(() => loadMessages(true), 15_000);
}

function stopAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
}

/* ── Register ─────────────────────────────────────────────── */

async function handleRegister() {
  const errEl = document.getElementById('register-error');
  const okEl  = document.getElementById('register-ok');
  errEl.classList.add('hidden');
  okEl.classList.add('hidden');

  const username = document.getElementById('register-username').value.trim();
  if (!username) return showAlert(errEl, 'Please enter a username.');
  if (!/^[a-zA-Z0-9_]{3,30}$/.test(username))
    return showAlert(errEl, 'Username: 3–30 alphanumeric chars or underscores.');

  const btn = document.getElementById('register-btn');
  setLoading(btn, 'Generating keys\u2026');

  try {
    showAlert(okEl, 'Step 1/4 — Generating RSA-2048 key pair\u2026', 'info');

    const keyPair       = await Crypto.generateRSAKeyPair();
    const publicKeyB64  = await Crypto.exportPublicKey(keyPair.publicKey);
    const privateKeyJwk = await Crypto.exportPrivateKey(keyPair.privateKey);

    showAlert(okEl, 'Step 2/4 — Registering public key with server\u2026', 'info');

    const res = await API.register(username, publicKeyB64);
    if (res.error) return showAlert(errEl, res.error);

    showAlert(okEl, 'Step 3/4 — Saving private key to localStorage\u2026', 'info');

    localStorage.setItem('sb_private_key', privateKeyJwk);
    localStorage.setItem('sb_user', JSON.stringify({ id: res.user_id, username: res.username }));

    session.user       = { id: res.user_id, username: res.username };
    session.privateKey = keyPair.privateKey;

    showAlert(okEl, 'Step 4/4 — Done! Loading board\u2026');
    setTimeout(showBoard, 700);

  } catch (err) {
    showAlert(errEl, 'Registration failed: ' + err.message);
  } finally {
    clearLoading(btn, 'Generate Keys & Register');
  }
}

/* ── Login ────────────────────────────────────────────────── */

async function handleLogin() {
  const errEl = document.getElementById('login-error');
  errEl.classList.add('hidden');

  const username = document.getElementById('login-username').value.trim();
  if (!username) return showAlert(errEl, 'Please enter your username.');

  const btn = document.getElementById('login-btn');
  setLoading(btn, 'Logging in\u2026');

  try {
    const res = await API.login(username);
    if (res.error) {
      return showAlert(errEl,
        res.error === 'User not found'
          ? 'User not found. Did you register on this device first?'
          : res.error
      );
    }

    // Private key must be in localStorage (this device)
    const savedKey  = localStorage.getItem('sb_private_key');
    const savedUser = localStorage.getItem('sb_user');

    if (!savedKey || !savedUser) {
      return showAlert(errEl,
        'No private key found in this browser. ' +
        'Keys are device-specific — register here, or log in from the device you registered on.'
      );
    }

    const localUser = JSON.parse(savedUser);
    if (localUser.username.toLowerCase() !== username.toLowerCase()) {
      return showAlert(errEl,
        `The private key stored here belongs to "${escHtml(localUser.username)}", not "${escHtml(username)}". ` +
        'Please use the correct browser/device.'
      );
    }

    session.privateKey = await Crypto.importPrivateKey(savedKey);
    session.user       = { id: res.user.id, username: res.user.username };
    localStorage.setItem('sb_user', JSON.stringify(session.user));

    showBoard();

  } catch (err) {
    showAlert(errEl, 'Login failed: ' + err.message);
  } finally {
    clearLoading(btn, 'Login');
  }
}

/* ── Logout ───────────────────────────────────────────────── */

function handleLogout() {
  clearSession();
  document.getElementById('login-username').value    = '';
  document.getElementById('register-username').value = '';
  showAuth();
}

/* ── Load users (sidebar + recipient checkboxes) ─────────── */

async function loadUsers() {
  try {
    const data = await API.getUsers();
    renderSidebarUsers(data.users);
    renderRecipientPills(data.users);
  } catch (err) {
    console.error('Failed to load users:', err);
  }
}

function renderSidebarUsers(users) {
  const el = document.getElementById('sidebar-users');
  if (!users.length) {
    el.innerHTML = '<p style="font-size:0.75rem;color:var(--txt-lo)">No users yet</p>';
    return;
  }
  el.innerHTML = users.map(u => `
    <div class="user-row">
      <div class="avatar" style="background:${avatarColor(u.username)}">
        ${escHtml(u.username[0].toUpperCase())}
      </div>
      <span class="user-row-name ${u.id == session.user.id ? 'me' : ''}">
        ${escHtml(u.username)}${u.id == session.user.id ? '<span class="you-tag">(you)</span>' : ''}
      </span>
    </div>
  `).join('');
}

function renderRecipientPills(users) {
  const wrap = document.getElementById('recipients-wrap');
  wrap.innerHTML = users.map(u => {
    const isMe = u.id == session.user.id;
    return `
      <div>
        <input
          type="checkbox"
          class="rcpt-check"
          id="rcpt-${u.id}"
          value="${u.id}"
          ${isMe ? 'checked disabled' : 'checked'}
        >
        <label class="rcpt-pill" for="rcpt-${u.id}">
          ${escHtml(u.username)}${isMe ? '\u00a0(you)' : ''}
        </label>
      </div>
    `;
  }).join('');
}

/* ── Load messages ────────────────────────────────────────── */

async function loadMessages(silent = false) {
  const container = document.getElementById('messages-list');

  if (!silent) {
    container.innerHTML = '<div class="center-msg"><span class="spinner"></span></div>';
  }

  try {
    const data = await API.getMessages(session.user.id);
    await renderMessages(data.messages, container);
  } catch (err) {
    container.innerHTML = `<div class="center-msg" style="color:var(--red)">
      Failed to load messages: ${escHtml(err.message)}
    </div>`;
  }
}

async function renderMessages(messages, container) {
  if (!messages.length) {
    container.innerHTML = '<div class="center-msg">No messages yet. Post the first one!</div>';
    return;
  }

  const html = await Promise.all(messages.map(buildCard));
  container.innerHTML = html.join('');

  // Wire toggle buttons
  container.querySelectorAll('.crypto-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const details = btn.nextElementSibling;
      const open    = details.classList.toggle('hidden');
      btn.textContent = open ? '\u25ba Show raw crypto data' : '\u25bc Hide raw crypto data';
    });
  });
}

async function buildCard(msg) {
  const isMine  = msg.sender_id == session.user.id;
  let plaintext = null;

  if (msg.encrypted_key) {
    try {
      const aesKey  = await Crypto.unwrapAESKey(msg.encrypted_key, session.privateKey);
      plaintext     = await Crypto.decryptMessage(msg.content_encrypted, msg.iv, aesKey);
    } catch {
      plaintext = null; // decryption error — treat as locked
    }
  }

  const canRead   = plaintext !== null;
  const cardClass = isMine ? 'mine' : (canRead ? 'decrypted' : 'locked');

  const badge = isMine
    ? '<span class="badge badge-you">you</span>'
    : canRead
      ? '<span class="badge badge-ok">decrypted</span>'
      : '<span class="badge badge-lock">locked</span>';

  const body = canRead
    ? `<div class="msg-body">${escHtml(plaintext)}</div>`
    : `<div class="msg-locked-label">
         <svg width="12" height="12" viewBox="0 0 24 24" fill="none"
              stroke="currentColor" stroke-width="2" stroke-linecap="round">
           <rect x="3" y="11" width="18" height="11" rx="2"/>
           <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
         </svg>
         ${msg.encrypted_key ? 'Decryption failed' : 'You are not a recipient of this message'}
       </div>`;

  const cryptoInfo = canRead ? `
    <span class="crypto-toggle">&#9658; Show raw crypto data</span>
    <div class="crypto-details hidden">
      <strong>Algorithm:</strong> AES-256-GCM + RSA-OAEP-SHA256<br>
      <strong>IV (base64):</strong> <span class="mono">${escHtml(msg.iv)}</span><br>
      <strong>Ciphertext (first 60 chars):</strong>
        <span class="mono">${escHtml(msg.content_encrypted.slice(0, 60))}&hellip;</span><br>
      <strong>Your wrapped AES key (first 60 chars):</strong>
        <span class="mono">${escHtml((msg.encrypted_key || '').slice(0, 60))}&hellip;</span>
    </div>
  ` : '';

  return `
    <div class="msg-card ${cardClass}">
      <div class="msg-meta">
        <div class="msg-from">
          ${escHtml(msg.sender_username)}
          ${badge}
        </div>
        <span class="msg-time">${fmtTime(msg.created_at)}</span>
      </div>
      ${body}
      ${cryptoInfo}
    </div>
  `;
}

/* ── Post message ─────────────────────────────────────────── */

async function handlePost() {
  const statusEl = document.getElementById('post-status');
  statusEl.classList.add('hidden');

  const text = document.getElementById('message-input').value.trim();
  if (!text) return showAlert(statusEl, 'Write a message first.', 'error');

  // Collect selected recipient IDs; always include self
  const checked = Array.from(
    document.querySelectorAll('.rcpt-check:checked')
  ).map(cb => parseInt(cb.value));

  if (!checked.includes(session.user.id)) checked.push(session.user.id);

  const btn = document.getElementById('post-btn');
  setLoading(btn, 'Encrypting\u2026');

  try {
    // 1. Fetch up-to-date public keys
    showAlert(statusEl, 'Fetching recipient public keys\u2026', 'info');
    const { users } = await API.getUsers();
    const recipients = users.filter(u => checked.includes(parseInt(u.id)));

    if (!recipients.length) {
      return showAlert(statusEl, 'No valid recipients found.', 'error');
    }

    // 2. Generate one-time AES session key
    showAlert(statusEl, 'Generating AES-256-GCM session key\u2026', 'info');
    const aesKey = await Crypto.generateAESKey();

    // 3. Encrypt the message body
    showAlert(statusEl, 'Encrypting message body\u2026', 'info');
    const { ciphertext, iv } = await Crypto.encryptMessage(text, aesKey);

    // 4. Wrap session key with each recipient's RSA public key
    showAlert(statusEl, `Wrapping session key for ${recipients.length} recipient(s)\u2026`, 'info');
    const keyBundle = await Promise.all(
      recipients.map(async u => {
        const rsaPub      = await Crypto.importPublicKey(u.public_key);
        const wrappedKey  = await Crypto.wrapAESKey(aesKey, rsaPub);
        return { recipient_id: parseInt(u.id), encrypted_key: wrappedKey };
      })
    );

    // 5. Send to server
    showAlert(statusEl, 'Posting encrypted message to server\u2026', 'info');
    const res = await API.postMessage(session.user.id, ciphertext, iv, keyBundle);
    if (res.error) throw new Error(res.error);

    showAlert(statusEl, 'Message posted successfully!', 'success');
    document.getElementById('message-input').value = '';
    await loadMessages();
    setTimeout(() => statusEl.classList.add('hidden'), 3000);

  } catch (err) {
    showAlert(statusEl, 'Post failed: ' + err.message, 'error');
  } finally {
    clearLoading(btn, 'Encrypt & Post');
  }
}

/* ── Utility ─────────────────────────────────────────────── */

function escHtml(str) {
  const d = document.createElement('div');
  d.textContent = String(str);
  return d.innerHTML;
}

function fmtTime(mysqlTs) {
  // MySQL returns "YYYY-MM-DD HH:MM:SS" in server local time
  return new Date(mysqlTs.replace(' ', 'T'))
    .toLocaleString(undefined, {
      year: 'numeric', month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
}

/** Deterministic avatar colour from username string */
function avatarColor(name) {
  const palette = ['#6c63ff','#3b82f6','#22c55e','#f59e0b','#ec4899','#14b8a6','#f97316'];
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return palette[h % palette.length];
}

function showAlert(el, msg, type = 'success') {
  el.className = `alert alert-${type === 'error' ? 'error' : type === 'info' ? 'info' : 'success'}`;
  el.textContent = msg;
  el.classList.remove('hidden');
}

function setLoading(btn, label) {
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> ${label}`;
}

function clearLoading(btn, label) {
  btn.disabled = false;
  btn.textContent = label;
}
