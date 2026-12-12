const STORAGE = 'notes-app';
const $ = (id) => document.getElementById(id);

let notes = {}; // key -> { id, title, encrypted, updated, locked }
let currentNote = null; // in-memory credentials: { key, title, password }
let isBusy = false; // prevents racing async operations & duplicate records

/* ---------- Base64 helpers (chunked to prevent call-stack overflow) ---------- */
function uint8ToBase64(bytes) {
  let binary = '';
  const len = bytes.byteLength;
  const chunkSize = 0x8000;
  for (let i = 0; i < len; i += chunkSize) {
    binary += String.fromCharCode.apply(
      null,
      bytes.subarray(i, Math.min(i + chunkSize, len))
    );
  }
  return btoa(binary);
}

function base64ToUint8(base64) {
  const binary = atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/* ---------- Web Crypto API helpers ---------- */
async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  // Support empty password notes as well
  const passBytes = enc.encode(password || '');
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    passBytes,
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt, // Raw Uint8Array passed directly
      iterations: 100000,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptData(content, password) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);

  // Store only the content in the encrypted payload, never passwords
  const payload = enc.encode(JSON.stringify({ content }));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    payload
  );

  // Pack salt (16B) + iv (12B) + ciphertext
  const combined = new Uint8Array(salt.length + iv.length + ciphertext.byteLength);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(new Uint8Array(ciphertext), salt.length + iv.length);

  return uint8ToBase64(combined);
}

async function decryptData(encryptedBase64, password) {
  try {
    const raw = base64ToUint8(encryptedBase64);
    if (raw.length < 28) return null; // salt(16) + iv(12) minimum

    const salt = raw.subarray(0, 16);
    const iv = raw.subarray(16, 28);
    const ciphertext = raw.subarray(28);

    const key = await deriveKey(password, salt);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ciphertext
    );

    const parsed = JSON.parse(new TextDecoder().decode(plaintext));
    return typeof parsed.content === 'string' ? parsed.content : '';
  } catch (e) {
    return null; // Authentication tag mismatch or corrupted data
  }
}

/* ---------- Deterministic one-way lookup key ---------- */
async function makeStorageKey(title, password) {
  const enc = new TextEncoder();
  // Delimit title and exact password with null byte to prevent collisions
  const combined = enc.encode(`${title}\0${password || ''}`);
  const hash = await crypto.subtle.digest('SHA-256', combined);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/* ---------- Persistence ---------- */
function loadNotes() {
  try {
    const stored = localStorage.getItem(STORAGE);
    if (stored) notes = JSON.parse(stored);
    else notes = {};
  } catch (e) {
    notes = {};
  }
}

function saveNotes() {
  localStorage.setItem(STORAGE, JSON.stringify(notes));
}

/* ---------- View rendering ---------- */
function render() {
  const isEditing = currentNote !== null;

  $('list-view').classList.toggle('hidden', isEditing);
  $('edit-view').classList.toggle('hidden', !isEditing);

  // Header button visibility
  $('open-note').classList.toggle('hidden', isEditing);
  $('delete-all').classList.toggle('hidden', isEditing);
  $('save-note').classList.toggle('hidden', !isEditing);
  $('clear-note').classList.toggle('hidden', !isEditing);
  $('back-btn').classList.toggle('hidden', !isEditing);

  if (!isEditing) {
    renderNotesList();
  }
}

function renderNotesList() {
  const list = $('notes-list');
  list.innerHTML = '';

  const keys = Object.keys(notes).sort((a, b) => (notes[b].updated || 0) - (notes[a].updated || 0));

  if (keys.length === 0) {
    const emptyLi = document.createElement('li');
    emptyLi.className = 'empty-state';
    emptyLi.textContent = 'No saved notes yet. Enter a title above to create one.';
    list.appendChild(emptyLi);
    return;
  }

  for (const key of keys) {
    const item = notes[key];
    const li = document.createElement('li');
    if (item.locked) {
      li.classList.add('locked');
    }

    const infoDiv = document.createElement('div');
    infoDiv.className = 'note-info';

    const titleSpan = document.createElement('div');
    titleSpan.className = 'note-title';
    titleSpan.textContent = item.title;

    const metaSpan = document.createElement('div');
    metaSpan.className = 'meta';
    const dateStr = item.updated
      ? new Date(item.updated).toLocaleDateString() + ' ' + new Date(item.updated).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : '';
    metaSpan.textContent = (item.locked ? '🔒 Protected · ' : '') + dateStr;

    infoDiv.appendChild(titleSpan);
    infoDiv.appendChild(metaSpan);

    const delBtn = document.createElement('button');
    delBtn.className = 'delete-btn';
    delBtn.innerHTML = '&times;';
    delBtn.title = 'Delete note';
    delBtn.setAttribute('aria-label', `Delete note ${item.title}`);
    delBtn.onclick = (e) => {
      e.stopPropagation();
      deleteSingleNote(key, item.title);
    };

    li.appendChild(infoDiv);
    li.appendChild(delBtn);

    li.onclick = () => {
      $('open-title').value = item.title;
      if (item.locked) {
        $('open-password').value = '';
        $('open-password').focus();
        showStatus('Protected note. Enter password and click Open Note.');
      } else {
        $('open-password').value = '';
        openOrCreate();
      }
    };

    list.appendChild(li);
  }
}

function showStatus(text, duration = 3000) {
  const statusEl = $('status');
  statusEl.textContent = text;
  if (duration > 0) {
    setTimeout(() => {
      if (statusEl.textContent === text) {
        statusEl.textContent = '';
      }
    }, duration);
  }
}

/* ---------- Actions ---------- */
async function openOrCreate() {
  if (isBusy) return;
  const title = $('open-title').value.trim();
  // Password is treated exactly as entered (no trimming)
  const password = $('open-password').value;

  if (!title) {
    showStatus('Title is required.');
    $('open-title').focus();
    return;
  }

  isBusy = true;
  try {
    const key = await makeStorageKey(title, password);
    let content = '';

    if (notes[key] && notes[key].encrypted) {
      const decrypted = await decryptData(notes[key].encrypted, password);
      if (decrypted !== null) {
        content = decrypted;
      }
      // If decryption fails (incorrect password for this title),
      // we treat it as a new note with an empty canvas and show no error.
    }

    // Remember credentials internally while the note is open
    currentNote = { key, title, password };

    $('open-title').value = title;
    $('open-password').value = '';
    $('note-content').value = content;
    $('status').textContent = '';

    render();
    $('note-content').focus();
  } catch (err) {
    showStatus('Unable to open note.');
  } finally {
    isBusy = false;
  }
}

async function saveNote() {
  if (isBusy || !currentNote) return;
  isBusy = true;

  try {
    const content = $('note-content').value;
    const { key, title, password } = currentNote;

    const encrypted = await encryptData(content, password);

    // Save metadata and encrypted content. No password is ever stored.
    notes[key] = {
      id: key,
      title: title,
      encrypted: encrypted,
      locked: Boolean(password && password.length > 0),
      updated: Date.now()
    };

    saveNotes();
    showStatus('Saved.', 2000);
  } catch (err) {
    showStatus('Failed to save note.');
  } finally {
    isBusy = false;
  }
}

function clearNote() {
  $('note-content').value = '';
  showStatus('Cleared.', 1500);
}

function resetEditorState() {
  currentNote = null;
  $('open-title').value = '';
  $('open-password').value = '';
  $('note-content').value = '';
  $('status').textContent = '';
  render();
}

function deleteSingleNote(key, title) {
  if (isBusy) return;
  if (!confirm(`Delete note "${title}"?`)) return;

  delete notes[key];
  saveNotes();

  if (currentNote && currentNote.key === key) {
    currentNote = null;
  }
  render();
}

function deleteAll() {
  if (isBusy) return;
  if (!Object.keys(notes).length) return;
  if (!confirm('Delete ALL notes? This cannot be undone.')) return;

  notes = {};
  saveNotes();
  resetEditorState();
}

/* ---------- Event Wiring ---------- */
$('open-title').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    openOrCreate();
  }
});

$('open-password').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    openOrCreate();
  }
});

$('open-note').onclick = openOrCreate;
$('save-note').onclick = saveNote;
$('clear-note').onclick = clearNote;
$('delete-all').onclick = deleteAll;
$('back-btn').onclick = resetEditorState;
$('home-btn').onclick = resetEditorState;

// Support Ctrl+S and Cmd+S while editing
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) {
    e.preventDefault();
    if (currentNote !== null) {
      saveNote();
    }
  }
});

// Initial startup
loadNotes();
render();
