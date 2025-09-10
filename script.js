// script.js - Encrypted Chat Demo (client-side only)

// Uses Web Crypto API: PBKDF2 to derive AES-GCM key, AES-GCM encryption.

// Messages are stored in localStorage in encrypted form.

const passInput = document.getElementById('passphrase');

const sendBtn = document.getElementById('sendBtn');

const messageText = document.getElementById('messageText');

const messagesDiv = document.getElementById('messages');

const senderNameInput = document.getElementById('senderName');

const recipientNameInput = document.getElementById('recipientName');

const clearLocalBtn = document.getElementById('clearLocal');

const STORAGE_KEY = 'encrypted_chat_messages_v1';

// --- helpers: ArrayBuffer <-> base64

function arrayBufferToBase64(buffer) {

  const bytes = new Uint8Array(buffer);

  let binary = '';

  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);

  return btoa(binary);

}

function base64ToArrayBuffer(base64) {

  const binary = atob(base64);

  const len = binary.length;

  const bytes = new Uint8Array(len);

  for (let i = 0; i < len; i++) bytes[i] = binary.charCodeAt(i);

  return bytes.buffer;

}

const enc = new TextEncoder();

const dec = new TextDecoder();

// derive AES-GCM key from password and salt (Uint8Array)

async function deriveKey(password, salt) {

  const keyMaterial = await crypto.subtle.importKey(

    'raw',

    enc.encode(password),

    { name: 'PBKDF2' },

    false,

    ['deriveKey']

  );

  return crypto.subtle.deriveKey(

    {

      name: 'PBKDF2',

      salt,

      iterations: 120_000,

      hash: 'SHA-256'

    },

    keyMaterial,

    { name: 'AES-GCM', length: 256 },

    false,

    ['encrypt', 'decrypt']

  );

}

// encrypt plainText (string) -> returns { ct, iv, salt } (all base64)

async function encryptMessage(plainText, password) {

  const salt = crypto.getRandomValues(new Uint8Array(16));

  const iv = crypto.getRandomValues(new Uint8Array(12)); // AES-GCM 12 bytes

  const key = await deriveKey(password, salt);

  const ciphertext = await crypto.subtle.encrypt(

    { name: 'AES-GCM', iv },

    key,

    enc.encode(plainText)

  );

  return {

    ct: arrayBufferToBase64(ciphertext),

    iv: arrayBufferToBase64(iv.buffer),

    salt: arrayBufferToBase64(salt.buffer)

  };

}

// decrypt given ct/iv/salt using password -> returns plaintext string or throws

async function decryptMessage(ctBase64, ivBase64, saltBase64, password) {

  const ct = base64ToArrayBuffer(ctBase64);

  const iv = new Uint8Array(base64ToArrayBuffer(ivBase64));

  const salt = new Uint8Array(base64ToArrayBuffer(saltBase64));

  const key = await deriveKey(password, salt);

  const plainBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);

  return dec.decode(plainBuffer);

}

// localStorage helpers

function loadMessages() {

  const raw = localStorage.getItem(STORAGE_KEY);

  if (!raw) return [];

  try { return JSON.parse(raw); } catch { return []; }

}

function saveMessages(arr) { localStorage.setItem(STORAGE_KEY, JSON.stringify(arr)); }

// render messages, attempt to decrypt each using current passphrase

async function renderMessages() {

  messagesDiv.innerHTML = '';

  const pass = passInput.value;

  const msgs = loadMessages();

  for (const msg of msgs) {

    const el = document.createElement('div');

    el.classList.add('message', msg.sender === senderNameInput.value ? 'me' : 'them');

    const meta = document.createElement('div');

    meta.className = 'meta';

    meta.textContent = `${msg.sender} → ${msg.recipient} • ${new Date(msg.ts).toLocaleString()}`;

    const body = document.createElement('div');

    body.className = 'body';

    // if passphrase provided, try to decrypt; otherwise show limited info

    if (pass) {

      try {

        const plaintext = await decryptMessage(msg.ct, msg.iv, msg.salt, pass);

        body.textContent = plaintext;

      } catch (e) {

        body.textContent = '🔒 Encrypted message (wrong passphrase or corrupted)';

      }

    } else {

      body.textContent = '🔒 Encrypted message — enter passphrase to decrypt';

    }

    el.appendChild(meta);

    el.appendChild(body);

    messagesDiv.appendChild(el);

  }

  messagesDiv.scrollTop = messagesDiv.scrollHeight;

}

// send button handler

sendBtn.addEventListener('click', async () => {

  const text = messageText.value.trim();

  const pass = passInput.value;

  const sender = senderNameInput.value.trim() || 'Me';

  const recipient = recipientNameInput.value.trim() || 'Friend';

  if (!text) return alert('Type a message to send.');

  if (!pass) return alert('Enter a shared passphrase to encrypt the message.');

  try {

    sendBtn.disabled = true;

    sendBtn.textContent = 'Encrypting...';

    const { ct, iv, salt } = await encryptMessage(text, pass);

    const msgs = loadMessages();

    msgs.push({

      sender,

      recipient,

      ct,

      iv,

      salt,

      ts: Date.now()

    });

    saveMessages(msgs);

    messageText.value = '';

    await renderMessages();

  } catch (err) {

    console.error(err);

    alert('Encryption failed. See console.');

  } finally {

    sendBtn.disabled = false;

    sendBtn.textContent = 'Send (Encrypt & Store)';

  }

});

// clear local storage

clearLocalBtn.addEventListener('click', () => {

  if (!confirm('Clear all locally stored messages? This cannot be undone.')) return;

  localStorage.removeItem(STORAGE_KEY);

  renderMessages();

});

// live update when passphrase changes so UI shows decrypted messages when correct passphrase entered

passInput.addEventListener('input', () => {

  // small debounce

  if (window._renderTimeout) clearTimeout(window._renderTimeout);

  window._renderTimeout = setTimeout(renderMessages, 300);

});

// initial render

renderMessages();