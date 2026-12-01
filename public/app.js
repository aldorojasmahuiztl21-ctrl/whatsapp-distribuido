let socket = null;
let usuarioActual = null;
let chatIdActual = 1;
let chatsUsuario = [];
let usuariosRegistradosCache = [];
let colorEstadoSeleccionado = '#005c4b';

let estadosGrupoActual = [];
let estadoIndiceActual = 0;
let estadoTimer = null;
let estadoInterval = null;
const usuariosEstadosVistos = new Set();
let estadoActualEnVisor = null;

const mensajesCache = new Map();
let mensajeRespondiendo = null;
let mensajeMenuActivoId = null;

let mediaRecorder = null;
let audioChunks = [];
let audioStream = null;
let recordingInterval = null;
let recordingSeconds = 0;
let enviarAlDetener = false;

window.addEventListener('storage', (event) => {
  if (usuarioActual && event.key === `sesion_activa_user_${usuarioActual.id}`) {
    const tokenNuevo = event.newValue;
    const tokenActual = sessionStorage.getItem('token_pestana_actual');
    
    if (tokenNuevo && tokenNuevo !== tokenActual) {
      alert('Ya has iniciado sesión en una pestaña nueva. Esta sesión se cerrará.');
      usuarioActual = null;
      if (socket) socket.disconnect();
      location.reload();
    }
  }
});

function inicializarSocket() {
  if (!usuarioActual) return;
  if (socket) socket.disconnect();

  socket = io({ withCredentials: true });

  socket.on('info_nodo', data => {
    const badge = document.getElementById('nodo-badge');
    if (badge) badge.innerText = `${escaparHtml(data.nodo)}`;
  });

  socket.on('connect', () => socket.emit('join_chat', chatIdActual));
  socket.on('connect_error', err => console.warn('Conexión: ' + err.message));

  socket.on('mensaje_recibido', async data => {
    const esChatAbierto = Number(data.chatId) === Number(chatIdActual);
    const esDeOtro = usuarioActual && Number(data.usuarioId) !== Number(usuarioActual.id);

    if (esChatAbierto) {
      const opened = await abrirMensaje(data);
      if (Number(data.chatId) === Number(chatIdActual)) renderizarMensaje(opened);
      if (esDeOtro && !document.hidden) {
        await marcarChatComoLeido(chatIdActual);
        return;
      }
    }
    cargarListaChats();
  });

  socket.on('mensajes_leidos', data => {
    if (Number(data.chatId) === Number(chatIdActual)) {
      document.querySelectorAll('#chat-box .check-mark').forEach(el => {
        el.classList.add('read');
      });
    }
  });

  socket.on('actualizar_lista_chats', () => {
    cargarListaChats();
  });

  socket.on('chat_vaciado', data => {
    if (Number(data.chatId) === Number(chatIdActual)) {
      document.getElementById('chat-box').innerHTML = '';
      mensajesCache.clear();
    }
    cargarListaChats();
  });
}

// Web Crypto; HTTPS (o localhost) requerido. Ninguna clave privada sale sin cifrar.
const E2EE = (() => {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const subtle = globalThis.crypto?.subtle;
  const bytes = n => crypto.getRandomValues(new Uint8Array(n));
  const hex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('');
  const b64 = b => { let s = ''; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s); };
  const un64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  let privateKeys = null, ownKeys = null, owner = null;
  const publicCache = new Map(), blobs = new Map();
  function available() { if (!subtle) throw new Error('Abre la aplicación mediante HTTPS o localhost para usar el cifrado.'); }
  async function derived(password, salt) {
    available();
    const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    return subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, base, 256);
  }
  async function auth(password, email) {
    // Separación de dominios: esta credencial NO permite descifrar la bóveda.
    return hex(await derived(password, enc.encode('chat-auth-v1:' + email.trim().toLowerCase())));
  }
  async function seal(value, password) {
    const salt = bytes(16), iv = bytes(12);
    const key = await subtle.importKey('raw', await derived(password, salt), 'AES-GCM', false, ['encrypt']);
    const data = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('chat-vault-v1') }, key, enc.encode(JSON.stringify(value)));
    return { v: 1, iterations: 600000, salt: b64(salt), iv: b64(iv), data: b64(data) };
  }
  async function open(vault, password) {
    if (vault?.v !== 1 || vault.iterations !== 600000) throw new Error('Bóveda incompatible');
    const key = await subtle.importKey('raw', await derived(password, un64(vault.salt)), 'AES-GCM', false, ['decrypt']);
    return JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: un64(vault.iv), additionalData: enc.encode('chat-vault-v1') }, key, un64(vault.data))));
  }
  async function generate() {
    available();
    const rsa = await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
    const sign = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    return { enc: await subtle.exportKey('jwk', rsa.privateKey), sign: await subtle.exportKey('jwk', sign.privateKey), publicKeys: { enc: await subtle.exportKey('jwk', rsa.publicKey), sign: await subtle.exportKey('jwk', sign.publicKey) } };
  }
  async function fingerprint(keys) {
    const { enc: r, sign: s } = keys;
    return hex(await subtle.digest('SHA-256', enc.encode(JSON.stringify([r.kty, r.n, r.e, s.kty, s.crv, s.x, s.y]))));
  }
  async function pin(id, keys) {
    const fp = await fingerprint(keys);
    const name = `e2ee-pin:${owner}:${id}`;
    const old = localStorage.getItem(name);
    if (old && old !== fp) throw new Error(`La clave del usuario ${id} cambió. No se enviará ni abrirá el mensaje. Verifica su identidad fuera de este chat.`);
    localStorage.setItem(name, fp);
    return keys;
  }
  async function unlock(bundle, id) {
    const rsa = await subtle.importKey('jwk', bundle.enc, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    const sign = await subtle.importKey('jwk', bundle.sign, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    // Comprobar que el respaldo corresponde a las claves públicas.
    const probe = bytes(32);
    const pub = await subtle.importKey('jwk', bundle.publicKeys.enc, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    if (hex(await subtle.decrypt('RSA-OAEP', rsa, await subtle.encrypt('RSA-OAEP', pub, probe))) !== hex(probe)) throw new Error('Respaldo inconsistente');
    const verify = await subtle.importKey('jwk', bundle.publicKeys.sign, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    if (!await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, verify, await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, sign, probe), probe)) throw new Error('Respaldo inconsistente');
    privateKeys = { enc: rsa, sign }; ownKeys = bundle.publicKeys; owner = id;
    await pin(id, ownKeys);
  }
  async function publicFor(id) {
    if (Number(id) === Number(owner)) return ownKeys;
    if (!publicCache.has(id)) publicCache.set(id, await pin(id, await api(`/api/keys/${id}`)));
    return publicCache.get(id);
  }
  async function encrypt(chatId, content) {
    if (!privateKeys) throw new Error('Inicia sesión para desbloquear tus claves.');
    const members = await api(`/api/chats/${chatId}/keys`);
    const missing = members.filter(m => !m.keys);
    if (missing.length) throw new Error('Falta activar el cifrado de: ' + missing.map(m => m.nombre).join(', '));
    const aes = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const raw = await subtle.exportKey('raw', aes), iv = bytes(12), keys = {};
    const context = { chat: Number(chatId), sender: Number(owner), id: hex(bytes(16)) };
    for (const member of members) {
      await pin(member.id, member.keys);
      const key = await subtle.importKey('jwk', member.keys.enc, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
      keys[member.id] = b64(await subtle.encrypt('RSA-OAEP', key, raw));
    }
    const cipher = b64(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(JSON.stringify(context)) }, aes, enc.encode(JSON.stringify(content))));
    const e = { v: 1, context, iv: b64(iv), keys, cipher };
    e.signature = b64(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKeys.sign, enc.encode(JSON.stringify(e))));
    return e;
  }
  async function decrypt(e, chatId, senderId) {
    if (e.v !== 1 || e.context.chat !== Number(chatId) || e.context.sender !== Number(senderId)) throw new Error('Contexto del mensaje inválido');
    const keys = await publicFor(senderId);
    const verify = await subtle.importKey('jwk', keys.sign, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const unsigned = { v: e.v, context: e.context, iv: e.iv, keys: e.keys, cipher: e.cipher };
    if (!await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, verify, un64(e.signature), enc.encode(JSON.stringify(unsigned)))) throw new Error('Firma inválida');
    if (!e.keys[owner]) throw new Error('Este mensaje es anterior a tu incorporación al chat');
    const raw = await subtle.decrypt('RSA-OAEP', privateKeys.enc, un64(e.keys[owner]));
    const aes = await subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    return JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: un64(e.iv), additionalData: enc.encode(JSON.stringify(e.context)) }, aes, un64(e.cipher))));
  }
  async function upload(file) {
    if (file.size > 25 * 1024 * 1024 - 16) throw new Error('El archivo supera los 25 MB');
    const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const iv = bytes(12);
    const cipher = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('chat-file-v1') }, key, await file.arrayBuffer());
    const form = new FormData(); form.append('file', new Blob([cipher], { type: 'application/octet-stream' }), 'encrypted.bin');
    const result = await api('/api/upload', { method: 'POST', body: form });
    return { url: result.url, key: b64(await subtle.exportKey('raw', key)), iv: b64(iv), name: file.name || 'Adjunto', type: file.type || 'application/octet-stream' };
  }
  async function download(file) {
    if (!/^\/uploads\/[a-f0-9-]+\.bin$/.test(file.url)) throw new Error('Ruta de archivo inválida');
    const cacheKey = file.url + ':' + file.key;
    if (blobs.has(cacheKey)) return blobs.get(cacheKey);
    const response = await fetch(file.url);
    if (!response.ok) throw new Error('No se pudo descargar el adjunto');
    const key = await subtle.importKey('raw', un64(file.key), 'AES-GCM', false, ['decrypt']);
    const raw = await subtle.decrypt({ name: 'AES-GCM', iv: un64(file.iv), additionalData: enc.encode('chat-file-v1') }, key, await response.arrayBuffer());
    // Nunca generar HTML/SVG ejecutable en un blob del mismo origen.
    const type = /^(image\/(png|jpeg|gif|webp)|audio\/[\w.+-]+|video\/[\w.+-]+)(;.*)?$/.test(file.type) ? file.type : 'application/octet-stream';
    const url = URL.createObjectURL(new Blob([raw], { type })); blobs.set(cacheKey, url); return url;
  }
  async function proof(value, bundle) {
    const key = await subtle.importKey('jwk', bundle.sign, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    return b64(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(JSON.stringify(value))));
  }
  function clear() { privateKeys = ownKeys = owner = null; publicCache.clear(); for (const url of blobs.values()) URL.revokeObjectURL(url); blobs.clear(); }
  return { auth, seal, open, generate, fingerprint, unlock, encrypt, decrypt, upload, download, proof, clear, available, recovery: () => hex(bytes(32)) };
})();

async function api(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || 'No se pudo completar la operación');
  return data;
}
const post = (url, data) => api(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
let authMode = 'login', authGrant = null, recoveryVault = null, expectedPublicKeys = null;
let pendingRecoveryCode = null, pendingUser = null;
function cambiarAuth(mode) {
  authMode = mode; authGrant = null;
  document.getElementById('step-1').style.display = 'block';
  document.getElementById('step-2').style.display = 'none';
  document.getElementById('step-keys').style.display = 'none';
  document.getElementById('reg-nombre').style.display = mode === 'setup' ? 'block' : 'none';
  document.getElementById('reg-telefono').style.display = mode === 'setup' ? 'block' : 'none';
  document.getElementById('login-password').style.display = mode === 'login' ? 'block' : 'none';
  document.getElementById('auth-submit').textContent = mode === 'login' ? 'Ingresar' : 'Enviar código';
  document.getElementById('auth-intro').textContent = mode === 'login' ? 'Ingresa con tu correo y contraseña.' : mode === 'setup' ? 'Crea tu cuenta o activa la contraseña de tu cuenta anterior.' : 'Recupera tu contraseña con tu correo y la clave de recuperación guardada. Sin esa clave no es posible recuperar el historial cifrado.';
  document.getElementById('auth-error-1').style.display = 'none';
}
function authError(id, error) { const box = document.getElementById(id); box.textContent = error.message; box.style.display = 'block'; }
async function solicitarCodigo() {
  try {
    E2EE.available();
    const correo = document.getElementById('reg-correo').value.trim().toLowerCase();
    if (authMode === 'login') {
      const password = document.getElementById('login-password').value;
      const data = await post('/api/auth/login', { correo, authSecret: await E2EE.auth(password, correo) });
      const bundle = await E2EE.open(data.vault, password);
      if (await E2EE.fingerprint(bundle.publicKeys) !== await E2EE.fingerprint(data.publicKeys)) throw new Error('Las claves del servidor no coinciden con tu respaldo');
      await E2EE.unlock(bundle, data.usuario.id);
      document.getElementById('login-password').value = '';
      await entrar(data.usuario);
      return;
    }
    const data = await post('/api/auth/solicitar-codigo', { mode: authMode, correo, nombre: document.getElementById('reg-nombre').value.trim(), telefono: document.getElementById('reg-telefono').value.trim() });
    document.getElementById('step-1').style.display = 'none';
    document.getElementById('step-2').style.display = 'block';
    document.getElementById('code-hint').textContent = data.mensaje;
  } catch (err) { authError('auth-error-1', err); }
}
async function verificarCodigo() {
  try {
    const result = await post('/api/auth/verificar-codigo', { correo: document.getElementById('reg-correo').value, codigo: document.getElementById('reg-codigo').value.trim() });
    authGrant = result.grant; authMode = result.mode; recoveryVault = result.recoveryVault; expectedPublicKeys = result.publicKeys;
    document.getElementById('reg-codigo').value = '';
    document.getElementById('step-2').style.display = 'none';
    document.getElementById('step-keys').style.display = 'block';
    document.getElementById('recovery-key').style.display = authMode === 'recover' ? 'block' : 'none';
  } catch (err) { authError('auth-error-2', err); }
}
async function completarCuenta() {
  const button = document.getElementById('complete-auth'); button.disabled = true;
  try {
    const password = document.getElementById('new-password').value;
    if (password.length < 12 || password.length > 256) throw new Error('Usa una contraseña de entre 12 y 256 caracteres.');
    if (password !== document.getElementById('confirm-password').value) throw new Error('Las contraseñas no coinciden.');
    let bundle, backup;
    if (authMode === 'recover') {
      const code = document.getElementById('recovery-key').value.trim().toLowerCase().replace(/[\s-]/g, '');
      try { bundle = await E2EE.open(recoveryVault, code); }
      catch (_) { throw new Error('Clave de recuperación incorrecta.'); }
      if (await E2EE.fingerprint(bundle.publicKeys) !== await E2EE.fingerprint(expectedPublicKeys)) throw new Error('El respaldo no corresponde a la cuenta.');
    } else {
      bundle = await E2EE.generate();
      pendingRecoveryCode = E2EE.recovery();
      backup = await E2EE.seal(bundle, pendingRecoveryCode);
    }
    const authSecret = await E2EE.auth(password, document.getElementById('reg-correo').value);
    const vault = await E2EE.seal(bundle, password);
    const request = { grant: authGrant, authSecret, vault };
    if (authMode === 'recover') request.proof = await E2EE.proof(request, bundle);
    else { request.recoveryVault = backup; request.publicKeys = bundle.publicKeys; }
    const result = await post('/api/auth/completar', request);
    await E2EE.unlock(bundle, result.usuario.id);
    for (const id of ['new-password', 'confirm-password', 'recovery-key']) document.getElementById(id).value = '';
    authGrant = recoveryVault = expectedPublicKeys = null;
    if (authMode === 'setup') {
      pendingUser = result.usuario;
      document.getElementById('step-keys').style.display = 'none';
      document.getElementById('step-backup').style.display = 'block';
      document.getElementById('recovery-code-display').textContent = pendingRecoveryCode;
    } else await entrar(result.usuario);
  } catch (err) { authError('auth-error-keys', err); }
  finally { button.disabled = false; }
}
function descargarRecuperacion() {
  const url = URL.createObjectURL(new Blob([`Clave de recuperación de WhatsApp ITP Web\nCuenta: ${pendingUser.correo}\n\n${pendingRecoveryCode}\n\nGuárdala fuera del navegador. Se requiere junto con acceso a tu correo para recuperar la contraseña y conservar los mensajes. No la compartas.\n`], { type: 'text/plain' }));
  const a = document.createElement('a'); a.href = url; a.download = 'clave-recuperacion.txt'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function confirmarRespaldo() {
  if (!document.getElementById('backup-saved').checked) return;
  const user = pendingUser; pendingUser = pendingRecoveryCode = null;
  document.getElementById('recovery-code-display').textContent = '';
  await entrar(user);
}
async function entrar(user) {
  usuarioActual = user;
  const token = crypto.randomUUID();
  sessionStorage.setItem('token_pestana_actual', token);
  localStorage.setItem(`sesion_activa_user_${user.id}`, token);
  document.getElementById('auth-modal').style.display = 'none';
  inicializarSocket(); actualizarUIUsuario();
  await cargarListaChats(); await seleccionarChat(1); cargarEstados();
}
async function cerrarSesion() {
  try { await post('/api/auth/logout', {}); } finally { E2EE.clear(); if (socket) socket.disconnect(); usuarioActual = null; location.reload(); }
}
async function enviarSeguro(data) {
  try {
    if (!socket?.connected) throw new Error('Sin conexión. Espera a que se reconecte antes de enviar.');
    const content = { texto: data.texto || '', replyInfo: data.replyInfo || null, respuestaAId: data.respuestaAId || null, attachment: data.attachment || null };
    if (data.file) content.attachment = await E2EE.upload(data.file);
    if (data.archivoUrl) {
      const response = await fetch(data.archivoUrl);
      if (!response.ok) throw new Error('No se pudo leer el archivo que quieres reenviar');
      content.attachment = await E2EE.upload(new File([await response.blob()], data.nombreArchivo || 'Adjunto', { type: data.tipoArchivo || 'application/octet-stream' }));
    }
    const envelope = await E2EE.encrypt(data.chatId, content);
    await new Promise((resolve, reject) => socket.timeout(15000).emit('nuevo_mensaje', { chatId: data.chatId, envelope }, (err, response) => {
      if (err) reject(new Error('No se confirmó el envío. Revisa el historial antes de reenviar.'));
      else if (response?.error) reject(new Error(response.error)); else resolve();
    }));
    return true;
  } catch (err) { alert(err.message); return false; }
}
async function abrirMensaje(data) {
  const raw = data.texto || data.contenido || '';
  try {
    const e = JSON.parse(raw);
    const content = await E2EE.decrypt(e, data.chatId ?? data.chat_id, data.usuarioId ?? data.usuario_id);
    const reply = content.replyInfo;
    const safeReply = reply && Number.isSafeInteger(Number(reply.id)) ? { id: Number(reply.id), usuarioNombre: String(reply.usuarioNombre || ''), textoResumen: String(reply.textoResumen || '') } : null;
    const result = { ...data, texto: String(content.texto || ''), replyInfo: safeReply, respuestaAId: Number(content.respuestaAId) || null, archivoUrl: null, tipoArchivo: null };
    if (content.attachment) {
      try { result.archivoUrl = await E2EE.download(content.attachment); result.tipoArchivo = content.attachment.type; result.nombreArchivo = content.attachment.name; }
      catch (_) { result.texto += '\n[No se pudo abrir o verificar el adjunto]'; }
    }
    return result;
  } catch (err) {
    if (!raw.startsWith('{"v":1,')) {
      const legacyUrl = data.archivo_url || data.archivoUrl;
      return { ...data, texto: '[Mensaje anterior sin cifrado] ' + raw,
        archivoUrl: /^\/uploads\/[a-zA-Z0-9._-]+$/.test(legacyUrl || '') ? legacyUrl : null,
        tipoArchivo: String(data.tipo_archivo || data.tipoArchivo || ''), replyInfo: null };
    }
    return { ...data, texto: '🔒 ' + (err.message || 'No se pudo descifrar el mensaje'), archivoUrl: null, replyInfo: null };
  }
}


// --- PERFIL ---

function actualizarUIUsuario() {
  if (!usuarioActual) return;
  const inicial = usuarioActual.nombre[0].toUpperCase();
  const miniAvatar = document.getElementById('user-avatar-mini');
  const bigAvatar = document.getElementById('profile-avatar-big');

  if (usuarioActual.foto_url) {
    miniAvatar.innerHTML = `<img src="${escaparHtml(usuarioActual.foto_url)}">`;
    bigAvatar.innerHTML = `<img src="${escaparHtml(usuarioActual.foto_url)}">`;
  } else {
    miniAvatar.innerText = inicial;
    bigAvatar.innerText = inicial;
  }

  document.getElementById('profile-name-text').innerText = usuarioActual.nombre;
  document.getElementById('profile-email-text').innerText = usuarioActual.correo || '-';
  document.getElementById('profile-phone-text').innerText = usuarioActual.telefono;
  document.getElementById('profile-desc-input').value = usuarioActual.descripcion || '¡Hola! Estoy usando WhatsApp Web Distribuido.';
}

async function subirFotoPerfil() {
  const input = document.getElementById('profilePhotoInput');
  if (!input.files || input.files.length === 0 || !usuarioActual) return;

  const formData = new FormData();
  formData.append('foto', input.files[0]);
  formData.append('usuarioId', usuarioActual.id);

  try {
    const res = await fetch('/api/perfil/foto', { method: 'POST', body: formData });
    const data = await res.json();
    if (data.status === 'ok') {
      usuarioActual.foto_url = data.fotoUrl;
      actualizarUIUsuario();
      cargarEstados();
    }
  } catch (err) {
    console.error('Error subiendo foto:', err);
  }
  input.value = '';
}

async function guardarDescripcionPerfil() {
  if (!usuarioActual) return;
  const descripcion = document.getElementById('profile-desc-input').value.trim();

  try {
    const res = await fetch('/api/perfil/descripcion', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usuarioId: usuarioActual.id, descripcion })
    });
    const data = await res.json();
    if (data.status === 'ok') {
      usuarioActual.descripcion = data.descripcion;
      const btn = document.getElementById('btn-save-desc');
      btn.innerText = 'OK';
      setTimeout(() => (btn.innerText = '✓'), 1500);
    }
  } catch (err) {
    console.error('Error guardando descripción:', err);
  }
}

// --- CHATS E INSIGNIAS ---

async function cargarListaChats() {
  if (!usuarioActual) return;
  try {
    const res = await fetch(`/api/usuarios/${usuarioActual.id}/chats`);
    chatsUsuario = await res.json();
    renderizarListaChats(chatsUsuario);
    actualizarInsigniasLaterales();
  } catch (err) {
    console.error('Error cargando chats:', err);
  }
}

function actualizarInsigniasLaterales() {
  let totalNoLeidos = 0;
  chatsUsuario.forEach(c => {
    totalNoLeidos += Number(c.noLeidos) || 0;
  });

  const badgeChats = document.getElementById('chats-total-badge');
  if (badgeChats) {
    if (totalNoLeidos > 0) {
      badgeChats.innerText = totalNoLeidos > 99 ? '99+' : totalNoLeidos;
      badgeChats.classList.remove('hidden');
    } else {
      badgeChats.classList.add('hidden');
    }
  }
}

function renderizarListaChats(lista) {
  const contenedor = document.getElementById('lista-chats');
  contenedor.innerHTML = '';

  lista.forEach(chat => {
    const item = document.createElement('div');
    item.className = `list-item ${Number(chat.id) === Number(chatIdActual) ? 'active' : ''}`;
    item.onclick = () => seleccionarChat(chat.id);

    const avatarHtml = chat.foto_url
      ? `<img src="${escaparHtml(chat.foto_url)}">`
      : (chat.es_grupo ? 'SO2' : escaparHtml(chat.nombre[0].toUpperCase()));

    const tieneNoLeidos = Number(chat.noLeidos) > 0;
    const horaTexto = chat.hora
      ? new Date(chat.hora).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : '';

    item.innerHTML = `
      <div class="avatar">${avatarHtml}</div>
      <div class="item-details">
        <div class="item-title">${escaparHtml(chat.nombre)}</div>
        <div class="item-subtitle ${tieneNoLeidos ? 'unread' : ''}">${escaparHtml(chat.subtitulo || '')}</div>
      </div>
      <div class="item-meta">
        ${horaTexto ? `<span class="chat-time ${tieneNoLeidos ? 'unread' : ''}">${horaTexto}</span>` : ''}
        ${tieneNoLeidos ? `<span class="unread-badge">${chat.noLeidos}</span>` : ''}
      </div>
    `;
    contenedor.appendChild(item);
  });
}

function filtrarChatsLista() {
  const q = document.getElementById('buscar-chat-input').value.toLowerCase();
  const filtrados = chatsUsuario.filter(c => c.nombre.toLowerCase().includes(q));
  renderizarListaChats(filtrados);
}

async function marcarChatComoLeido(chatId) {
  if (!usuarioActual || !chatId) return;
  try {
    await fetch(`/api/chats/${chatId}/leer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usuarioId: usuarioActual.id })
    });
    await cargarListaChats();
  } catch (err) {
    console.error('Error marcando leído:', err);
  }
}

async function seleccionarChat(id) {
  chatIdActual = Number(id);
  cancelarRespuesta();
  cerrarMenuMensaje();
  if (socket) socket.emit('join_chat', chatIdActual);

  await marcarChatComoLeido(chatIdActual);

  const info = chatsUsuario.find(c => Number(c.id) === chatIdActual);
  if (info) {
    document.getElementById('chat-header-nombre').innerText = info.nombre;
    document.getElementById('chat-header-sub').innerText = info.es_grupo ? 'Multi-nodo Redis' : (info.telefono || 'Chat privado');
    const headerAvatar = document.getElementById('chat-header-avatar');
    if (info.foto_url) {
      headerAvatar.innerHTML = `<img src="${escaparHtml(info.foto_url)}">`;
    } else {
      headerAvatar.innerText = info.es_grupo ? 'SO2' : info.nombre[0].toUpperCase();
    }
  }

  renderizarListaChats(chatsUsuario);
  await cargarHistorial();
}

async function abrirModalNuevoChat() {
  if (!usuarioActual) return;
  document.getElementById('modal-nuevo-chat').classList.add('active');
  document.getElementById('buscar-usuario-input').value = '';

  try {
    const res = await fetch(`/api/usuarios?excludeId=${usuarioActual.id}`);
    usuariosRegistradosCache = await res.json();
    renderizarUsuariosModal(usuariosRegistradosCache);
  } catch (err) {
    console.error('Error cargando usuarios:', err);
  }
}

function renderizarUsuariosModal(lista) {
  const contenedor = document.getElementById('lista-usuarios-registrados');
  contenedor.innerHTML = '';

  if (lista.length === 0) {
    contenedor.innerHTML = '<div style="padding:16px; text-align:center; color:#8696a0;">No hay otros usuarios registrados.</div>';
    return;
  }

  lista.forEach(u => {
    const row = document.createElement('div');
    row.className = 'list-item';
    row.onclick = () => iniciarChatPrivadoCon(u.id);

    const avatarHtml = u.foto_url ? `<img src="${escaparHtml(u.foto_url)}">` : escaparHtml(u.nombre[0].toUpperCase());
    row.innerHTML = `
      <div class="avatar">${avatarHtml}</div>
      <div class="item-details">
        <div class="item-title"><span>${escaparHtml(u.nombre)}</span></div>
        <div class="item-subtitle">${escaparHtml(u.telefono)} • ${escaparHtml(u.descripcion || '')}</div>
      </div>
    `;
    contenedor.appendChild(row);
  });
}

function filtrarUsuariosModal() {
  const q = document.getElementById('buscar-usuario-input').value.toLowerCase();
  const filtrados = usuariosRegistradosCache.filter(
    u => u.nombre.toLowerCase().includes(q) || u.telefono.toLowerCase().includes(q)
  );
  renderizarUsuariosModal(filtrados);
}

async function iniciarChatPrivadoCon(otroUsuarioId) {
  try {
    const res = await fetch('/api/chats/privado', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usuario1Id: usuarioActual.id, usuario2Id: otroUsuarioId })
    });
    const data = await res.json();
    if (data.status === 'ok') {
      cerrarModal('modal-nuevo-chat');
      await cargarListaChats();
      seleccionarChat(data.chatId);
    }
  } catch (err) {
    console.error('Error chat privado:', err);
  }
}

// --- MENSAJES ---

function escaparHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function obtenerTextoResumenMensaje(msg) {
  if (msg.texto) return msg.texto;
  const mime = msg.tipoArchivo || '';
  if (mime.startsWith('image/')) return '📷 Foto';
  if (mime.startsWith('video/')) return '🎥 Video';
  if (mime.startsWith('audio/')) return '🎤 Nota de voz / Audio';
  if (msg.archivoUrl) return '📄 Documento adjunto';
  return 'Mensaje';
}

function abrirMenuMensaje(event, msgId) {
  event.stopPropagation();
  const popup = document.getElementById('msg-action-popup');

  if (mensajeMenuActivoId === Number(msgId) && popup.style.display === 'flex') {
    cerrarMenuMensaje();
    return;
  }

  cerrarMenuMensaje();
  mensajeMenuActivoId = Number(msgId);

  const btn = event.currentTarget;
  btn.classList.add('active');

  popup.style.display = 'flex';
  const rect = btn.getBoundingClientRect();
  const popupWidth = 170;
  const popupHeight = 132;

  let left = rect.left - popupWidth + 24;
  if (left < 70) left = rect.left;
  if (left + popupWidth > window.innerWidth - 12) {
    left = window.innerWidth - popupWidth - 12;
  }

  let top = rect.bottom + 4;
  if (top + popupHeight > window.innerHeight - 70) {
    top = rect.top - popupHeight - 4;
  }

  popup.style.left = `${left}px`;
  popup.style.top = `${top}px`;
}

function cerrarMenuMensaje() {
  mensajeMenuActivoId = null;
  const popup = document.getElementById('msg-action-popup');
  if (popup) popup.style.display = 'none';
  document.querySelectorAll('.msg-chevron.active').forEach(el => el.classList.remove('active'));
}

function accionResponderPopup() {
  if (!mensajeMenuActivoId) return;
  const msgId = mensajeMenuActivoId;
  cerrarMenuMensaje();
  prepararRespuesta(msgId);
}

function prepararRespuesta(msgId) {
  const msg = mensajesCache.get(Number(msgId));
  if (!msg) return;

  const esMio = usuarioActual && Number(msg.usuarioId) === Number(usuarioActual.id);
  const nombreMostrar = esMio ? 'You' : msg.usuarioNombre;
  const textoResumen = obtenerTextoResumenMensaje(msg);

  mensajeRespondiendo = {
    id: Number(msg.id),
    usuarioNombre: msg.usuarioNombre,
    textoResumen
  };

  document.getElementById('reply-preview-sender').innerText = nombreMostrar;
  document.getElementById('reply-preview-text').innerText = textoResumen;
  document.getElementById('reply-preview-bar').style.display = 'flex';
  document.getElementById('mensaje').focus();
}

function cancelarRespuesta() {
  mensajeRespondiendo = null;
  const bar = document.getElementById('reply-preview-bar');
  if (bar) bar.style.display = 'none';
}

function accionReenviarPopup() {
  if (!mensajeMenuActivoId || !usuarioActual) return;
  const msgId = mensajeMenuActivoId;
  cerrarMenuMensaje();

  const msg = mensajesCache.get(Number(msgId));
  if (!msg) return;

  const contenedor = document.getElementById('lista-chats-reenvio');
  if (!contenedor) return;
  
  contenedor.innerHTML = '';
  document.getElementById('modal-reenviar-chat').classList.add('active');

  if (!chatsUsuario || chatsUsuario.length === 0) {
    fetch(`/api/usuarios/${usuarioActual.id}/chats`)
      .then(res => res.json())
      .then(data => {
        chatsUsuario = data;
        poblarListaReenvio(contenedor, msg);
      })
      .catch(() => {
        contenedor.innerHTML = '<div style="padding:16px; text-align:center; color:#8696a0;">No se pudieron cargar los chats.</div>';
      });
  } else {
    poblarListaReenvio(contenedor, msg);
  }
}

function poblarListaReenvio(contenedor, msg) {
  if (chatsUsuario.length === 0) {
    contenedor.innerHTML = '<div style="padding:16px; text-align:center; color:#8696a0;">No hay chats disponibles.</div>';
    return;
  }

  chatsUsuario.forEach(chat => {
    const row = document.createElement('div');
    row.className = 'list-item';
    row.onclick = () => ejecutarReenvioMensaje(chat.id, msg);

    const avatarHtml = chat.foto_url
      ? `<img src="${escaparHtml(chat.foto_url)}">`
      : (chat.es_grupo ? 'SO2' : escaparHtml(chat.nombre[0].toUpperCase()));

    row.innerHTML = `
      <div class="avatar">${avatarHtml}</div>
      <div class="item-details">
        <div class="item-title">${escaparHtml(chat.nombre)}</div>
        <div class="item-subtitle">${chat.es_grupo ? 'Grupo' : 'Chat privado'}</div>
      </div>
    `;
    contenedor.appendChild(row);
  });
}

async function ejecutarReenvioMensaje(destinoChatId, msg) {
  cerrarModal('modal-reenviar-chat');

  if (socket) {
    await enviarSeguro({
      chatId: Number(destinoChatId),
      usuarioId: usuarioActual.id,
      usuarioNombre: usuarioActual.nombre,
      usuarioFoto: usuarioActual.foto_url || null,
      telefono: usuarioActual.telefono,
      texto: msg.texto ? `[Reenviado] ${msg.texto}` : '',
      archivoUrl: msg.archivoUrl || null,
      nombreArchivo: msg.nombreArchivo || 'Adjunto',
      tipoArchivo: msg.tipoArchivo || msg.tipo_archivo || null,
      respuestaAId: null,
      replyInfo: null
    });
  }

  seleccionarChat(destinoChatId);
}

function accionCopiarPopup() {
  if (!mensajeMenuActivoId) return;
  const msg = mensajesCache.get(Number(mensajeMenuActivoId));
  cerrarMenuMensaje();
  if (msg && msg.texto && navigator.clipboard) {
    navigator.clipboard.writeText(msg.texto).catch(() => {});
  }
}

function scrollToMensaje(msgId) {
  const row = document.getElementById(`msg-row-${msgId}`);
  if (!row) return;
  row.scrollIntoView({ behavior: 'smooth', block: 'center' });
  row.classList.add('highlight');
  setTimeout(() => row.classList.remove('highlight'), 1400);
}

async function cargarHistorial() {
  const selected = chatIdActual;
  try {
    const rows = await api(`/api/chats/${selected}/mensajes`);
    if (selected !== chatIdActual) return;
    document.getElementById('chat-box').innerHTML = '';
    mensajesCache.clear();
    for (const row of rows) {
      const msg = await abrirMensaje({ ...row, id: Number(row.id), chatId: row.chat_id, usuarioId: row.usuario_id,
        texto: row.contenido, leido: Boolean(row.leido), timestamp: new Date(row.enviado_en).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) });
      if (selected !== chatIdActual) return;
      renderizarMensaje(msg);
    }
  } catch (err) { alert(err.message); }
}

function renderizarMensaje(data) {
  const box = document.getElementById('chat-box');
  const msgId = Number(data.id);
  if (msgId && document.getElementById(`msg-row-${msgId}`)) return;
  if (msgId) mensajesCache.set(msgId, data);

  const miId = usuarioActual ? Number(usuarioActual.id) : null;
  const emisorId = data.usuarioId !== undefined ? Number(data.usuarioId) : Number(data.usuario_id);
  const esMio = miId !== null && !isNaN(emisorId) && miId === emisorId;
  const estaLeido = Boolean(data.leido);

  const msgRow = document.createElement('div');
  msgRow.className = `msg-row ${esMio ? 'sent' : 'received'}`;
  if (msgId) msgRow.id = `msg-row-${msgId}`;

  let quotedHtml = '';
  if (data.replyInfo && data.replyInfo.id) {
    const esAutorPropio = usuarioActual && data.replyInfo.usuarioNombre === usuarioActual.nombre;
    const autorCita = esAutorPropio ? 'You' : escaparHtml(data.replyInfo.usuarioNombre);
    
    let miniMedia = '';
    if (data.replyInfo.archivoUrl) {
      miniMedia = `<div style="font-size:11px; color:#00a884; margin-top:2px;">📷 Archivo multimedia</div>`;
    }

    quotedHtml = `
      <div class="quoted-msg-box" onclick="scrollToMensaje(${data.replyInfo.id})">
        <div class="quoted-msg-sender">${autorCita}</div>
        <div class="quoted-msg-text">${escaparHtml(data.replyInfo.textoResumen)}</div>
        ${miniMedia}
      </div>
    `;
  }

  let mediaHtml = '';
  if (data.archivoUrl) {
    const mime = data.tipoArchivo || '';
    if (mime.startsWith('image/')) {
      mediaHtml = `<div class="media-box"><img src="${data.archivoUrl}" /></div>`;
    } else if (mime.startsWith('video/')) {
      mediaHtml = `<div class="media-box"><video controls src="${data.archivoUrl}"></video></div>`;
    } else if (mime.startsWith('audio/')) {
      mediaHtml = `<div class="audio-box"><audio controls src="${data.archivoUrl}"></audio></div>`;
    } else {
      const nombreArchivo = data.nombreArchivo || 'Documento adjunto';
      mediaHtml = `
        <div class="media-box">
          <a href="${escaparHtml(data.archivoUrl)}" download="${escaparHtml(nombreArchivo)}" rel="noopener">
            <span>📄</span>
            <span style="flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escaparHtml(nombreArchivo)}</span>
            <span style="color:#00a884;">⬇</span>
          </a>
        </div>`;
    }
  }

  msgRow.innerHTML = `
    <div class="msg-wrapper">
      <div class="msg-bubble" ondblclick="${msgId ? `prepararRespuesta(${msgId})` : ''}">
        ${msgId ? `<button class="msg-chevron" onclick="abrirMenuMensaje(event, ${msgId})" title="Opciones">⌄</button>` : ''}
        ${!esMio ? `<div class="msg-sender">${escaparHtml(data.usuarioNombre)} ${data.nodoOrigen ? `<span style="font-size:10px; color:#8696a0;">[${data.nodoOrigen}]</span>` : ''}</div>` : ''}
        ${quotedHtml}
        ${data.texto ? `<div>${escaparHtml(data.texto)}</div>` : ''}
        ${mediaHtml}
        <div class="msg-footer">
          <span class="msg-time">${data.timestamp}</span>
          ${esMio ? `<span class="check-mark ${estaLeido ? 'read' : ''}">✓✓</span>` : ''}
        </div>
      </div>
    </div>
  `;

  box.appendChild(msgRow);
  box.scrollTop = box.scrollHeight;
}

async function enviarMensaje() {
  const input = document.getElementById('mensaje');
  if (input.value.trim() !== '' && usuarioActual && socket) {
    const sent = await enviarSeguro({
      chatId: chatIdActual,
      usuarioId: usuarioActual.id,
      usuarioNombre: usuarioActual.nombre,
      usuarioFoto: usuarioActual.foto_url || null,
      telefono: usuarioActual.telefono,
      texto: input.value.trim(),
      respuestaAId: mensajeRespondiendo ? mensajeRespondiendo.id : null,
      replyInfo: mensajeRespondiendo ? { ...mensajeRespondiendo } : null
    });
    if (sent) { input.value = ''; cancelarRespuesta(); }
  }
}

async function subirArchivo() {
  const input = document.getElementById('fileInput');
  if (!input.files.length || !usuarioActual) return;
  const sent = await enviarSeguro({ chatId: chatIdActual, file: input.files[0], respuestaAId: mensajeRespondiendo?.id, replyInfo: mensajeRespondiendo ? { ...mensajeRespondiendo } : null });
  if (sent) { input.value = ''; cancelarRespuesta(); }
}

// --- NOTAS DE VOZ ---

async function iniciarGrabacionAudio() {
  if (!usuarioActual) return;
  if (mediaRecorder && mediaRecorder.state === 'recording') return;

  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    alert('Tu navegador bloqueó el micrófono.');
    return;
  }

  try {
    audioStream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mimeType = MediaRecorder.isTypeSupported('audio/webm') ? 'audio/webm' : 'audio/ogg';
    const extension = mimeType.includes('webm') ? 'webm' : 'ogg';

    mediaRecorder = new MediaRecorder(audioStream, { mimeType });
    audioChunks = [];
    enviarAlDetener = false;

    mediaRecorder.ondataavailable = (e) => {
      if (e.data.size > 0) audioChunks.push(e.data);
    };

    const recordingChat = chatIdActual;
    const recordingReply = mensajeRespondiendo ? { ...mensajeRespondiendo } : null;
    mediaRecorder.onstop = async () => {
      if (audioStream) audioStream.getTracks().forEach(t => t.stop());
      clearInterval(recordingInterval);

      if (!enviarAlDetener || audioChunks.length === 0) return;

      const file = new File(audioChunks, `nota_de_voz.${extension}`, { type: mimeType });
      const sent = await enviarSeguro({ chatId: recordingChat, file, respuestaAId: recordingReply?.id, replyInfo: recordingReply });
      if (sent) cancelarRespuesta();
    };

    mediaRecorder.start();
    document.getElementById('normal-input-controls').style.display = 'none';
    document.getElementById('recording-controls').style.display = 'flex';
    recordingSeconds = 0;
    document.getElementById('recording-timer').innerText = '00:00';

    recordingInterval = setInterval(() => {
      recordingSeconds++;
      const min = String(Math.floor(recordingSeconds / 60)).padStart(2, '0');
      const sec = String(recordingSeconds % 60).padStart(2, '0');
      document.getElementById('recording-timer').innerText = `${min}:${sec}`;
    }, 1000);
  } catch (err) {
    alert('No se pudo acceder al micrófono.');
  }
}

function cancelarGrabacionAudio() {
  enviarAlDetener = false;
  if (mediaRecorder && mediaRecorder.state !== 'inactive') mediaRecorder.stop();
  restaurarBarraNormal();
}

function detenerYEnviarAudio() {
  enviarAlDetener = true;
  if (mediaRecorder && mediaRecorder.state !== 'inactive') mediaRecorder.stop();
  restaurarBarraNormal();
}

function restaurarBarraNormal() {
  clearInterval(recordingInterval);
  document.getElementById('recording-controls').style.display = 'none';
  document.getElementById('normal-input-controls').style.display = 'flex';
}

// --- ESTADOS ---

function abrirModalNuevoEstado() {
  document.getElementById('estado-texto-input').value = '';
  document.getElementById('statusFileInput').value = '';
  document.getElementById('status-file-name').innerText = '';
  document.getElementById('modal-nuevo-estado').classList.add('active');
}

function seleccionarColorEstado(color, el) {
  colorEstadoSeleccionado = color;
  document.querySelectorAll('.color-dot').forEach(d => d.classList.remove('selected'));
  el.classList.add('selected');
}

function mostrarNombreArchivoEstado() {
  const input = document.getElementById('statusFileInput');
  const label = document.getElementById('status-file-name');
  label.innerText = input.files.length > 0 ? `Archivo: ${input.files[0].name}` : '';
}

async function publicarEstado() {
  if (!usuarioActual) return;
  const texto = document.getElementById('estado-texto-input').value.trim();
  const fileInput = document.getElementById('statusFileInput');

  if (!texto && fileInput.files.length === 0) return;

  const formData = new FormData();
  formData.append('usuarioId', usuarioActual.id);
  formData.append('texto', texto);
  formData.append('colorFondo', colorEstadoSeleccionado);
  if (fileInput.files.length > 0) formData.append('file', fileInput.files[0]);

  try {
    const res = await fetch('/api/estados', { method: 'POST', body: formData });
    const data = await res.json();
    if (data.status === 'ok') {
      cerrarModal('modal-nuevo-estado');
      cargarEstados();
    }
  } catch (err) {
    console.error('Error estado:', err);
  }
}

function formatearHoraEstado(fechaStr) {
  const fecha = new Date(fechaStr);
  const ahora = new Date();
  const esHoy = fecha.toDateString() === ahora.toDateString();
  const hora = fecha.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return esHoy ? `Hoy a las ${hora}` : `Ayer a las ${hora}`;
}

async function cargarEstados() {
  try {
    const res = await fetch('/api/estados');
    const estados = await res.json();
    const list = document.getElementById('status-list');
    if (!list) return;

    list.innerHTML = '';
    const gruposMap = new Map();

    estados.forEach(est => {
      const uid = Number(est.usuario_id);
      if (!gruposMap.has(uid)) {
        gruposMap.set(uid, {
          usuarioId: uid,
          usuarioNombre: est.usuarioNombre,
          usuarioFoto: est.usuarioFoto,
          items: []
        });
      }
      gruposMap.get(uid).items.push(est);
    });

    const miId = usuarioActual ? Number(usuarioActual.id) : null;
    const miGrupo = miId ? gruposMap.get(miId) : null;
    if (miId) gruposMap.delete(miId);

    const miNombre = usuarioActual ? usuarioActual.nombre : 'Yo';
    const miFoto = usuarioActual ? usuarioActual.foto_url : null;
    const miAvatarHtml = miFoto ? `<img src="${escaparHtml(miFoto)}">` : escaparHtml(miNombre[0].toUpperCase());
    const miSubtitulo = miGrupo && miGrupo.items.length > 0
      ? `${formatearHoraEstado(miGrupo.items[miGrupo.items.length - 1].creado_en)} (${miGrupo.items.length})`
      : 'Haz clic para añadir actualización';

    const myStatusRow = document.createElement('div');
    myStatusRow.className = 'my-status-row';
    myStatusRow.innerHTML = `
      <div class="my-status-left" id="my-status-click-area">
        <div class="my-status-avatar-wrap">
          <div class="avatar">${miAvatarHtml}</div>
          <span class="my-status-plus-badge">+</span>
        </div>
        <div class="item-details">
          <div class="item-title">Mi estado</div>
          <div class="item-subtitle">${miSubtitulo}</div>
        </div>
      </div>
      ${miGrupo && miGrupo.items.length > 0 ? `<button class="my-status-add-more" id="btn-add-more-status" title="Subir otro">+</button>` : ''}
    `;

    myStatusRow.querySelector('#my-status-click-area').onclick = () => {
      if (miGrupo && miGrupo.items.length > 0) {
        abrirGrupoEstados(miGrupo);
      } else {
        abrirModalNuevoEstado();
      }
    };

    const btnAddMore = myStatusRow.querySelector('#btn-add-more-status');
    if (btnAddMore) {
      btnAddMore.onclick = (e) => {
        e.stopPropagation();
        abrirModalNuevoEstado();
      };
    }

    list.appendChild(myStatusRow);

    const otrosGrupos = Array.from(gruposMap.values()).sort((a, b) => {
      const fechaA = new Date(a.items[a.items.length - 1].creado_en);
      const fechaB = new Date(b.items[b.items.length - 1].creado_en);
      return fechaB - fechaA;
    });

    if (otrosGrupos.length > 0) {
      const label = document.createElement('div');
      label.className = 'status-section-label';
      label.innerText = 'Recientes';
      list.appendChild(label);

      otrosGrupos.forEach(grupo => {
        const ultimo = grupo.items[grupo.items.length - 1];
        const avatarHtml = grupo.usuarioFoto
          ? `<img src="${escaparHtml(grupo.usuarioFoto)}">`
          : escaparHtml(grupo.usuarioNombre[0].toUpperCase());

        const yaVisto = usuariosEstadosVistos.has(grupo.usuarioId);
        const row = document.createElement('div');
        row.className = 'status-user-row';
        row.onclick = () => {
          usuariosEstadosVistos.add(grupo.usuarioId);
          abrirGrupoEstados(grupo);
          cargarEstados();
        };

        row.innerHTML = `
          <div class="status-ring-avatar ${yaVisto ? 'viewed' : ''}">
            <div class="avatar">${avatarHtml}</div>
          </div>
          <div class="item-details">
            <div class="item-title">${escaparHtml(grupo.usuarioNombre)}</div>
            <div class="item-subtitle">${formatearHoraEstado(ultimo.creado_en)}</div>
          </div>
        `;
        list.appendChild(row);
      });
    }

    actualizarPuntitoEstados(estados);
  } catch (err) {
    console.error('Error estados:', err);
  }
}

function actualizarPuntitoEstados(estados) {
  const dotStatus = document.getElementById('status-unread-dot');
  if (!dotStatus || !usuarioActual) return;

  const hayNuevos = estados.some(est => Number(est.usuario_id) !== Number(usuarioActual.id) && !usuariosEstadosVistos.has(Number(est.usuario_id)));
  if (hayNuevos) dotStatus.classList.remove('hidden');
  else dotStatus.classList.add('hidden');
}

function abrirGrupoEstados(grupo) {
  estadosGrupoActual = grupo.items;
  estadoIndiceActual = 0;

  const wrapper = document.getElementById('status-progress-wrapper');
  wrapper.innerHTML = estadosGrupoActual.map((_, idx) => `
    <div class="status-progress-segment">
      <div class="status-progress-fill" id="status-fill-${idx}"></div>
    </div>
  `).join('');

  reproducirEstadoActual();
}

function estadoAnterior() {
  if (estadoIndiceActual > 0) {
    estadoIndiceActual--;
    reproducirEstadoActual();
  } else {
    reproducirEstadoActual();
  }
}

function estadoSiguiente() {
  if (estadoIndiceActual + 1 < estadosGrupoActual.length) {
    estadoIndiceActual++;
    reproducirEstadoActual();
  } else {
    cerrarVisorEstado();
  }
}

function limpiarTemporizadoresEstado() {
  if (estadoTimer) { clearTimeout(estadoTimer); estadoTimer = null; }
  if (estadoInterval) { clearInterval(estadoInterval); estadoInterval = null; }
}

function iniciarTemporizadorFijoEstado(duracionMs, fillEl) {
  let transcurrido = 0;
  const intervalo = 100;

  estadoInterval = setInterval(() => {
    transcurrido += intervalo;
    const porcentaje = Math.min((transcurrido / duracionMs) * 100, 100);
    if (fillEl) fillEl.style.width = `${porcentaje}%`;
  }, intervalo);

  estadoTimer = setTimeout(() => {
    estadoSiguiente();
  }, duracionMs);
}

async function registrarVistaEstado(estadoId) {
  if (!usuarioActual) return;
  try {
    await fetch(`/api/estados/${estadoId}/visto`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usuarioId: usuarioActual.id })
    });
  } catch (err) {
    console.error('Error registrando vista:', err);
  }
}

async function actualizarContadorVistas(estadoId) {
  const viewsBar = document.getElementById('status-views-bar');
  const viewsCount = document.getElementById('status-views-count');
  const est = estadosGrupoActual[estadoIndiceActual];

  if (!est || !usuarioActual) return;
  const esMio = Number(est.usuario_id) === Number(usuarioActual.id);

  if (esMio) {
    viewsBar.style.display = 'flex';
    viewsBar.setAttribute('data-estado-id', est.id);
    try {
      const res = await fetch(`/api/estados/${est.id}/vistas`);
      const vistas = await res.json();
      viewsCount.innerText = `${vistas.length} Vista${vistas.length === 1 ? '' : 's'}`;
    } catch (err) {
      viewsCount.innerText = '0 Vistas';
    }
  } else {
    viewsBar.style.display = 'none';
  }
}

async function abrirModalVistasEstado() {
  const viewsBar = document.getElementById('status-views-bar');
  const estadoId = (estadosGrupoActual[estadoIndiceActual] && estadosGrupoActual[estadoIndiceActual].id) || 
                   viewsBar.getAttribute('data-estado-id') || 
                   (estadoActualEnVisor && estadoActualEnVisor.id);

  if (!estadoId || estadoId === 'undefined') return;

  const contenedor = document.getElementById('lista-vistas-contenido');
  contenedor.innerHTML = '<p style="color:#8696a0;">Cargando vistas...</p>';
  document.getElementById('modal-lista-vistas').classList.add('active');

  try {
    const res = await fetch(`/api/estados/${estadoId}/vistas`);
    const vistas = await res.json();

    if (vistas.length === 0) {
      contenedor.innerHTML = '<p style="color:#8696a0; text-align:center; padding:20px;">Nadie ha visto este estado todavía.</p>';
      return;
    }

    contenedor.innerHTML = vistas.map(v => {
      const av = v.foto_url ? `<img src="${escaparHtml(v.foto_url)}">` : escaparHtml(v.nombre[0].toUpperCase());
      const horaVisto = new Date(v.visto_en).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      return `
        <div style="display:flex; align-items:center; gap:12px; padding:10px 0; border-bottom:1px solid #2a3942;">
          <div class="avatar" style="width:38px; height:38px; font-size:14px;">${av}</div>
          <div style="flex:1;">
            <div style="font-weight:bold; color:#e9edef;">${escaparHtml(v.nombre)}</div>
            <div style="font-size:12px; color:#8696a0;">Visto a las ${horaVisto}</div>
          </div>
        </div>
      `;
    }).join('');
  } catch (err) {
    contenedor.innerHTML = '<p style="color:#f15c6d;">No se pudo cargar la lista de vistas.</p>';
  }
}

function reproducirEstadoActual() {
  limpiarTemporizadoresEstado();

  const est = estadosGrupoActual[estadoIndiceActual];
  if (!est) {
    cerrarVisorEstado();
    return;
  }

  estadoActualEnVisor = est;
  registrarVistaEstado(est.id);
  actualizarContadorVistas(est.id);

  const esMio = usuarioActual && Number(est.usuario_id) === Number(usuarioActual.id);
  document.getElementById('status-reply-bar').style.display = esMio ? 'none' : 'flex';
  document.getElementById('status-reply-input').value = '';

  estadosGrupoActual.forEach((_, idx) => {
    const fill = document.getElementById(`status-fill-${idx}`);
    if (!fill) return;
    fill.style.transition = 'none';
    fill.style.width = idx < estadoIndiceActual ? '100%' : '0%';
  });

  const currentFill = document.getElementById(`status-fill-${estadoIndiceActual}`);
  const viewer = document.getElementById('status-viewer');
  const body = document.getElementById('status-card-body');
  const avatarEl = document.getElementById('status-user-avatar');

  if (est.usuarioFoto) {
    avatarEl.innerHTML = `<img src="${escaparHtml(est.usuarioFoto)}">`;
  } else {
    avatarEl.innerText = est.usuarioNombre[0].toUpperCase();
  }

  document.getElementById('status-user-name').innerText = est.usuarioNombre;
  document.getElementById('status-user-time').innerText = formatearHoraEstado(est.creado_en);

  viewer.style.display = 'flex';
  const esVideo = est.archivo_url && /\.(mp4|webm|ogg|mov|mkv)(\?.*)?$/i.test(est.archivo_url);

  if (esVideo) {
    body.innerHTML = `
      <video id="status-video-player" src="${escaparHtml(est.archivo_url)}" autoplay playsinline></video>
      ${est.contenido ? `<div class="status-caption">${escaparHtml(est.contenido)}</div>` : ''}
    `;

    const videoEl = document.getElementById('status-video-player');
    videoEl.addEventListener('timeupdate', () => {
      if (videoEl.duration && !isNaN(videoEl.duration) && isFinite(videoEl.duration) && currentFill) {
        const porcentaje = (videoEl.currentTime / videoEl.duration) * 100;
        currentFill.style.width = `${porcentaje}%`;
      }
    });

    videoEl.addEventListener('ended', () => { estadoSiguiente(); });
    videoEl.addEventListener('error', () => { iniciarTemporizadorFijoEstado(15000, currentFill); });
  } else if (est.archivo_url) {
    body.innerHTML = `
      <img src="${escaparHtml(est.archivo_url)}" />
      ${est.contenido ? `<div class="status-caption">${escaparHtml(est.contenido)}</div>` : ''}
    `;
    iniciarTemporizadorFijoEstado(15000, currentFill);
  } else {
    body.innerHTML = `
      <div class="status-text-only" style="background:${/^#[0-9a-f]{6}$/i.test(est.color_fondo || '') ? est.color_fondo : '#005c4b'};">
        ${escaparHtml(est.contenido || '')}
      </div>
    `;
    iniciarTemporizadorFijoEstado(15000, currentFill);
  }
}

async function enviarEmojiEstado(emoji) {
  if (!estadoActualEnVisor || !usuarioActual) return;
  await responderEstadoTexto(`Respuesta a tu estado: ${emoji}`);
}

async function enviarRespuestaEstado() {
  const input = document.getElementById('status-reply-input');
  const texto = input.value.trim();
  if (!texto || !estadoActualEnVisor || !usuarioActual) return;

  await responderEstadoTexto(`Respuesta a tu estado: ${texto}`);
  input.value = '';
}

async function responderEstadoTexto(textoRespuesta) {
  const est = estadoActualEnVisor;
  if (!est || !usuarioActual) return;

  try {
    const res = await fetch('/api/chats/privado', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usuario1Id: usuarioActual.id, usuario2Id: est.usuario_id })
    });
    const data = await res.json();

    if (data.status === 'ok' && socket) {
      const destinoChatId = data.chatId;
      let resumenEstado = est.contenido || '📷 Estado multimedia';

      await enviarSeguro({
        chatId: Number(destinoChatId),
        usuarioId: usuarioActual.id,
        usuarioNombre: usuarioActual.nombre,
        usuarioFoto: usuarioActual.foto_url || null,
        telefono: usuarioActual.telefono,
        texto: textoRespuesta,
        respuestaAId: null,
        replyInfo: {
          id: Number(est.id),
          usuarioNombre: est.usuarioNombre,
          textoResumen: resumenEstado,
          archivoUrl: est.archivo_url || null
        }
      });

      cerrarVisorEstado();
      await cargarListaChats();
      seleccionarChat(destinoChatId);
      switchTab('chats');
    }
  } catch (err) {
    console.error('Error respondiendo estado:', err);
  }
}

function cerrarVisorEstado() {
  limpiarTemporizadoresEstado();
  estadosGrupoActual = [];
  estadoIndiceActual = 0;
  estadoActualEnVisor = null;

  const body = document.getElementById('status-card-body');
  if (body) {
    const medios = body.querySelectorAll('video, audio');
    medios.forEach(m => {
      m.pause();
      m.currentTime = 0;
      m.removeAttribute('src');
      m.load();
    });
    body.innerHTML = '';
  }

  const viewer = document.getElementById('status-viewer');
  if (viewer) viewer.style.display = 'none';
  cargarEstados();
}

function toggleMenuTresPuntos(e) {
  if (e) e.stopPropagation();
  const menu = document.getElementById('menu-dropdown');
  menu.style.display = menu.style.display === 'block' ? 'none' : 'block';
}

async function accionInfoGrupo() {
  document.getElementById('menu-dropdown').style.display = 'none';
  const contenedor = document.getElementById('info-chat-contenido');
  contenedor.innerHTML = '<p style="color:#8696a0;">Cargando información...</p>';
  document.getElementById('modal-info-chat').classList.add('active');

  try {
    const res = await fetch(`/api/chats/${chatIdActual}/info`);
    const data = await res.json();
    const titulo = data.chat.es_grupo ? (data.chat.nombre || 'Grupo SO2 (Distribuido)') : 'Chat Privado';

    const keyMembers = await api(`/api/chats/${chatIdActual}/keys`);
    const fingerprints = new Map(await Promise.all(keyMembers.map(async m => [Number(m.id), m.keys ? await E2EE.fingerprint(m.keys) : 'Cifrado pendiente'])));
    const miembrosHtml = data.miembros.map(m => {
      const av = m.foto_url ? `<img src="${escaparHtml(m.foto_url)}">` : escaparHtml(m.nombre[0].toUpperCase());
      return `
        <div style="display:flex; align-items:center; gap:10px; padding:10px 0; border-bottom:1px solid #2a3942;">
          <div class="avatar" style="width:36px; height:36px; font-size:14px;">${av}</div>
          <div>
            <div style="font-weight:bold; color:#e9edef;">${escaparHtml(m.nombre)}</div>
            <div style="font-size:12px; color:#8696a0;">${escaparHtml(m.telefono)} • ${escaparHtml(m.descripcion || '')}</div>
            <div style="font-size:11px;word-break:break-all">Huella: ${fingerprints.get(Number(m.id))}</div>
          </div>
        </div>
      `;
    }).join('');

    contenedor.innerHTML = `
      <div style="background:#111b21; padding:12px; border-radius:8px; margin-bottom:14px;">
        <div style="color:#00a884; font-weight:bold; font-size:16px;">${escaparHtml(titulo)}</div>
        <div style="color:#8696a0; font-size:12px; margin-top:4px;">Nodo conectado: ${escaparHtml(data.nodo)} • Participantes: ${data.miembros.length}</div>
      </div>
      <div style="font-size:12px; color:#00a884; margin-bottom:6px; font-weight:bold;">PARTICIPANTES</div>
      <p>Compara estas huellas con cada participante por otro medio antes de compartir información sensible. Las claves se recuerdan en este navegador.</p>
      ${miembrosHtml}
    `;
  } catch (err) {
    contenedor.innerHTML = '<p style="color:#f15c6d;">No se pudo cargar la información.</p>';
  }
}

async function accionVerArchivos() {
  document.getElementById('menu-dropdown').style.display = 'none';
  const contenedor = document.getElementById('archivos-chat-contenido');
  contenedor.innerHTML = '<p style="color:#8696a0;">Buscando archivos...</p>';
  document.getElementById('modal-archivos-chat').classList.add('active');

  try {
    const rows = await api(`/api/chats/${chatIdActual}/mensajes`);
    const decrypted = await Promise.all(rows.map(async row => {
      const msg = await abrirMensaje(row);
      return { ...row, contenido: msg.texto, archivo_url: msg.archivoUrl, nombreArchivo: msg.nombreArchivo };
    }));
    const items = decrypted.filter(it => it.archivo_url || /https?:\/\//.test(it.contenido));

    if (items.length === 0) {
      contenedor.innerHTML = '<p style="color:#8696a0; text-align:center; padding:20px;">No hay archivos compartidos.</p>';
      return;
    }

    contenedor.innerHTML = items.map(it => {
      const fecha = new Date(it.enviado_en).toLocaleString();
      if (it.archivo_url) {
        const nombre = it.nombreArchivo || 'Archivo';
        return `
          <div style="padding:10px; background:#111b21; border-radius:8px; margin-bottom:8px; display:flex; justify-content:space-between; align-items:center;">
            <div style="overflow:hidden; padding-right:8px;">
              <div style="color:#e9edef; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">📎 ${escaparHtml(nombre)}</div>
              <div style="font-size:11px; color:#8696a0;">Por ${escaparHtml(it.usuarioNombre)} • ${fecha}</div>
            </div>
            <a href="${escaparHtml(it.archivo_url)}" download="${escaparHtml(nombre)}" rel="noopener" style="color:#00a884; text-decoration:none; font-weight:bold;">Abrir</a>
          </div>
        `;
      } else {
        return `
          <div style="padding:10px; background:#111b21; border-radius:8px; margin-bottom:8px;">
            <div style="color:#53bdeb; word-break:break-all;">🔗 ${escaparHtml(it.contenido)}</div>
            <div style="font-size:11px; color:#8696a0; margin-top:4px;">Por ${escaparHtml(it.usuarioNombre)} • ${fecha}</div>
          </div>
        `;
      }
    }).join('');
  } catch (err) {
    contenedor.innerHTML = '<p style="color:#f15c6d;">No se pudieron cargar los archivos.</p>';
  }
}

async function accionVaciarChat() {
  document.getElementById('menu-dropdown').style.display = 'none';
  try {
    const res = await fetch(`/api/chats/${chatIdActual}/mensajes`, { method: 'DELETE' });
    if (res.ok) {
      document.getElementById('chat-box').innerHTML = '';
      mensajesCache.clear();
      cargarListaChats();
    }
  } catch (err) {
    console.error('Error vaciando chat:', err);
  }
}

function switchTab(tab) {
  document.querySelectorAll('.nav-icon').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(el => el.classList.remove('active'));

  const tabEl = document.getElementById(`tab-${tab}`);
  const panelEl = document.getElementById(`panel-${tab}`);
  if (tabEl) tabEl.classList.add('active');
  if (panelEl) panelEl.classList.add('active');

  if (tab === 'status') cargarEstados();
  if (tab === 'chats') cargarListaChats();
}

function cerrarModal(id) {
  document.getElementById(id).classList.remove('active');
}

function toggleEmojiPicker(e) {
  if (e) e.stopPropagation();
  const picker = document.getElementById('emoji-picker');
  picker.style.display = picker.style.display === 'grid' ? 'none' : 'grid';
}

function insertarEmoji(emoji) {
  const input = document.getElementById('mensaje');
  input.value += emoji;
  document.getElementById('emoji-picker').style.display = 'none';
  input.focus();
}

document.addEventListener('click', () => {
  const menu = document.getElementById('menu-dropdown');
  if (menu) menu.style.display = 'none';

  const picker = document.getElementById('emoji-picker');
  if (picker) picker.style.display = 'none';

  cerrarMenuMensaje();
});
cambiarAuth('login');
