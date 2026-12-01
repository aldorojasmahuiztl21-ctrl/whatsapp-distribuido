/*
 * Sustituir junto con public/app.js y public/index.html; reiniciar TODOS los nodos.
 * Base: aldorojasmahuiztl21-ctrl/whatsapp-distribuido, commit 4913b8d3ccef3cb4d1b429483f5aac9827413e28.
 * Conservar la configuración DB_*, REDIS_* y correo del proyecto original.
 * Producción: APP_ORIGIN=https://tu-dominio (sin barra final), HTTPS en el proxy.
 * TRUST_PROXY=1 únicamente si hay exactamente un proxy de confianza delante de Node.
 * Para pruebas locales: http://localhost:5001, sin APP_ORIGIN.
 * Correo: BREVO_API_KEY, RESEND_API_KEY o MAIL_HOST/MAIL_PORT/MAIL_USER/MAIL_PASS.
 * Ya no se devuelven códigos de correo en pantalla ni en los logs si falla el envío.
 * La migración automática requiere permisos ALTER/CREATE y la BD original existente.
 * En una instalación nueva, crear primero las tablas con basededatos.sql original.
 * Todos los nodos comparten MySQL, Redis y public/uploads (igual que los adjuntos originales).
 * Todos los miembros de un chat deben activar su cuenta antes de enviar mensajes E2EE.
 * Recuperación: correo + clave descargada al activar la cuenta; no se recupera la contraseña
 * anterior, se define una nueva conservando las mismas claves privadas y el historial.
 * El servidor recibe una credencial derivada, nunca la contraseña ni la clave de recuperación.
 * E2EE de mensajes NUEVOS: AES-256-GCM, RSA-OAEP-3072 y firmas ECDSA P-256.
 * Metadatos, perfiles y estados no son E2EE. Los mensajes/adjuntos antiguos no se recifran.
 * Verificar huellas por otro canal en Información del chat. Primer uso confía en el servidor
 * y recuerda claves en este navegador. No es Signal/Double Ratchet ni ofrece secreto futuro.
 * No protege contra un servidor que sustituya el JavaScript servido al navegador.
 * Validado con Web Crypto y pruebas de integración con adaptadores MySQL/Redis/correo;
 * no constituye auditoría criptográfica independiente ni prueba de tu infraestructura real.
 */
require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const Redis = require('ioredis');
const mysql = require('mysql2/promise');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);
const hash = value => crypto.createHash('sha256').update(value).digest('hex');

const mailTransporter = (process.env.MAIL_HOST && process.env.MAIL_USER && process.env.MAIL_PASS)
  ? nodemailer.createTransport({
      host: process.env.MAIL_HOST,
      port: Number(process.env.MAIL_PORT) || 587,
      secure: Number(process.env.MAIL_PORT) === 465,
      connectionTimeout: 4000,
      greetingTimeout: 4000,
      socketTimeout: 5000,
      auth: {
        user: process.env.MAIL_USER,
        pass: process.env.MAIL_PASS
      }
    })
  : null;

async function enviarCorreoVerificacion({ to, nombre, codigo }) {
  if (process.env.BREVO_API_KEY) {
    const senderEmail = process.env.MAIL_USER || 'whatsappdistribuido2569@gmail.com';
    const resp = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': process.env.BREVO_API_KEY,
        'Content-Type': 'application/json',
        'Accept': 'application/json'
      },
      body: JSON.stringify({
        sender: {
          name: 'WhatsApp ITP Web',
          email: senderEmail
        },
        to: [{ email: to, name: nombre }],
        subject: 'Código de verificación - WhatsApp ITP Web',
        htmlContent: `<p>Hola <strong>${nombre}</strong>,</p><p>Tu código de verificación es: <strong>${codigo}</strong></p>`
      })
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.message || `Error HTTP ${resp.status} al enviar correo con Brevo`);
    }
    return;
  }

  if (process.env.RESEND_API_KEY) {
    const resp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: process.env.MAIL_FROM || 'WhatsApp ITP Web <onboarding@resend.dev>',
        to: [to],
        subject: 'Código de verificación - WhatsApp ITP Web',
        html: `<p>Hola <strong>${nombre}</strong>,</p><p>Tu código de verificación es: <strong>${codigo}</strong></p>`
      })
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.message || `Error HTTP ${resp.status} al enviar correo con Resend`);
    }
    return;
  }

  if (mailTransporter) {
    await Promise.race([
      mailTransporter.sendMail({
        from: process.env.MAIL_FROM || process.env.MAIL_USER,
        to,
        subject: 'Código de verificación - WhatsApp ITP Web',
        text: `Hola ${nombre}, tu código de verificación es: ${codigo}`
      }),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error('Tiempo de espera de correo agotado')), 4000)
      )
    ]);
    return;
  }

  throw new Error('No hay servicio de correo configurado');
}

const PUERTO = process.env.PORT || process.argv[2] || 5001;
const NOMBRE_NODO = `Nodo-${PUERTO}`;

const db = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  port: process.env.DB_PORT || 4000,
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'whatsapp_db',
  waitForConnections: true,
  connectionLimit: 50,
  ssl: {
    minVersion: 'TLSv1.2',
    rejectUnauthorized: true
  }
});

async function verificarEsquemaBD() {
  try {
    await db.query(`
      CREATE TABLE IF NOT EXISTS estados (
        id INT AUTO_INCREMENT PRIMARY KEY,
        usuario_id INT NOT NULL,
        contenido TEXT NULL,
        color_fondo VARCHAR(20) DEFAULT '#005c4b',
        archivo_url VARCHAR(255) NULL,
        creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE
      )
    `);

    await db.query(`
      CREATE TABLE IF NOT EXISTS estado_vistas (
        estado_id INT NOT NULL,
        usuario_id INT NOT NULL,
        visto_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (estado_id, usuario_id),
        FOREIGN KEY (estado_id) REFERENCES estados(id) ON DELETE CASCADE,
        FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE
      )
    `);

    try { await db.query('ALTER TABLE usuarios ADD COLUMN correo VARCHAR(150) NULL'); } catch (_) {}
    try { await db.query('ALTER TABLE usuarios ADD UNIQUE INDEX idx_correo_unico (correo)'); } catch (_) {}
    try { await db.query('ALTER TABLE usuarios ADD COLUMN foto_url VARCHAR(255) NULL'); } catch (_) {}
    try { await db.query("ALTER TABLE usuarios ADD COLUMN descripcion VARCHAR(150) DEFAULT '¡Hola! Estoy usando WhatsApp ITP Web.'"); } catch (_) {}
    try { await db.query('ALTER TABLE usuarios ADD UNIQUE INDEX idx_nombre_unico (nombre)'); } catch (_) {}
    try { await db.query('ALTER TABLE chat_miembros ADD COLUMN ultimo_leido_id INT DEFAULT 0'); } catch (_) {}
    try { await db.query('ALTER TABLE mensajes ADD COLUMN leido BOOLEAN DEFAULT FALSE'); } catch (_) {}
    try { await db.query('ALTER TABLE mensajes ADD COLUMN respuesta_a_id INT NULL'); } catch (_) {}
    try { await db.query("ALTER TABLE estados ADD COLUMN color_fondo VARCHAR(20) DEFAULT '#005c4b'"); } catch (_) {}
    await db.query("INSERT IGNORE INTO chats (id, nombre, es_grupo) VALUES (1, 'Grupo ITP', TRUE)");
    await db.query("UPDATE chats SET nombre = 'Grupo ITP' WHERE id = 1 AND nombre = 'Grupo SO2 (Distribuido)'");
  } catch (err) {
    console.error('Aviso verificando esquema BD:', err.message);
  }
}


const app = express();
app.use(express.json({ limit: '1mb' }));
app.disable('x-powered-by');
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
});
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1048576, allowRequest: (req, cb) => cb(null, origenValido(req)) });

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join(__dirname, 'public', 'uploads');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const extensions = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp', 'image/gif': '.gif', 'video/mp4': '.mp4', 'video/webm': '.webm', 'video/ogg': '.ogg' };
    cb(null, `${crypto.randomUUID()}${extensions[file.mimetype] || '.bin'}`);
  }
});
const upload = multer({ storage, limits: { fileSize: 25 * 1024 * 1024, files: 1, fields: 8 },
  fileFilter(req, file, cb) {
    const allowed = req.path === '/api/upload' ? file.mimetype === 'application/octet-stream'
      : /^(image\/(jpeg|png|webp|gif)|video\/(mp4|webm|ogg))$/.test(file.mimetype);
    cb(allowed ? null : new Error('Tipo de archivo no permitido'), allowed);
  }
});
app.use('/uploads', (req, res, next) => {
  res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

const REDIS_URL = process.env.REDIS_URL;
const REDIS_HOST = process.env.REDIS_HOST || '127.0.0.1';
const REDIS_PORT = Number(process.env.REDIS_PORT) || 6379;
const REDIS_PASSWORD = process.env.REDIS_PASSWORD || undefined;
const REDIS_TLS = process.env.REDIS_TLS === 'true';

const redisConfig = REDIS_URL
  ? REDIS_URL
  : {
      host: REDIS_HOST,
      port: REDIS_PORT,
      ...(REDIS_PASSWORD ? { password: REDIS_PASSWORD } : {}),
      ...(REDIS_TLS ? { tls: {} } : {})
    };

const pub = new Redis(redisConfig);
const sub = new Redis(redisConfig);

pub.on('error', (err) => {
  console.error('Error en Redis pub:', err.message);
});

sub.on('error', (err) => {
  console.error('Error en Redis sub:', err.message);
});

sub.subscribe('canal_whatsapp_distribuido', 'canal_eventos_whatsapp');
sub.on('message', (channel, messageStr) => {
  try {
    const data = JSON.parse(messageStr);
    if (channel === 'canal_whatsapp_distribuido') {
      io.to(`chat_${data.chatId}`).emit('mensaje_recibido', data);
      io.emit('actualizar_lista_chats', { chatId: data.chatId });
    } else if (channel === 'canal_eventos_whatsapp') {
      if (data.tipo === 'chat_vaciado') {
        io.to(`chat_${data.chatId}`).emit('chat_vaciado', { chatId: data.chatId });
      } else if (data.tipo === 'nuevo_chat') {
        io.emit('actualizar_lista_chats', data);
      } else if (data.tipo === 'mensajes_leidos') {
        io.to(`chat_${data.chatId}`).emit('mensajes_leidos', data);
        io.emit('actualizar_lista_chats', { chatId: data.chatId });
      }
    }
  } catch (err) {
    console.error('Error procesando mensaje de Redis:', err.message);
  }
});

function normalizarTelefono(raw) {
  let tel = (raw || '').trim();
  if (!tel) return '';
  if (!tel.startsWith('+')) {
    const digitos = tel.replace(/\D/g, '');
    tel = digitos.startsWith('52') ? `+${digitos}` : `+52${digitos}`;
  }
  return tel;
}

// E2EE v1: las claves privadas solo llegan como bóvedas cifradas.
// HTTPS obligatorio fuera de localhost. APP_ORIGIN=https://tu-dominio (sin / final).
// Todos los nodos deben compartir MySQL, Redis y el directorio public/uploads.
function origenValido(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // clientes no-browser; todas las operaciones requieren sesión
  const expected = process.env.APP_ORIGIN || `http://${req.headers.host}`;
  return origin === expected;
}
const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const correoNormalizado = value => String(value || '').trim().toLowerCase();
const publico = u => ({ id: u.id, nombre: u.nombre, correo: u.correo, telefono: u.telefono, foto_url: u.foto_url, descripcion: u.descripcion });
function cookieToken(req) {
  return (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('chat_session='))?.slice(13) || '';
}
async function usuarioSesion(token) {
  if (!/^[a-f0-9]{64}$/.test(token)) return null;
  const raw = await pub.get(`session:${hash(token)}`);
  if (!raw) return null;
  const session = JSON.parse(raw);
  const [[u]] = await db.query('SELECT * FROM usuarios WHERE id = ?', [session.id]);
  return u && u.auth_version === session.version ? u : null;
}
async function crearSesion(res, u) {
  const token = crypto.randomBytes(32).toString('hex');
  await pub.set(`session:${hash(token)}`, JSON.stringify({ id: u.id, version: u.auth_version }), 'EX', 28800);
  res.cookie('chat_session', token, { httpOnly: true, sameSite: 'strict', secure: Boolean(process.env.APP_ORIGIN?.startsWith('https:')), maxAge: 28800000, path: '/' });
}
async function limite(key, max, seconds) {
  const count = await pub.eval("local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n", 1, key, seconds);
  if (count > max) { const e = new Error('Demasiados intentos. Inténtalo más tarde.'); e.status = 429; throw e; }
}
function exigir(value, message = 'Datos inválidos') {
  if (!value) { const e = new Error(message); e.status = 400; throw e; }
}
function validarBoveda(v) {
  exigir(v && v.v === 1 && v.iterations === 600000 && /^[A-Za-z0-9+/]{22}==$/.test(v.salt || '') && /^[A-Za-z0-9+/]{16}$/.test(v.iv || '') && typeof v.data === 'string' && v.data.length > 100 && v.data.length < 20000 && /^[A-Za-z0-9+/]+=*$/.test(v.data), 'Bóveda inválida');
}
function validarPublicas(k) {
  exigir(k && Object.keys(k).sort().join(',') === 'enc,sign');
  for (const key of [k.enc, k.sign]) exigir(key && !key.d && !key.p && !key.q, 'Solo se aceptan claves públicas');
  exigir(k.enc.kty === 'RSA' && k.enc.e === 'AQAB' && k.sign.kty === 'EC' && k.sign.crv === 'P-256');
  const rsa = crypto.createPublicKey({ key: k.enc, format: 'jwk' });
  exigir(rsa.asymmetricKeyDetails.modulusLength === 3072);
  crypto.createPublicKey({ key: k.sign, format: 'jwk' });
}
async function hashCredencial(secret) {
  exigir(/^[a-f0-9]{64}$/.test(secret || ''), 'Credencial inválida');
  const salt = crypto.randomBytes(16).toString('hex');
  const key = await scrypt(secret, salt, 32);
  return `${salt}:${key.toString('hex')}`;
}
async function comprobarCredencial(secret, stored) {
  if (!/^[a-f0-9]{64}$/.test(secret || '')) return false;
  const [salt, value] = (stored || '00000000000000000000000000000000:' + '0'.repeat(64)).split(':');
  const key = await scrypt(secret, salt, 32);
  return crypto.timingSafeEqual(key, Buffer.from(value, 'hex')) && Boolean(stored);
}
app.use('/api', (req, res, next) => {
  if (!origenValido(req)) return res.status(403).json({ error: 'Origen no permitido' });
  next();
});
app.use('/api/auth', asyncRoute(async (req, res, next) => {
  await limite(`auth-ip:${hash(req.ip)}`, 60, 900);
  next();
}));
app.post('/api/auth/solicitar-codigo', asyncRoute(async (req, res) => {
  const correo = correoNormalizado(req.body.correo);
  exigir(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correo) && correo.length <= 150, 'Correo inválido');
  await limite(`mail:${hash(correo)}`, 3, 900);
  const mode = req.body.mode === 'recover' ? 'recover' : 'setup';
  const [[u]] = await db.query('SELECT * FROM usuarios WHERE LOWER(correo) = ?', [correo]);
  const generic = { status: 'ok', mensaje: 'Si los datos corresponden, recibirás un código por correo. Caduca en 10 minutos.' };
  if ((mode === 'recover' && !u?.auth_hash) || (mode === 'setup' && u?.auth_hash)) return res.json(generic);
  const nombre = String(req.body.nombre || '').trim();
  const telefono = normalizarTelefono(String(req.body.telefono || ''));
  if (mode === 'setup') {
    exigir(nombre.length > 0 && nombre.length <= 100 && /^\+\d{8,15}$/.test(telefono), 'Nombre o teléfono inválido');
    if (u && (u.nombre !== nombre || u.telefono !== telefono)) return res.json(generic);
  }
  const code = crypto.randomInt(100000, 1000000).toString();
  const key = `otp:${hash(correo)}`;
  await pub.set(key, JSON.stringify({ digest: hash(code), mode, correo, nombre, telefono, id: u?.id || null }), 'EX', 600);
  await pub.del(`otp-tries:${hash(correo)}`);
  try { await enviarCorreoVerificacion({ to: correo, nombre: 'usuario', codigo: code }); }
  catch (_) {
    await pub.del(key);
    const e = new Error('No fue posible enviar el correo. Configura el servicio de correo del servidor.'); e.status = 503; throw e;
  }
  res.json(generic);
}));
app.post('/api/auth/verificar-codigo', asyncRoute(async (req, res) => {
  const correo = correoNormalizado(req.body.correo);
  await limite(`otp-tries:${hash(correo)}`, 5, 600);
  const key = `otp:${hash(correo)}`;
  const raw = await pub.get(key);
  exigir(raw && /^[0-9]{6}$/.test(req.body.codigo || ''), 'Código incorrecto o vencido');
  const pending = JSON.parse(raw);
  exigir(crypto.timingSafeEqual(Buffer.from(pending.digest, 'hex'), Buffer.from(hash(req.body.codigo), 'hex')), 'Código incorrecto o vencido');
  const consumed = await pub.eval("if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) end; return 0", 1, key, raw);
  exigir(consumed, 'Código ya utilizado');
  const grant = crypto.randomBytes(32).toString('hex');
  await pub.set(`grant:${hash(grant)}`, raw, 'EX', 600);
  let recoveryVault = null;
  let publicKeys = null;
  if (pending.mode === 'recover') {
    const [[u]] = await db.query('SELECT recovery_vault, public_keys FROM usuarios WHERE id = ?', [pending.id]);
    recoveryVault = JSON.parse(u.recovery_vault); publicKeys = JSON.parse(u.public_keys);
  }
  res.json({ status: 'ok', grant, mode: pending.mode, recoveryVault, publicKeys });
}));
app.post('/api/auth/completar', asyncRoute(async (req, res) => {
  const { grant, authSecret, vault, recoveryVault, publicKeys, proof } = req.body;
  exigir(/^[a-f0-9]{64}$/.test(grant || ''));
  const raw = await pub.get(`grant:${hash(grant)}`);
  exigir(raw, 'Verificación vencida. Solicita otro código.');
  const pending = JSON.parse(raw);
  validarBoveda(vault);
  let current;
  if (pending.mode === 'setup') { validarBoveda(recoveryVault); validarPublicas(publicKeys); }
  else {
    [[current]] = await db.query('SELECT * FROM usuarios WHERE id = ?', [pending.id]);
    // La posesión de la clave de recuperación se demuestra firmando la nueva bóveda.
    const key = crypto.createPublicKey({ key: JSON.parse(current.public_keys).sign, format: 'jwk' });
    const signed = JSON.stringify({ grant, authSecret, vault });
    exigir(typeof proof === 'string' && crypto.verify('sha256', Buffer.from(signed), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(proof, 'base64')), 'Clave de recuperación incorrecta');
  }
  const authHash = await hashCredencial(authSecret);
  const consumed = await pub.eval("if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) end; return 0", 1, `grant:${hash(grant)}`, raw);
  exigir(consumed, 'Verificación ya utilizada');
  let id = pending.id;
  if (pending.mode === 'setup') {
    if (id) {
      const [result] = await db.query('UPDATE usuarios SET auth_hash=?, key_vault=?, recovery_vault=?, public_keys=?, verificado=TRUE, codigo_verificacion=NULL WHERE id=? AND auth_hash IS NULL', [authHash, JSON.stringify(vault), JSON.stringify(recoveryVault), JSON.stringify(publicKeys), id]);
      exigir(result.affectedRows === 1, 'La cuenta ya fue configurada');
    } else {
      const [result] = await db.query('INSERT INTO usuarios (nombre, correo, telefono, verificado, auth_hash, key_vault, recovery_vault, public_keys) VALUES (?, ?, ?, TRUE, ?, ?, ?, ?)', [pending.nombre, pending.correo, pending.telefono, authHash, JSON.stringify(vault), JSON.stringify(recoveryVault), JSON.stringify(publicKeys)]);
      id = result.insertId;
    }
  } else {
    await db.query('UPDATE usuarios SET auth_hash=?, key_vault=?, auth_version=auth_version+1 WHERE id=?', [authHash, JSON.stringify(vault), id]);
  }
  await db.query('INSERT IGNORE INTO chat_miembros (chat_id, usuario_id, ultimo_leido_id) VALUES (1, ?, 0)', [id]);
  const [[u]] = await db.query('SELECT * FROM usuarios WHERE id=?', [id]);
  await crearSesion(res, u);
  res.json({ status: 'ok', usuario: publico(u) });
}));
app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const correo = correoNormalizado(req.body.correo);
  await limite(`login:${hash(correo)}`, 10, 900);
  const [[u]] = await db.query('SELECT * FROM usuarios WHERE LOWER(correo)=?', [correo]);
  if (!await comprobarCredencial(req.body.authSecret, u?.auth_hash)) return res.status(401).json({ error: 'Correo o contraseña incorrectos' });
  await crearSesion(res, u);
  res.json({ status: 'ok', usuario: publico(u), vault: JSON.parse(u.key_vault), publicKeys: JSON.parse(u.public_keys) });
}));
app.post('/api/auth/logout', asyncRoute(async (req, res) => {
  await pub.del(`session:${hash(cookieToken(req))}`);
  res.clearCookie('chat_session', { path: '/' });
  res.json({ status: 'ok' });
}));
app.use('/api', asyncRoute(async (req, res, next) => {
  req.usuario = await usuarioSesion(cookieToken(req));
  if (!req.usuario) return res.status(401).json({ error: 'Inicia sesión nuevamente' });
  await limite(`api:${req.usuario.id}`, 600, 60);
  if (req.body.usuarioId !== undefined && Number(req.body.usuarioId) !== req.usuario.id) return res.sendStatus(403);
  const userPath = req.path.match(/^\/usuarios\/(\d+)\/chats/);
  if (userPath && Number(userPath[1]) !== req.usuario.id) return res.sendStatus(403);
  const chatPath = req.path.match(/^\/chats\/(\d+)(?:\/|$)/);
  if (chatPath && !await miembro(Number(chatPath[1]), req.usuario.id)) return res.sendStatus(403);
  next();
}));
async function miembro(chatId, userId) {
  const [[row]] = await db.query('SELECT 1 AS ok FROM chat_miembros WHERE chat_id=? AND usuario_id=?', [chatId, userId]);
  return Boolean(row);
}
app.get('/api/keys/:id', asyncRoute(async (req, res) => {
  const [[u]] = await db.query('SELECT public_keys FROM usuarios WHERE id=?', [Number(req.params.id)]);
  exigir(u?.public_keys, 'El usuario todavía no ha activado el cifrado');
  res.json(JSON.parse(u.public_keys));
}));
app.get('/api/chats/:chatId/keys', asyncRoute(async (req, res) => {
  const [members] = await db.query('SELECT u.id, u.nombre, u.public_keys FROM chat_miembros cm JOIN usuarios u ON u.id=cm.usuario_id WHERE cm.chat_id=? ORDER BY u.id', [Number(req.params.chatId)]);
  res.json(members.map(u => ({ id: u.id, nombre: u.nombre, keys: u.public_keys ? JSON.parse(u.public_keys) : null })));
}));

app.post('/api/perfil/foto', upload.single('foto'), async (req, res) => {
  const usuarioId = req.usuario.id;
  if (!req.file || !usuarioId) return res.status(400).json({ error: 'Falta archivo o usuario' });

  const fotoUrl = `/uploads/${req.file.filename}`;
  try {
    await db.query('UPDATE usuarios SET foto_url = ? WHERE id = ?', [fotoUrl, usuarioId]);
    res.json({ status: 'ok', fotoUrl });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/perfil/descripcion', async (req, res) => {
  const usuarioId = req.usuario.id;
  const descripcion = String(req.body.descripcion || "").slice(0, 150);
  if (!usuarioId) return res.status(400).json({ error: 'Falta usuario' });

  try {
    await db.query('UPDATE usuarios SET descripcion = ? WHERE id = ?', [descripcion, usuarioId]);
    res.json({ status: 'ok', descripcion });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/usuarios', async (req, res) => {
  const excludeId = req.query.excludeId || 0;
  try {
    const [rows] = await db.query(
      'SELECT id, nombre, telefono, correo, foto_url, descripcion FROM usuarios WHERE id != ? ORDER BY nombre ASC',
      [excludeId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

function formatearPreviewArchivo(tipoArchivo) {
  if (!tipoArchivo) return '📎 Archivo adjunto';
  if (tipoArchivo.startsWith('image/')) return '📷 Foto';
  if (tipoArchivo.startsWith('video/')) return '🎥 Video';
  if (tipoArchivo.startsWith('audio/')) return '🎵 Audio';
  return '📄 Documento';
}

app.get('/api/usuarios/:usuarioId/chats', async (req, res) => {
  const usuarioId = Number(req.params.usuarioId);
  try {
    const [chats] = await db.query(
      `SELECT c.id, c.nombre, c.es_grupo, cm.ultimo_leido_id,
        (SELECT contenido FROM mensajes WHERE chat_id = c.id ORDER BY id DESC LIMIT 1) AS ultimoMensaje,
        (SELECT archivo_url FROM mensajes WHERE chat_id = c.id ORDER BY id DESC LIMIT 1) AS ultimoArchivo,
        (SELECT tipo_archivo FROM mensajes WHERE chat_id = c.id ORDER BY id DESC LIMIT 1) AS ultimoTipoArchivo,
        (SELECT enviado_en FROM mensajes WHERE chat_id = c.id ORDER BY id DESC LIMIT 1) AS ultimaHora,
        (SELECT u.nombre FROM mensajes m JOIN usuarios u ON m.usuario_id = u.id WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1) AS ultimoRemitente,
        (SELECT COUNT(*) FROM mensajes m WHERE m.chat_id = c.id AND m.id > COALESCE(cm.ultimo_leido_id, 0) AND m.usuario_id != ?) AS noLeidos
       FROM chats c
       JOIN chat_miembros cm ON c.id = cm.chat_id
       WHERE cm.usuario_id = ?
       ORDER BY (ultimaHora IS NULL) ASC, ultimaHora DESC, c.es_grupo DESC, c.id DESC`,
      [usuarioId, usuarioId]
    );

    const resultado = [];
    for (const chat of chats) {
      let textoPreview = chat.ultimoMensaje && chat.ultimoMensaje.startsWith('{"v":1,') ? '🔒 Mensaje cifrado' : chat.ultimoMensaje;
      if (!textoPreview && chat.ultimoArchivo) {
        textoPreview = formatearPreviewArchivo(chat.ultimoTipoArchivo);
      }

      if (chat.es_grupo) {
        const sub = textoPreview
          ? `${chat.ultimoRemitente ? chat.ultimoRemitente + ': ' : ''}${textoPreview}`
          : 'Chat grupal';

        resultado.push({
          id: chat.id,
          nombre: chat.nombre || 'Grupo ITP',
          es_grupo: true,
          foto_url: null,
          subtitulo: sub,
          hora: chat.ultimaHora,
          noLeidos: Number(chat.noLeidos) || 0
        });
      } else {
        const [otros] = await db.query(
          `SELECT u.id, u.nombre, u.telefono, u.correo, u.foto_url, u.descripcion
           FROM chat_miembros cm
           JOIN usuarios u ON cm.usuario_id = u.id
           WHERE cm.chat_id = ? AND u.id != ? LIMIT 1`,
          [chat.id, usuarioId]
        );
        const otro = otros[0] || { nombre: 'Usuario', telefono: '', foto_url: null };
        resultado.push({
          id: chat.id,
          nombre: otro.nombre,
          telefono: otro.telefono,
          es_grupo: false,
          foto_url: otro.foto_url,
          subtitulo: textoPreview || otro.descripcion || 'Chat privado',
          hora: chat.ultimaHora,
          noLeidos: Number(chat.noLeidos) || 0
        });
      }
    }
    res.json(resultado);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/chats/:chatId/leer', async (req, res) => {
  const chatId = Number(req.params.chatId);
  const usuarioId = Number(req.body.usuarioId);
  if (!chatId || !usuarioId) return res.status(400).json({ error: 'Datos incompletos' });

  try {
    const [[maxRow]] = await db.query('SELECT COALESCE(MAX(id), 0) AS maxId FROM mensajes WHERE chat_id = ?', [chatId]);

    await db.query(
      'UPDATE chat_miembros SET ultimo_leido_id = GREATEST(COALESCE(ultimo_leido_id, 0), ?) WHERE chat_id = ? AND usuario_id = ?',
      [maxRow.maxId, chatId, usuarioId]
    );

    const [updateRes] = await db.query(
      'UPDATE mensajes SET leido = TRUE WHERE chat_id = ? AND usuario_id != ? AND leido = FALSE',
      [chatId, usuarioId]
    );

    if (updateRes.affectedRows > 0) {
      pub.publish('canal_eventos_whatsapp', JSON.stringify({
        tipo: 'mensajes_leidos',
        chatId,
        lectorId: usuarioId
      }));
    }

    res.json({ status: 'ok' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/chats/privado', async (req, res) => {
  const usuario1Id = req.usuario.id;
  const usuario2Id = Number(req.body.usuario2Id);
  if (!usuario2Id || usuario2Id === usuario1Id) return res.status(400).json({ error: 'Usuario inválido' });

  try {
    const [existentes] = await db.query(
      `SELECT c.id FROM chats c
       JOIN chat_miembros cm1 ON c.id = cm1.chat_id AND cm1.usuario_id = ?
       JOIN chat_miembros cm2 ON c.id = cm2.chat_id AND cm2.usuario_id = ?
       WHERE c.es_grupo = FALSE LIMIT 1`,
      [usuario1Id, usuario2Id]
    );

    if (existentes.length > 0) {
      return res.json({ status: 'ok', chatId: existentes[0].id });
    }

    const [insertChat] = await db.query('INSERT INTO chats (nombre, es_grupo) VALUES (NULL, FALSE)');
    const nuevoChatId = insertChat.insertId;

    await db.query('INSERT INTO chat_miembros (chat_id, usuario_id, ultimo_leido_id) VALUES (?, ?, 0), (?, ?, 0)', [
      nuevoChatId, usuario1Id,
      nuevoChatId, usuario2Id
    ]);

    pub.publish('canal_eventos_whatsapp', JSON.stringify({ tipo: 'nuevo_chat', chatId: nuevoChatId }));
    res.json({ status: 'ok', chatId: nuevoChatId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/chats/:chatId/info', async (req, res) => {
  try {
    const [chatRows] = await db.query('SELECT * FROM chats WHERE id = ?', [req.params.chatId]);
    const [miembros] = await db.query(
      `SELECT u.id, u.nombre, u.telefono, u.correo, u.foto_url, u.descripcion
       FROM chat_miembros cm
       JOIN usuarios u ON cm.usuario_id = u.id
       WHERE cm.chat_id = ?`,
      [req.params.chatId]
    );
    res.json({ chat: chatRows[0] || {}, miembros, nodo: NOMBRE_NODO });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/chats/:chatId/archivos', async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT m.id, m.contenido, m.archivo_url, m.tipo_archivo, m.enviado_en, u.nombre AS usuarioNombre
       FROM mensajes m
       JOIN usuarios u ON m.usuario_id = u.id
       WHERE m.chat_id = ? AND (m.archivo_url IS NOT NULL OR m.contenido LIKE '%http://%' OR m.contenido LIKE '%https://%')
       ORDER BY m.enviado_en DESC`,
      [req.params.chatId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/chats/:chatId/mensajes', async (req, res) => {
  try {
    await db.query('DELETE FROM mensajes WHERE chat_id = ?', [req.params.chatId]);
    await db.query('UPDATE chat_miembros SET ultimo_leido_id = 0 WHERE chat_id = ?', [req.params.chatId]);
    pub.publish('canal_eventos_whatsapp', JSON.stringify({ tipo: 'chat_vaciado', chatId: Number(req.params.chatId) }));
    res.json({ status: 'ok' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/chats/:chatId/mensajes', async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT m.*,
              u.nombre AS usuarioNombre,
              u.telefono,
              u.foto_url AS usuarioFoto,
              rm.contenido AS replyTexto,
              rm.archivo_url AS replyArchivoUrl,
              rm.tipo_archivo AS replyTipoArchivo,
              ru.nombre AS replyUsuarioNombre
       FROM mensajes m
       JOIN usuarios u ON m.usuario_id = u.id
       LEFT JOIN mensajes rm ON m.respuesta_a_id = rm.id
       LEFT JOIN usuarios ru ON rm.usuario_id = ru.id
       WHERE m.chat_id = ?
       ORDER BY m.id ASC`,
      [req.params.chatId]
    );

    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/upload', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Sin archivo' });
  res.json({ url: `/uploads/${req.file.filename}`, mimetype: req.file.mimetype });
});

app.post('/api/estados', upload.single('file'), async (req, res) => {
  const usuarioId = req.usuario.id;
  const texto = String(req.body.texto || '').slice(0, 10000);
  const colorFondo = /^#[0-9a-f]{6}$/i.test(req.body.colorFondo || '') ? req.body.colorFondo : '#005c4b';
  const archivoUrl = req.file ? `/uploads/${req.file.filename}` : null;

  if (!usuarioId || (!texto && !archivoUrl)) {
    return res.status(400).json({ error: 'Agrega un texto o una imagen/video.' });
  }

  try {
    await db.query(
      'INSERT INTO estados (usuario_id, contenido, color_fondo, archivo_url) VALUES (?, ?, ?, ?)',
      [usuarioId, texto || '', colorFondo || '#005c4b', archivoUrl]
    );
    res.json({ status: 'ok' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/estados', async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT e.*, u.nombre AS usuarioNombre, u.foto_url AS usuarioFoto
       FROM estados e
       JOIN usuarios u ON e.usuario_id = u.id
       WHERE e.creado_en >= NOW() - INTERVAL 24 HOUR
       ORDER BY e.creado_en ASC`
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/estados/:estadoId/visto', async (req, res) => {
  const estadoId = Number(req.params.estadoId);
  const usuarioId = req.usuario.id;
  if (!estadoId || !usuarioId) return res.status(400).json({ error: 'Datos incompletos' });

  try {
    const [[estado]] = await db.query('SELECT usuario_id FROM estados WHERE id = ?', [estadoId]);
    if (estado && Number(estado.usuario_id) === Number(usuarioId)) {
      return res.json({ status: 'ok', ignorado: 'es_propio' });
    }

    await db.query(
      'INSERT IGNORE INTO estado_vistas (estado_id, usuario_id) VALUES (?, ?)',
      [estadoId, usuarioId]
    );
    res.json({ status: 'ok' });
  } catch (err) {
    console.error('Error en /visto:', err);
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/estados/:estadoId/vistas', async (req, res) => {
  const estadoId = Number(req.params.estadoId);
  if (!estadoId || isNaN(estadoId)) {
    return res.status(400).json({ error: 'ID de estado inválido' });
  }

  try {
    const [rows] = await db.query(
      `SELECT u.id, u.nombre, u.foto_url, ev.visto_en
       FROM estado_vistas ev
       JOIN usuarios u ON ev.usuario_id = u.id
       WHERE ev.estado_id = ?
       ORDER BY ev.visto_en DESC`,
      [estadoId]
    );
    res.json(rows);
  } catch (err) {
    console.error('Error al obtener vistas de BD:', err);
    res.status(500).json({ error: err.message });
  }
});

io.use(async (socket, next) => {
  try {
    if (!origenValido(socket.request)) return next(new Error('Origen no permitido'));
    socket.sessionToken = cookieToken(socket.request);
    socket.usuario = await usuarioSesion(socket.sessionToken);
    if (!socket.usuario) return next(new Error('Inicia sesión'));
    next();
  } catch (_) { next(new Error('No se pudo validar la sesión')); }
});
io.on('connection', socket => {
  socket.join(`usuario_${socket.usuario.id}`);
  socket.emit('info_nodo', { nodo: NOMBRE_NODO, puerto: PUERTO });
  // Revalidar incluso conexiones abiertas después de logout o recuperación.
  socket.use(async (_, next) => {
    try {
      const user = await usuarioSesion(socket.sessionToken);
      if (!user) { socket.disconnect(true); return; }
      socket.usuario = user;
      next();
    } catch (_) { socket.disconnect(true); }
  });
  const sessionTimer = setInterval(async () => {
    try { if (!await usuarioSesion(socket.sessionToken)) socket.disconnect(true); }
    catch (_) { socket.disconnect(true); }
  }, 15000);
  socket.on('disconnect', () => clearInterval(sessionTimer));
  socket.on('join_chat', async chatId => {
    try { if (await miembro(Number(chatId), socket.usuario.id)) socket.join(`chat_${Number(chatId)}`); }
    catch (_) { socket.emit('error_mensaje', 'No se pudo abrir el chat'); }
  });
  socket.on('nuevo_mensaje', async (data, ack = () => {}) => {
    if (typeof ack !== 'function') ack = () => {};
    try {
      await limite(`send:${socket.usuario.id}`, 120, 60);
      const chatId = Number(data?.chatId);
      exigir(await miembro(chatId, socket.usuario.id), 'No perteneces a este chat');
      const e = data.envelope;
      exigir(e && Object.keys(e).sort().join(',') === 'cipher,context,iv,keys,signature,v' && e.v === 1, 'Se requieren mensajes cifrados');
      exigir(e.context && e.context.chat === chatId && e.context.sender === socket.usuario.id && /^[a-f0-9]{32}$/.test(e.context.id), 'Contexto incorrecto');
      exigir(typeof e.cipher === 'string' && e.cipher.length <= 700000 && /^[A-Za-z0-9+/]+=*$/.test(e.cipher) && /^[A-Za-z0-9+/]{16}$/.test(e.iv), 'Cifrado inválido');
      const [members] = await db.query('SELECT u.id, u.public_keys FROM chat_miembros cm JOIN usuarios u ON u.id=cm.usuario_id WHERE cm.chat_id=?', [chatId]);
      exigir(e.keys && typeof e.keys === 'object' && !Array.isArray(e.keys) && Object.keys(e.keys).length === members.length && members.every(u => u.public_keys && typeof e.keys[u.id] === 'string' && /^[A-Za-z0-9+/]{512}$/.test(e.keys[u.id])), 'Todos los participantes deben activar el cifrado. Actualiza el chat.');
      const unsigned = { v: e.v, context: e.context, iv: e.iv, keys: e.keys, cipher: e.cipher };
      const publicKey = crypto.createPublicKey({ key: JSON.parse(socket.usuario.public_keys).sign, format: 'jwk' });
      exigir(typeof e.signature === 'string' && crypto.verify('sha256', Buffer.from(JSON.stringify(unsigned)), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(e.signature, 'base64')), 'Firma inválida');
      const serialized = JSON.stringify(e);
      const [result] = await db.query('INSERT INTO mensajes (chat_id, usuario_id, contenido, e2ee_id, leido) VALUES (?, ?, ?, ?, FALSE)', [chatId, socket.usuario.id, serialized, e.context.id]);
      const payload = { id: result.insertId, chatId, usuarioId: socket.usuario.id, usuarioNombre: socket.usuario.nombre, texto: serialized, leido: false, timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) };
      await db.query('UPDATE chat_miembros SET ultimo_leido_id=GREATEST(COALESCE(ultimo_leido_id,0),?) WHERE chat_id=? AND usuario_id=?', [payload.id, chatId, socket.usuario.id]);
      await pub.publish('canal_whatsapp_distribuido', JSON.stringify(payload));
      ack({ status: 'ok', id: payload.id });
    } catch (err) {
      ack({ error: err.status ? err.message : 'No se pudo enviar el mensaje; comprueba el historial antes de reintentar.' });
    }
  });
});

app.use((err, req, res, next) => {
  console.error('Solicitud fallida:', err.code || err.name);
  if (!res.headersSent) res.status(err.status || 500).json({ error: err.status ? err.message : 'No se pudo completar la operación.' });
});
async function iniciar() {
  await verificarEsquemaBD();
  // Migración idempotente; no elimina mensajes ni cuentas existentes.
  const columns = [
    ['auth_hash', 'VARCHAR(200) NULL'], ['auth_version', 'INT NOT NULL DEFAULT 0'],
    ['key_vault', 'MEDIUMTEXT NULL'], ['recovery_vault', 'MEDIUMTEXT NULL'], ['public_keys', 'TEXT NULL']
  ];
  for (const [name, type] of columns) {
    try { await db.query(`ALTER TABLE usuarios ADD COLUMN ${name} ${type}`); }
    catch (e) { if (e.code !== 'ER_DUP_FIELDNAME') throw e; }
  }
  await db.query('ALTER TABLE mensajes MODIFY COLUMN contenido MEDIUMTEXT NULL');
  try { await db.query('ALTER TABLE mensajes ADD COLUMN e2ee_id VARCHAR(32) NULL'); }
  catch (e) { if (e.code !== 'ER_DUP_FIELDNAME') throw e; }
  try { await db.query('CREATE UNIQUE INDEX idx_e2ee_id ON mensajes(e2ee_id)'); }
  catch (e) { if (e.code !== 'ER_DUP_KEYNAME') throw e; }
  await pub.ping();
  server.listen(PUERTO, '0.0.0.0', () => console.log(`[${NOMBRE_NODO}] Servidor listo en puerto ${PUERTO}`));
}
iniciar().catch(err => { console.error('No se pudo iniciar:', err.message); process.exit(1); });
