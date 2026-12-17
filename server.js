
const express = require("express");
const multer = require("multer");
const QRCode = require("qrcode");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const path = require("path");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const { Pool } = require("pg");
const SUPABASE_URL = "https://kdqgrtxyvdblmhbzrxcyo.supabase.co";
const SUPABASE_BUCKET = "partiu-fotos";
const pool = process.env.DATABASE_URL ? new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false }, max: 3 }) : null;

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const PIX_KEY = process.env.PIX_KEY || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const IS_PROD = process.env.NODE_ENV === "production";
const MP_ACCESS_TOKEN = process.env.MP_ACCESS_TOKEN || "";
const MP_WEBHOOK_SECRET = process.env.MP_WEBHOOK_SECRET || "";
const PUBLIC_URL = (process.env.PUBLIC_URL || "").replace(/\/$/, "");


const DEFAULT_DB = {
  version: 2,
  admin: { username: ADMIN_USERNAME, passwordHash: null },
  pixKey: PIX_KEY,
  events: [],
  organizers: [],
  orders: [],
  passwordResets: [],
};

function makeId(prefix) {
  return `${prefix}-${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
}

function normalizeDB(data) {
  data = data || structuredClone(DEFAULT_DB);
  data.admin = data.admin || structuredClone(DEFAULT_DB.admin);
  data.admin.username = ADMIN_USERNAME;
  data.events = Array.isArray(data.events) ? data.events : [];
  data.organizers = Array.isArray(data.organizers) ? data.organizers : [];
  data.orders = Array.isArray(data.orders) ? data.orders : [];
  data.customers = Array.isArray(data.customers) ? data.customers : [];
  data.passwordResets = Array.isArray(data.passwordResets) ? data.passwordResets : [];
  data.coupons = Array.isArray(data.coupons) ? data.coupons : [];
  data.pixKey = data.pixKey || PIX_KEY;

  if (!data.admin.passwordHash) {
    const old = data.admin.password;
    data.admin.passwordHash = bcrypt.hashSync(old || ADMIN_PASSWORD, 12);
    delete data.admin.password;
  }
  if (!bcrypt.compareSync(ADMIN_PASSWORD, data.admin.passwordHash)) {
    data.admin.passwordHash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
  }
  for (const o of data.organizers) {
    if (!o.passwordHash && o.password) {
      o.passwordHash = bcrypt.hashSync(o.password, 12);
      delete o.password;
    }
  }
  return data;
}

let db;
let saveQueue = Promise.resolve();

function saveDB(next = db) {
  if (!pool) return Promise.reject(new Error("DATABASE_URL não configurada."));
  const snapshot = JSON.stringify(next);
  const operation = saveQueue.catch(() => {}).then(() => pool.query(
    `INSERT INTO partiu_state (id, data, updated_at)
     VALUES (1, $1::jsonb, NOW())
     ON CONFLICT (id) DO UPDATE
     SET data = EXCLUDED.data, updated_at = NOW()`,
    [snapshot]
  ));
  saveQueue = operation;
  return operation;
}

// Dados demonstrativos opcionais: habilite somente em um serviço de prévia/homologação.
function seedDemoData() {
  let demoChanged = false;
  let demoEvent = db.events.find(e => e.id === "EVT-DEMO-PARTIU");
  if (!demoEvent) {
    const demoDate = new Date();
    demoDate.setDate(demoDate.getDate() + 7);
    demoEvent = {
      id: "EVT-DEMO-PARTIU", name: "Evento de demonstração PARTIU",
      description: "Evento fictício para testar compra, ingresso e check-in. Não é um evento real.",
      date: demoDate.toISOString().slice(0, 10), time: "19:00", location: "Local de demonstração",
      image: "", active: true, createdAt: new Date().toISOString(),
      tickets: [
        { id: "ING-DEMO-GRATIS", name: "Ingresso gratuito de teste", price: 0, stock: 100, sold: 0 },
        { id: "ING-DEMO-PAGO", name: "Ingresso pago de teste", price: 10, stock: 100, sold: 0 }
      ]
    };
    db.events.push(demoEvent);
    demoChanged = true;
  }
  if (!db.organizers.some(o => o.username.toLowerCase() === "portaria_teste")) {
    db.organizers.push({ id: "ORG-DEMO-PARTIU", name: "Organizador de teste", username: "portaria_teste", passwordHash: bcrypt.hashSync("partiu123", 12), eventId: demoEvent.id });
    demoChanged = true;
  }
  if (!db.customers.some(c => c.email === "cliente@partiu.test")) {
    db.customers.push({ id: "CLI-DEMO-PARTIU", name: "Cliente de teste", email: "cliente@partiu.test", phone: "91999999999", cpf: "", passwordHash: bcrypt.hashSync("partiu123", 12), createdAt: new Date().toISOString() });
    demoChanged = true;
  }
  if (!db.coupons.some(c => c.code === "PARTIUTESTE100")) {
    db.coupons.push({ id: "CUP-DEMO-PARTIU", code: "PARTIUTESTE100", type: "percent", value: 100, maxUses: 100, used: 0, eventId: demoEvent.id, expiresAt: "", active: true, createdAt: new Date().toISOString() });
    demoChanged = true;
  }
  return demoChanged;
}

app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginResourcePolicy: { policy: "cross-origin" },
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// Pequeno cookie parser sem dependência extra.
app.use((req, _, next) => {
  const raw = req.headers.cookie || "";
  req.cookies = {};
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) req.cookies[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  next();
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Muitas tentativas de login. Aguarde alguns minutos." }
});
app.use("/api/login", loginLimiter);
app.use("/api/register", loginLimiter);

const storage = multer.memoryStorage();
const upload = multer({
  storage,
  limits: { fileSize: 8 * 1024 * 1024 },
  fileFilter: (_, file, cb) => {
    const ok = ["image/jpeg", "image/png", "image/webp"].includes(file.mimetype);
    cb(ok ? null : new Error("A foto precisa ser JPG, PNG ou WEBP."), ok);
  }
});

async function uploadImageToSupabase(file) {
  if (!file) return "";
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!key) throw new Error("Chave do Supabase não configurada.");
  const ext = file.mimetype === "image/png" ? "png" : file.mimetype === "image/webp" ? "webp" : "jpg";
  const name = Date.now() + "-" + crypto.randomBytes(8).toString("hex") + "." + ext;
  const response = await fetch(SUPABASE_URL + "/storage/v1/object/" + SUPABASE_BUCKET + "/" + name, {
    method: "POST",
    headers: { apikey: key, Authorization: "Bearer " + key, "Content-Type": file.mimetype, "x-upsert": "true" },
    body: file.buffer
  });
  if (!response.ok) throw new Error("Falha ao enviar foto ao Supabase: " + await response.text());
  return SUPABASE_URL + "/storage/v1/object/public/" + SUPABASE_BUCKET + "/" + name;
}

function publicEvent(e) {
  return {
    id: e.id, name: e.name, description: e.description || "",
    date: e.date || "", time: e.time || "", location: e.location || "", instagramUrl: e.instagramUrl || "",
    image: e.image || "", active: e.active !== false,
    tickets: (e.tickets || []).map(t => ({
      id: t.id, name: t.name, price: Number(t.price) || 0,
      stock: Number(t.stock) || 0, sold: Number(t.sold) || 0
    }))
  };
}

function signSession(payload) {
  return jwt.sign(payload, SESSION_SECRET, { expiresIn: "12h", issuer: "partiu" });
}
function getSession(req) {
  const token = req.cookies?.partiu_session;
  if (!token) return null;
  try {
    return jwt.verify(token, SESSION_SECRET, { issuer: "partiu" });
  } catch (_) { return null; }
}

function requireRole(role) {
  return (req, res, next) => {
    const s = getSession(req);
    if (s && s.role === role) return next();
    return res.status(401).json({ error: "Sessão inválida ou expirada. Faça login novamente." });
  };
}

app.get("/api/health", async (_, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, service: "PARTIU", database: "supabase-postgres" });
  } catch (err) {
    res.status(503).json({ ok: false, service: "PARTIU", database: "unavailable" });
  }
});

app.get("/api/config", (_, res) => res.json({ pixKey: db.pixKey }));

app.get("/api/me", (req, res) => {
  const s = getSession(req);
  if (!s) return res.status(401).json({ authenticated: false });
  let extra = {};
  if (s.role === "customer") {
    const c = db.customers.find(x => x.id === s.customerId);
    if (!c) return res.status(401).json({ authenticated: false });
    extra = { name: c.name, email: c.email, phone: c.phone, cpf: c.cpf };
  }
  res.json({ authenticated: true, ...s, ...extra });
});

app.post("/api/login", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!username || !password) return res.status(400).json({ error: "Informe usuário e senha." });

  let role = null, user = null;
  if (username.toLowerCase() === String(db.admin.username).toLowerCase() && await bcrypt.compare(password, db.admin.passwordHash)) {
    role = "admin";
    user = { username: db.admin.username };
  } else {
    const org = db.organizers.find(o => o.username.toLowerCase() === username.toLowerCase());
    if (org && await bcrypt.compare(password, org.passwordHash)) {
      role = "organizer";
      user = {
        username: org.username, organizerId: org.id, eventId: org.eventId,
        eventName: db.events.find(e => e.id === org.eventId)?.name || ""
      };
    }
  }
  if (!role) {
    const cust = db.customers.find(c => c.email === username.toLowerCase());
    if (cust && await bcrypt.compare(password, cust.passwordHash)) {
      role = "customer";
      user = { username: cust.email, customerId: cust.id, name: cust.name };
    }
  }
  if (!role) return res.status(401).json({ error: "Usuário ou senha inválidos." });

  const session = { role, username: user.username, organizerId: user.organizerId, eventId: user.eventId, customerId: user.customerId, name: user.name };
  const token = signSession(session);
  res.cookie("partiu_session", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: IS_PROD,
    maxAge: 12 * 60 * 60 * 1000,
    path: "/"
  });
  res.json(session);
});

app.post("/api/logout", (req, res) => {
  res.clearCookie("partiu_session", { httpOnly: true, sameSite: "lax", secure: IS_PROD, path: "/" });
  res.json({ ok: true });
});

const passwordResetLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false
});

app.post("/api/forgot-password", passwordResetLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();

    if (!email || !email.includes("@"))
      return res.status(400).json({ error: "Informe um e-mail válido." });

    if (!process.env.SMTP_USER || !process.env.SMTP_PASS || !PUBLIC_URL.startsWith("https://"))
      return res.status(503).json({ error: "Recuperação indisponível." });

    const customer = db.customers.find(c => c.email === email);

    if (customer) {
      const token = crypto.randomBytes(32).toString("hex");
      const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

      db.passwordResets = db.passwordResets.filter(r => r.customerId !== customer.id);
      db.passwordResets.push({
        id: makeId("RST"),
        customerId: customer.id,
        tokenHash,
        expiresAt: Date.now() + 30 * 60 * 1000
      });
      await saveDB();

      const port = Number(process.env.SMTP_PORT || 465);
      const transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST || "smtp.gmail.com",
        port,
        secure: port === 465,
        auth: {
          user: process.env.SMTP_USER,
          pass: process.env.SMTP_PASS
        }
      });

      try {
        await transporter.sendMail({
          from: process.env.SMTP_USER,
          to: customer.email,
          subject: "Recuperação de senha - PARTIU",
          text: "Acesse para criar uma nova senha: " + PUBLIC_URL + "/?reset=" + token + "\nO link expira em 30 minutos.",
          html: "<p>Recuperação de senha PARTIU</p><p><a href=\"" + PUBLIC_URL + "/?reset=" + token + "\">Criar nova senha</a></p><p>O link expira em 30 minutos.</p>"
        });
      } catch (e) {
        db.passwordResets = db.passwordResets.filter(r => r.tokenHash !== tokenHash);
        await saveDB();
        console.error("Falha no envio do e-mail de recuperação.");
        return res.status(503).json({ error: "Não foi possível enviar o e-mail." });
      }
    }

    res.json({ ok: true, message: "Se o e-mail estiver cadastrado, você receberá um link de recuperação." });
  } catch (e) {
    res.status(500).json({ error: "Não foi possível processar a solicitação." });
  }
});

app.post("/api/reset-password", passwordResetLimiter, async (req, res) => {
  try {
    const token = String(req.body.token || "");
    const password = String(req.body.password || "");

    if (!token || password.length < 8)
      return res.status(400).json({ error: "Informe o link e uma senha com pelo menos 8 caracteres." });

    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const reset = db.passwordResets.find(r => r.tokenHash === tokenHash && r.expiresAt > Date.now());

    if (!reset)
      return res.status(400).json({ error: "Link inválido ou expirado. Solicite outro." });

    const customer = db.customers.find(c => c.id === reset.customerId);
    if (!customer)
      return res.status(400).json({ error: "Conta não encontrada." });

    customer.passwordHash = await bcrypt.hash(password, 12);
    db.passwordResets = db.passwordResets.filter(r => r.customerId !== customer.id);
    await saveDB();

    res.json({ ok: true, message: "Senha alterada com sucesso." });
  } catch (e) {
    res.status(500).json({ error: "Não foi possível alterar a senha." });
  }
});

// Público
 // foto que não existe: 404, não a página inicial
app.get("/api/events", (_, res) => {
  res.json(db.events.filter(e => e.active !== false).map(publicEvent));
});
app.get("/api/events/:id", (req, res) => {
  const event = db.events.find(e => e.id === req.params.id && e.active !== false);
  if (!event) return res.status(404).json({ error: "Evento não encontrado." });
  res.json(publicEvent(event));
});

// ADM
app.get("/api/admin/events", requireRole("admin"), (_, res) => res.json(db.events.filter(e => e.active !== false).map(e => ({
  ...publicEvent(e),
  imageOk: Boolean(e.image)
}))));

app.get("/api/admin/events/:id/qr", requireRole("admin"), async (req, res) => {
  const event = db.events.find(e => e.id === req.params.id);
  if (!event) return res.status(404).json({ error: "Evento não encontrado." });
  const base = PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
  const url = `${base}/?evento=${encodeURIComponent(event.id)}`;
  try { res.json({ url, qrCodeDataUrl: await QRCode.toDataURL(url, { width: 420, margin: 2 }) }); }
  catch (_) { res.status(500).json({ error: "Não foi possível gerar o QR Code." }); }
});

app.delete("/api/admin/events/:id", requireRole("admin"), async (req,res) => {
  const event=db.events.find(e=>e.id===req.params.id);
  if(!event)return res.status(404).json({error:"Evento não encontrado."});
  event.active=false;
  await saveDB();
  res.json({ok:true,message:"Evento removido da página pública."});
});

app.post("/api/events", requireRole("admin"), upload.single("image"), async (req, res) => {
  let tickets = [];
  try { tickets = JSON.parse(req.body.ticketsJson || "[]"); } catch (_) {}
  tickets = tickets.filter(t => String(t.name || "").trim()).map(t => ({
    id: makeId("ING"), name: String(t.name).trim(),
    price: Math.max(0, Number(t.price) || 0),
    stock: Math.max(0, Number(t.stock) || 0), sold: 0
  }));

  if (!String(req.body.name || "").trim()) return res.status(400).json({ error: "Informe o nome do evento." });
  if (!tickets.length) return res.status(400).json({ error: "Cadastre pelo menos um ingresso." });

  const imageUrl = req.file ? await uploadImageToSupabase(req.file) : "";
  const event = {
    id: makeId("EVT"), name: String(req.body.name).trim(),
    description: req.body.description || "", date: req.body.date || "",
    time: req.body.time || "", location: req.body.location || "",
    instagramUrl: req.body.instagramUrl || "", image: imageUrl,
    active: true, tickets, createdAt: new Date().toISOString()
  };
  db.events.push(event);
  await saveDB();
  res.status(201).json(publicEvent(event));
});

app.put("/api/events/:id", requireRole("admin"), upload.single("image"), async (req, res) => {
  const event = db.events.find(e => e.id === req.params.id);
  if (!event) return res.status(404).json({ error: "Evento não encontrado." });

  event.name = String(req.body.name || event.name).trim();
  event.description = req.body.description ?? event.description;
  event.date = req.body.date ?? event.date;
  event.time = req.body.time ?? event.time;
  event.location = req.body.location ?? event.location;
  event.instagramUrl = req.body.instagramUrl ?? event.instagramUrl ?? "";

  if (req.file) event.image = await uploadImageToSupabase(req.file);

  if (req.body.ticketsJson) {
    let incoming = [];
    try { incoming = JSON.parse(req.body.ticketsJson); } catch (_) {}
    event.tickets = incoming.filter(t => String(t.name || "").trim()).map(t => {
      const old = event.tickets.find(x => x.id === t.id);
      return {
        id: old?.id || makeId("ING"), name: String(t.name).trim(),
        price: Math.max(0, Number(t.price) || 0),
        stock: Math.max(Number(old?.sold || 0), Number(t.stock) || 0),
        sold: Number(old?.sold || 0)
      };
    });
  }
  await saveDB();
  res.json(publicEvent(event));
});

app.get("/api/admin/organizers", requireRole("admin"), (_, res) => res.json(
  db.organizers.map(o => ({
    id:o.id, name:o.name, username:o.username, eventId:o.eventId,
    eventName:db.events.find(e=>e.id===o.eventId)?.name||""
  }))
));

app.post("/api/organizers", requireRole("admin"), async (req, res) => {
  const name=String(req.body.name||"").trim(), username=String(req.body.username||"").trim();
  const password=String(req.body.password||""), eventId=String(req.body.eventId||"");
  if(!name||!username||!password||!eventId) return res.status(400).json({error:"Preencha nome, usuário, senha e evento."});
  if(password.length < 6) return res.status(400).json({error:"A senha do Organizador precisa ter pelo menos 6 caracteres."});
  if(!db.events.some(e=>e.id===eventId)) return res.status(400).json({error:"O evento escolhido não existe."});
  if(db.organizers.some(o=>o.username.toLowerCase()===username.toLowerCase())) return res.status(409).json({error:"Esse usuário já está cadastrado."});
  const organizer={id:makeId("ORG"),name,username,passwordHash:await bcrypt.hash(password,12),eventId};
  db.organizers.push(organizer); await saveDB();
  res.status(201).json({id:organizer.id,name,username,eventId,eventName:db.events.find(e=>e.id===eventId)?.name||""});
});

app.get("/api/admin/dashboard", requireRole("admin"), (_, res) => {
  const confirmed=db.orders.filter(o=>o.status==="CONFIRMADO");
  res.json({
    events:db.events.length, organizers:db.organizers.length, orders:db.orders.length,
    pending:db.orders.filter(o=>o.status==="PENDENTE").length,
    confirmed:confirmed.reduce((n,o)=>n+(o.tickets||[]).reduce((q,t)=>q+Number(t.quantity||0),0),0),
    confirmedOrders:confirmed.length,
    revenue:confirmed.reduce((s,o)=>s+Number(o.total||0),0)
  });
});
app.get("/api/admin/orders", requireRole("admin"), (_, res) => res.json(db.orders));

function crc16(payload) {
  let crc=0xFFFF;
  for(let i=0;i<payload.length;i++){crc^=payload.charCodeAt(i)<<8;for(let j=0;j<8;j++)crc=(crc&0x8000)?((crc<<1)^0x1021)&0xFFFF:(crc<<1)&0xFFFF;}
  return crc.toString(16).toUpperCase().padStart(4,"0");
}
function tlv(id,value){value=String(value);return id+String(value.length).padStart(2,"0")+value;}
function makePix(key,amount,txid){
  let payload=tlv("00","01")+tlv("26",tlv("00","BR.GOV.BCB.PIX")+tlv("01",key))+tlv("52","0000")+tlv("53","986")+tlv("54",Number(amount).toFixed(2))+tlv("58","BR")+tlv("59","PARTIU")+tlv("60","BELEM")+tlv("62",tlv("05",txid.slice(0,25)));
  return payload+"6304"+crc16(payload+"6304");
}


async function mpRequest(method, endpoint, body, extraHeaders={}) {
  if (!MP_ACCESS_TOKEN) throw new Error("Mercado Pago não configurado no servidor.");
  const response = await fetch(`https://api.mercadopago.com${endpoint}`, {
    method,
    headers: { Authorization: `Bearer ${MP_ACCESS_TOKEN}`, "Content-Type": "application/json", ...extraHeaders },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await response.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (_) { data = { raw: text }; }
  if (!response.ok) {
    const msg = data?.message || data?.error || `Mercado Pago HTTP ${response.status}`;
    throw new Error(msg);
  }
  return data;
}

function validWebhookSignature(req) {
  if (!MP_WEBHOOK_SECRET) return !IS_PROD;
  const signature = String(req.headers["x-signature"] || "");
  const requestId = String(req.headers["x-request-id"] || "");
  const dataId = String(req.query?.["data.id"] || req.body?.data?.id || "");
  if (!signature || !requestId || !dataId) return false;
  const parts = Object.fromEntries(signature.split(",").map(x => x.split("=").map(v => v.trim())).filter(x => x.length === 2));
  if (!parts.ts || !parts.v1) return false;
  const manifest = `id:${dataId.toLowerCase()};request-id:${requestId};ts:${parts.ts};`;
  const expected = crypto.createHmac("sha256", MP_WEBHOOK_SECRET).update(manifest).digest("hex");
  try { return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts.v1)); } catch (_) { return false; }
}

async function confirmFromMercadoPago(paymentId) {
  const payment = await mpRequest("GET", `/v1/payments/${encodeURIComponent(paymentId)}`);
  if (payment.status !== "approved") return { ok: true, approved: false, status: payment.status };
  const orderId = String(payment.external_reference || "");
  const order = db.orders.find(o => o.id === orderId);
  if (!order) return { ok: true, approved: true, ignored: true };
  if (["CANCELADO", "REEMBOLSADO"].includes(order.status)) {
    await mpRequest("POST", `/v1/payments/${encodeURIComponent(payment.id)}/refunds`, {}, { "X-Idempotency-Key": `late-${order.id}` });
    order.lateRefund = true;
    order.paymentId = String(payment.id);
    await saveDB();
    return { ok: true, approved: true, ignored: true, refunded: true };
  }
  if (Math.abs(Number(payment.transaction_amount || 0) - Number(order.total || 0)) > 0.01) {
    throw new Error("Valor do pagamento diferente do pedido.");
  }
  if (order.status === "EXPIRADO" && !reserveOrder(order, false)) {
    await mpRequest("POST", `/v1/payments/${encodeURIComponent(payment.id)}/refunds`, {}, { "X-Idempotency-Key": `late-${order.id}` });
    order.status = "REEMBOLSADO";
    order.paymentStatus = payment.status;
    order.paymentId = String(payment.id);
    order.refundMode = "mercadopago";
    order.lateRefund = true;
    order.refundedAt = new Date().toISOString();
    await saveDB();
    return { ok: true, approved: true, ignored: true, refunded: true };
  }
  if (order.status !== "CONFIRMADO") {
    order.status = "CONFIRMADO";
    order.confirmedAt = new Date().toISOString();
    order.paymentStatus = payment.status;
    order.paymentId = String(payment.id);
    await issueTickets(order);
    await saveDB();
  }
  return { ok: true, approved: true, orderId: order.id };
}

app.post("/api/webhooks/mercadopago", async (req, res) => {
  if (!validWebhookSignature(req)) return res.status(401).json({ error: "Webhook inválido." });
  const type = String(req.body?.type || req.body?.topic || "");
  if (type === "payment" || req.body?.action === "payment.updated") {
    const paymentId = String(req.body?.data?.id || req.query?.id || "");
    if (paymentId) {
      try { await confirmFromMercadoPago(paymentId); } catch (e) {
        console.error("Mercado Pago webhook:", e.message);
        return res.status(500).json({ error: "Não foi possível processar a confirmação do pagamento. O provedor poderá tentar novamente." });
      }
    }
  }
  return res.sendStatus(200);
});

app.post("/api/orders", async (req,res)=>{
  let reservation = null;
  try {
    const sess = getSession(req);
    if (!sess || sess.role !== "customer") return res.status(401).json({ error: "Entre ou crie sua conta para comprar." });
    const buyer = db.customers.find(c => c.id === sess.customerId);
    if (!buyer) return res.status(401).json({ error: "Entre ou crie sua conta para comprar." });
    const event=db.events.find(e=>e.id===req.body.eventId&&e.active!==false);
    if(!event)return res.status(404).json({error:"Evento não encontrado."});
    const customer={name:buyer.name,email:buyer.email,phone:String(req.body.customer?.phone||buyer.phone).trim(),cpf:String(req.body.customer?.cpf||buyer.cpf||"").trim()};
    if(!customer.name||!customer.email||!customer.phone)return res.status(400).json({error:"Informe nome, e-mail e telefone."});
    const requested=Array.isArray(req.body.tickets)?req.body.tickets:[], lines=[]; let subtotal=0;
    for(const item of requested){
      const ticket=event.tickets.find(t=>t.id===item.ticketId), quantity=Math.floor(Number(item.quantity)||0);
      if(!ticket||quantity<=0)continue;
      const available=ticket.stock-ticket.sold;
      if(quantity>available)return res.status(400).json({error:`Estoque insuficiente para ${ticket.name}.`});
      lines.push({ticketId:ticket.id,name:ticket.name,quantity,unitPrice:ticket.price}); subtotal+=ticket.price*quantity;
    }
    if(!lines.length)return res.status(400).json({error:"Escolha pelo menos um ingresso."});
    let coupon=null, discount=0;
    if(req.body.couponCode){
      const r=checkCoupon(req.body.couponCode,event.id,subtotal,buyer.id);
      if(r.error)return res.status(400).json({error:r.error});
      coupon=r.coupon; discount=r.discount;
    }
    const total=Math.max(0,Number((subtotal-discount).toFixed(2)));
    if(total>0){
      if (!MP_ACCESS_TOKEN) return res.status(503).json({ error: "Pagamento PIX automático ainda não foi configurado no servidor." });
      if (IS_PROD && !PUBLIC_URL.startsWith("https://")) return res.status(503).json({ error: "PUBLIC_URL precisa ser HTTPS para o pagamento automático." });
    }
    const orderId=makeId("PED");
    const order={id:orderId,customerId:buyer.id,expiresAt:new Date(Date.now()+30*60000).toISOString(),eventId:event.id,eventName:event.name,customer,tickets:lines,subtotal,discount,couponCode:coupon?coupon.code:"",couponId:coupon?coupon.id:"",total,status:"PENDENTE",pixKey:db.pixKey,pixCopyPaste:"",qrCodeDataUrl:"",paymentId:null,paymentStatus:"pending",ticketCode:null,ticketQrCodeDataUrl:null,createdAt:new Date().toISOString(),confirmedAt:null};

    reservation={eventId:event.id,tickets:lines,couponId:coupon?coupon.id:""};
    if(!reserveOrder(reservation,false))return res.status(409).json({error:"Os ingressos acabaram enquanto você comprava."});

    if(total>0){
      const payment=await mpRequest("POST","/v1/payments",{
        transaction_amount:total,
        description:`Ingresso - ${event.name}`.slice(0,250),
        payment_method_id:"pix",
        date_of_expiration:new Date(Date.now()+30*60000).toISOString().replace("Z","+00:00"),
        external_reference:orderId,
        notification_url:`${PUBLIC_URL}/api/webhooks/mercadopago`,
        payer:{email:String(customer.email).trim(),first_name:String(customer.name).trim().slice(0,60)}
      },{"X-Idempotency-Key":orderId});
      const td=payment?.point_of_interaction?.transaction_data||{};
      order.paymentId=String(payment.id||"");
      order.paymentStatus=payment.status||"pending";
      order.pixCopyPaste=td.qr_code||"";
      order.pixQr=td.qr_code_base64||"";
      order.pixTicketUrl=td.ticket_url||"";
      if(!order.pixCopyPaste){
        if(order.paymentId){try{await mpRequest("PUT",`/v1/payments/${encodeURIComponent(order.paymentId)}`,{status:"cancelled"});}catch(_){}}
        throw new Error("O Mercado Pago não retornou o código PIX.");
      }
    } else {
      order.status="CONFIRMADO"; order.paymentStatus="free"; order.confirmedAt=new Date().toISOString(); order.expiresAt=null;
      await issueTickets(order);
    }
    db.orders.push(order); await saveDB();
    reservation=null;
    res.status(201).json(order);
  } catch(e) {
    if(reservation){releaseOrder(reservation);await saveDB();reservation=null;}
    console.error("Criar pedido:", e);
    res.status(502).json({ error: e.message || "Não foi possível criar a cobrança PIX." });
  }
});
app.get("/api/orders/:id",(req,res)=>{const o=db.orders.find(x=>x.id===req.params.id);if(!o||!canSeeOrder(req,o))return res.status(404).json({error:"Pedido não encontrado."});res.json(o);});

app.post("/api/coupons/validate",(req,res)=>{
  const s=getSession(req);
  if(!s||s.role!=="customer")return res.status(401).json({error:"Entre para usar um cupom."});
  const event=db.events.find(e=>e.id===req.body.eventId);
  if(!event)return res.status(404).json({error:"Evento não encontrado."});
  let subtotal=0;
  for(const item of (Array.isArray(req.body.tickets)?req.body.tickets:[])){
    const t=event.tickets.find(x=>x.id===item.ticketId),q=Math.floor(Number(item.quantity)||0);
    if(t&&q>0)subtotal+=t.price*q;
  }
  const r=checkCoupon(req.body.code,event.id,subtotal,s.customerId);
  if(r.error)return res.status(400).json({error:r.error});
  res.json({code:r.coupon.code,discount:r.discount,subtotal,total:Math.max(0,Number((subtotal-r.discount).toFixed(2)))});
});

app.post("/api/admin/orders/:id/confirm",requireRole("admin"),async (req,res)=>{
  const o=db.orders.find(x=>x.id===req.params.id);if(!o)return res.status(404).json({error:"Pedido não encontrado."});
  if(["CANCELADO","REEMBOLSADO"].includes(o.status))return res.status(409).json({error:"Este pedido foi cancelado e não pode ser confirmado."});
  if(o.status!=="CONFIRMADO"){
    if(o.status==="EXPIRADO"&&!reserveOrder(o,false))return res.status(409).json({error:"O PIX expirou e os ingressos já foram vendidos para outra pessoa."});
    o.status="CONFIRMADO";o.confirmedAt=new Date().toISOString();o.paymentStatus="approved";
    await issueTickets(o);await saveDB();
  }
  res.json(o);
});

app.post("/api/admin/orders/:id/cancel",requireRole("admin"),async (req,res)=>{
  const o=db.orders.find(x=>x.id===req.params.id);if(!o)return res.status(404).json({error:"Pedido não encontrado."});
  if(["CANCELADO","REEMBOLSADO"].includes(o.status))return res.status(409).json({error:"Este pedido já foi cancelado."});
  const reason=String(req.body.reason||"").trim().slice(0,200);
  if(o.status==="CONFIRMADO"){
    const used=(o.units||[]).some(u=>u.usedAt)||(o.checkins||0)>0;
    if(used&&!req.body.force)return res.status(409).json({error:"Já houve entrada com este ingresso. Cancelar mesmo assim?"});
    const paid=Number(o.total)>0;
    if(paid&&o.paymentId&&MP_ACCESS_TOKEN&&!req.body.manual){
      try{await mpRequest("POST",`/v1/payments/${encodeURIComponent(o.paymentId)}/refunds`,{},{"X-Idempotency-Key":`refund-${o.id}`});o.refundMode="mercadopago";}
      catch(e){return res.status(502).json({error:`O Mercado Pago não fez o reembolso (${e.message}).`})}
    } else if(paid){o.refundMode="manual";}
    releaseOrder(o);
    o.status=paid?"REEMBOLSADO":"CANCELADO";
  } else {
    if(o.status==="PENDENTE"){
      releaseOrder(o);
      if(o.paymentId&&MP_ACCESS_TOKEN){try{await mpRequest("PUT",`/v1/payments/${encodeURIComponent(o.paymentId)}`,{status:"cancelled"});}catch(e){console.error("Cancelar PIX:",e.message)}}
    }
    o.status="CANCELADO";
  }
  o.cancelReason=reason;o.cancelledAt=new Date().toISOString();await saveDB();res.json(o);
});

// ===== Cupons (ADM) =====
app.get("/api/admin/coupons",requireRole("admin"),(_,res)=>res.json(db.coupons));
app.post("/api/admin/coupons",requireRole("admin"),async (req,res)=>{
  const b=req.body||{},code=String(b.code||"").trim().toUpperCase(),type=b.type==="fixed"?"fixed":"percent",value=Number(b.value);
  if(!/^[A-Z0-9_-]{3,20}$/.test(code))return res.status(400).json({error:"O código precisa ter de 3 a 20 letras ou números."});
  if(!(value>0)||(type==="percent"&&value>100))return res.status(400).json({error:type==="percent"?"O desconto deve ficar entre 1 e 100%.":"Informe um valor de desconto maior que zero."});
  if(db.coupons.some(c=>c.code===code))return res.status(409).json({error:"Já existe um cupom com esse código."});
  if(b.eventId&&!db.events.some(e=>e.id===b.eventId))return res.status(400).json({error:"Evento inválido."});
  const c={id:makeId("CUP"),code,type,value,maxUses:Math.max(0,Math.floor(Number(b.maxUses)||0)),used:0,eventId:b.eventId||"",expiresAt:/^\d{4}-\d{2}-\d{2}$/.test(b.expiresAt||"")?b.expiresAt:"",active:true,createdAt:new Date().toISOString()};
  db.coupons.push(c);await saveDB();res.status(201).json(c);
});
app.post("/api/admin/coupons/:id/toggle",requireRole("admin"),async (req,res)=>{
  const c=db.coupons.find(x=>x.id===req.params.id);if(!c)return res.status(404).json({error:"Cupom não encontrado."});
  c.active=!c.active;await saveDB();res.json(c);
});
app.delete("/api/admin/coupons/:id",requireRole("admin"),async (req,res)=>{
  const i=db.coupons.findIndex(x=>x.id===req.params.id);if(i<0)return res.status(404).json({error:"Cupom não encontrado."});
  db.coupons.splice(i,1);await saveDB();res.json({ok:true});
});

// ===== Planilha de vendas (CSV, abre no Excel e no Google Planilhas) =====
app.get("/api/admin/report.csv",requireRole("admin"),(req,res)=>{
  const eventId=String(req.query.eventId||"");
  sendCsv(res,db.orders.filter(o=>!eventId||o.eventId===eventId));
});
app.get("/api/organizer/report.csv",requireRole("organizer"),(req,res)=>{
  const s=getSession(req);
  sendCsv(res,db.orders.filter(o=>o.eventId===s.eventId));
});

app.get("/api/organizer/report",requireRole("organizer"),(req,res)=>{
  const s=getSession(req), organizer=db.organizers.find(o=>o.id===s.organizerId);
  if(!organizer)return res.status(404).json({error:"Organizador não encontrado."});
  const event=db.events.find(e=>e.id===organizer.eventId), orders=db.orders.filter(o=>o.eventId===organizer.eventId);
  res.json({organizer:{id:organizer.id,name:organizer.name,username:organizer.username,eventId:organizer.eventId},event:event?publicEvent(event):null,orders,totals:{orders:orders.length,confirmed:orders.filter(o=>o.status==="CONFIRMADO").length,pending:orders.filter(o=>o.status==="PENDENTE").length,revenue:orders.filter(o=>o.status==="CONFIRMADO").reduce((s,o)=>s+Number(o.total||0),0),checkins:orders.reduce((n,o)=>n+(o.checkins||0),0)}});
});

app.get("/api/tickets/:orderId",async (req,res)=>{
  const o=db.orders.find(x=>x.id===req.params.orderId);
  if(!o)return res.status(404).json({error:"Pedido não encontrado."});
  if(!canSeeOrder(req,o))return res.status(404).json({error:"Pedido não encontrado."});
  if(o.status!=="CONFIRMADO")return res.status(403).json({error:"O pagamento ainda não foi confirmado."});
  const ev=db.events.find(e=>e.id===o.eventId)||{};
  let units;
  if(o.units&&o.units.length)units=await Promise.all(o.units.map(async u=>({code:u.code,name:u.name,used:!!u.usedAt,qr:await QRCode.toDataURL(u.code,{width:320,margin:2})})));
  else units=[{code:o.ticketCode,name:"Ingresso do pedido",used:false,qr:o.ticketQrCodeDataUrl,legacy:true}];
  res.json({orderId:o.id,eventName:o.eventName,date:ev.date||"",time:ev.time||"",location:ev.location||"",customer:o.customer,tickets:o.tickets,confirmedAt:o.confirmedAt,units});
});

// ===== Ingresso individual, cupom e relatório =====
async function issueTickets(order) {
  if (order.units && order.units.length) return;
  order.units = [];
  for (const l of order.tickets) {
    for (let i = 0; i < l.quantity; i++) {
      order.units.push({ code: `PARTIU-${crypto.randomBytes(8).toString("hex").toUpperCase()}`, ticketId: l.ticketId, name: l.name, usedAt: null });
    }
  }
  order.ticketCode = order.units[0] ? order.units[0].code : null;
  order.ticketQrCodeDataUrl = null;
}
function releaseOrder(o) {
  const e = db.events.find(x => x.id === o.eventId);
  if (e) for (const l of o.tickets) { const t = e.tickets.find(x => x.id === l.ticketId); if (t) t.sold = Math.max(0, t.sold - l.quantity); }
  if (o.couponId) { const c = db.coupons.find(x => x.id === o.couponId); if (c) c.used = Math.max(0, c.used - 1); }
}
function reserveOrder(o, force) {
  const e = db.events.find(x => x.id === o.eventId);
  if (!force && e && o.tickets.some(l => { const t = e.tickets.find(x => x.id === l.ticketId); return !t || t.stock - t.sold < l.quantity; })) return false;
  if (e) for (const l of o.tickets) { const t = e.tickets.find(x => x.id === l.ticketId); if (t) t.sold += l.quantity; }
  if (o.couponId) { const c = db.coupons.find(x => x.id === o.couponId); if (c) c.used += 1; }
  return true;
}
function couponDiscount(c, subtotal) {
  const d = c.type === "percent" ? Math.round(subtotal * c.value) / 100 : c.value;
  return Math.min(subtotal, Number(d.toFixed(2)));
}
function checkCoupon(code, eventId, subtotal, customerId) {
  const c = db.coupons.find(x => x.code === String(code || "").trim().toUpperCase());
  if (!c || !c.active) return { error: "Cupom inválido." };
  if (c.eventId && c.eventId !== eventId) return { error: "Este cupom não vale para este evento." };
  if (c.expiresAt && new Date(c.expiresAt + "T23:59:59") < new Date()) return { error: "Este cupom expirou." };
  if (c.maxUses && c.used >= c.maxUses) return { error: "Este cupom já atingiu o limite de usos." };
  if (db.orders.some(o => o.customerId === customerId && o.couponId === c.id && !["CANCELADO", "EXPIRADO", "REEMBOLSADO"].includes(o.status))) return { error: "Você já usou este cupom." };
  return { coupon: c, discount: couponDiscount(c, subtotal) };
}
const csvCell = v => { v = String(v ?? ""); return /[";\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v; };
const brNum = n => Number(n || 0).toFixed(2).replace(".", ",");
function ordersCsv(orders) {
  const head = ["Pedido", "Data", "Evento", "Comprador", "E-mail", "Telefone", "CPF", "Ingressos", "Quantidade", "Subtotal", "Desconto", "Cupom", "Total", "Status", "Entradas validadas"];
  const rows = orders.map(o => {
    const qty = o.tickets.reduce((n, l) => n + l.quantity, 0);
    const used = o.units ? o.units.filter(u => u.usedAt).length : (o.checkins || 0);
    return [o.id, new Date(o.createdAt).toLocaleString("pt-BR", { timeZone: "America/Belem" }), o.eventName, o.customer?.name, o.customer?.email, o.customer?.phone, o.customer?.cpf,
      o.tickets.map(l => `${l.name} x${l.quantity}`).join(" + "), qty, brNum(o.subtotal ?? o.total), brNum(o.discount), o.couponCode || "", brNum(o.total), o.status, used];
  });
  return "\ufeff" + [head, ...rows].map(r => r.map(csvCell).join(";")).join("\r\n");
}
function sendCsv(res, orders) {
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="vendas-partiu-${new Date().toISOString().slice(0, 10)}.csv"`);
  res.send(ordersCsv(orders));
}

// ===== Compradores (conta de usuário) =====
function validCpf(c){c=String(c).replace(/\D/g,"");if(c.length!==11||/^(\d)\1+$/.test(c))return false;for(let t=9;t<11;t++){let s=0;for(let i=0;i<t;i++)s+=+c[i]*(t+1-i);if((s*10%11)%10!==+c[t])return false}return true}
function canSeeOrder(req,o){
  const s=getSession(req);if(!s)return false;
  return s.role==="admin"||(s.role==="customer"&&!!o.customerId&&s.customerId===o.customerId)||(s.role==="organizer"&&s.eventId===o.eventId);
}
app.post("/api/register",async(req,res)=>{
  const b=req.body||{},name=String(b.name||"").trim().slice(0,80),email=String(b.email||"").trim().toLowerCase().slice(0,120);
  const phone=String(b.phone||"").replace(/\D/g,""),cpf=String(b.cpf||"").replace(/\D/g,""),password=String(b.password||"");
  if(name.length<3)return res.status(400).json({error:"Informe seu nome completo."});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({error:"Informe um e-mail válido."});
  if(phone.length<10||phone.length>11)return res.status(400).json({error:"Informe um telefone com DDD."});
  if(cpf&&!validCpf(cpf))return res.status(400).json({error:"CPF inválido."});
  if(password.length<6)return res.status(400).json({error:"A senha precisa ter pelo menos 6 caracteres."});
  if(email===String(db.admin.username).toLowerCase()||db.customers.some(c=>c.email===email))return res.status(409).json({error:"Esse e-mail já está cadastrado. Use a aba Entrar."});
  const c={id:makeId("CLI"),name,email,phone,cpf,passwordHash:await bcrypt.hash(password,12),createdAt:new Date().toISOString()};
  db.customers.push(c);await saveDB();
  const session={role:"customer",username:email,customerId:c.id,name};
  res.cookie("partiu_session",signSession(session),{httpOnly:true,sameSite:"lax",secure:IS_PROD,maxAge:12*60*60*1000,path:"/"});
  res.status(201).json(session);
});
app.get("/api/my/orders",requireRole("customer"),(req,res)=>{
  const s=getSession(req);
  res.json(db.orders.filter(o=>o.customerId===s.customerId).sort((a,b)=>String(b.createdAt).localeCompare(String(a.createdAt))).map(o=>({
    id:o.id,eventId:o.eventId,eventName:o.eventName,total:o.total,status:o.status,createdAt:o.createdAt,tickets:o.tickets,
    pixCopyPaste:o.status==="PENDENTE"?o.pixCopyPaste:"",pixQr:o.status==="PENDENTE"?(o.pixQr||""):""
  })));
});

// ===== Portaria: validar entrada pelo código do QR =====
app.post("/api/organizer/checkin",requireRole("organizer"),async (req,res)=>{
  const s=getSession(req),code=String(req.body.code||"").trim().toUpperCase();
  let order=null,unit=null;
  for(const o of db.orders){
    if(o.units&&o.units.length){const u=o.units.find(x=>x.code.toUpperCase()===code);if(u){order=o;unit=u;break}}
    else if(o.ticketCode&&o.ticketCode.toUpperCase()===code){order=o;break}
  }
  if(!order)return res.status(404).json({error:"Ingresso não encontrado."});
  if(order.eventId!==s.eventId)return res.status(403).json({error:"Este ingresso é de outro evento."});
  if(order.status!=="CONFIRMADO")return res.status(409).json({error:"Este ingresso não vale (pedido não confirmado, cancelado ou reembolsado)."});
  const when=d=>new Date(d).toLocaleString("pt-BR",{timeZone:"America/Belem"});
  if(unit){
    if(unit.usedAt)return res.status(409).json({error:`Este ingresso já foi usado em ${when(unit.usedAt)}.`});
    unit.usedAt=new Date().toISOString();order.checkins=(order.checkins||0)+1;await saveDB();
    return res.json({ok:true,customer:order.customer.name,used:order.units.filter(u=>u.usedAt).length,total:order.units.length,tickets:[unit.name]});
  }
  const total=order.tickets.reduce((n,l)=>n+l.quantity,0);order.checkins=order.checkins||0;
  if(order.checkins>=total)return res.status(409).json({error:`Ingresso já utilizado (${total} de ${total} entradas).`});
  order.checkins+=1;order.lastCheckinAt=new Date().toISOString();await saveDB();
  res.json({ok:true,customer:order.customer.name,used:order.checkins,total,tickets:order.tickets.map(l=>`${l.name} × ${l.quantity}`)});
});

// ===== PIX não pago expira e devolve o estoque =====
async function expirePending(){
  const now=Date.now();let changed=false;
  for(const o of db.orders){
    if(o.status!=="PENDENTE"||!o.expiresAt||Date.parse(o.expiresAt)+2*60000>now)continue;
    releaseOrder(o);o.status="EXPIRADO";changed=true;
  }
  if(changed) await saveDB();
}
app.use((err,req,res,next)=>res.status(400).json({error:err.code==="LIMIT_FILE_SIZE"?"A foto é muito grande (máximo 8 MB).":(err.message||"Erro no servidor.")}));
app.use(express.static(path.join(ROOT,"public"),{maxAge:IS_PROD?"1h":0}));
app.get("*",(_,res)=>res.sendFile(path.join(ROOT,"public","index.html")));

async function startServer() {
  if (!process.env.DATABASE_URL || !pool) {
    throw new Error("DATABASE_URL não configurada. O PARTIU não iniciará sem o banco de dados.");
  }

  await pool.query("SELECT 1");
  const result = await pool.query("SELECT data FROM partiu_state WHERE id = 1");

  if (result.rows.length) {
    db = normalizeDB(result.rows[0].data);
  } else {
    db = normalizeDB(structuredClone(DEFAULT_DB));
    await saveDB(db);
  }

  if (process.env.DEMO_MODE === "true" && seedDemoData()) {
    await saveDB();
  }

  await expirePending();
  setInterval(() => {
    expirePending().catch(err => console.error("Falha ao expirar pedidos:", err.message));
  }, 60000);

  app.listen(PORT,"0.0.0.0",()=>console.log("PARTIU online na porta " + PORT + ". Banco: Supabase PostgreSQL."));
}

startServer().catch(err => {
  console.error("Falha ao iniciar PARTIU com Supabase:", err);
  process.exit(1);
});
