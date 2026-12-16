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
      saveDB();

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
        saveDB();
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
    saveDB();

    res.json({ ok: true, message: "Senha alterada com sucesso." });
  } catch (e) {
    res.status(500).json({ error: "Não foi possível alterar a senha." });
  }
});
