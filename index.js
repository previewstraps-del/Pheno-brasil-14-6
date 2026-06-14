const functions  = require('firebase-functions');
const admin      = require('firebase-admin');
const nodemailer = require('nodemailer');
const otplib     = require('otplib');
const qrcode     = require('qrcode');
const speakeasy = require('speakeasy');

admin.initializeApp();
const db = admin.firestore();

// ── GMAIL SMTP ────────────────────────────────────────────
// Configure após gerar a Senha de App no Google:
// https://myaccount.google.com/apppasswords
const GMAIL_USER = 'previewstraps@gmail.com';
// SEM nenhuma senha escrita aqui. Deixe puxando o config original do Firebase:
const GMAIL_PASS = functions.config().gmail?.pass;

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: GMAIL_USER,
    pass: GMAIL_PASS
  }
});

// ── HELPER: gera código numérico aleatório ────────────────
function gerarCodigo6Digitos() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

// ── CORS helper ───────────────────────────────────────────
const cors = require('cors')({ origin: true });

/* =====================================================
   D7 — Enviar código 2FA por email (Gmail SMTP)
===================================================== */
exports.enviar2FAEmail = functions.https.onRequest((req, res) => {
  cors(req, res, async () => {
    if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

    const { uid, email } = req.body;
    if (!uid || !email) return res.status(400).json({ error: 'uid e email obrigatórios' });

    try {
      const codigo   = gerarCodigo6Digitos();
      const expiraEm = admin.firestore.Timestamp.fromDate(
        new Date(Date.now() + 5 * 60 * 1000) // 5 minutos
      );

      // Salva código no Firestore
      await db.collection('2fa_codes').doc(uid).set({
        code:      codigo,
        expiresAt: expiraEm,
        used:      false,
        criadoEm:  admin.firestore.FieldValue.serverTimestamp()
      });

      // Envia email
      await transporter.sendMail({
        from:    `PhenoBrasil <${GMAIL_USER}>`,
        to:      email,
        subject: '🔐 Seu código de verificação — PhenoBrasil',
        html: `
          <div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;background:#0d0d0d;color:#f0ede8;padding:2rem;border-radius:8px">
            <h2 style="color:#c9a84c;font-size:1.5rem;margin-bottom:0.5rem">PhenoBrasil</h2>
            <p style="color:#888;margin-bottom:1.5rem">Verificação em duas etapas</p>
            <p>Seu código de acesso:</p>
            <div style="background:#1c1c1c;border:2px solid #c9a84c;border-radius:8px;padding:1.5rem;text-align:center;margin:1rem 0">
              <span style="font-size:2.5rem;font-weight:800;letter-spacing:0.4em;color:#c9a84c">${codigo}</span>
            </div>
            <p style="color:#888;font-size:0.85rem">Este código expira em <strong>5 minutos</strong>.</p>
            <p style="color:#888;font-size:0.85rem">Se você não solicitou este código, ignore este email.</p>
          </div>
        `
      });

      return res.json({ ok: true });
    } catch (err) {
      console.error('enviar2FAEmail:', err);
      return res.status(500).json({ error: err.message });
    }
  });
});

/* =====================================================
   D7 — Verificar código 2FA de email
===================================================== */
exports.verificar2FAEmail = functions.https.onCall(async (data, context) => {
    try {
        // No padrão onCall, os dados enviados pelo site já chegam direto no parâmetro 'data'
        const email = data.email || data.uid;
        const codigo = data.codigo || data.code;

        // Se não mandar as informações básicas, lançamos um erro oficial do Firebase
        if (!email || !codigo) {
            throw new functions.https.HttpsError('invalid-argument', 'E-mail ou código não foram fornecidos.');
        }

        // Busca o token no Firestore
        let tokenRef = admin.firestore().collection('tokens2FA').doc(email);
        let doc = await tokenRef.get();

        if (!doc.exists) {
            tokenRef = admin.firestore().collection('2fa_codes').doc(email);
            doc = await tokenRef.get();
        }

        if (!doc.exists) {
            throw new functions.https.HttpsError('not-found', 'Código inválido ou expirado.');
        }

        const dados = doc.data();

        // Validações de segurança
        if (dados.used) {
            throw new functions.https.HttpsError('failed-precondition', 'Este código já foi utilizado.');
        }

        const codigoSalvo = dados.codigo || dados.code;
        if (codigoSalvo !== codigo.toString()) {
            throw new functions.https.HttpsError('permission-denied', 'Código inválido ou expirado.');
        }

        const tempoExpiracao = dados.expiresAt ? (dados.expiresAt.toDate ? dados.expiresAt.toDate() : new Date(dados.expiresAt)) : null;
        if (tempoExpiracao && tempoExpiracao < new Date()) {
            throw new functions.https.HttpsError('deadline-exceeded', 'Código inválido ou expirado.');
        }

        // Marca como usado
        await tokenRef.update({ used: true });

        // Retorno de sucesso direto (o Firebase envelopa isto automaticamente)
        return { valid: true, sucesso: true };

    } catch (err) {
        console.error('Erro em verificar2FAEmail:', err);
        // Se já for um erro do Firebase, repassa, senão cria um erro interno
        if (err instanceof functions.https.HttpsError) throw err;
        throw new functions.https.HttpsError('internal', err.message);
    }
});
/* =====================================================
   D8 — Gerar segredo TOTP (Google Authenticator)
===================================================== */
exports.gerarTOTP = functions.https.onRequest((req, res) => {
  cors(req, res, async () => {
    if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

    const { uid, email } = req.body;
    if (!uid || !email) return res.status(400).json({ error: 'uid e email obrigatórios' });

    try {
      const snapUser = await db.collection('users').doc(uid).get();
      const userData = snapUser.exists ? snapUser.data() : {};

      // Se já tem segredo configurado e confirmado, retorna jaConfigurado
      if (userData.totpSecret && userData.totpConfigurado) {
        return res.json({ jaConfigurado: true });
      }

      // Gera novo segredo
      const secret = otplib.authenticator.generateSecret();
      const otpauth = otplib.authenticator.keyuri(email, 'PhenoBrasil', secret);
      const qrDataURL = await qrcode.toDataURL(otpauth);

      // Salva segredo temporário (não confirmado ainda)
      await db.collection('users').doc(uid).update({
        totpSecret:       secret,
        totpConfigurado:  false
      });

      return res.json({ qrcode: qrDataURL, secret, jaConfigurado: false });
    } catch (err) {
      console.error('gerarTOTP:', err);
      return res.status(500).json({ error: err.message });
    }
  });
});

/* =====================================================
   D8 — Verificar código TOTP
===================================================== */
exports.verificarTOTP = functions.https.onRequest((req, res) => {
    cors(req, res, async () => {
        try {
            const dadosRecebidos = req.body.data || req.body;
            const uid = dadosRecebidos.uid || dadosRecebidos.email;
            const code = dadosRecebidos.code || dadosRecebidos.codigo;

            if (!uid || !code) {
                return res.status(400).json({ data: { erro: "Dados incompletos" } });
            }

            const userRef = admin.firestore().collection('users').doc(uid);
            const userDoc = await userRef.get();

            if (!userDoc.exists || !userDoc.data().totpSecret) {
                return res.status(404).json({ data: { erro: "2FA não configurado." } });
            }

            const secret = userDoc.data().totpSecret;

            // Logs de Depuração para ver no Console do Firebase
            console.log('DEBUG: UID:', uid, '| Segredo:', secret, '| Código:', code);

            // Validação com Speakeasy
            const verified = speakeasy.totp.verify({
                secret: secret,
                encoding: 'base32',
                token: code.toString(),
                window: 1
            });

            console.log('DEBUG: Verificação resultou em:', verified);

            if (verified) {
                return res.status(200).json({ valid: true, data: { valid: true } });
            } else {
                return res.status(401).json({ valid: false, data: { erro: "Código inválido." } });
            }

        } catch (err) {
            console.error('Erro em verificarTOTP:', err);
            return res.status(500).json({ data: { erro: "Erro interno", detalhes: err.message } });
        }
    });
});
/* =====================================================
   Confirmação de pedido — email ao vendedor/breeder
===================================================== */
exports.emailConfirmacaoPedido = functions.firestore
  .document('pedidos/{pedidoId}')
  .onUpdate(async (change, context) => {
    const antes  = change.before.data();
    const depois = change.after.data();

    // Só dispara quando status muda para 'confirmado'
    if (antes.status === depois.status) return null;
    if (depois.status !== 'confirmado')  return null;

    const pedidoId = context.params.pedidoId;
    const itens    = depois.itens || [];

    // Agrupa itens por breederUid / vendedorUid
    const mapaVendedores = {};
    for (const item of itens) {
      // Busca o produto para saber o dono
      let prodSnap = await db.collection('products').doc(item.id).get();
      if (!prodSnap.exists()) prodSnap = await db.collection('loja_produtos').doc(item.id).get();
      if (!prodSnap.exists()) continue;

      const prod     = prodSnap.data();
      const ownerUid = prod.breederUid || prod.vendedorUid;
      if (!ownerUid) continue;

      if (!mapaVendedores[ownerUid]) mapaVendedores[ownerUid] = [];
      mapaVendedores[ownerUid].push(item);
    }

    // Envia email para cada vendedor/breeder
    const emailPromises = Object.entries(mapaVendedores).map(async ([ownerUid, ownerItens]) => {
      const userSnap = await db.collection('users').doc(ownerUid).get();
      if (!userSnap.exists()) return;

      const ownerEmail = userSnap.data().email;
      const ownerName  = userSnap.data().name || 'Breeder/Vendedor';
      if (!ownerEmail) return;

      const itensHtml = ownerItens.map(i => `
        <tr>
          <td style="padding:0.5rem;border-bottom:1px solid #2a2a2a">${i.name}</td>
          <td style="padding:0.5rem;border-bottom:1px solid #2a2a2a;text-align:center">${i.qty}</td>
          <td style="padding:0.5rem;border-bottom:1px solid #2a2a2a;color:#c9a84c">R$ ${(i.price * i.qty).toFixed(2).replace('.',',')}</td>
        </tr>`).join('');

      const totalOwner = ownerItens.reduce((s, i) => s + (i.price * i.qty), 0);

      const dest = depois.destinatario || {};
      const enderecoCompleto = [
        dest.rua, dest.numero, dest.complemento,
        dest.bairro, dest.cidade, dest.estado, dest.cep
      ].filter(Boolean).join(', ');

      await transporter.sendMail({
        from:    `PhenoBrasil <${GMAIL_USER}>`,
        to:      ownerEmail,
        subject: `📦 Novo pedido confirmado — #${pedidoId.slice(-6).toUpperCase()}`,
        html: `
          <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;background:#0d0d0d;color:#f0ede8;padding:2rem;border-radius:8px">
            <h2 style="color:#c9a84c">Novo pedido confirmado!</h2>
            <p>Olá, <strong>${ownerName}</strong>! Você recebeu um novo pedido.</p>

            <h3 style="color:#c9a84c;margin-top:1.5rem">Pedido #${pedidoId.slice(-6).toUpperCase()}</h3>

            <table style="width:100%;border-collapse:collapse;margin:1rem 0">
              <thead>
                <tr style="color:#888;font-size:0.85rem">
                  <th style="text-align:left;padding:0.5rem">Produto</th>
                  <th style="text-align:center;padding:0.5rem">Qtd</th>
                  <th style="text-align:left;padding:0.5rem">Valor</th>
                </tr>
              </thead>
              <tbody>${itensHtml}</tbody>
            </table>

            <p style="font-size:1.1rem;margin-top:1rem">
              Total: <strong style="color:#c9a84c">R$ ${totalOwner.toFixed(2).replace('.',',')}</strong>
            </p>

            <h3 style="color:#c9a84c;margin-top:1.5rem">Destinatário</h3>
            <p><strong>${dest.nome || depois.userEmail || '—'}</strong></p>
            <p style="color:#aaa">${enderecoCompleto || '—'}</p>
            <p style="color:#aaa">Tel: ${dest.telefone || '—'}</p>

            <p style="color:#888;font-size:0.82rem;margin-top:2rem">
              Acesse o painel para mais detalhes: <a href="https://phenobrasil.com/dashboard.html" style="color:#c9a84c">dashboard.html</a>
            </p>
          </div>
        `
      });
    });

    await Promise.allSettled(emailPromises);
    return null;
  });
