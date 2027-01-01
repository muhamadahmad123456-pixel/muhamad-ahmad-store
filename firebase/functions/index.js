'use strict';

const crypto = require('crypto');
const admin = require('firebase-admin');
const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');
const nodemailer = require('nodemailer');

admin.initializeApp();
const db = admin.firestore();

// Secrets configured with:
//   firebase functions:secrets:set SMTP_USER
//   firebase functions:secrets:set SMTP_PASS
const SMTP_USER = defineSecret('SMTP_USER');
const SMTP_PASS = defineSecret('SMTP_PASS');

const OTP_TTL_MS = 10 * 60 * 1000; // 10 minutes
const RESEND_COOLDOWN_MS = 60 * 1000; // 60 seconds
const MAX_SENDS_PER_HOUR = 5;
const MAX_VERIFY_ATTEMPTS = 5;
const HOUR_MS = 60 * 60 * 1000;

function normalizeEmail(raw) {
  return String(raw || '').trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254;
}

function docIdForEmail(email) {
  return crypto.createHash('sha256').update(email).digest('hex');
}

function hashOtp(code, salt) {
  return crypto.createHash('sha256').update(`${salt}:${code}`).digest('hex');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function buildTransporter() {
  const user = SMTP_USER.value();
  const pass = SMTP_PASS.value();
  if (!user || !pass) {
    throw new HttpsError('failed-precondition', 'SMTP credentials are not configured on the server.');
  }
  return nodemailer.createTransport({
    service: 'gmail',
    auth: { user, pass }
  });
}

/**
 * Callable: sendEmailOtp({ email })
 * Generates a cryptographically secure 6-digit OTP, stores only its salted SHA-256 hash
 * in Firestore (server-only collection), and sends it to the user's email inbox.
 */
exports.sendEmailOtp = onCall(
  {
    region: 'europe-west1',
    cors: [
      'https://muhamadahmad123456-pixel.github.io',
      'http://localhost:5500',
      'http://127.0.0.1:5500'
    ],
    secrets: [SMTP_USER, SMTP_PASS],
    maxInstances: 10
  },
  async (request) => {
    const email = normalizeEmail(request.data && request.data.email);
    if (!isValidEmail(email)) {
      throw new HttpsError('invalid-argument', 'Please enter a valid email address.');
    }

    const ref = db.collection('emailOtps').doc(docIdForEmail(email));
    const now = Date.now();

    const snap = await ref.get();
    const prev = snap.exists ? snap.data() : null;

    if (prev && prev.lastSentAt && now - prev.lastSentAt < RESEND_COOLDOWN_MS) {
      const waitSec = Math.ceil((RESEND_COOLDOWN_MS - (now - prev.lastSentAt)) / 1000);
      throw new HttpsError('resource-exhausted', `Please wait ${waitSec} seconds before requesting another code.`);
    }

    let sendCount = 0;
    let windowStart = now;
    if (prev && prev.windowStart && now - prev.windowStart < HOUR_MS) {
      sendCount = Number(prev.sendCount || 0);
      windowStart = prev.windowStart;
    }
    if (sendCount >= MAX_SENDS_PER_HOUR) {
      throw new HttpsError('resource-exhausted', 'Too many codes requested. Please try again in an hour.');
    }

    const code = String(crypto.randomInt(100000, 1000000));
    const salt = crypto.randomBytes(16).toString('hex');
    const codeHash = hashOtp(code, salt);

    await ref.set({
      email,
      salt,
      codeHash,
      attempts: 0,
      expiresAt: now + OTP_TTL_MS,
      lastSentAt: now,
      windowStart,
      sendCount: sendCount + 1
    });

    const transporter = buildTransporter();
    const fromAddr = SMTP_USER.value();

    await transporter.sendMail({
      from: `"Muhamad Ahmad Store" <${fromAddr}>`,
      to: email,
      subject: `${code} — کۆدی پشتڕاستکردنەوە | Verification Code`,
      text: `Your Muhamad Ahmad Store verification code is: ${code}\n\nکۆدی پشتڕاستکردنەوەکەت: ${code}\n\nThis code expires in 10 minutes. Do not share it with anyone.`,
      html: `
        <div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:460px;margin:0 auto;padding:24px;border:1px solid #e5e7eb;border-radius:16px;background:#0b1320;color:#ffffff">
          <div style="text-align:center;margin-bottom:18px">
            <div style="font-size:18px;font-weight:800;color:#4ade80">Muhamad Ahmad Store</div>
            <div style="font-size:12px;color:#94a3b8;margin-top:4px" dir="rtl">کۆدی پشتڕاستکردنەوەی چوونەژوورەوە</div>
          </div>
          <div style="background:#111c2e;border:1px solid #1e293b;border-radius:12px;padding:18px;text-align:center">
            <div style="font-size:13px;color:#cbd5e1;margin-bottom:8px" dir="rtl">تکایە ئەم کۆدە ٦ ژمارەییە بنووسە لەناو سایت:</div>
            <div style="font-size:32px;font-weight:900;letter-spacing:8px;color:#4ade80;font-family:monospace">${code}</div>
            <div style="font-size:11px;color:#94a3b8;margin-top:10px" dir="rtl">ئەم کۆدە تا ١٠ خولەک کاردەکات. لەگەڵ کەس بەشی مەکە.</div>
          </div>
          <div style="font-size:11px;color:#64748b;text-align:center;margin-top:16px">
            If you didn't request this code, you can safely ignore this email.
          </div>
        </div>
      `
    });

    return { ok: true, expiresInSeconds: Math.floor(OTP_TTL_MS / 1000) };
  }
);

/**
 * Callable: verifyEmailOtp({ email, code })
 * Verifies the 6-digit OTP hash in constant time, deletes the used OTP,
 * ensures a Firebase Auth user exists with emailVerified=true, and returns a custom token.
 */
exports.verifyEmailOtp = onCall(
  {
    region: 'europe-west1',
    cors: [
      'https://muhamadahmad123456-pixel.github.io',
      'http://localhost:5500',
      'http://127.0.0.1:5500'
    ],
    maxInstances: 10
  },
  async (request) => {
    const email = normalizeEmail(request.data && request.data.email);
    const code = String((request.data && request.data.code) || '').replace(/[^\d]/g, '');

    if (!isValidEmail(email)) {
      throw new HttpsError('invalid-argument', 'Invalid email address.');
    }
    if (code.length !== 6) {
      throw new HttpsError('invalid-argument', 'Please enter the 6-digit code.');
    }

    const ref = db.collection('emailOtps').doc(docIdForEmail(email));
    const snap = await ref.get();
    if (!snap.exists) {
      throw new HttpsError('not-found', 'No active verification code found. Please request a new code.');
    }

    const data = snap.data();
    const now = Date.now();

    if (!data.expiresAt || now > data.expiresAt) {
      await ref.delete();
      throw new HttpsError('deadline-exceeded', 'This verification code has expired. Please request a new code.');
    }

    const attempts = Number(data.attempts || 0);
    if (attempts >= MAX_VERIFY_ATTEMPTS) {
      await ref.delete();
      throw new HttpsError('permission-denied', 'Too many wrong attempts. Please request a new code.');
    }

    const candidateHash = hashOtp(code, data.salt);
    if (!safeEqualHex(candidateHash, data.codeHash)) {
      await ref.update({ attempts: attempts + 1 });
      const left = MAX_VERIFY_ATTEMPTS - (attempts + 1);
      throw new HttpsError('unauthenticated', `Incorrect code. ${left} attempt(s) remaining.`);
    }

    // One-time use: delete immediately on success.
    await ref.delete();

    let userRecord;
    try {
      userRecord = await admin.auth().getUserByEmail(email);
      if (!userRecord.emailVerified) {
        userRecord = await admin.auth().updateUser(userRecord.uid, { emailVerified: true });
      }
    } catch (err) {
      if (err && err.code === 'auth/user-not-found') {
        userRecord = await admin.auth().createUser({
          email,
          emailVerified: true,
          displayName: email.split('@')[0].replace(/[._-]+/g, ' ')
        });
      } else {
        throw new HttpsError('internal', 'Could not sign in user account.');
      }
    }

    const customToken = await admin.auth().createCustomToken(userRecord.uid, { email });
    return {
      ok: true,
      customToken,
      user: {
        uid: userRecord.uid,
        email: userRecord.email,
        displayName: userRecord.displayName || email.split('@')[0]
      }
    };
  }
);
