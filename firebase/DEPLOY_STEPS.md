# Deploy Firebase Cloud Functions (6-Digit Email OTP)

These Cloud Functions send a real **6-digit verification code** to a customer's email inbox, store only a salted SHA-256 hash in Firestore (`emailOtps` is locked down from client access), enforce rate limits & max 5 attempts, and issue a verified **Firebase Custom Token** on success.

## 1. Prerequisites
1. Create a project at [console.firebase.google.com](https://console.firebase.google.com/).
2. Upgrade to the **Blaze (pay-as-you-go)** plan (required by Google for Cloud Functions — you still get **2 million free invocations/month**).
3. Enable **Firestore Database** (Production mode).
4. Enable **Authentication** (Sign-in method tab) and add `muhamadahmad123456-pixel.github.io` under **Authorized domains**.
5. Create a **Gmail App Password** (Google Account → Security → 2-Step Verification → App passwords) for the Gmail account that will send OTP emails.

## 2. Deploy Commands
```bash
npm install -g firebase-tools
firebase login

cd firebase/functions && npm install && cd ..
firebase use --add   # pick your Firebase project ID

# Store SMTP credentials securely as Firebase Secrets
firebase functions:secrets:set SMTP_USER   # your Gmail address
firebase functions:secrets:set SMTP_PASS   # 16-char Gmail App Password (no spaces)

# Deploy Firestore security rules & Cloud Functions
firebase deploy --only functions,firestore:rules
```

## 3. Connect the Website
Copy your Web App's `firebaseConfig` object from **Firebase Console → Project Settings → Your Apps**, and paste it into `window.FIREBASE_CONFIG` in `index.html`.
