ASIF DIGITAL GRAMMAR — V2
================================

WHAT IS INCLUDED
- 10 ordered levels, each with 6 easy lessons (60 lessons total).
- Every lesson includes a simple English definition, Urdu explanation, types/forms,
  examples and a practice prompt.
- 10 MCQs per level (10 marks each).
- 100-question final test.
- Responsive mobile-first PWA layout and app icon.
- Owner-controlled account system starter: admin login, one-use invitation codes,
  student registration, account revocation, server-side access checks.
- Authenticated lesson/test content is not cached by the service worker.

IMPORTANT: SECURITY AND INSTALLATION
This package is source code, not a hosted live website. For real private access:
1. Deploy the whole project to a Node.js 20+ host that supports a persistent SQLite
   file or configure DB_PATH to persistent storage.
2. Copy server/.env.example to server/.env and set ADMIN_EMAIL, a strong unique
   ADMIN_PASSWORD (12+ chars), and a random JWT_SECRET (32+ random characters).
3. Run `cd server && npm install && npm start`.
4. Put the site behind HTTPS. PWA installation requires HTTPS (or localhost).
5. Open the HTTPS site in Chrome on Android, menu (⋮) > Install app / Add to Home screen.
6. Sign in with the admin email/password. From the admin panel create a one-use invite
   code. Give that code only to the person you approve. They open /activate.html,
   register their email and password, then sign in.
7. If access should end, Admin > Users > Revoke.

SECURITY LIMITS / DEPLOYMENT NOTES
- Do not publish the .env file or share the admin password.
- Use a host with persistent disk; otherwise SQLite data may be lost on redeploy.
- Configure automated backups and update dependencies.
- The server protects lesson/test APIs; the service worker intentionally caches only
  the public app shell, not private lesson data.
- This is a deployable starter, but it is not live until you host and configure it.
- Before public/paid use, arrange a security review and test account revocation.
- HTTPS and secure cookies are enabled by NODE_ENV=production.
