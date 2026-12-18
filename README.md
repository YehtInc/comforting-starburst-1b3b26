# RemotePath

RemotePath is served by a small Node.js backend. Candidate and employer email/password sign-up and sign-in use server-side password verification and SQLite-backed sessions; passwords are stored as salted scrypt hashes, and the session cookie is HTTP-only. Employer profiles remain separate from the shared user identity.

## Run locally

Use Node.js 22.13 or newer. From the project directory:

```sh
npm start
```

Open `http://localhost:3000`. The server creates `data/auth.sqlite` on first run. Set `PORT` or `DATABASE_PATH` to change the listening port or database file. Run the tests with `npm test`.

## Deploy

Deploy this project as a Node.js service, not as a static-only site. The service serves both the web page and `/api/auth/*`, so the public site and API must share the same origin. Use a host with persistent disk storage for `DATABASE_PATH`; otherwise account data will be lost when the service is restarted or redeployed. Set `NODE_ENV=production` to enable the `Secure` session cookie, and configure the host to provide HTTPS.

This initial email/password flow does not send verification or password-reset emails and does not include Google OAuth. Employer posting approval still depends on a separate authorization API and remains locked unless that API confirms approval. These features need a configured email, OAuth, or employer authorization service before they can be enabled.
