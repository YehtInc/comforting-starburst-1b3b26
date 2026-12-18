# RemotePath

RemotePath is served by a small Node.js backend. Supabase Auth manages email/password accounts and refreshable sessions. The backend keeps Supabase access and refresh tokens in an HTTP-only cookie and stores account display names in a PostgreSQL `public.profiles` table protected by row-level security. Employer profiles remain separate from the shared user identity.

## Run locally

Use Node.js 22.13 or newer and create a Supabase project. Configure these environment variables from the project's API settings:

```sh
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_ANON_KEY=your-anon-key
```

Apply `supabase/migrations/20261218200000_create_profiles.sql` to the project's PostgreSQL database before starting the server. The migration creates profiles from Auth signups (including users who must confirm their email) and restricts profile access to the owning user. Configure Supabase Auth's site URL and redirect URLs for the deployed site. If email confirmations are enabled, users must confirm their address before signing in.

From the project directory:

```sh
npm start
```

Open `http://localhost:3000`. Set `PORT` to change the listening port. Run the tests with `npm test`.

## Deploy

Deploy this project as a Node.js service, not as a static-only site. The service serves both the web page and `/api/auth/*`, so the public site and API must share the same origin. Configure both Supabase environment variables on the host. No persistent application disk is required; auth identities, refresh sessions, and profiles live in Supabase. Set `NODE_ENV=production` to enable the `Secure` session cookie, and configure the host to provide HTTPS.

This initial email/password flow does not send verification or password-reset emails and does not include Google OAuth. Employer posting approval still depends on a separate authorization API and remains locked unless that API confirms approval. These features need a configured email, OAuth, or employer authorization service before they can be enabled.
