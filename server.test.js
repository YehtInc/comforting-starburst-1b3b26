import assert from "node:assert/strict";
import { test } from "node:test";
import { createApp } from "./server.js";

const USER_ID = "0383d525-c74e-4e16-8f02-d09f9af7bbca";

function createSupabaseMock({ confirmSignups = false } = {}) {
    const accounts = new Map();
    const sessions = new Map();
    const profiles = new Map();
    const revokedUsers = new Set();

    function response(body, status = 200) {
        return new Response(body === null ? null : JSON.stringify(body), {
            status,
            headers: { "Content-Type": "application/json" }
        });
    }

    function startSession(user) {
        const accessToken = `access-${user.id}`;
        const refreshToken = `refresh-${user.id}`;
        revokedUsers.delete(user.id);
        sessions.set(accessToken, user);
        return { access_token: accessToken, refresh_token: refreshToken, expires_in: 3600, user };
    }

    return async (url, options = {}) => {
        const target = new URL(url);
        const route = `${target.pathname}${target.search}`;
        const body = options.body ? JSON.parse(options.body) : null;

        if (route === "/auth/v1/signup" && options.method === "POST") {
            if (accounts.has(body.email)) {
                return response({ msg: "User already registered" }, 422);
            }
            const user = {
                id: USER_ID,
                email: body.email,
                user_metadata: body.data
            };
            accounts.set(body.email, { user, password: body.password });
            if (confirmSignups) return response({ user, session: null });
            return response(startSession(user));
        }

        if (route === "/auth/v1/token?grant_type=password" && options.method === "POST") {
            const account = accounts.get(body.email);
            if (!account || account.password !== body.password) {
                return response({ msg: "Invalid login credentials" }, 400);
            }
            return response(startSession(account.user));
        }

        if (route === "/auth/v1/token?grant_type=refresh_token" && options.method === "POST") {
            const user = [...accounts.values()].find((account) => body.refresh_token === `refresh-${account.user.id}`)?.user;
            return user && !revokedUsers.has(user.id)
                ? response(startSession(user))
                : response({ msg: "Invalid refresh token" }, 400);
        }

        if (route === "/auth/v1/user") {
            const user = sessions.get(options.headers.Authorization.slice("Bearer ".length));
            return user ? response(user) : response({ msg: "Invalid token" }, 401);
        }

        if (route === "/auth/v1/logout" && options.method === "POST") {
            const accessToken = options.headers.Authorization.slice("Bearer ".length);
            const user = sessions.get(accessToken);
            if (user) {
                revokedUsers.add(user.id);
                for (const [token, sessionUser] of sessions) {
                    if (sessionUser.id === user.id) sessions.delete(token);
                }
            }
            return response(null, 204);
        }

        if (target.pathname === "/rest/v1/profiles" && options.method === "POST") {
            if (options.headers.Authorization !== `Bearer access-${body.id}`) {
                return response({ message: "Invalid profile token" }, 401);
            }
            const profile = { ...profiles.get(body.id), ...body };
            profiles.set(body.id, profile);
            return response([profile], 201);
        }

        if (target.pathname === "/rest/v1/profiles" && options.method !== "POST") {
            const id = target.searchParams.get("id")?.replace(/^eq\./, "");
            if (id && options.headers.Authorization !== `Bearer access-${id}`) {
                return response({ message: "Invalid profile token" }, 401);
            }
            if (!id && options.headers.Authorization !== "Bearer test-anon-key") {
                return response({ message: "Invalid health token" }, 401);
            }
            if (id) return response(profiles.has(id) ? [profiles.get(id)] : []);
            return response([]);
        }

        return response({ message: `Unexpected Supabase request: ${route}` }, 404);
    };
}

async function createTestApp(t, options = {}) {
    const app = createApp({
        supabaseUrl: options.missingConfig ? "" : "https://example.supabase.co",
        anonKey: options.missingConfig ? "" : "test-anon-key",
        fetchImpl: createSupabaseMock(options),
        secureCookies: options.secureCookies ?? false
    });
    await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
    const address = app.server.address();
    const baseUrl = `http://127.0.0.1:${address.port}`;

    t.after(async () => {
        await new Promise((resolve, reject) => {
            app.server.close((error) => error ? reject(error) : resolve());
        });
    });

    return { baseUrl };
}

async function postJson(baseUrl, route, body, cookie) {
    return fetch(`${baseUrl}${route}`, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            Origin: new URL(baseUrl).origin,
            ...(cookie ? { Cookie: cookie } : {})
        },
        body: JSON.stringify(body)
    });
}

function sessionCookie(response) {
    return response.headers.get("set-cookie")?.split(";")[0];
}

test("sign-up stores a PostgreSQL profile and restores the Supabase session", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const signup = await postJson(baseUrl, "/api/auth/signup", {
        name: "Alex Morgan",
        email: "Alex@example.com",
        password: "A secure password 123"
    });
    assert.equal(signup.status, 201);
    const signupData = await signup.json();
    assert.deepEqual(signupData.user, {
        id: USER_ID,
        name: "Alex Morgan",
        email: "alex@example.com"
    });

    const cookie = sessionCookie(signup);
    assert.match(signup.headers.get("set-cookie"), /HttpOnly/);
    assert.match(signup.headers.get("set-cookie"), /SameSite=Lax/);
    assert.ok(cookie);

    const session = await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: cookie } });
    assert.equal(session.status, 200);
    assert.deepEqual((await session.json()).user, signupData.user);

    const logout = await postJson(baseUrl, "/api/auth/logout", {}, cookie);
    assert.equal(logout.status, 200);
    assert.match(logout.headers.get("set-cookie"), /Max-Age=0/);
    const expiredSession = await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: cookie } });
    assert.equal(expiredSession.status, 401);
});

test("sign-in rejects invalid credentials and duplicate registration", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const account = {
        name: "Sam Lee",
        email: "sam@example.com",
        password: "Another safe password 123"
    };
    assert.equal((await postJson(baseUrl, "/api/auth/signup", account)).status, 201);
    const duplicate = await postJson(baseUrl, "/api/auth/signup", account);
    assert.equal(duplicate.status, 409);

    const invalidLogin = await postJson(baseUrl, "/api/auth/login", {
        email: account.email,
        password: "wrong password"
    });
    assert.equal(invalidLogin.status, 401);
    assert.deepEqual(await invalidLogin.json(), { error: "Email or password is incorrect." });

    const validLogin = await postJson(baseUrl, "/api/auth/login", {
        email: account.email,
        password: account.password
    });
    assert.equal(validLogin.status, 200);
    assert.ok(sessionCookie(validLogin));
});

test("sign-up validates password length and email format", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const response = await postJson(baseUrl, "/api/auth/signup", {
        name: "Taylor",
        email: "not-an-email",
        password: "short"
    });
    assert.equal(response.status, 400);
});

test("email confirmation can be required before a session is issued", async (t) => {
    const { baseUrl } = await createTestApp(t, { confirmSignups: true });
    const response = await postJson(baseUrl, "/api/auth/signup", {
        name: "Taylor",
        email: "taylor@example.com",
        password: "A secure password 123"
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
        confirmationRequired: true,
        message: "Check your email to confirm your account, then sign in."
    });
    assert.equal(response.headers.get("set-cookie"), null);
});

test("expired access tokens are refreshed through Supabase Auth", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const signup = await postJson(baseUrl, "/api/auth/signup", {
        name: "Jordan",
        email: "jordan@example.com",
        password: "A secure password 123"
    });
    const [cookieName, encodedSession] = sessionCookie(signup).split("=");
    const session = JSON.parse(Buffer.from(encodedSession, "base64url").toString("utf8"));
    session.expires_at = Math.floor(Date.now() / 1000) - 1;
    const expiredCookie = `${cookieName}=${Buffer.from(JSON.stringify(session)).toString("base64url")}`;

    const response = await fetch(`${baseUrl}/api/auth/session`, {
        headers: { Cookie: expiredCookie }
    });
    assert.equal(response.status, 200);
    assert.match(response.headers.get("set-cookie"), /Max-Age=604800/);
    assert.deepEqual((await response.json()).user, {
        id: USER_ID,
        name: "Jordan",
        email: "jordan@example.com"
    });
});

test("authentication rejects cross-origin requests", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const response = await fetch(`${baseUrl}/api/auth/signup`, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            Origin: "https://attacker.example"
        },
        body: JSON.stringify({
            name: "Jordan",
            email: "jordan@example.com",
            password: "A secure password 123"
        })
    });
    assert.equal(response.status, 403);
});

test("production sessions set secure cookies", async (t) => {
    const { baseUrl } = await createTestApp(t, { secureCookies: true });
    const response = await postJson(baseUrl, "/api/auth/signup", {
        name: "Riley",
        email: "riley@example.com",
        password: "A secure password 123"
    });
    assert.equal(response.status, 201);
    assert.match(response.headers.get("set-cookie"), /Secure/);
});

test("the backend serves the website and checks the Supabase database", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const page = await fetch(baseUrl);
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-type"), /text\/html/);
    assert.match(await page.text(), /Sign in to RemotePath/);

    const health = await fetch(`${baseUrl}/api/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { status: "ok" });
});

test("the auth API reports missing Supabase configuration", async (t) => {
    const { baseUrl } = await createTestApp(t, { missingConfig: true });
    const response = await fetch(`${baseUrl}/api/health`);
    assert.equal(response.status, 503);
    assert.match((await response.json()).error, /Supabase is not configured/);
});
