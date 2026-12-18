import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createApp } from "./server.js";

async function createTestApp(t, { secureCookies = false } = {}) {
    const directory = mkdtempSync(join(tmpdir(), "remotepath-auth-"));
    const app = createApp({ databasePath: join(directory, "auth.sqlite"), secureCookies });
    await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
    const address = app.server.address();
    const baseUrl = `http://127.0.0.1:${address.port}`;

    t.after(async () => {
        await new Promise((resolve, reject) => {
            app.server.close((error) => error ? reject(error) : resolve());
        });
        app.closeDatabase();
        rmSync(directory, { recursive: true, force: true });
    });

    return { app, baseUrl };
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

test("sign-up creates a persisted account and an authenticated session", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const signup = await postJson(baseUrl, "/api/auth/signup", {
        name: "Alex Morgan",
        email: "Alex@example.com",
        password: "A secure password 123"
    });
    assert.equal(signup.status, 201);
    const signupData = await signup.json();
    assert.deepEqual(signupData.user, { id: 1, name: "Alex Morgan", email: "alex@example.com" });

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
    assert.equal((await postJson(baseUrl, "/api/auth/signup", account)).status, 409);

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

test("the backend serves the website and a health endpoint", async (t) => {
    const { baseUrl } = await createTestApp(t);
    const page = await fetch(baseUrl);
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-type"), /text\/html/);
    assert.match(await page.text(), /Sign in to RemotePath/);

    const health = await fetch(`${baseUrl}/api/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { status: "ok" });
});
