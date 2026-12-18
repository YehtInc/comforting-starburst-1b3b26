import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { chmodSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);
const SESSION_COOKIE = "rp_session";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const PASSWORD_BYTES = 64;
const MAX_BODY_BYTES = 16 * 1024;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const projectDir = dirname(fileURLToPath(import.meta.url));

class HttpError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

function hashToken(token) {
    return createHash("sha256").update(token).digest("hex");
}

function publicUser(user) {
    return { id: Number(user.id), name: user.name, email: user.email };
}

function parseCookies(header = "") {
    return Object.fromEntries(header.split(";").map((part) => {
        const separator = part.indexOf("=");
        if (separator < 0) return ["", ""];
        return [part.slice(0, separator).trim(), part.slice(separator + 1).trim()];
    }).filter(([name]) => name));
}

function sendJson(response, status, body, headers = {}) {
    response.writeHead(status, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        ...headers
    });
    response.end(JSON.stringify(body));
}

function readJson(request) {
    return new Promise((resolve, reject) => {
        let length = 0;
        const chunks = [];
        let settled = false;

        request.on("data", (chunk) => {
            if (settled) return;
            length += chunk.length;
            if (length > MAX_BODY_BYTES) {
                settled = true;
                reject(new HttpError(413, "Request body is too large."));
                request.resume();
                return;
            }
            chunks.push(chunk);
        });
        request.on("end", () => {
            if (settled) return;
            try {
                const text = Buffer.concat(chunks).toString("utf8");
                const body = text ? JSON.parse(text) : {};
                if (!body || typeof body !== "object" || Array.isArray(body)) {
                    throw new HttpError(400, "Request body must be a JSON object.");
                }
                resolve(body);
            } catch (error) {
                reject(error instanceof HttpError ? error : new HttpError(400, "Request body must be valid JSON."));
            }
        });
        request.on("error", (error) => {
            if (!settled) reject(error);
        });
    });
}

function requireJson(request) {
    const contentType = request.headers["content-type"]?.split(";", 1)[0].trim().toLowerCase();
    if (contentType !== "application/json") {
        throw new HttpError(415, "Content-Type must be application/json.");
    }
}

function validateAuthOrigin(request) {
    const origin = request.headers.origin;
    if (!origin) return;
    try {
        if (new URL(origin).host !== request.headers.host) {
            throw new HttpError(403, "Cross-origin authentication requests are not allowed.");
        }
    } catch (error) {
        if (error instanceof HttpError) throw error;
        throw new HttpError(403, "Invalid request origin.");
    }
}

function cookieHeader(token, secureCookies, maxAge = SESSION_TTL_SECONDS) {
    return [
        `${SESSION_COOKIE}=${token}`,
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        `Max-Age=${maxAge}`,
        ...(secureCookies ? ["Secure"] : [])
    ].join("; ");
}

function validateSignup(body) {
    const name = typeof body.name === "string" ? body.name.trim() : "";
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";

    if (name.length < 1 || name.length > 100) {
        throw new HttpError(400, "Enter a name between 1 and 100 characters.");
    }
    if (email.length > 254 || !EMAIL_PATTERN.test(email)) {
        throw new HttpError(400, "Enter a valid email address.");
    }
    if (password.length < 8 || password.length > 128) {
        throw new HttpError(400, "Password must be between 8 and 128 characters.");
    }
    return { name, email, password };
}

function validateLogin(body) {
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";
    if (email.length > 254 || !EMAIL_PATTERN.test(email) || password.length < 1 || password.length > 128) {
        throw new HttpError(400, "Enter a valid email address and password.");
    }
    return { email, password };
}

export function createApp({
    databasePath = process.env.DATABASE_PATH || join(projectDir, "data", "auth.sqlite"),
    htmlPath = join(projectDir, "index.html"),
    secureCookies = process.env.NODE_ENV === "production"
} = {}) {
    if (databasePath !== ":memory:") {
        mkdirSync(dirname(databasePath), { recursive: true, mode: 0o700 });
    }
    const database = new DatabaseSync(databasePath);
    if (databasePath !== ":memory:") chmodSync(databasePath, 0o600);
    database.exec(`
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions(expires_at);
    `);
    const indexHtml = readFileSync(htmlPath);
    const statements = {
        insertUser: database.prepare(
            "INSERT OR IGNORE INTO users (name, email, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)"
        ),
        findUserByEmail: database.prepare("SELECT * FROM users WHERE email = ? COLLATE NOCASE"),
        createSession: database.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)"),
        findSession: database.prepare(`
            SELECT users.id, users.name, users.email, sessions.expires_at
            FROM sessions JOIN users ON users.id = sessions.user_id
            WHERE sessions.token_hash = ?
        `),
        deleteSession: database.prepare("DELETE FROM sessions WHERE token_hash = ?"),
        deleteExpiredSessions: database.prepare("DELETE FROM sessions WHERE expires_at <= ?")
    };

    async function createSession(user, response) {
        const token = randomBytes(32).toString("hex");
        const expiresAt = Date.now() + SESSION_TTL_SECONDS * 1000;
        statements.createSession.run(hashToken(token), user.id, expiresAt);
        statements.deleteExpiredSessions.run(Date.now());
        response.setHeader("Set-Cookie", cookieHeader(token, secureCookies));
    }

    async function handleRequest(request, response) {
        const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
        const { method } = request;

        if (url.pathname.startsWith("/api/auth/") && ["POST", "DELETE"].includes(method)) {
            validateAuthOrigin(request);
        }

        if (method === "GET" && url.pathname === "/api/health") {
            database.prepare("SELECT 1").get();
            return sendJson(response, 200, { status: "ok" });
        }

        if (method === "POST" && url.pathname === "/api/auth/signup") {
            requireJson(request);
            const { name, email, password } = validateSignup(await readJson(request));
            if (statements.findUserByEmail.get(email)) {
                throw new HttpError(409, "An account with that email already exists.");
            }
            const salt = randomBytes(16);
            const passwordHash = await scrypt(password, salt, PASSWORD_BYTES);
            const result = statements.insertUser.run(
                name,
                email,
                salt.toString("hex"),
                passwordHash.toString("hex"),
                Date.now()
            );
            if (result.changes === 0) throw new HttpError(409, "An account with that email already exists.");
            const user = { id: Number(result.lastInsertRowid), name, email };
            await createSession(user, response);
            return sendJson(response, 201, { user });
        }

        if (method === "POST" && url.pathname === "/api/auth/login") {
            requireJson(request);
            const { email, password } = validateLogin(await readJson(request));
            const user = statements.findUserByEmail.get(email);
            const salt = user ? Buffer.from(user.password_salt, "hex") : Buffer.alloc(16);
            const expected = user ? Buffer.from(user.password_hash, "hex") : Buffer.alloc(PASSWORD_BYTES);
            const actual = await scrypt(password, salt, PASSWORD_BYTES);
            if (!user || !timingSafeEqual(actual, expected)) {
                throw new HttpError(401, "Email or password is incorrect.");
            }
            const safeUser = publicUser(user);
            await createSession(safeUser, response);
            return sendJson(response, 200, { user: safeUser });
        }

        if (method === "GET" && url.pathname === "/api/auth/session") {
            const token = parseCookies(request.headers.cookie)[SESSION_COOKIE];
            if (!token || !/^[a-f0-9]{64}$/.test(token)) {
                return sendJson(response, 401, { error: "Not signed in." });
            }
            const session = statements.findSession.get(hashToken(token));
            if (!session || session.expires_at <= Date.now()) {
                statements.deleteSession.run(hashToken(token));
                return sendJson(response, 401, { error: "Not signed in." }, {
                    "Set-Cookie": cookieHeader("", secureCookies, 0)
                });
            }
            return sendJson(response, 200, { user: publicUser(session) });
        }

        if (method === "POST" && url.pathname === "/api/auth/logout") {
            const token = parseCookies(request.headers.cookie)[SESSION_COOKIE];
            if (token && /^[a-f0-9]{64}$/.test(token)) {
                statements.deleteSession.run(hashToken(token));
            }
            return sendJson(response, 200, { ok: true }, {
                "Set-Cookie": cookieHeader("", secureCookies, 0)
            });
        }

        if (method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
            response.writeHead(200, {
                "Content-Type": "text/html; charset=utf-8",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin"
            });
            response.end(indexHtml);
            return;
        }

        return sendJson(response, 404, { error: "Not found." });
    }

    const server = createServer((request, response) => {
        handleRequest(request, response).catch((error) => {
            if (response.headersSent) {
                response.destroy(error);
                return;
            }
            if (error instanceof HttpError) {
                sendJson(response, error.status, { error: error.message });
                return;
            }
            console.error("Request failed:", error);
            sendJson(response, 500, { error: "An unexpected server error occurred." });
        });
    });
    server.requestTimeout = 30_000;

    return {
        server,
        closeDatabase: () => database.close()
    };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
    const app = createApp();
    const port = Number(process.env.PORT || 3000);
    app.server.listen(port, "0.0.0.0", () => {
        console.log(`RemotePath server listening on port ${port}`);
    });

    for (const signal of ["SIGINT", "SIGTERM"]) {
        process.on(signal, () => {
            app.server.close(() => {
                app.closeDatabase();
                process.exit(0);
            });
        });
    }
}
