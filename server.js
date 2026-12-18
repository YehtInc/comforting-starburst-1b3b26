import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createSupabaseAuth, HttpError } from "./supabase-auth.js";
const MAX_BODY_BYTES = 16 * 1024;
const projectDir = dirname(fileURLToPath(import.meta.url));

export { createSupabaseAuth };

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

export function createApp({
    htmlPath = join(projectDir, "index.html"),
    secureCookies = process.env.NODE_ENV === "production",
    supabaseUrl,
    anonKey,
    fetchImpl
} = {}) {
    const auth = createSupabaseAuth({ supabaseUrl, anonKey, fetchImpl, secureCookies });
    const indexHtml = readFileSync(htmlPath);

    async function handleRequest(request, response) {
        const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
        const { method } = request;

        if (url.pathname.startsWith("/api/auth/") && ["POST", "DELETE"].includes(method)) {
            validateAuthOrigin(request);
        }

        if (method === "GET" && url.pathname === "/api/health") {
            await auth.health();
            return sendJson(response, 200, { status: "ok" });
        }

        if (method === "POST" && url.pathname === "/api/auth/signup") {
            requireJson(request);
            const result = await auth.signUp(await readJson(request));
            if (result.confirmationRequired) {
                return sendJson(response, 200, {
                    confirmationRequired: true,
                    message: result.message
                });
            }
            response.setHeader("Set-Cookie", auth.sessionCookie(result.session));
            return sendJson(response, 201, { user: result.user });
        }

        if (method === "POST" && url.pathname === "/api/auth/login") {
            requireJson(request);
            const result = await auth.signIn(await readJson(request));
            response.setHeader("Set-Cookie", auth.sessionCookie(result.session));
            return sendJson(response, 200, { user: result.user });
        }

        if (method === "GET" && url.pathname === "/api/auth/session") {
            try {
                const result = await auth.getSession(request.headers.cookie);
                if (result.refreshed) response.setHeader("Set-Cookie", auth.sessionCookie(result.session));
                return sendJson(response, 200, { user: result.user });
            } catch (error) {
                if (!(error instanceof HttpError) || error.status !== 401) throw error;
                return sendJson(response, 401, { error: "Not signed in." }, {
                    "Set-Cookie": auth.clearSessionCookie()
                });
            }
        }

        if (method === "POST" && url.pathname === "/api/auth/logout") {
            await auth.signOut(request.headers.cookie);
            return sendJson(response, 200, { ok: true }, {
                "Set-Cookie": auth.clearSessionCookie()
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
        server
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
                process.exit(0);
            });
        });
    }
}
