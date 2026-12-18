import { Buffer } from "node:buffer";

export class HttpError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

class SupabaseError extends Error {
    constructor(status, body) {
        super("Supabase request failed.");
        this.status = status;
        this.body = body;
    }
}

const SESSION_COOKIE = "rp_session";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function parseCookies(header = "") {
    return Object.fromEntries(header.split(";").map((part) => {
        const separator = part.indexOf("=");
        if (separator < 0) return ["", ""];
        return [part.slice(0, separator).trim(), part.slice(separator + 1).trim()];
    }).filter(([name]) => name));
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

function normalizeSession(data) {
    const session = data?.session || data;
    if (typeof session?.access_token !== "string" || typeof session?.refresh_token !== "string") {
        return null;
    }
    const expiresAt = Number(session.expires_at) ||
        Math.floor(Date.now() / 1000) + (Number(session.expires_in) || SESSION_TTL_SECONDS);
    return {
        access_token: session.access_token,
        refresh_token: session.refresh_token,
        expires_at: expiresAt
    };
}

function parseSessionCookie(value) {
    if (!value || value.length > 8192) return null;
    try {
        const session = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
        return normalizeSession(session);
    } catch {
        return null;
    }
}

export function createSupabaseAuth({
    supabaseUrl = process.env.SUPABASE_URL,
    anonKey = process.env.SUPABASE_ANON_KEY,
    fetchImpl = globalThis.fetch,
    secureCookies = process.env.NODE_ENV === "production"
} = {}) {
    const baseUrl = typeof supabaseUrl === "string" ? supabaseUrl.replace(/\/+$/, "") : "";

    function requireConfig() {
        if (!baseUrl || !anonKey) {
            throw new HttpError(503, "Supabase is not configured. Set SUPABASE_URL and SUPABASE_ANON_KEY.");
        }
    }

    async function request(path, {
        method = "GET",
        body,
        key = anonKey,
        bearer = key,
        prefer
    } = {}) {
        requireConfig();
        let response;
        try {
            response = await fetchImpl(`${baseUrl}${path}`, {
                method,
                headers: {
                    apikey: key,
                    Authorization: `Bearer ${bearer}`,
                    ...(body === undefined ? {} : { "Content-Type": "application/json" }),
                    ...(prefer ? { Prefer: prefer } : {})
                },
                ...(body === undefined ? {} : { body: JSON.stringify(body) })
            });
        } catch {
            throw new HttpError(502, "Supabase is unavailable. Please try again.");
        }

        let data;
        try {
            const text = await response.text();
            data = text ? JSON.parse(text) : null;
        } catch {
            throw new HttpError(502, "Supabase returned an invalid response.");
        }
        if (!response.ok) throw new SupabaseError(response.status, data);
        return data;
    }

    function cookieHeader(session, maxAge = SESSION_TTL_SECONDS) {
        const value = session ? Buffer.from(JSON.stringify(session)).toString("base64url") : "";
        return [
            `${SESSION_COOKIE}=${value}`,
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            `Max-Age=${maxAge}`,
            ...(secureCookies ? ["Secure"] : [])
        ].join("; ");
    }

    async function saveProfile(id, name, accessToken) {
        const rows = await request("/rest/v1/profiles?on_conflict=id", {
            method: "POST",
            bearer: accessToken,
            body: { id, name },
            prefer: "resolution=merge-duplicates,return=representation"
        });
        if (!Array.isArray(rows) || !rows[0]) {
            throw new HttpError(502, "Unable to save the account profile.");
        }
        return rows[0];
    }

    async function getProfile(id, accessToken) {
        const rows = await request(
            `/rest/v1/profiles?select=id%2Cname&id=eq.${encodeURIComponent(id)}&limit=1`,
            { bearer: accessToken }
        );
        if (!Array.isArray(rows)) throw new HttpError(502, "Unable to load the account profile.");
        return rows[0] || null;
    }

    function publicUser(authUser, profile) {
        const name = profile?.name ||
            (typeof authUser.user_metadata?.name === "string" ? authUser.user_metadata.name : "") ||
            authUser.email?.split("@")[0] ||
            "Candidate";
        return { id: authUser.id, name, email: authUser.email };
    }

    async function completeAuth(authData, name) {
        const authUser = authData?.user;
        if (!authUser?.id || !authUser.email) {
            throw new HttpError(502, "Supabase returned an invalid account.");
        }
        const session = normalizeSession(authData);
        if (!session) {
            return {
                user: publicUser(authUser),
                session: null,
                confirmationRequired: true,
                message: "Check your email to confirm your account, then sign in."
            };
        }
        const profile = await saveProfile(
            authUser.id,
            name || authUser.user_metadata?.name || authUser.email.split("@")[0],
            session.access_token
        );
        return {
            user: publicUser(authUser, profile),
            session
        };
    }

    function handleAuthError(error, action) {
        if (!(error instanceof SupabaseError)) throw error;
        const message = typeof error.body?.msg === "string" ? error.body.msg :
            typeof error.body?.message === "string" ? error.body.message : "";
        if (action === "login" && [400, 401, 422].includes(error.status)) {
            throw new HttpError(401, "Email or password is incorrect.");
        }
        if (action === "signup" && /already (?:been )?registered|already exists/i.test(message)) {
            throw new HttpError(409, "An account with that email already exists.");
        }
        if (action === "signup" && [400, 422].includes(error.status)) {
            throw new HttpError(400, "Unable to create an account with those details.");
        }
        if (action === "session" && [401, 403].includes(error.status)) {
            throw new HttpError(401, "Not signed in.");
        }
        throw new HttpError(502, "Supabase is unavailable. Please try again.");
    }

    async function signUp(body) {
        const { name, email, password } = validateSignup(body);
        let authData;
        try {
            authData = await request("/auth/v1/signup", {
                method: "POST",
                body: { email, password, data: { name } }
            });
            return await completeAuth(authData, name);
        } catch (error) {
            handleAuthError(error, "signup");
        }
    }

    async function signIn(body) {
        const { email, password } = validateLogin(body);
        try {
            const authData = await request("/auth/v1/token?grant_type=password", {
                method: "POST",
                body: { email, password }
            });
            return await completeAuth(authData);
        } catch (error) {
            handleAuthError(error, "login");
        }
    }

    async function refreshSession(session) {
        try {
            const data = await request("/auth/v1/token?grant_type=refresh_token", {
                method: "POST",
                body: { refresh_token: session.refresh_token }
            });
            const refreshed = normalizeSession(data);
            if (!refreshed) throw new HttpError(401, "Not signed in.");
            return refreshed;
        } catch (error) {
            if (error instanceof SupabaseError && [400, 401, 403].includes(error.status)) {
                throw new HttpError(401, "Not signed in.");
            }
            throw error;
        }
    }

    async function getSession(cookieHeaderValue) {
        let session = parseSessionCookie(parseCookies(cookieHeaderValue)[SESSION_COOKIE]);
        if (!session) throw new HttpError(401, "Not signed in.");
        let refreshed = false;
        if (session.expires_at <= Math.floor(Date.now() / 1000) + 30) {
            session = await refreshSession(session);
            refreshed = true;
        }

        let authUser;
        try {
            authUser = await request("/auth/v1/user", { bearer: session.access_token });
        } catch (error) {
            if (!(error instanceof SupabaseError) || ![401, 403].includes(error.status)) {
                handleAuthError(error, "session");
            }
            session = await refreshSession(session);
            refreshed = true;
            try {
                authUser = await request("/auth/v1/user", { bearer: session.access_token });
            } catch (retryError) {
                handleAuthError(retryError, "session");
            }
        }

        try {
            let profile = await getProfile(authUser.id, session.access_token);
            if (!profile) {
                profile = await saveProfile(
                    authUser.id,
                    authUser.user_metadata?.name || authUser.email?.split("@")[0] || "Candidate",
                    session.access_token
                );
            }
            return { user: publicUser(authUser, profile), session, refreshed };
        } catch (error) {
            if (error instanceof SupabaseError) {
                throw new HttpError(502, "Unable to load the account profile.");
            }
            throw error;
        }
    }

    async function signOut(cookieHeaderValue) {
        let session = parseSessionCookie(parseCookies(cookieHeaderValue)[SESSION_COOKIE]);
        if (!session) return;
        try {
            if (session.expires_at <= Math.floor(Date.now() / 1000) + 30) {
                session = await refreshSession(session);
            }
            await request("/auth/v1/logout", { method: "POST", bearer: session.access_token });
        } catch (error) {
            if (error instanceof HttpError && error.status === 401) return;
            if (!(error instanceof SupabaseError) || ![401, 403].includes(error.status)) {
                throw error;
            }
        }
    }

    async function health() {
        await request("/rest/v1/profiles?select=id&limit=1");
    }

    return {
        signUp,
        signIn,
        getSession,
        signOut,
        health,
        sessionCookie: cookieHeader,
        clearSessionCookie: () => cookieHeader(null, 0)
    };
}
