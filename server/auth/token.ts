import { createHmac, timingSafeEqual } from "node:crypto";

const TTL_SECONDS = 60 * 60;
function secret(): string {
    const value = process.env.AUTH_TOKEN_SECRET;
    if (!value || Buffer.byteLength(value) < 32) throw new Error("AUTH_TOKEN_SECRET must contain at least 32 bytes");
    return value;
}
export function requireAuthConfiguration(): string {
    secret();
    const session = process.env.SESSION_SECRET;
    if (!session || Buffer.byteLength(session) < 32 || session === process.env.AUTH_TOKEN_SECRET) {
        throw new Error("SESSION_SECRET must contain at least 32 bytes and differ from AUTH_TOKEN_SECRET");
    }
    return session;
}
function sign(payload: string): Buffer {
    return createHmac("sha256", secret()).update("calmpath-v1." + payload).digest();
}
export function issueToken(userId: string): string {
    if (!userId || userId.length > 256) throw new Error("Invalid user identity");
    const payload = Buffer.from(JSON.stringify({ sub: userId, exp: Math.floor(Date.now() / 1000) + TTL_SECONDS })).toString("base64url");
    return "v1." + payload + "." + sign(payload).toString("base64url");
}
export function verifyToken(token: string): string | undefined {
    if (token.length > 2048) return;
    const match = /^v1\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/.exec(token);
    if (!match) return; // legacy, unsigned tokens fail closed
    const signature = Buffer.from(match[2], "base64url");
    if (signature.length !== 32 || signature.toString("base64url") !== match[2] || !timingSafeEqual(signature, sign(match[1]))) return;
    try {
        const data = JSON.parse(Buffer.from(match[1], "base64url").toString("utf8"));
        if (typeof data.sub !== "string" || !data.sub || data.sub.length > 256 ||
            !Number.isSafeInteger(data.exp) || data.exp <= Math.floor(Date.now() / 1000)) return;
        return data.sub;
    } catch { return; }
}
