import type { Request, Response, NextFunction, Express } from "express";
import { verifyToken } from "./token";

export function setupAuth(app: Express) {
  // placeholder
}

export function isAuthenticated(req: Request, res: Response, next: NextFunction) {
  if (req.session && req.session.user) {
    req.user = req.session.user;
    return next();
  }
  res.status(401).json({ message: "Unauthorized - Please log in" });
}

export function isAuthenticatedToken(req: Request, res: Response, next: NextFunction) {
  const auth = req.headers.authorization;
  const match = typeof auth === "string" && /^Bearer ([^\s]+)$/i.exec(auth);
  const userId = match ? verifyToken(match[1]) : undefined;
  if (!userId) return res.status(401).json({ message: "Invalid or expired token" });
  req.user = { userId };
  return next();
}
