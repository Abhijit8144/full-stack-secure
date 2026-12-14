import jwt from "jsonwebtoken";
import type { Request, Response, NextFunction } from "express";

export type AuthedRequest = Request & { userId?: string };
export function signToken(userId: string) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET || "development-only-change-me", { expiresIn: "8h" });
}
export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  const token = header?.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Authentication required" });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET || "development-only-change-me") as jwt.JwtPayload;
    req.userId = String(payload.sub);
    next();
  } catch { return res.status(401).json({ error: "Invalid or expired token" }); }
}
