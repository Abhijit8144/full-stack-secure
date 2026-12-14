import type { Request, Response, NextFunction } from "express";

export type FirewallEvent = {
  id: string;
  time: string;
  ip: string;
  method: string;
  path: string;
  rule: string;
  reason: string;
};

// In-memory, bounded event buffer for the MVP. Use a persistent log/SIEM in production.
const events: FirewallEvent[] = [];
const MAX_EVENTS = 250;
const blockedIps = new Set(
  (process.env.FIREWALL_BLOCKED_IPS || "")
    .split(",").map((value) => value.trim()).filter(Boolean)
);

const rules: Array<{ name: string; reason: string; pattern: RegExp }> = [
  { name: "SQL_INJECTION", reason: "SQL injection-like input detected", pattern: /(?:\bunion\s+(?:all\s+)?select\b|\bselect\b.{0,80}\bfrom\b|\bor\b\s+['"\d].{0,20}=\s*['"\d]|;\s*(?:drop|delete|update|insert)\b|--\s)/i },
  { name: "XSS_ATTEMPT", reason: "Script or event-handler injection detected", pattern: /(?:<\s*script\b|javascript\s*:|\bon\w+\s*=\s*['"]?\s*(?:alert|confirm|prompt)\s*\(|<\s*iframe\b)/i },
  { name: "PATH_TRAVERSAL", reason: "Path traversal sequence detected", pattern: /(?:\.\.\/|\.\.\\|%2e%2e(?:%2f|%5c))/i },
  { name: "SUSPICIOUS_PROTOCOL", reason: "Unexpected data or file protocol detected", pattern: /(?:\bfile:\/\/|\bdata:text\/html)/i }
];

function record(req: Request, rule: string, reason: string) {
  const event: FirewallEvent = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    time: new Date().toISOString(),
    ip: req.ip || req.socket.remoteAddress || "unknown",
    method: req.method,
    path: req.originalUrl.slice(0, 300),
    rule,
    reason
  };
  events.unshift(event);
  if (events.length > MAX_EVENTS) events.length = MAX_EVENTS;
}

function inspectValue(value: unknown, req: Request): { rule: string; reason: string } | null {
  if (typeof value === "string") {
    for (const rule of rules) {
      if (rule.pattern.test(value)) return { rule: rule.name, reason: rule.reason };
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const match = inspectValue(item, req);
      if (match) return match;
    }
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      // Code snippets are the product's core input; scanning their source text for
      // attack strings would block legitimate security-analysis requests.
      if (["source", "code", "snippet", "originalCode", "zipBase64"].includes(key)) continue;
      const match = inspectValue(item, req);
      if (match) return match;
    }
  }
  return null;
}

export function applicationFirewall(req: Request, res: Response, next: NextFunction) {
  const ip = req.ip || req.socket.remoteAddress || "unknown";
  if (blockedIps.has(ip)) {
    record(req, "IP_BLOCKLIST", "Request came from an IP configured in FIREWALL_BLOCKED_IPS");
    return res.status(403).json({ error: "Request blocked by application firewall", code: "FIREWALL_IP_BLOCKED" });
  }

  const maxBytes = Number(process.env.FIREWALL_MAX_BODY_BYTES || 1_048_576);
  const contentLength = Number(req.headers["content-length"] || 0);
  if (contentLength > maxBytes) {
    record(req, "REQUEST_TOO_LARGE", "Request body exceeds configured firewall size limit");
    return res.status(413).json({ error: "Request body too large", code: "FIREWALL_BODY_LIMIT" });
  }

  const urlMatch = inspectValue(req.originalUrl, req) || inspectValue(req.query, req) || inspectValue(req.body, req);
  if (urlMatch) {
    record(req, urlMatch.rule, urlMatch.reason);
    return res.status(403).json({ error: "Request blocked by application firewall", code: "FIREWALL_REQUEST_BLOCKED", rule: urlMatch.rule });
  }
  res.setHeader("X-Firewall", "SecureCode-AI");
  next();
}

export function getFirewallEvents(limit = 50) {
  return events.slice(0, Math.min(Math.max(limit, 1), 100));
}

export function getFirewallStatus() {
  return {
    enabled: true,
    mode: "blocking",
    rules: rules.map(({ name, reason }) => ({ name, reason })),
    blockedIpCount: blockedIps.size,
    recentBlockedRequests: events.length,
    maxBodyBytes: Number(process.env.FIREWALL_MAX_BODY_BYTES || 1_048_576)
  };
}
