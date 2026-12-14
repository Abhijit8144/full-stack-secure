import "dotenv/config";
import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import { z } from "zod";
import { User, Project, Scan } from "./models.js";
import { requireAuth, signToken, type AuthedRequest } from "./security.js";
import { scanSource } from "./scanner.js";
import { generateProjectCode, getAiReview, mergeFindings, proposeFix } from "./ai.js";
import { extractCodeFromZip } from "./zip.js";
import { fetchCommitPatch, fetchRecentCommits, fetchRepoZip } from "./github.js";
import { applicationFirewall, getFirewallEvents, getFirewallStatus } from "./firewall.js";

const app = express();
app.use(helmet());
const allowedOrigins = (process.env.CLIENT_URL || "http://localhost:5173,http://localhost:4173")
  .split(",").map((value) => value.trim()).filter(Boolean);
app.use(cors({
  origin(origin, callback) {
    // Allow non-browser tools (curl/Postman) and explicitly configured frontend origins.
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Origin is not allowed by CORS"));
  },
  credentials: true
}));
app.use(express.json({ limit: process.env.FIREWALL_MAX_BODY_BYTES || "1mb" }));
app.use(applicationFirewall);
app.use("/api", rateLimit({ windowMs: 60_000, limit: 100, standardHeaders: true, legacyHeaders: false }));
app.get("/", (_req, res) => res.json({ name: "SecureCode AI API", status: "ok", health: "/api/health" }));
app.get("/api/health", (_req, res) => res.json({ status: "ok", database: mongoose.connection.readyState === 1 ? "connected" : "disconnected" }));
app.get("/api/firewall/status", requireAuth, (_req, res) => res.json(getFirewallStatus()));
app.get("/api/firewall/events", requireAuth, (req, res) => res.json(getFirewallEvents(Number(req.query.limit) || 50)));

const registerSchema = z.object({ name: z.string().min(2).max(80), email: z.string().email(), password: z.string().min(10).max(100) });
app.post("/api/auth/register", async (req, res, next) => {
  try {
    const input = registerSchema.parse(req.body);
    const email = input.email.toLowerCase();
    if (await User.findOne({ email })) return res.status(409).json({ error: "Email already registered" });
    const user = await User.create({ name: input.name, email, passwordHash: await bcrypt.hash(input.password, 12) });
    res.status(201).json({ token: signToken(String(user._id)), user: { id: user._id, name: user.name, email: user.email } });
  } catch (e) { next(e); }
});
app.post("/api/auth/login", async (req, res, next) => {
  try {
    const input = z.object({ email: z.string().email(), password: z.string() }).parse(req.body);
    const user = await User.findOne({ email: input.email.toLowerCase() });
    if (!user || !(await bcrypt.compare(input.password, user.passwordHash))) return res.status(401).json({ error: "Invalid email or password" });
    res.json({ token: signToken(String(user._id)), user: { id: user._id, name: user.name, email: user.email } });
  } catch (e) { next(e); }
});
app.get("/api/auth/me", requireAuth, async (req: AuthedRequest, res, next) => {
  try { const user = await User.findById(req.userId).select("name email role"); if (!user) return res.status(404).json({error:"User not found"}); res.json(user); } catch(e) { next(e); }
});

app.use("/api/projects", requireAuth);
app.get("/api/projects", async (req: AuthedRequest, res, next) => {
  try { res.json(await Project.find({ owner: req.userId }).sort({ createdAt: -1 })); } catch(e) { next(e); }
});
app.post("/api/projects", async (req: AuthedRequest, res, next) => {
  try {
    const input = z.object({ name: z.string().min(2).max(100), language: z.string().max(40).optional(), description: z.string().max(500).optional() }).parse(req.body);
    res.status(201).json(await Project.create({ ...input, owner: req.userId }));
  } catch(e) { next(e); }
});
app.post("/api/projects/:id/generate", async (req: AuthedRequest, res, next) => {
  try {
    const project = await Project.findOne({ _id: req.params.id, owner: req.userId });
    if (!project) return res.status(404).json({ error: "Project not found" });
    const result = await generateProjectCode(project.name, project.language || "TypeScript");
    res.json({ project, ...result });
  } catch (e) { next(e); }
});
app.delete("/api/projects/:id", async (req: AuthedRequest, res, next) => {
  try { const deleted = await Project.findOneAndDelete({ _id: req.params.id, owner: req.userId }); if (!deleted) return res.status(404).json({error:"Project not found"}); res.json({success:true}); } catch(e) { next(e); }
});

async function analyzeAndSaveScan(owner: string, source: string, filename: string, projectId?: string) {
  const deterministicFindings = scanSource(source);
  const { summary: aiSummary, additionalFindings } = await getAiReview(source, deterministicFindings);
  const findings = mergeFindings(deterministicFindings, additionalFindings);
  return Scan.create({ owner, project: projectId, filename, findings, aiSummary, source, language: "detected" });
}

app.post("/api/scans/analyze", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const input = z.object({ source: z.string().min(1).max(50000), filename: z.string().max(200).default("snippet.txt"), projectId: z.string().optional() }).parse(req.body);
    if (input.projectId && !(await Project.exists({ _id: input.projectId, owner: req.userId }))) return res.status(404).json({error:"Project not found"});
    const scan = await analyzeAndSaveScan(req.userId!, input.source, input.filename, input.projectId);
    res.status(201).json(scan);
  } catch(e) { next(e); }
});
app.post("/api/scans/upload-zip", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const input = z.object({
      zipBase64: z.string().min(1).max(1_040_000),
      filename: z.string().max(200).default("archive.zip"),
      projectId: z.string().optional()
    }).parse(req.body);
    if (input.projectId && !(await Project.exists({ _id: input.projectId, owner: req.userId }))) return res.status(404).json({ error: "Project not found" });
    const rawZip = Buffer.from(input.zipBase64, "base64");
    const files = extractCodeFromZip(rawZip);
    if (!files.length) return res.status(400).json({ error: "No supported source files found in ZIP archive." });
    const combined = files.map((f) => `// === File: ${f.path} ===\n${f.content}`).join("\n\n").slice(0, 50_000);
    const scan = await analyzeAndSaveScan(req.userId!, combined, `${input.filename} (${files.length} files)`, input.projectId);
    res.status(201).json(scan);
  } catch (e: any) {
    if (e?.message && /ZIP|central directory|too many entries/i.test(e.message)) {
      return res.status(400).json({ error: e.message });
    }
    next(e);
  }
});
app.get("/api/scans", requireAuth, async (req: AuthedRequest, res, next) => {
  try { res.json(await Scan.find({ owner: req.userId }).select("-source").sort({ createdAt: -1 }).limit(50)); } catch(e) { next(e); }
});
app.delete("/api/scans/:id/findings/:index", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const idx = Number(req.params.index);
    if (!Number.isInteger(idx) || idx < 0) return res.status(400).json({ error: "Invalid finding index" });
    const scan = await Scan.findOne({ _id: req.params.id, owner: req.userId }).select("-source");
    if (!scan) return res.status(404).json({ error: "Scan not found" });
    if (idx >= scan.findings.length) return res.status(404).json({ error: "Finding not found" });
    scan.findings.splice(idx, 1);
    await scan.save();
    res.json({ success: true, scan });
  } catch (e) { next(e); }
});
app.delete("/api/scans/:id", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const deleted = await Scan.findOneAndDelete({ _id: req.params.id, owner: req.userId });
    if (!deleted) return res.status(404).json({ error: "Scan not found" });
    res.json({ success: true });
  } catch (e) { next(e); }
});
app.post("/api/github/commits", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const input = z.object({ repo: z.string().min(3).max(300), branch: z.string().max(120).optional(), token: z.string().max(300).optional() }).parse(req.body);
    res.json(await fetchRecentCommits(input.repo, input.branch, input.token));
  } catch (e: any) {
    if (e?.message && /GitHub|valid GitHub/i.test(e.message)) return res.status(400).json({ error: e.message });
    next(e);
  }
});
app.post("/api/github/scan-repo", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const input = z.object({ repo: z.string().min(3).max(300), branch: z.string().max(120).optional(), token: z.string().max(300).optional(), projectId: z.string().optional() }).parse(req.body);
    if (input.projectId && !(await Project.exists({ _id: input.projectId, owner: req.userId }))) return res.status(404).json({ error: "Project not found" });
    const { buffer, fullName, branch } = await fetchRepoZip(input.repo, input.branch, input.token);
    const files = extractCodeFromZip(buffer);
    if (!files.length) return res.status(400).json({ error: "No supported source files found in repository." });
    const combined = files.map((f) => `// === File: ${f.path} ===\n${f.content}`).join("\n\n").slice(0, 50_000);
    const scan = await analyzeAndSaveScan(req.userId!, combined, `${fullName}@${branch} (${files.length} files)`, input.projectId);
    res.status(201).json({ scan, fullName, branch, filesScanned: files.length });
  } catch (e: any) {
    if (e?.message && /GitHub|valid GitHub|ZIP|central directory|too many entries/i.test(e.message)) return res.status(400).json({ error: e.message });
    next(e);
  }
});
app.post("/api/github/review-commit", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const input = z.object({ repo: z.string().min(3).max(300), sha: z.string().min(4).max(80), token: z.string().max(300).optional(), projectId: z.string().optional() }).parse(req.body);
    if (input.projectId && !(await Project.exists({ _id: input.projectId, owner: req.userId }))) return res.status(404).json({ error: "Project not found" });
    const commit = await fetchCommitPatch(input.repo, input.sha, input.token);
    if (!commit.patchText) return res.status(400).json({ error: "No reviewable text diff found in this commit." });
    const scan = await analyzeAndSaveScan(req.userId!, commit.patchText, `${commit.fullName} @ ${commit.shortSha}`, input.projectId);
    res.status(201).json({ scan, commit });
  } catch (e: any) {
    if (e?.message && /GitHub|valid GitHub/i.test(e.message)) return res.status(400).json({ error: e.message });
    next(e);
  }
});
app.post("/api/fixes/propose", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const input = z.object({ scanId: z.string(), finding: z.string().min(1) }).parse(req.body);
    const scan = await Scan.findOne({ _id: input.scanId, owner: req.userId });
    if (!scan) return res.status(404).json({error:"Scan not found"});
    const proposedCode = await proposeFix(scan.source || "", input.finding);
    res.json({ originalCode: scan.source, proposedCode, requiresApproval: true, warning: "Review and test this proposal before using it. Original source has not been changed." });
  } catch(e) { next(e); }
});
app.get("/api/dashboard/stats", requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const [projects, scans] = await Promise.all([Project.countDocuments({owner:req.userId}), Scan.find({owner:req.userId}).select("findings")]);
    const findings = scans.flatMap(s => s.findings);
    res.json({ projects, scans: scans.length, vulnerabilities: findings.length, critical: findings.filter(f => f.severity === "critical").length, high: findings.filter(f => f.severity === "high").length, fixed: 0 });
  } catch(e) { next(e); }
});

app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err instanceof z.ZodError) return res.status(400).json({error:"Validation failed", details:err.issues});
  if (err?.type === "entity.too.large" || err?.status === 413) return res.status(413).json({ error: "Request body too large", code: "FIREWALL_BODY_LIMIT" });
  console.error(err);
  res.status(err?.status && err.status < 500 ? err.status : 500).json({error: err.message || "Internal server error"});
});

const port = Number(process.env.PORT || 5000);
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error("JWT_SECRET is missing or too short. Set a random secret of at least 32 characters in backend/.env.");
  process.exit(1);
}
if (process.env.MONGODB_URI) {
  mongoose.connect(process.env.MONGODB_URI).then(() => app.listen(port, () => console.log(`SecureCode API listening on ${port}`)))
    .catch(err => { console.error("MongoDB connection failed:", err.message); process.exit(1); });
} else {
  console.warn("MONGODB_URI is missing. Set it in backend/.env; server not started.");
}
