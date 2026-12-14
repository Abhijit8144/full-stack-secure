import mongoose, { Schema } from "mongoose";

const userSchema = new Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, index: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ["developer", "analyst", "admin"], default: "developer" }
}, { timestamps: true });

const projectSchema = new Schema({
  owner: { type: Schema.Types.ObjectId, ref: "User", required: true, index: true },
  name: { type: String, required: true, trim: true },
  language: { type: String, default: "Mixed" },
  description: { type: String, default: "" }
}, { timestamps: true });

const scanSchema = new Schema({
  owner: { type: Schema.Types.ObjectId, ref: "User", required: true, index: true },
  project: { type: Schema.Types.ObjectId, ref: "Project" },
  filename: String,
  language: String,
  status: { type: String, default: "completed" },
  findings: [{ title: String, severity: String, line: Number, description: String, recommendation: String, cwe: String }],
  aiSummary: String,
  source: String
}, { timestamps: true });

export const User = mongoose.model("User", userSchema);
export const Project = mongoose.model("Project", projectSchema);
export const Scan = mongoose.model("Scan", scanSchema);
