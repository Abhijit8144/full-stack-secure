import { inflateRawSync } from "node:zlib";

export type ExtractedFile = {
  path: string;
  content: string;
};

const CODE_EXTENSIONS = new Set([
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
  ".py", ".java", ".go", ".rb", ".php", ".cs", ".c", ".cpp", ".h", ".hpp", ".rs",
  ".html", ".htm", ".css", ".scss", ".sql", ".sh", ".bash", ".ps1",
  ".json", ".yml", ".yaml", ".xml", ".env", ".txt", ".md"
]);

const SKIP_DIRS = ["node_modules/", ".git/", "dist/", "build/", ".next/", "__pycache__/", "vendor/"];
const MAX_ENTRIES = 200;
const MAX_FILE_BYTES = 200_000;
const MAX_TOTAL_BYTES = 2_000_000;

function isSupportedCodeFile(name: string): boolean {
  const lower = name.toLowerCase();
  if (lower.endsWith("/")) return false;
  if (SKIP_DIRS.some((dir) => lower.includes(dir))) return false;
  const dot = lower.lastIndexOf(".");
  if (dot === -1) return lower.endsWith(".env") || lower.endsWith("dockerfile");
  return CODE_EXTENSIONS.has(lower.slice(dot));
}

function findEocdOffset(buf: Buffer): number {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) return i;
  }
  return -1;
}

/**
 * Extracts supported text/source files from a standard ZIP buffer (STORE or DEFLATE).
 */
export function extractCodeFromZip(buf: Buffer): ExtractedFile[] {
  if (buf.length < 22 || buf.readUInt32LE(0) !== 0x04034b50) {
    throw new Error("Invalid ZIP file.");
  }
  const eocdOffset = findEocdOffset(buf);
  if (eocdOffset === -1) {
    throw new Error("Could not locate ZIP central directory.");
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (totalEntries > MAX_ENTRIES) {
    throw new Error(`ZIP archive has too many entries (max ${MAX_ENTRIES}).`);
  }

  const files: ExtractedFile[] = [];
  let cursor = cdOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) break;

    const method = buf.readUInt16LE(cursor + 10);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);

    const name = buf.toString("utf8", cursor + 46, cursor + 46 + nameLen);
    cursor += 46 + nameLen + extraLen + commentLen;

    if (!isSupportedCodeFile(name)) continue;
    if (uncompressedSize > MAX_FILE_BYTES) continue;
    if (totalUncompressed + uncompressedSize > MAX_TOTAL_BYTES) {
      throw new Error("ZIP archive uncompressed size exceeds 2MB limit.");
    }
    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      continue;
    }

    const lhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buf.length) continue;

    const raw = buf.subarray(dataStart, dataEnd);
    let out: Buffer;
    if (method === 0) {
      out = raw;
    } else if (method === 8) {
      out = inflateRawSync(raw);
    } else {
      continue;
    }

    if (out.includes(0)) continue;
    totalUncompressed += out.length;
    files.push({ path: name, content: out.toString("utf8") });
  }

  return files;
}

