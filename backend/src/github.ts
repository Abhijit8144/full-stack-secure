export type GitHubCommitSummary = {
  sha: string;
  shortSha: string;
  message: string;
  author: string;
  date: string;
  url: string;
};

export function parseGitHubRepo(input: string): { owner: string; repo: string } {
  const trimmed = input.trim().replace(/\.git$/i, "").replace(/\/+$/, "");
  const urlMatch = trimmed.match(/github\.com[:/]([^/]+)\/([^/]+)/i);
  if (urlMatch) {
    return { owner: urlMatch[1], repo: urlMatch[2] };
  }
  const slugMatch = trimmed.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
  if (slugMatch) {
    return { owner: slugMatch[1], repo: slugMatch[2] };
  }
  throw new Error("Enter a valid GitHub repository (owner/repo or https://github.com/owner/repo).");
}

function buildHeaders(token?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "SecureCode-AI"
  };
  if (token && token.trim()) {
    headers.Authorization = `Bearer ${token.trim()}`;
  }
  return headers;
}

async function githubFetch(url: string, token?: string): Promise<Response> {
  const res = await fetch(url, { headers: buildHeaders(token) });
  if (!res.ok) {
    let detail = `GitHub API returned ${res.status}`;
    try {
      const body = (await res.json()) as { message?: string };
      if (body?.message) detail = `GitHub: ${body.message}`;
    } catch {
      // ignore non-JSON error body
    }
    throw new Error(detail);
  }
  return res;
}

export async function fetchRepoInfo(repoInput: string, token?: string) {
  const { owner, repo } = parseGitHubRepo(repoInput);
  const res = await githubFetch(`https://api.github.com/repos/${owner}/${repo}`, token);
  const data = (await res.json()) as any;
  return {
    owner,
    repo,
    fullName: String(data.full_name || `${owner}/${repo}`),
    defaultBranch: String(data.default_branch || "main"),
    private: Boolean(data.private),
    stars: Number(data.stargazers_count || 0),
    url: String(data.html_url || `https://github.com/${owner}/${repo}`)
  };
}

export async function fetchRepoZip(repoInput: string, branch?: string, token?: string): Promise<{ buffer: Buffer; fullName: string; branch: string }> {
  const info = await fetchRepoInfo(repoInput, token);
  const targetBranch = (branch || "").trim() || info.defaultBranch;
  const res = await githubFetch(
    `https://api.github.com/repos/${info.owner}/${info.repo}/zipball/${encodeURIComponent(targetBranch)}`,
    token
  );
  const buffer = Buffer.from(await res.arrayBuffer());
  return { buffer, fullName: info.fullName, branch: targetBranch };
}

export async function fetchRecentCommits(repoInput: string, branch?: string, token?: string): Promise<{ info: Awaited<ReturnType<typeof fetchRepoInfo>>; commits: GitHubCommitSummary[] }> {
  const info = await fetchRepoInfo(repoInput, token);
  const targetBranch = (branch || "").trim() || info.defaultBranch;
  const res = await githubFetch(
    `https://api.github.com/repos/${info.owner}/${info.repo}/commits?sha=${encodeURIComponent(targetBranch)}&per_page=10`,
    token
  );
  const raw = (await res.json()) as any[];
  const commits: GitHubCommitSummary[] = (Array.isArray(raw) ? raw : []).map((c) => ({
    sha: String(c.sha || ""),
    shortSha: String(c.sha || "").slice(0, 7),
    message: String(c.commit?.message || "").split(/\r?\n/)[0],
    author: String(c.commit?.author?.name || c.author?.login || "unknown"),
    date: String(c.commit?.author?.date || ""),
    url: String(c.html_url || "")
  }));
  return { info, commits };
}

export async function fetchCommitPatch(repoInput: string, sha: string, token?: string) {
  const { owner, repo } = parseGitHubRepo(repoInput);
  const res = await githubFetch(`https://api.github.com/repos/${owner}/${repo}/commits/${encodeURIComponent(sha)}`, token);
  const data = (await res.json()) as any;
  const files = Array.isArray(data.files) ? data.files : [];
  const patchText = files
    .filter((f: any) => typeof f.patch === "string" && f.patch.trim())
    .map((f: any) => `// === File: ${f.filename} (${f.status}) ===\n${f.patch}`)
    .join("\n\n")
    .slice(0, 50_000);

  return {
    fullName: `${owner}/${repo}`,
    sha: String(data.sha || sha),
    shortSha: String(data.sha || sha).slice(0, 7),
    message: String(data.commit?.message || "").split(/\r?\n/)[0],
    author: String(data.commit?.author?.name || data.author?.login || "unknown"),
    filesChanged: files.length,
    patchText
  };
}

