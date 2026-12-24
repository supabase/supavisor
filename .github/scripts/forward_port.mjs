#!/usr/bin/env node
// Forward-ports merged release-branch PRs to main. Run by
// .github/workflows/forward_port.yml; it can also run locally with DRY_RUN=true.
// No npm dependencies: git runs as a child process and the GitHub REST API
// is called with fetch.
//
// The baseline is the tag forward-port/<SOURCE_BRANCH> (BASELINE_SHA until it exists); each run moves it past finished commits.
//
// A first-parent commit on SOURCE_BRANCH after the baseline is ported unless:
//   - main already has it: a "(cherry picked from commit <sha>)" line names it,
//     or the cherry-pick comes out empty;
//   - its PR has the "No forward port" label;
//   - it only changes VERSION (release version bumps).
// When VERSION is the only conflict, the job keeps main's VERSION and ports
// the rest of the commit.
// A commit that conflicts, or that changes .github/workflows, is left out for a
// port by hand. Its PR gets the "Forward-port: manual" label and one comment.
//
// Each run rebuilds PORT_BRANCH from the current main and opens or updates one
// PR. If someone else pushed to PORT_BRANCH (for example to fix a conflict),
// the run leaves it alone until that PR is merged or closed.

import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const SKIP_LABEL = "No forward port";
export const MANUAL_LABEL = "Forward-port: manual";

const CHERRY_PICK_LINE = /cherry picked from commit ([0-9a-f]{40})/g;

// --- Pure rules (covered by forward_port.test.mjs) ---------------------------

/** SHAs named by "(cherry picked from commit <sha>)" lines in a git log. */
export function portedShas(log) {
  return new Set([...log.matchAll(CHERRY_PICK_LINE)].map((m) => m[1]));
}

/** The merged PR into `source` among the PRs GitHub links to a commit. */
export function releasePr(pulls, source) {
  const pr = pulls.find((p) => p.base?.ref === source && p.merged_at);
  if (!pr) return null;
  const labels = new Set(pr.labels.map((l) => l.name));
  return { number: pr.number, title: pr.title, skip: labels.has(SKIP_LABEL), manual: labels.has(MANUAL_LABEL) };
}

/**
 * True when a reviewer's newest decisive review is an approval. main does not
 * dismiss stale approvals on push, so the job must not add commits under one.
 */
export function hasApproval(reviews) {
  const latest = new Map();
  for (const r of reviews) {
    if (["APPROVED", "CHANGES_REQUESTED", "DISMISSED"].includes(r.state)) latest.set(r.user?.login, r.state);
  }
  return [...latest.values()].includes("APPROVED");
}

/** True when a commit changes only the VERSION file. */
export function isVersionBump(changedFiles) {
  return changedFiles.length === 1 && changedFiles[0] === "VERSION";
}

/** True when a commit changes a GitHub Actions workflow file. */
export function touchesWorkflows(changedFiles) {
  return changedFiles.some((file) => file.startsWith(".github/workflows/"));
}

const DONE = new Set(["already", "skipped", "bump"]);

/** The last commit of the oldest run of commits that need no more work, or `current`. */
export function nextBaseline(results, current) {
  let baseline = current;
  for (const r of results) {
    if (!DONE.has(r.outcome)) break;
    baseline = r.sha;
  }
  return baseline;
}

/** Commit subject without the " (#123)" suffix that squash merges add. */
export function cleanSubject(subject) {
  return subject.replace(/ \(#\d+\)$/, "");
}

const SECTIONS = [
  ["picked", "Picked"],
  ["conflict", "Conflicts: left out, port by hand"],
  ["workflow", "Changes `.github/workflows`: left out, port by hand"],
  ["skipped", `Skipped: \`${SKIP_LABEL}\` label`],
  ["bump", "Skipped: version bumps"],
  ["already", "Already on `{target}`"],
];

/** The PR body and job summary. `results` items: { sha, pr, subject, outcome }. */
export function renderBody({ source, target, results }) {
  const lines = [
    `Daily forward-port of \`${source}\` to \`${target}\`, made by \`.github/workflows/forward_port.yml\`.`,
    "",
    "Merge this PR with a merge commit, not a squash. The job finds ported commits by the `(cherry picked from commit …)` line in each commit, and a squash can drop those lines.",
  ];
  for (const [outcome, title] of SECTIONS) {
    const items = results.filter((r) => r.outcome === outcome);
    if (items.length === 0) continue;
    lines.push("", `### ${title.replace("{target}", target)}`, "");
    for (const r of items) {
      lines.push(r.pr ? `- #${r.pr} ${r.subject}` : `- \`${r.sha.slice(0, 7)}\` ${r.subject} (no PR)`);
    }
  }
  const picked = results.filter((r) => r.outcome === "picked");
  if (picked.length > 0) {
    lines.push("", "<details><summary>Ported commits</summary>", "");
    for (const r of picked) lines.push(`(cherry picked from commit ${r.sha})`);
    lines.push("", "</details>");
  }
  return lines.join("\n") + "\n";
}

/** The comment on a release PR that needs a port by hand. `reason`: "conflict" or "workflow". */
export function manualComment({ sha, target, reason }) {
  const why =
    reason === "workflow"
      ? `This PR changes \`.github/workflows\`, and the daily forward-port job has no permission to push workflow changes, so it left the PR out.`
      : `This PR conflicts with \`${target}\`, so the daily forward-port job left it out.`;
  return (
    `${why} ` +
    `Port it by hand with \`git cherry-pick -x ${sha}\` (add \`-m 1\` for a merge commit). ` +
    `If \`${target}\` does not need it, add the \`${SKIP_LABEL}\` label. ` +
    "The job finds manual ports by the `(cherry picked from commit …)` line."
  );
}

// --- git and GitHub ----------------------------------------------------------

function git(args) {
  return execFileSync("git", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 256 * 1024 * 1024,
  }).trimEnd();
}

function gitSucceeds(args) {
  try {
    git(args);
    return true;
  } catch {
    return false;
  }
}

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

function makeGitHub({ api, repo, token, dryRun }) {
  async function request(method, path, body) {
    const res = await fetch(`${api}/repos/${repo}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      const err = new Error(`${method} ${path}: ${res.status} ${await res.text()}`);
      err.status = res.status;
      throw err;
    }
    return res.status === 204 ? null : res.json();
  }

  return {
    read: (path) => request("GET", path),
    // Writes are only printed in a dry run.
    async write(method, path, body) {
      if (dryRun) {
        console.log(`dry run, not sent: ${method} ${path} ${body ? JSON.stringify(body) : ""}`);
        return null;
      }
      return request(method, path, body);
    },
  };
}

// --- Main --------------------------------------------------------------------

async function main() {
  const repo = required("GITHUB_REPOSITORY");
  const source = required("SOURCE_BRANCH");
  const target = process.env.TARGET_BRANCH || "main";
  const dryRun = process.env.DRY_RUN === "true";
  const portBranch = `forward-port/${source}`;
  const baselineTag = `refs/tags/forward-port/${source}`;
  const github = makeGitHub({
    api: process.env.GITHUB_API_URL || "https://api.github.com",
    repo,
    token: required("GH_TOKEN"),
    dryRun,
  });

  git(["fetch", "--quiet", "origin", target, source]);
  const tagSha = git(["ls-remote", "origin", baselineTag]).split(/\s/)[0];
  let baseline = required("BASELINE_SHA");
  if (tagSha && gitSucceeds(["merge-base", "--is-ancestor", tagSha, `origin/${source}`])) {
    baseline = tagSha;
  } else if (tagSha) {
    console.log(`::warning::${baselineTag} (${tagSha}) is not on ${source}; using BASELINE_SHA.`);
  }
  if (!gitSucceeds(["merge-base", "--is-ancestor", baseline, `origin/${source}`])) {
    throw new Error(`Baseline ${baseline} is not on ${source}`);
  }

  let remotePortSha = "";
  if (gitSucceeds(["ls-remote", "--exit-code", "--heads", "origin", portBranch])) {
    git(["fetch", "--quiet", "origin", portBranch]);
    remotePortSha = git(["rev-parse", `origin/${portBranch}`]);
    const me = git(["config", "user.email"]);
    const committers = git(["log", "--format=%ce", `origin/${target}..origin/${portBranch}`]).split("\n").filter(Boolean);
    if (committers.some((email) => email !== me)) {
      console.log(`::notice::${portBranch} has commits from someone else. Leaving it alone until its PR is merged or closed.`);
      return;
    }
  }

  const ported = portedShas(git(["log", "--format=%B", `origin/${target}`]));
  git(["switch", "--quiet", "--detach", `origin/${target}`]);

  const commits = git(["rev-list", "--first-parent", "--reverse", `${baseline}..origin/${source}`]).split("\n").filter(Boolean);
  const results = [];
  let manualLabelReady = false;

  // Label the release PR and comment once, unless an earlier run already did.
  async function askForManualPort(pr, sha, reason) {
    if (!pr || pr.manual) return;
    if (!manualLabelReady) {
      try {
        await github.write("POST", "/labels", {
          name: MANUAL_LABEL,
          color: "D93F0B",
          description: "The daily forward-port job could not port this PR to main; port it by hand",
        });
      } catch (err) {
        if (err.status !== 422) throw err; // 422: the label already exists
      }
      manualLabelReady = true;
    }
    await github.write("POST", `/issues/${pr.number}/labels`, { labels: [MANUAL_LABEL] });
    await github.write("POST", `/issues/${pr.number}/comments`, { body: manualComment({ sha, target, reason }) });
  }

  for (const sha of commits) {
    const pr = releasePr(await github.read(`/commits/${sha}/pulls`), source);
    // The PR title reads better than "Merge pull request #N from …" for merge commits.
    const subject = pr?.title ?? cleanSubject(git(["log", "-1", "--format=%s", sha]));
    const result = { sha, pr: pr?.number ?? null, subject };
    results.push(result);
    const changedFiles = git(["diff", "--name-only", `${sha}^1`, sha]).split("\n").filter(Boolean);

    if (ported.has(sha)) {
      result.outcome = "already";
    } else if (pr?.skip) {
      result.outcome = "skipped";
    } else if (isVersionBump(changedFiles)) {
      result.outcome = "bump";
    } else if (touchesWorkflows(changedFiles)) {
      result.outcome = "workflow";
      await askForManualPort(pr, sha, "workflow");
    } else {
      const isMerge = git(["rev-list", "--parents", "-n1", sha]).split(" ").length > 2;
      const before = git(["rev-parse", "HEAD"]);
      try {
        git(["cherry-pick", "-x", "--empty=drop", ...(isMerge ? ["-m", "1"] : []), sha]);
        result.outcome = git(["rev-parse", "HEAD"]) === before ? "already" : "picked";
      } catch {
        const unmerged = git(["diff", "--name-only", "--diff-filter=U"]).split("\n").filter(Boolean);
        if (unmerged.length === 1 && unmerged[0] === "VERSION") {
          // A release PR that also bumps VERSION: keep main's VERSION and port the rest.
          git(["checkout", "--ours", "--", "VERSION"]);
          git(["add", "VERSION"]);
          if (gitSucceeds(["diff", "--cached", "--quiet"])) {
            git(["cherry-pick", "--skip"]);
            result.outcome = "already";
          } else {
            git(["-c", "core.editor=true", "cherry-pick", "--continue"]);
            result.outcome = "picked";
          }
        } else {
          git(["cherry-pick", "--abort"]);
          result.outcome = "conflict";
          await askForManualPort(pr, sha, "conflict");
        }
      }
    }
  }

  const body = renderBody({ source, target, results });
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, body);
  else console.log(body);

  const newBaseline = nextBaseline(results, baseline);
  if (newBaseline !== baseline) {
    const push = ["push", `--force-with-lease=${baselineTag}:${tagSha}`, "origin", `${newBaseline}:${baselineTag}`];
    if (dryRun) console.log(`dry run, not run: git ${push.join(" ")}`);
    else git(push);
    console.log(`Baseline for ${source}: ${newBaseline.slice(0, 7)}`);
  }

  const picked = results.filter((r) => r.outcome === "picked");
  if (picked.length === 0) {
    console.log(`Nothing new to forward-port from ${source}.`);
    return;
  }

  const owner = repo.split("/")[0];
  const [openPr] = await github.read(`/pulls?state=open&base=${encodeURIComponent(target)}&head=${encodeURIComponent(`${owner}:${portBranch}`)}`);

  const sameAsRemote =
    remotePortSha &&
    git(["rev-parse", "HEAD^{tree}"]) === git(["rev-parse", `${remotePortSha}^{tree}`]) &&
    [...portedShas(git(["log", "--format=%B", `origin/${target}..HEAD`]))].sort().join() ===
      [...portedShas(git(["log", "--format=%B", `origin/${target}..${remotePortSha}`]))].sort().join();

  if (sameAsRemote) {
    console.log(`${portBranch} already has these commits; not pushing.`);
  } else if (openPr && hasApproval(await github.read(`/pulls/${openPr.number}/reviews?per_page=100`))) {
    console.log(`::notice::PR #${openPr.number} is approved. Not adding commits under that approval; the next run after it merges picks up the rest.`);
    return;
  } else if (dryRun) {
    console.log(`dry run, not run: git push --force-with-lease=refs/heads/${portBranch}:${remotePortSha} origin HEAD:refs/heads/${portBranch}`);
  } else {
    git(["push", `--force-with-lease=refs/heads/${portBranch}:${remotePortSha}`, "origin", `HEAD:refs/heads/${portBranch}`]);
  }

  if (openPr) {
    await github.write("PATCH", `/pulls/${openPr.number}`, { body });
  } else {
    await github.write("POST", "/pulls", { title: `chore: forward-port ${source} to ${target}`, head: portBranch, base: target, body });
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`::error::${err.message}`);
    process.exit(1);
  });
}
