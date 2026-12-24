// Run with: node --test .github/scripts/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  MANUAL_LABEL,
  SKIP_LABEL,
  cleanSubject,
  hasApproval,
  isVersionBump,
  manualComment,
  nextBaseline,
  portedShas,
  releasePr,
  renderBody,
  touchesWorkflows,
} from "./forward_port.mjs";

const A = "a".repeat(40);
const B = "b".repeat(40);

test("nextBaseline stops before the first commit that still needs work", () => {
  const r = (sha, outcome) => ({ sha, outcome });
  assert.equal(nextBaseline([], "base"), "base");
  assert.equal(nextBaseline([r("c1", "already"), r("c2", "skipped"), r("c3", "bump")], "base"), "c3");
  assert.equal(nextBaseline([r("c1", "already"), r("c2", "picked"), r("c3", "already")], "base"), "c1");
  assert.equal(nextBaseline([r("c1", "workflow"), r("c2", "already")], "base"), "base");
  assert.equal(nextBaseline([r("c1", "bump"), r("c2", "conflict")], "base"), "c1");
});

test("portedShas finds -x lines, including inside a squash message", () => {
  const log = `fix: one\n\n(cherry picked from commit ${A})\n\n* fix: two\n\n  (cherry picked from commit ${B})\n`;
  assert.deepEqual(portedShas(log), new Set([A, B]));
  assert.equal(portedShas("chore: nothing here").size, 0);
});

test("releasePr picks the merged PR into the source branch and reads its labels", () => {
  const pulls = [
    { number: 1, base: { ref: "main" }, merged_at: "x", labels: [] },
    { number: 2, base: { ref: "RELEASE_2_10" }, merged_at: null, labels: [] },
    { number: 3, title: "fix: x", base: { ref: "RELEASE_2_10" }, merged_at: "x", labels: [{ name: SKIP_LABEL }, { name: MANUAL_LABEL }] },
  ];
  assert.deepEqual(releasePr(pulls, "RELEASE_2_10"), { number: 3, title: "fix: x", skip: true, manual: true });
  assert.equal(releasePr(pulls.slice(0, 2), "RELEASE_2_10"), null);
});

test("hasApproval uses each reviewer's newest decisive review", () => {
  const r = (login, state) => ({ user: { login }, state });
  assert.equal(hasApproval([]), false);
  assert.equal(hasApproval([r("a", "COMMENTED")]), false);
  assert.equal(hasApproval([r("a", "APPROVED"), r("a", "COMMENTED")]), true);
  assert.equal(hasApproval([r("a", "APPROVED"), r("a", "CHANGES_REQUESTED")]), false);
  assert.equal(hasApproval([r("a", "CHANGES_REQUESTED"), r("b", "APPROVED")]), true);
  assert.equal(hasApproval([r("a", "APPROVED"), r("a", "DISMISSED")]), false);
});

test("isVersionBump is true only for a VERSION-only change", () => {
  assert.equal(isVersionBump(["VERSION"]), true);
  assert.equal(isVersionBump(["VERSION", "mix.exs"]), false);
  assert.equal(isVersionBump([]), false);
});

test("touchesWorkflows is true when any file is under .github/workflows", () => {
  assert.equal(touchesWorkflows([".github/workflows/elixir.yml"]), true);
  assert.equal(touchesWorkflows(["lib/a.ex", ".github/workflows/x.yml"]), true);
  assert.equal(touchesWorkflows([".github/scripts/forward_port.mjs", "lib/a.ex"]), false);
  assert.equal(touchesWorkflows([]), false);
});

test("manualComment explains the reason and the manual command", () => {
  const workflow = manualComment({ sha: A, target: "main", reason: "workflow" });
  assert.match(workflow, /changes `\.github\/workflows`/);
  assert.match(workflow, new RegExp(`git cherry-pick -x ${A}`));
  assert.match(manualComment({ sha: A, target: "main", reason: "conflict" }), /conflicts with `main`/);
});

test("cleanSubject drops the squash-merge PR suffix only", () => {
  assert.equal(cleanSubject("fix: thing (#1337)"), "fix: thing");
  assert.equal(cleanSubject("feat: add (2.10 backport)"), "feat: add (2.10 backport)");
});

test("renderBody lists each outcome and the -x lines for picked commits only", () => {
  const body = renderBody({
    source: "RELEASE_2_10",
    target: "main",
    results: [
      { sha: A, pr: 10, subject: "fix: picked", outcome: "picked" },
      { sha: B, pr: null, subject: "fix: direct push", outcome: "conflict" },
      { sha: B, pr: 11, subject: "ci: runners", outcome: "workflow" },
    ],
  });
  assert.match(body, /### Picked\n\n- #10 fix: picked/);
  assert.match(body, /### Changes `\.github\/workflows`: left out, port by hand\n\n- #11 ci: runners/);
  assert.match(body, /### Conflicts: left out, port by hand\n\n- `bbbbbbb` fix: direct push \(no PR\)/);
  assert.match(body, new RegExp(`\\(cherry picked from commit ${A}\\)`));
  assert.doesNotMatch(body, new RegExp(`\\(cherry picked from commit ${B}\\)`));
  assert.doesNotMatch(body, /Already on/);
});
