// Differential tests: checks that the snippet, in each environment, never rejects a
// request that one of that environment's origins would accept, by comparing its
// responses to a generated corpus with the verdicts of origin models that use the
// origins' own parsers (see origins/main.go). Requires Go.
//
// With --replay, the corpus is instead recent real entries from the logs in Google's
// log list (see replay.mjs), each sent to the endpoint it was submitted to; this needs
// network access.
//
// Environment variables:
//   CTREQ_DIFF_COUNT   number of requests to generate (default 10000)
//   CTREQ_DIFF_SEED    seed for the generator (default 1)
//   CTREQ_DIFF_SUNLIGHT, CTREQ_DIFF_TESSERACT
//                      versions of filippo.io/sunlight (whose chain package both origins
//                      use) for the Sunlight and TesseraCT models
//   CTREQ_DIFF_TRILLIAN
//                      certificate-transparency-go version for the Trillian model
//                      (each by default as in versions.json)
//   CTREQ_DIFF_SNIPPET path of the snippet to test (default: src/cf_ctreq.js)
//   CTREQ_REPLAY_ENTRIES, CTREQ_REPLAY_LOGS
//                      with --replay, the entries per log and the logs (see replay.mjs)
import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generate } from "./generate.mjs";
import { replay } from "./replay.mjs";

const here = new URL(".", import.meta.url).pathname;
const SOURCE = readFileSync(process.env.CTREQ_DIFF_SNIPPET || new URL("../../src/cf_ctreq.js", import.meta.url), "utf8");
const CONFIG_ENVIRONMENT = /((?:^|[{,])\s*environment:\s*)"[a-z]*"/m;
assert.match(SOURCE, CONFIG_ENVIRONMENT, "the snippet must set CONFIG.environment to a string literal");
const versions = JSON.parse(readFileSync(join(here, "versions.json"), "utf8"));
const chainVersions = {
  sunlight: process.env.CTREQ_DIFF_SUNLIGHT || versions["filippo.io/sunlight"].sunlight,
  tesseract: process.env.CTREQ_DIFF_TESSERACT || versions["filippo.io/sunlight"].tesseract,
};
const trillianVersion = process.env.CTREQ_DIFF_TRILLIAN || versions["certificate-transparency-go"].trillian;
const count = Number(process.env.CTREQ_DIFF_COUNT || 10000);
const seed = Number(process.env.CTREQ_DIFF_SEED || 1);
const replaying = process.argv.includes("--replay");
const warn = (message) => console.log(process.env.GITHUB_ACTIONS ? `::warning::${message}` : `Warning: ${message}`);

// The origins whose models must all reject a request for the snippet to reject it, for
// each environment (as ENVIRONMENTS in cf_ctreq.js).
const ENVIRONMENTS = {
  sunlight: ["sunlight"],
  tesseract: ["tesseract"],
  trillian: ["trillian"],
  common: ["sunlight", "tesseract", "trillian"],
};
const ENDPOINTS = ["add-chain", "add-pre-chain"];

const loadSnippet = async (environment) => {
  const source = SOURCE.replace(CONFIG_ENVIRONMENT, `$1${JSON.stringify(environment)}`);
  return (await import("data:text/javascript;base64," + Buffer.from(source).toString("base64"))).default;
};

// Runs the origin models in a copy of the Go module, with a copy of the chain package of
// the given version of filippo.io/sunlight (whose signature checks accept anything, as
// the models don't verify signatures; see origins/chain/model.go), and the given version
// of certificate-transparency-go, returning verdicts[id][model][endpoint].
function runModels(chainVersion, ctgoVersion, models, corpusFile, verdicts) {
  const dir = mkdtempSync(join(tmpdir(), "ctreq-origins-"));
  try {
    cpSync(join(here, "origins"), dir, { recursive: true });
    const go = (...args) => {
      const result = spawnSync("go", args, { cwd: dir, encoding: "utf8", input: args[0] === "run" ? readFileSync(corpusFile) : undefined, maxBuffer: 1 << 28 });
      if (result.error || result.status !== 0) {
        throw new Error(`go ${args.join(" ")} failed: ${result.error?.message ?? result.stderr}`);
      }
      return result.stdout;
    };
    const sunlight = JSON.parse(go("mod", "download", "-json", `filippo.io/sunlight@${chainVersion}`));
    for (const file of readdirSync(join(sunlight.Dir, "chain"))) {
      if (file.endsWith(".go") && !file.endsWith("_test.go")) {
        let source = readFileSync(join(sunlight.Dir, "chain", file), "utf8");
        if (file === "signature.go") {
          const verify = "func checkSignature(c *certificate, key crypto.PublicKey) *Error {";
          assert.equal(source.split(verify).length, 2, `filippo.io/sunlight@${chainVersion}'s chain/signature.go no longer has ${verify}`);
          source = source.replace(verify, `${verify}\n\treturn nil\n}\n\nfunc verifySignature(c *certificate, key crypto.PublicKey) *Error {`);
        }
        writeFileSync(join(dir, "chain", file), source);
      }
    }
    // The copy needs at least the Go version that filippo.io/sunlight needs.
    const goVersion = (file) => readFileSync(file, "utf8").match(/^go (\S+)/m)?.[1].split(".").map(Number) ?? [];
    const needed = goVersion(sunlight.GoMod);
    const current = goVersion(join(dir, "go.mod"));
    const newer = needed.findIndex((n, i) => n !== (current[i] ?? 0));
    if (newer >= 0 && needed[newer] > (current[newer] ?? 0)) go("mod", "edit", `-go=${needed.join(".")}`);
    go("get", `github.com/google/certificate-transparency-go@${ctgoVersion}`);
    go("mod", "tidy");
    for (const line of go("run", ".", `-models=${models.join(",")}`).trim().split("\n")) {
      const [id, model, ...outcomes] = line.split("\t");
      ((verdicts[id] ??= {})[model] = {}), ENDPOINTS.forEach((endpoint, i) => (verdicts[id][model][endpoint] = outcomes[i]));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

let corpus;
if (replaying) {
  const { items, logs, failed } = await replay({ log: () => {} });
  for (const { name, error } of failed) warn(`couldn't read ${name}: ${error}`);
  corpus = items;
  console.log(`Replaying ${corpus.length} real entries from ${logs - failed.length} of ${logs} logs.`);
  if (!corpus.length) throw new Error("no entries to replay");
} else {
  corpus = generate({ seed, count });
  console.log(`Generated ${corpus.length} requests (seed ${seed}).`);
}
const work = mkdtempSync(join(tmpdir(), "ctreq-differential-"));
const corpusFile = join(work, "corpus.jsonl");
writeFileSync(corpusFile, corpus.map((item) => JSON.stringify(item)).join("\n") + "\n");
console.log(`Origin models: Sunlight (filippo.io/sunlight/chain ${chainVersions.sunlight}), TesseraCT (filippo.io/sunlight/chain ${chainVersions.tesseract}), Trillian (certificate-transparency-go ${trillianVersion}).`);

// One run for each version of the chain package; the first also runs the Trillian model.
const verdicts = {};
const byChainVersion = Object.groupBy(Object.keys(chainVersions), (model) => chainVersions[model]);
for (const [i, [chainVersion, models]] of Object.entries(byChainVersion).entries()) {
  runModels(chainVersion, trillianVersion, i === 0 ? [...models, "trillian"] : models, corpusFile, verdicts);
}

// The snippet's outcomes: its rejection reason, or "forwarded". Requests are for a log that
// CONFIG.logEnvironments doesn't give a list of accepted roots, so it doesn't check them (which
// the models don't model).
globalThis.fetch = async () => new Response("origin");
const falseRejections = [];
const summary = {};
const correctRejections = {};
for (const [environment, members] of Object.entries(ENVIRONMENTS)) {
  const snippet = await loadSnippet(environment);
  const counts = (summary[environment] = { requests: 0, accepted: 0, "false rejections": 0, missed: 0 });
  for (const { id, body, endpoint: submittedTo } of corpus) {
    for (const endpoint of submittedTo ? [submittedTo] : ENDPOINTS) {
      const res = await snippet.fetch(new Request(`https://log.example.com/ct/v1/${endpoint}`, { method: "POST", body }));
      const outcome = res.headers.get("X-CTreq-Reject") ?? "forwarded";
      const accepters = members.filter((model) => verdicts[id][model][endpoint] === "accept");
      counts.requests++;
      if (accepters.length) counts.accepted++;
      if (outcome !== "forwarded" && accepters.length) {
        counts["false rejections"]++;
        falseRejections.push({ environment, endpoint, outcome, accepters, id, body });
      } else if (outcome === "forwarded" && !accepters.length) {
        counts.missed++;
      } else if (outcome !== "forwarded" && replaying) {
        const reasons = (correctRejections[environment] ??= {});
        reasons[outcome] = (reasons[outcome] ?? 0) + 1;
      }
    }
  }
}

console.log(`\nPer environment (${replaying ? "requests" : "requests x endpoints"}; 'accepted' = some origin in the environment would accept;`);
console.log("'missed' = forwarded, though every origin in it would reject):");
console.table(summary);
if (replaying && Object.keys(correctRejections).length) {
  console.log("\nReal entries that the snippet rejected, as every origin in the environment would:");
  for (const [environment, reasons] of Object.entries(correctRejections)) {
    console.log(`  ${environment}: ${Object.entries(reasons).map(([reason, n]) => `${reason} ${n}`).join(", ")}`);
  }
}
if (falseRejections.length) {
  const file = join(tmpdir(), `ctreq-false-rejections-${replaying ? "replay" : seed}.jsonl`);
  writeFileSync(file, falseRejections.map((f) => JSON.stringify(f)).join("\n") + "\n");
  console.log(`\n${falseRejections.length} FALSE REJECTIONS (all written to ${file}); the first few:`);
  for (const f of falseRejections.slice(0, 5)) {
    console.log(`  ${f.environment} ${f.endpoint}: ${f.outcome}, but ${f.accepters.join(" and ")} would accept request ${f.id}: ${f.body.slice(0, 120)}...`);
  }
  process.exitCode = 1;
} else {
  console.log("\nNo false rejections.");
}
rmSync(work, { recursive: true, force: true });
