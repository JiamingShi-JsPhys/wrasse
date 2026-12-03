#!/usr/bin/env node
// wrasse is a Python program. This package finds an installed copy and forwards
// its arguments; it contains no scanner of its own.
const { spawnSync } = require("node:child_process");

const REPO = "https://github.com/JiamingShi-JsPhys/wrasse";
const passthrough = process.argv.slice(2);
const pythons = process.platform === "win32" ? ["python", "py", "python3"] : ["python3", "python"];
const missing =
  "wrasse: the Python package is not installed.\n\n" +
  "  pip install wrasse\n\n" +
  "The npm package is only a launcher. Source and docs:\n" +
  "  " + REPO;
const broken =
  "wrasse: a `wrasse` command is on PATH, but it cannot import the package.\n\n" +
  "  ModuleNotFoundError: No module named 'wrasse'\n\n" +
  "This is what a stale editable install looks like: `pip install -e` records a\n" +
  "source directory instead of copying the code, and that directory has since\n" +
  "moved or been deleted. `pip install wrasse` will say \"already satisfied\"\n" +
  "because it only compares version numbers.\n\n" +
  "Repair:\n" +
  "  python -m pip uninstall -y wrasse\n" +
  "  python -m pip install --upgrade wrasse\n\n" +
  "Source and docs:\n" +
  "  " + REPO;

function run(cmd, args) {
  const result = spawnSync(cmd, args, { stdio: "inherit" });
  if (result.error && result.error.code === "ENOENT") return null;
  if (result.error) {
    console.error(`wrasse: ${result.error.message}`);
    process.exit(1);
  }
  return result.status === null ? 1 : result.status;
}

// A console script can exist and still be unusable: the `.pth` an editable
// install left behind points at a directory that is gone, so the interpreter
// raises before argparse ever runs. Recognise that traceback specifically, and
// only that one — a scan exits non-zero for findings, not because it is broken.
function looksLikeMissingModule(result) {
  if (!result || result.status === 0) return false;
  const text = `${result.stdout || ""}${result.stderr || ""}`;
  return /ModuleNotFoundError/.test(text) || /No module named ['"]?wrasse\b/.test(text);
}

function main() {
  // 1. The module, through whichever interpreter already has it. Trying this first
  //    keeps a `wrasse` executable from being found when that executable is us.
  for (const python of pythons) {
    const probe = spawnSync(python, ["-c", "import wrasse"], { stdio: "ignore" });
    if (probe.error || probe.status !== 0) continue;
    const code = run(python, ["-m", "wrasse", ...passthrough]);
    process.exit(code === null ? 127 : code);
  }

  // 2. A `wrasse` script on PATH, which is what `pip install wrasse` creates.
  //    Probe it with --version before forwarding: a broken script would otherwise
  //    print a raw traceback and exit 1, looking like a failed scan.
  const probe = spawnSync("wrasse", ["--version"], { encoding: "utf8" });
  if (probe.error && probe.error.code === "ENOENT") {
    console.error(missing);
    process.exit(127);
  }
  if (looksLikeMissingModule(probe)) {
    console.error(broken);
    process.exit(127);
  }
  const direct = run("wrasse", passthrough);
  if (direct !== null) process.exit(direct);

  console.error(missing);
  process.exit(127);
}

if (require.main === module) main();

module.exports = { looksLikeMissingModule };
