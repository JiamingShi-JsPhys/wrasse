// The launcher's only judgement call: is this `wrasse` on PATH broken, or did a
// scan just exit non-zero because it found something? Getting that wrong either
// hides findings or hides the repair instructions.
const test = require("node:test");
const assert = require("node:assert");

const { looksLikeMissingModule } = require("../bin/wrasse.js");

test("an editable install whose source is gone is recognised", () => {
  const result = {
    status: 1,
    stdout: "",
    stderr:
      'Traceback (most recent call last):\n  File "<frozen runpy>", line 198, in _run_module_as_main\n' +
      "ModuleNotFoundError: No module named 'wrasse'\n",
  };
  assert.equal(looksLikeMissingModule(result), true);
});

test("the short form the interpreter prints is recognised too", () => {
  assert.equal(
    looksLikeMissingModule({ status: 1, stdout: "", stderr: "No module named wrasse\n" }),
    true,
  );
});

test("findings that fail the gate are not a broken install", () => {
  const result = { status: 2, stdout: "wrasse: 3 findings (2 high)\n", stderr: "" };
  assert.equal(looksLikeMissingModule(result), false);
});

test("an incomplete scan is not a broken install", () => {
  assert.equal(looksLikeMissingModule({ status: 4, stdout: "", stderr: "scan incomplete" }), false);
});

test("success is not a broken install", () => {
  assert.equal(looksLikeMissingModule({ status: 0, stdout: "wrasse 1.0.1\n", stderr: "" }), false);
});

test("an unrelated failure stays a failure", () => {
  assert.equal(looksLikeMissingModule({ status: 1, stdout: "", stderr: "disk full" }), false);
});
