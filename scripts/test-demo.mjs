import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../docs/index.html", import.meta.url), "utf8");
const proof = JSON.parse(fs.readFileSync(new URL("../proof/same-port-comparison.json", import.meta.url), "utf8"));
const js = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
assert.ok(js, "the no-install demo contains its local script");

function simulate(script = js) {
  const state = {checkout: "A", address: "127.0.0.1"};
  const elements = Object.fromEntries(
    ["selected-endpoint", "answer", "evidence-note", "missing-evidence"].map(id => {
      assert.ok(html.includes('id="' + id + '"'), "missing demo control " + id);
      return [id, {textContent: "", checked: false}];
    })
  );
  const listeners = [];
  const document = {
    querySelector(selector) {
      if (selector === "input[name=checkout]:checked") return {value: state.checkout};
      if (selector === "input[name=address]:checked") return {value: state.address};
      assert.fail("unexpected selector " + selector);
    },
    getElementById: id => elements[id],
    querySelectorAll(selector) {
      assert.equal(selector, "input[type=radio], #missing-evidence");
      return [{addEventListener(event, handler) {
        assert.equal(event, "change");
        listeners.push(handler);
      }}];
    },
  };
  vm.runInNewContext(script, {document});
  return {
    elements,
    change(checkout, address, missing = false) {
      state.checkout = checkout;
      state.address = address;
      elements["missing-evidence"].checked = missing;
      listeners.forEach(handler => handler());
    }
  };
}

test("demo faithfully displays all four recorded endpoint/status/exit outcomes", () => {
  assert.deepEqual(JSON.parse(js.match(/const saved=(\[[^;]*\]);/)?.[1]), proof.new);
  const demo = simulate();
  for (const row of proof.new) {
    demo.change(row.checkout, row.address);
    assert.equal(demo.elements["selected-endpoint"].textContent, row.report.endpoint);
    assert.equal(demo.elements.answer.textContent, (row.exit === 0 ? "Match" : "Different") + " · exit " + row.exit);
    assert.match(demo.elements["evidence-note"].textContent, /recorded synthetic/i);
  }
});

test("missing evidence does not switch literal endpoint or borrow another result", () => {
  const demo = simulate();
  for (const row of proof.new) {
    demo.change(row.checkout, row.address, true);
    assert.equal(demo.elements["selected-endpoint"].textContent, row.report.endpoint);
    assert.equal(demo.elements.answer.textContent, "Unknown · exit 2 (illustrative)");
    assert.match(demo.elements["evidence-note"].textContent, /do not proceed/i);
    demo.change(row.checkout, row.address, false);
    assert.equal(demo.elements.answer.textContent, (row.exit === 0 ? "Match" : "Different") + " · exit " + row.exit);
  }
});

test("an absent recorded IPv6 row remains unknown even if IPv4 matches", () => {
  const altered = js.replace(/const saved=\[[^;]*\];/, "const saved=" +
    JSON.stringify(proof.new.filter(row => !(row.checkout === "A" && row.address === "::1"))) + ";");
  assert.notEqual(altered, js);
  const demo = simulate(altered);
  assert.equal(demo.elements.answer.textContent, "Match · exit 0");
  demo.change("A", "::1");
  assert.equal(demo.elements["selected-endpoint"].textContent, "[::1]:33501");
  assert.equal(demo.elements.answer.textContent, "Unknown · exit 2 (illustrative)");
});
