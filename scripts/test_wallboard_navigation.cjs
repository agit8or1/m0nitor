// Execute the actual selector with synthetic DOM events. Preview mode skips live polling.
const test = require("node:test");
const assert = require("node:assert/strict");

test("a wallboard selection must resolve to a numeric ID on the server list", async () => {
  const handlers = {};
  const addEventListener = (name, fn) => { handlers[name] = fn; };
  const selector = { addEventListener, replaceChildren() {} };
  const board = { dataset: { preview: "1", id: "1" } };
  global.document = {
    addEventListener,
    getElementById: (id) => ({ wb: board, wbsel: selector })[id],
  };
  global.window = { addEventListener };
  global.location = { href: "/netmon/wallboards/1" };
  global.NM = {
    el: (_, attrs) => attrs,
    get: async () => ({ id: 1, boards: [{ id: 1 }, { id: 7 }, { id: 0 }, { id: "8" }] }),
  };
  require("../app/netmon/static/wallboard.js");
  await handlers.DOMContentLoaded();
  for (const value of ["", "0", "8", "9", "07", "7?other", "../7"]) {
    selector.value = value;
    handlers.change();
    assert.equal(location.href, "/netmon/wallboards/1");
  }
  selector.value = "7";
  handlers.change();
  assert.equal(location.href, "/netmon/wallboards/7");
});
