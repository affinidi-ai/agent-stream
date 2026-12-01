const test = require("node:test");
const assert = require("node:assert/strict");
const { catalogChanges, renderChangelog, validateNotice } = require("./publish-builtin-catalog");

const PUBLISHED = new Date("2026-12-01T00:00:00Z");

const catalog = (models) => ({ providers: [{ enum_value: "openai", name: "OpenAI", models }] });
const model = (value, extra = {}) => ({ name: value, value, ...extra });
const deprecated = (value, retiresAt, extra = {}) =>
  model(value, { status: "deprecated", retires_at: retiresAt, replacement: "gpt-new", ...extra });

test("a newly deprecated model needs 30 days' notice", () => {
  const previous = catalog([model("gpt-old"), model("gpt-new")]);

  assert.deepEqual(
    validateNotice(catalog([deprecated("gpt-old", "2026-12-31T00:00:00Z"), model("gpt-new")]), previous, PUBLISHED),
    []
  );
  const short = validateNotice(
    catalog([deprecated("gpt-old", "2026-12-30T23:59:59Z"), model("gpt-new")]),
    previous,
    PUBLISHED
  );
  assert.equal(short.length, 1);
  assert.match(short[0], /gpt-old.*less than 30 days/);
});

test("an already deprecated model keeps its date, but cannot move it inside 30 days", () => {
  const previous = catalog([deprecated("gpt-old", "2026-12-10T00:00:00Z"), model("gpt-new")]);

  assert.deepEqual(
    validateNotice(catalog([deprecated("gpt-old", "2026-12-10T00:00:00Z"), model("gpt-new")]), previous, PUBLISHED),
    []
  );
  assert.equal(
    validateNotice(catalog([deprecated("gpt-old", "2026-12-05T00:00:00Z"), model("gpt-new")]), previous, PUBLISHED)
      .length,
    1
  );
});

test("a model is deprecated before it is retired", () => {
  const retired = catalog([model("gpt-old", { status: "retired", retires_at: "2026-11-30T00:00:00Z" })]);

  assert.match(validateNotice(retired, catalog([model("gpt-old")]), PUBLISHED)[0], /without an earlier publication/);
  assert.deepEqual(
    validateNotice(retired, catalog([deprecated("gpt-old", "2026-11-30T00:00:00Z")]), PUBLISHED),
    []
  );
});

test("changes list added, newly deprecated and newly retired models", () => {
  const previous = catalog([
    model("gpt-new"),
    model("gpt-old"),
    deprecated("gpt-older", "2026-11-30T00:00:00Z"),
    deprecated("gpt-still", "2027-03-01T00:00:00Z"),
  ]);
  const doc = catalog([
    model("gpt-new"),
    deprecated("gpt-old", "2027-02-01T00:00:00Z"),
    model("gpt-older", { status: "retired", retires_at: "2026-11-30T00:00:00Z" }),
    deprecated("gpt-still", "2027-03-01T00:00:00Z"),
    model("gpt-5"),
  ]);

  const changes = catalogChanges(doc, previous);
  const values = (entries) => entries.map((e) => e.model.value);

  assert.deepEqual(values(changes.added), ["gpt-5"]);
  assert.deepEqual(values(changes.deprecated), ["gpt-old"]);
  assert.deepEqual(values(changes.retired), ["gpt-older"]);
});

test("without a previous publication every model is added", () => {
  const changes = catalogChanges(catalog([model("gpt-new"), deprecated("gpt-old", "2027-02-01T00:00:00Z")]));

  assert.equal(changes.added.length, 2);
  assert.deepEqual(
    changes.deprecated.map((e) => e.model.value),
    ["gpt-old"]
  );
});

test("the changelog names each change with its date and replacement", () => {
  const changes = catalogChanges(
    catalog([model("gpt-new"), deprecated("gpt-old", "2027-02-01T00:00:00Z"), model("gpt-5")]),
    catalog([model("gpt-new"), model("gpt-old")])
  );

  assert.equal(
    renderChangelog("1.0.4", PUBLISHED, changes),
    [
      "# Model list 1.0.4",
      "",
      "Published 2026-12-01.",
      "",
      "## Added models",
      "",
      "- openai / gpt-5",
      "",
      "## Deprecated models",
      "",
      "- openai / gpt-old, retires on 2027-02-01, replacement: gpt-new",
      "",
    ].join("\n")
  );
  assert.match(
    renderChangelog("1.0.5", PUBLISHED, { added: [], deprecated: [], retired: [] }),
    /No models added, deprecated or retired\./
  );
});
