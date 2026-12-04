const test = require("node:test");
const assert = require("node:assert/strict");
const {
  catalogChanges,
  publicationErrors,
  renderChangelog,
  validateAdditive,
  validateManifestArgs,
  validateNotice,
} = require("./publish-builtin-catalog");

const PUBLISHED = new Date("2026-12-01T00:00:00Z");

const catalog = (models) => ({ providers: [{ enum_value: "openai", name: "OpenAI", models }] });
const model = (value, extra = {}) => ({ name: value, value, ...extra });
const deprecated = (value, retiresAt, extra = {}) =>
  model(value, { status: "deprecated", retires_at: retiresAt, replacement: "gpt-new", ...extra });

test("an additive catalog keeps every provider and model of the previous one", () => {
  const previous = catalog([model("gpt-old")]);

  assert.deepEqual(validateAdditive(catalog([model("gpt-old"), model("gpt-new")]), previous), []);
  assert.deepEqual(
    validateAdditive({ providers: [{ enum_value: "OpenAI", name: "OpenAI", models: [model("gpt-old")] }] }, previous),
    []
  );
});

test("a catalog that drops a provider or a model is refused", () => {
  const previous = catalog([model("gpt-old"), model("gpt-new")]);

  const droppedModel = validateAdditive(catalog([model("gpt-new")]), previous);
  assert.equal(droppedModel.length, 1);
  assert.match(droppedModel[0], /"openai" model "gpt-old".*missing/);

  const droppedProvider = validateAdditive(
    { providers: [{ enum_value: "anthropic", name: "Anthropic", models: [] }] },
    previous
  );
  assert.equal(droppedProvider.length, 1);
  assert.match(droppedProvider[0], /Provider "openai".*never removed/);
});

const manifestArgs = (extra = {}) => ({
  catalogueUrl: "https://well.example/agent-stream/llm/v1/catalogues/1.0.3.json",
  sequence: "3",
  version: "1.0.3",
  ...extra,
});

test("a manifest needs --previous unless it is the first publication", () => {
  assert.deepEqual(validateManifestArgs(manifestArgs({ previous: "/dist/previous.json" })), []);
  assert.deepEqual(validateManifestArgs(manifestArgs({ firstPublication: true })), []);
  assert.deepEqual(validateManifestArgs({}), [], "no manifest requested");

  const missing = validateManifestArgs(manifestArgs());
  assert.equal(missing.length, 1);
  assert.match(missing[0], /--previous is required/);

  const both = validateManifestArgs(manifestArgs({ previous: "/dist/previous.json", firstPublication: true }));
  assert.equal(both.length, 1);
  assert.match(both[0], /cannot be combined/);
});

test("a manifest version and version id are capped and free of control characters", () => {
  const first = { firstPublication: true };
  assert.deepEqual(validateManifestArgs(manifestArgs({ ...first, versionId: "v".repeat(128) })), []);
  assert.match(validateManifestArgs(manifestArgs({ ...first, versionId: "v".repeat(129) }))[0], /--version-id/);
  assert.match(validateManifestArgs(manifestArgs({ ...first, version: "1.0.3\nforged" }))[0], /--version /);
});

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

test("a deprecated model is retired on or after its announced retires_at", () => {
  const retired = catalog([model("gpt-old", { status: "retired", retires_at: "2026-12-01T00:00:00Z" })]);

  assert.deepEqual(validateNotice(retired, catalog([deprecated("gpt-old", "2026-12-01T00:00:00Z")]), PUBLISHED), []);
  const early = validateNotice(retired, catalog([deprecated("gpt-old", "2026-12-01T00:00:01Z")]), PUBLISHED);
  assert.equal(early.length, 1);
  assert.match(early[0], /gpt-old.*before its announced retires_at 2026-12-01T00:00:01Z/);
});

test("the first publication applies the notice rules as if every model was active", () => {
  assert.deepEqual(
    publicationErrors(catalog([deprecated("gpt-old", "2026-12-31T00:00:00Z"), model("gpt-new")]), undefined, PUBLISHED),
    []
  );

  const short = publicationErrors(catalog([deprecated("gpt-old", "2026-12-02T00:00:00Z")]), undefined, PUBLISHED);
  assert.equal(short.length, 1);
  assert.match(short[0], /gpt-old.*less than 30 days/);

  const retired = publicationErrors(
    catalog([model("gpt-old", { status: "retired", retires_at: "2026-11-30T00:00:00Z" })]),
    undefined,
    PUBLISHED
  );
  assert.equal(retired.length, 1);
  assert.match(retired[0], /without an earlier publication/);
});

test("a later publication checks additivity and notice against the previous one", () => {
  const previous = catalog([model("gpt-old"), model("gpt-new")]);

  assert.deepEqual(publicationErrors(previous, previous, PUBLISHED), []);
  const errors = publicationErrors(catalog([deprecated("gpt-new", "2026-12-02T00:00:00Z")]), previous, PUBLISHED);
  assert.equal(errors.length, 2);
  assert.match(errors[0], /"openai" model "gpt-old".*missing/);
  assert.match(errors[1], /gpt-new.*less than 30 days/);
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
