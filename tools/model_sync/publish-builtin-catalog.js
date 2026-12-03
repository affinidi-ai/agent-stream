#!/usr/bin/env node

/**
 * Publish / re-generate the built-in LLM provider catalog (`llm.json`).
 *
 * Affinidi runs this periodically to produce the master catalog that appliances
 * install automatically from their daily model list check. It validates the
 * source catalog against the same contract the appliance enforces
 * (`config/schemas/llm_catalog.schema.json`) plus the semantic rules a JSON
 * schema can't express (unique provider ids), so a broken catalog is caught
 * BEFORE it is published — it can never be served to appliances.
 *
 * Appliances read the manifest at `llm_catalog.refresh_url`, not the catalog
 * itself. With `--catalogue-url`, `--sequence` and `--version`, the script also
 * writes that manifest, carrying the SHA-256 and size of the written catalog.
 * A manifest needs `--previous`, or `--first-publication` for the very first
 * publication, so no publication skips the check below.
 *
 * Model lifecycle fields (`status`, `deprecated_at`, `retires_at`,
 * `replacement`) are checked as the appliance checks them. With `--previous`,
 * the catalog must also keep every provider and model the previous
 * publication listed: a model is retired through its `status`, never removed.
 * A model newly deprecated, or whose `retires_at` moved earlier, must retire
 * at least 30 days after publication, and a model is deprecated in an earlier
 * publication before it is retired. With `--first-publication`, every model
 * counts as previously active, so the same notice rules apply.
 *
 * With a manifest, the script also writes the version's changelog: the models
 * added, deprecated and retired since `--previous`.
 *
 * Usage:
 *   node tools/model_sync/publish-builtin-catalog.js [--source <path>] [--out <path>] [--check]
 *     [--previous <path> | --first-publication]
 *     [--catalogue-url <url> --sequence <n> --version <v> [--version-id <id>] [--manifest-out <path>]
 *      [--changelog-out <path>]]
 *
 *   --source <path>        Source catalog (default: config/examples/llm.example.json)
 *   --out <path>           Output master file (default: dist/llm.json)
 *   --check                Validate only; do not write output (CI / pre-publish gate)
 *   --previous <path>      Last published catalog; every provider and model in it must be kept
 *   --first-publication    No catalog was published before; a manifest then needs no --previous
 *   --catalogue-url <url>  https URL the catalog will be served from, on the refresh_url host
 *   --sequence <n>         publication_sequence, higher than the last published one
 *   --version <v>          Release the catalog comes from, shown to administrators
 *   --version-id <id>      Unique publication id (default: <version>:<sequence>)
 *   --manifest-out <path>  Manifest output (default: current.json next to --out)
 *   --changelog-out <path> Changelog output (default: --out with .changelog.md)
 *
 * Exits non-zero on any validation failure.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const DEFAULT_SOURCE = path.join(REPO_ROOT, "config/examples/llm.example.json");
const DEFAULT_OUT = path.join(REPO_ROOT, "dist/llm.json");
const SCHEMA_PATH = path.join(REPO_ROOT, "config/schemas/llm_catalog.schema.json");

const ENUM_VALUE_RE = /^[A-Za-z0-9_-]+$/;
const MANIFEST_SCHEMA_VERSION = 1;
const MAX_CATALOG_BYTES = 8 * 1024 * 1024;
const MAX_FIRST_SEQUENCE = 2 ** 32;
const MAX_MANIFEST_TEXT_CHARS = 128;

function parseArgs(argv) {
  const args = { source: DEFAULT_SOURCE, out: DEFAULT_OUT, check: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--check") args.check = true;
    else if (a === "--source") args.source = path.resolve(argv[++i]);
    else if (a === "--out") args.out = path.resolve(argv[++i]);
    else if (a === "--previous") args.previous = path.resolve(argv[++i]);
    else if (a === "--first-publication") args.firstPublication = true;
    else if (a === "--catalogue-url") args.catalogueUrl = argv[++i];
    else if (a === "--sequence") args.sequence = argv[++i];
    else if (a === "--version") args.version = argv[++i];
    else if (a === "--version-id") args.versionId = argv[++i];
    else if (a === "--manifest-out") args.manifestOut = path.resolve(argv[++i]);
    else if (a === "--changelog-out") args.changelogOut = path.resolve(argv[++i]);
    else {
      console.error(`Unknown argument: ${a}`);
      process.exit(2);
    }
  }
  return args;
}

/**
 * Check the manifest arguments. Returns an array of error strings (empty = ok,
 * or no manifest requested). Mirrors the appliance's `validate_manifest`.
 */
function validateManifestArgs(args) {
  const requested = ["catalogueUrl", "sequence", "version", "versionId", "manifestOut"].some(
    (k) => args[k] !== undefined
  );
  if (!requested) return [];
  const errors = [];
  let url;
  try {
    url = new URL(args.catalogueUrl);
  } catch {
    errors.push("--catalogue-url must be a valid URL.");
  }
  if (url && url.protocol !== "https:") errors.push("--catalogue-url must be https.");
  if (url && (url.username || url.password)) errors.push("--catalogue-url must not carry credentials.");
  if (!/^[1-9][0-9]*$/.test(args.sequence || "") || !Number.isSafeInteger(Number(args.sequence))) {
    errors.push("--sequence must be a positive integer.");
  } else if (Number(args.sequence) > MAX_FIRST_SEQUENCE) {
    console.warn(`⚠ --sequence is above 2^32; an appliance with no accepted publication refuses it.`);
  }
  if (!nonEmptyString(args.version)) errors.push("--version must not be empty.");
  if (args.versionId !== undefined && !nonEmptyString(args.versionId)) {
    errors.push("--version-id must not be empty.");
  }
  const versionId = args.versionId !== undefined ? args.versionId : `${args.version}:${args.sequence}`;
  for (const [flag, value] of [["--version", args.version], ["--version-id", versionId]]) {
    if (typeof value === "string" && !isManifestText(value)) {
      errors.push(`${flag} must be at most ${MAX_MANIFEST_TEXT_CHARS} characters without control characters.`);
    }
  }
  if (args.previous === undefined && !args.firstPublication) {
    errors.push("--previous is required with a manifest; pass --first-publication only for the very first publication.");
  }
  if (args.previous !== undefined && args.firstPublication) {
    errors.push("--first-publication cannot be combined with --previous.");
  }
  return errors;
}

/** Whether a manifest `version` or `version_id` passes the appliance's check. */
function isManifestText(value) {
  // eslint-disable-next-line no-control-regex
  return [...value].length <= MAX_MANIFEST_TEXT_CHARS && !/[\u0000-\u001f\u007f-\u009f]/.test(value);
}

/** The manifest describing `catalogBytes` as published at `args.catalogueUrl`. */
function buildManifest(args, catalogBytes, publishedAt) {
  return {
    schema_version: MANIFEST_SCHEMA_VERSION,
    publication_sequence: Number(args.sequence),
    version_id: args.versionId || `${args.version}:${args.sequence}`,
    version: args.version,
    catalogue_url: args.catalogueUrl,
    sha256: crypto.createHash("sha256").update(catalogBytes).digest("hex"),
    size_bytes: catalogBytes.length,
    published_at: publishedAt.toISOString(),
  };
}

const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const nonEmptyString = (v) => typeof v === "string" && v.trim().length > 0;
const isRelativePath = (p) => p.startsWith("/") && !p.startsWith("//") && !p.startsWith("/\\");

const MODEL_STATUSES = ["active", "deprecated", "retired"];
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const isTimestamp = (v) => typeof v === "string" && RFC3339_RE.test(v) && !Number.isNaN(Date.parse(v));

/**
 * Check the lifecycle fields of a provider's models. Mirrors the appliance's
 * `validate_model_lifecycles`: a missing `status` is `active`, a deprecated or
 * retired model needs `retires_at`, and a `replacement` names another active
 * model of the same provider.
 */
function validateLifecycles(ev, models) {
  const errors = [];
  const statusOf = new Map(
    models.filter(isObject).map((m) => [m.value, m.status === undefined ? "active" : m.status])
  );
  models.filter(isObject).forEach((m) => {
    const label = `Provider "${ev}" model "${m.value}"`;
    if (!MODEL_STATUSES.includes(m.status === undefined ? "active" : m.status)) {
      errors.push(`${label} has invalid status "${m.status}" (expected ${MODEL_STATUSES.join("|")}).`);
    }
    for (const field of ["deprecated_at", "retires_at"]) {
      if (m[field] !== undefined && m[field] !== null && !isTimestamp(m[field])) {
        errors.push(`${label} ${field} must be an RFC 3339 timestamp.`);
      }
    }
    if ((m.status === "deprecated" || m.status === "retired") && (m.retires_at === undefined || m.retires_at === null)) {
      errors.push(`${label} is ${m.status} and needs retires_at.`);
    }
    if (m.replacement !== undefined && m.replacement !== null) {
      if (typeof m.replacement !== "string" || m.replacement === m.value || statusOf.get(m.replacement) !== "active") {
        errors.push(`${label} replacement "${m.replacement}" must be another active model of the same provider.`);
      }
    }
  });
  return errors;
}

/**
 * Check the catalog keeps every provider and model of the previous
 * publication. Provider ids compare case-insensitively, as on the appliance.
 */
function validateAdditive(doc, previous) {
  const errors = [];
  const current = new Map(
    doc.providers
      .filter((p) => isObject(p) && nonEmptyString(p.enum_value))
      .map((p) => [p.enum_value.trim().toLowerCase(), p])
  );
  for (const old of (previous && previous.providers) || []) {
    if (!isObject(old) || !nonEmptyString(old.enum_value)) continue;
    const ev = old.enum_value.trim();
    const kept = current.get(ev.toLowerCase());
    if (!kept) {
      errors.push(`Provider "${ev}" of the previous publication is missing; providers are never removed.`);
      continue;
    }
    const values = new Set((Array.isArray(kept.models) ? kept.models : []).filter(isObject).map((m) => m.value));
    for (const m of Array.isArray(old.models) ? old.models : []) {
      if (isObject(m) && !values.has(m.value)) {
        errors.push(`Provider "${ev}" model "${m.value}" of the previous publication is missing; retire it with "status" instead.`);
      }
    }
  }
  return errors;
}

const MIN_NOTICE_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

const statusOf = (m) => (isObject(m) && m.status ? m.status : "active");

/** Every model of a catalog keyed by lowercased provider id and model value. */
function modelIndex(doc) {
  const index = new Map();
  for (const p of (doc && doc.providers) || []) {
    if (!isObject(p) || !nonEmptyString(p.enum_value)) continue;
    for (const m of Array.isArray(p.models) ? p.models : []) {
      if (isObject(m) && nonEmptyString(m.value)) {
        index.set(`${p.enum_value.trim().toLowerCase()}\u0000${m.value}`, { provider: p.enum_value.trim(), model: m });
      }
    }
  }
  return index;
}

/**
 * Check the model-lifecycle notice period against the previous publication.
 * A model goes from active to deprecated before it is retired, and a model
 * deprecated in this publication, or whose retires_at moved earlier, must
 * retire at least MIN_NOTICE_DAYS after `publishedAt`. A deprecated model is
 * retired no earlier than the retires_at the previous publication announced.
 */
function validateNotice(doc, previous, publishedAt) {
  const errors = [];
  const before = modelIndex(previous);
  for (const [key, { provider, model }] of modelIndex(doc)) {
    const old = before.get(key);
    const was = old ? statusOf(old.model) : "active";
    const now = statusOf(model);
    const label = `Provider "${provider}" model "${model.value}"`;
    if (now === "retired" && was === "active") {
      errors.push(
        `${label} is retired without an earlier publication deprecating it; deprecate it first, with retires_at at least ${MIN_NOTICE_DAYS} days ahead.`
      );
      continue;
    }
    if (now === "retired" && was === "deprecated") {
      const due = old.model.retires_at;
      if (isTimestamp(due) && publishedAt.getTime() < Date.parse(due)) {
        errors.push(
          `${label} is retired at publication (${publishedAt.toISOString()}) before its announced retires_at ${due}; publish the retirement on or after that date.`
        );
      }
      continue;
    }
    if (now !== "deprecated" || !isTimestamp(model.retires_at)) continue;
    const retires = Date.parse(model.retires_at);
    const moved = old && isTimestamp(old.model.retires_at) && Date.parse(old.model.retires_at) > retires;
    if ((was === "active" || moved) && retires - publishedAt.getTime() < MIN_NOTICE_DAYS * DAY_MS) {
      errors.push(
        `${label} retires_at ${model.retires_at} gives less than ${MIN_NOTICE_DAYS} days' notice from publication (${publishedAt.toISOString()}).`
      );
    }
  }
  return errors;
}

/**
 * The rules a publication meets against `previous`, the last published
 * catalog. With none, for the first publication, every model counts as
 * previously active, so a model cannot start retired or deprecated with less
 * than MIN_NOTICE_DAYS' notice.
 */
function publicationErrors(doc, previous, publishedAt) {
  const before = previous || { providers: [] };
  return [...validateAdditive(doc, before), ...validateNotice(doc, before, publishedAt)];
}

/**
 * Models added, deprecated and retired by this publication compared with
 * `previous` (every model is added when there is none).
 */
function catalogChanges(doc, previous) {
  const before = modelIndex(previous);
  const changes = { added: [], deprecated: [], retired: [] };
  for (const [key, entry] of modelIndex(doc)) {
    const old = before.get(key);
    const now = statusOf(entry.model);
    if (!old) changes.added.push(entry);
    if (now !== "active" && (!old || statusOf(old.model) !== now)) changes[now].push(entry);
  }
  return changes;
}

const dateOf = (timestamp) => (isTimestamp(timestamp) ? new Date(timestamp).toISOString().slice(0, 10) : "an unspecified date");

/** Markdown changelog of one catalog version. */
function renderChangelog(version, publishedAt, changes) {
  const line = ({ provider, model }) => {
    const parts = [`- ${provider} / ${model.value}`];
    if (statusOf(model) !== "active") {
      parts.push(`${statusOf(model) === "retired" ? "retired on" : "retires on"} ${dateOf(model.retires_at)}`);
      parts.push(model.replacement ? `replacement: ${model.replacement}` : "no replacement");
    }
    return parts.join(", ");
  };
  const section = (title, entries) =>
    entries.length > 0 ? [`## ${title}`, "", ...entries.map(line), ""] : [];
  const body = [
    ...section("Added models", changes.added),
    ...section("Deprecated models", changes.deprecated),
    ...section("Retired models", changes.retired),
  ];
  return [
    `# Model list ${version}`,
    "",
    `Published ${publishedAt.toISOString().slice(0, 10)}.`,
    "",
    ...(body.length > 0 ? body : ["No models added, deprecated or retired.", ""]),
  ].join("\n");
}

/**
 * Validate a catalog document. Returns an array of error strings (empty = ok).
 * Mirrors the appliance's `validate_catalog_document` + the JSON schema.
 */
function validateCatalog(doc) {
  const errors = [];
  if (!isObject(doc)) {
    return ["Catalog must be a JSON object with a 'providers' array."];
  }
  if (!Array.isArray(doc.providers)) {
    return ["Catalog is missing a 'providers' array."];
  }
  if (doc.providers.length === 0) {
    errors.push("Catalog contains no providers.");
  }

  const seen = new Set();
  doc.providers.forEach((p, i) => {
    if (!isObject(p)) {
      errors.push(`providers[${i}] must be an object.`);
      return;
    }
    if (!nonEmptyString(p.enum_value)) {
      errors.push(`providers[${i}] is missing a non-empty "enum_value".`);
      return;
    }
    const ev = p.enum_value.trim();
    if (!ENUM_VALUE_RE.test(ev)) {
      errors.push(`providers[${i}] enum_value "${ev}" may only contain letters, digits, hyphens and underscores.`);
    }
    if (!nonEmptyString(p.name)) {
      errors.push(`Provider "${ev}" is missing a non-empty "name".`);
    }
    const lowered = ev.toLowerCase();
    if (seen.has(lowered)) {
      errors.push(`Provider "${ev}" is defined more than once.`);
    }
    seen.add(lowered);

    if (p.api_key_validation !== undefined &&
        !["mandatory", "optional", "none"].includes(p.api_key_validation)) {
      errors.push(`Provider "${ev}" has invalid api_key_validation "${p.api_key_validation}" (expected mandatory|optional|none).`);
    }

    if (p.endpoints !== undefined) {
      if (!Array.isArray(p.endpoints)) {
        errors.push(`Provider "${ev}" "endpoints" must be an array.`);
      } else {
        p.endpoints.forEach((ep, j) => {
          if (!isObject(ep)) errors.push(`Provider "${ev}" endpoints[${j}] must be an object.`);
          else {
            if (!nonEmptyString(ep.name)) errors.push(`Provider "${ev}" endpoints[${j}] is missing a "name".`);
            if (!nonEmptyString(ep.path)) errors.push(`Provider "${ev}" endpoints[${j}] is missing a "path".`);
            else if (!isRelativePath(ep.path)) {
              errors.push(`Provider "${ev}" endpoints[${j}] path must start with a single '/'.`);
            }
          }
        });
      }
    }

    if (p.models === undefined) {
      errors.push(`Provider "${ev}" is missing a "models" array.`);
    } else {
      if (!Array.isArray(p.models)) {
        errors.push(`Provider "${ev}" "models" must be an array.`);
      } else {
        if (p.models.length === 0) {
          console.warn(`⚠ Provider "${ev}" lists no models; an appliance that does not have it yet refuses the refresh.`);
        }
        p.models.forEach((m, j) => {
          if (!isObject(m)) errors.push(`Provider "${ev}" models[${j}] must be an object.`);
          else {
            if (!nonEmptyString(m.name)) errors.push(`Provider "${ev}" models[${j}] is missing a "name".`);
            if (!nonEmptyString(m.value)) errors.push(`Provider "${ev}" models[${j}] is missing a "value".`);
          }
        });
        errors.push(...validateLifecycles(ev, p.models));
      }
    }
  });

  return errors;
}

function main() {
  const args = parseArgs(process.argv.slice(2));

  const manifestErrors = validateManifestArgs(args);
  if (manifestErrors.length > 0) {
    for (const err of manifestErrors) console.error(`✖ ${err}`);
    process.exit(2);
  }

  if (!fs.existsSync(SCHEMA_PATH)) {
    console.error(`Schema not found at ${SCHEMA_PATH}`);
    process.exit(2);
  }
  if (!fs.existsSync(args.source)) {
    console.error(`Source catalog not found: ${args.source}`);
    process.exit(2);
  }

  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(args.source, "utf8"));
  } catch (e) {
    console.error(`Source catalog is not valid JSON: ${e.message}`);
    process.exit(1);
  }

  // Normalize a legacy `{ "llm": { "providers": [...] } }` document.
  if (doc && doc.llm && Array.isArray(doc.llm.providers) && !doc.providers) {
    doc = { providers: doc.llm.providers };
  }

  const publishedAt = new Date();
  const errors = validateCatalog(doc);
  let previous;
  if ((args.previous !== undefined || args.firstPublication) && errors.length === 0) {
    if (args.previous !== undefined) {
      try {
        previous = JSON.parse(fs.readFileSync(args.previous, "utf8"));
      } catch (e) {
        console.error(`Previous catalog cannot be read: ${e.message}`);
        process.exit(2);
      }
    }
    errors.push(...publicationErrors(doc, previous, publishedAt));
  }
  if (errors.length > 0) {
    console.error(`✖ Catalog validation failed (${errors.length} problem(s)):`);
    for (const err of errors) console.error(`  - ${err}`);
    console.error(`\nValidated against ${path.relative(REPO_ROOT, SCHEMA_PATH)}.`);
    process.exit(1);
  }

  const providerCount = doc.providers.length;
  const modelCount = doc.providers.reduce(
    (n, p) => n + (Array.isArray(p.models) ? p.models.length : 0),
    0
  );
  console.log(`✔ Catalog valid: ${providerCount} providers, ${modelCount} models.`);
  const changes = catalogChanges(doc, previous);
  if (previous !== undefined) {
    console.log(
      `Changes since --previous: ${changes.added.length} added, ${changes.deprecated.length} deprecated, ` +
        `${changes.retired.length} retired.`
    );
  }

  if (args.check) {
    console.log("Check-only mode (--check): no output written.");
    return;
  }

  const normalized = Buffer.from(JSON.stringify({ providers: doc.providers }, null, 2) + "\n");
  if (normalized.length > MAX_CATALOG_BYTES) {
    console.error(`✖ Catalog is ${normalized.length} bytes; appliances accept at most ${MAX_CATALOG_BYTES}.`);
    process.exit(1);
  }
  fs.mkdirSync(path.dirname(args.out), { recursive: true });
  fs.writeFileSync(args.out, normalized);
  console.log(`✔ Wrote master catalog → ${path.relative(REPO_ROOT, args.out)}`);

  if (args.catalogueUrl === undefined) {
    console.log(
      "No manifest written. Rerun with --catalogue-url, --sequence and --version to write the manifest " +
        "appliances read at `llm_catalog.refresh_url`."
    );
    return;
  }
  const manifestOut = args.manifestOut || path.join(path.dirname(args.out), "current.json");
  fs.writeFileSync(manifestOut, JSON.stringify(buildManifest(args, normalized, publishedAt), null, 2) + "\n");
  console.log(`✔ Wrote manifest → ${path.relative(REPO_ROOT, manifestOut)}`);
  const changelogOut = args.changelogOut || args.out.replace(/(\.json)?$/, ".changelog.md");
  fs.writeFileSync(changelogOut, renderChangelog(args.version, publishedAt, changes));
  console.log(`✔ Wrote changelog → ${path.relative(REPO_ROOT, changelogOut)}`);
  console.log(
    `Upload ${path.relative(REPO_ROOT, args.out)} to ${args.catalogueUrl} first, then the manifest to ` +
      "`llm_catalog.refresh_url`, on the same host and port. Publish the changelog with the catalog."
  );
}

if (require.main === module) {
  main();
} else {
  module.exports = {
    catalogChanges,
    publicationErrors,
    renderChangelog,
    validateAdditive,
    validateCatalog,
    validateManifestArgs,
    validateNotice,
    MIN_NOTICE_DAYS,
  };
}
