/**
 * Minimal, dependency-free structural validator for SARIF 2.1.0 logs.
 *
 * It encodes the subset of the OASIS SARIF 2.1.0 JSON schema
 * (https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json) that
 * mcp-guard emits: required properties, types, enums, numeric minimums, and the allowed
 * property names of each object (the official schema sets `additionalProperties: false`, so a
 * misspelt key such as `partialFingerprint` makes the whole upload invalid). It also checks the
 * extra limits GitHub code scanning applies on upload (`security-severity` range, rule
 * description length, results and rules per run).
 *
 * Returns a list of human-readable errors; an empty list means the log is valid.
 */

const LEVELS = new Set(["none", "note", "warning", "error"]);
const KINDS = new Set(["notApplicable", "pass", "fail", "review", "open", "informational"]);
const COLUMN_KINDS = new Set(["utf16CodeUnits", "unicodeCodePoints"]);
const BASELINE_STATES = new Set(["new", "unchanged", "updated", "absent"]);

// Allowed property names per object type, copied from sarif-schema-2.1.0.json.
const KEYS = {
  sarifLog: ["$schema", "version", "runs", "inlineExternalProperties", "properties"],
  run: [
    "tool", "invocations", "conversion", "language", "versionControlProvenance",
    "originalUriBaseIds", "artifacts", "logicalLocations", "graphs", "results",
    "automationDetails", "runAggregates", "baselineGuid", "redactionTokens", "defaultEncoding",
    "defaultSourceLanguage", "newlineSequences", "columnKind", "externalPropertyFileReferences",
    "threadFlowLocations", "taxonomies", "addresses", "translations", "policies", "webRequests",
    "webResponses", "specialLocations", "properties",
  ],
  tool: ["driver", "extensions", "properties"],
  toolComponent: [
    "guid", "name", "organization", "product", "productSuite", "shortDescription",
    "fullDescription", "fullName", "version", "semanticVersion", "dottedQuadFileVersion",
    "releaseDateUtc", "downloadUri", "informationUri", "globalMessageStrings", "notifications",
    "rules", "taxa", "locations", "language", "contents", "isComprehensive",
    "localizedDataSemanticVersion", "minimumRequiredLocalizedDataSemanticVersion",
    "associatedComponent", "translationMetadata", "supportedTaxonomies", "properties",
  ],
  reportingDescriptor: [
    "id", "deprecatedIds", "guid", "deprecatedGuids", "name", "deprecatedNames",
    "shortDescription", "fullDescription", "messageStrings", "defaultConfiguration", "helpUri",
    "help", "relationships", "properties",
  ],
  multiformatMessageString: ["text", "markdown", "properties"],
  reportingConfiguration: ["enabled", "level", "rank", "parameters", "properties"],
  result: [
    "ruleId", "ruleIndex", "rule", "kind", "level", "message", "analysisTarget", "locations",
    "guid", "correlationGuid", "occurrenceCount", "partialFingerprints", "fingerprints",
    "stacks", "codeFlows", "graphs", "graphTraversals", "relatedLocations", "suppressions",
    "baselineState", "rank", "attachments", "hostedViewerUri", "workItemUris", "provenance",
    "fixes", "taxa", "webRequest", "webResponse", "properties",
  ],
  message: ["text", "markdown", "id", "arguments", "properties"],
  location: [
    "id", "physicalLocation", "logicalLocations", "message", "annotations", "relationships",
    "properties",
  ],
  physicalLocation: ["address", "artifactLocation", "region", "contextRegion", "properties"],
  artifactLocation: ["uri", "uriBaseId", "index", "description", "properties"],
  region: [
    "startLine", "startColumn", "endLine", "endColumn", "charOffset", "charLength",
    "byteOffset", "byteLength", "snippet", "message", "sourceLanguage", "properties",
  ],
  logicalLocation: [
    "name", "index", "fullyQualifiedName", "decoratedName", "parentIndex", "kind", "properties",
  ],
  artifactContent: ["text", "binary", "rendered", "properties"],
  invocation: [
    "commandLine", "arguments", "responseFiles", "startTimeUtc", "endTimeUtc", "exitCode",
    "ruleConfigurationOverrides", "notificationConfigurationOverrides",
    "toolExecutionNotifications", "toolConfigurationNotifications", "exitCodeDescription",
    "exitSignalName", "exitSignalNumber", "processStartFailureMessage", "executionSuccessful",
    "machine", "account", "processId", "executableLocation", "workingDirectory",
    "environmentVariables", "stdin", "stdout", "stderr", "stdoutStderr", "properties",
  ],
  notification: [
    "locations", "message", "level", "threadId", "timeUtc", "exception", "descriptor",
    "associatedRule", "properties",
  ],
  reportingDescriptorReference: ["id", "index", "guid", "toolComponent", "properties"],
};

const GITHUB_MAX_RESULTS_PER_RUN = 25000;
const GITHUB_MAX_RULES_PER_RUN = 25000;
const GITHUB_MAX_TAGS_PER_RULE = 20;
const GITHUB_MAX_LOCATIONS_PER_RESULT = 1000;

function isObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function isInt(v, min = -Infinity) {
  return Number.isInteger(v) && v >= min;
}

/** Validates a parsed SARIF log and returns the list of schema violations. */
export function validateSarif(log) {
  const errors = [];
  const err = (path, msg) => errors.push(`${path}: ${msg}`);

  function keys(obj, type, path) {
    if (!isObj(obj)) {
      err(path, `expected ${type} object`);
      return false;
    }
    const allowed = KEYS[type];
    for (const k of Object.keys(obj)) {
      if (!allowed.includes(k)) err(path, `unknown property "${k}" on ${type}`);
    }
    return true;
  }

  function str(v, path, { required = false } = {}) {
    if (v === undefined) {
      if (required) err(path, "is required");
      return;
    }
    if (typeof v !== "string") err(path, "expected string");
  }

  function propertyBag(v, path) {
    if (v === undefined) return;
    if (!isObj(v)) {
      err(path, "expected property bag object");
      return;
    }
    if (v.tags !== undefined) {
      if (!Array.isArray(v.tags) || v.tags.some((t) => typeof t !== "string")) {
        err(`${path}.tags`, "expected array of strings");
      } else if (new Set(v.tags).size !== v.tags.length) {
        err(`${path}.tags`, "tags must be unique");
      }
    }
  }

  function mfMessage(v, path, { required = false } = {}) {
    if (v === undefined) {
      if (required) err(path, "is required");
      return;
    }
    if (!keys(v, "multiformatMessageString", path)) return;
    str(v.text, `${path}.text`, { required: true });
    str(v.markdown, `${path}.markdown`);
    propertyBag(v.properties, `${path}.properties`);
  }

  function message(v, path) {
    if (!keys(v, "message", path)) return;
    if (v.text === undefined && v.id === undefined) err(path, "needs text or id");
    str(v.text, `${path}.text`);
    str(v.markdown, `${path}.markdown`);
    str(v.id, `${path}.id`);
    if (v.arguments !== undefined && (!Array.isArray(v.arguments) || v.arguments.some((a) => typeof a !== "string"))) {
      err(`${path}.arguments`, "expected array of strings");
    }
    propertyBag(v.properties, `${path}.properties`);
  }

  function uriReference(v, path) {
    if (typeof v !== "string") {
      err(path, "expected uri-reference string");
      return;
    }
    // RFC 3986 uri-reference: no spaces, backslashes or control characters.
    if (/[\s\\\u0000-\u001f"<>^`{|}]/.test(v)) err(path, `not a valid uri-reference: ${JSON.stringify(v)}`);
  }

  function artifactLocation(v, path) {
    if (!keys(v, "artifactLocation", path)) return;
    if (v.uri !== undefined) uriReference(v.uri, `${path}.uri`);
    str(v.uriBaseId, `${path}.uriBaseId`);
    if (v.index !== undefined && !isInt(v.index, -1)) err(`${path}.index`, "expected integer >= -1");
    propertyBag(v.properties, `${path}.properties`);
  }

  function region(v, path) {
    if (!keys(v, "region", path)) return;
    for (const k of ["startLine", "startColumn", "endLine", "endColumn"]) {
      if (v[k] !== undefined && !isInt(v[k], 1)) err(`${path}.${k}`, "expected integer >= 1");
    }
    for (const k of ["charOffset", "byteOffset"]) {
      if (v[k] !== undefined && !isInt(v[k], -1)) err(`${path}.${k}`, "expected integer >= -1");
    }
    for (const k of ["charLength", "byteLength"]) {
      if (v[k] !== undefined && !isInt(v[k], 0)) err(`${path}.${k}`, "expected integer >= 0");
    }
    if (v.endLine !== undefined && v.startLine !== undefined && v.endLine < v.startLine) {
      err(`${path}.endLine`, "must not be before startLine");
    }
    if (v.snippet !== undefined && keys(v.snippet, "artifactContent", `${path}.snippet`)) {
      str(v.snippet.text, `${path}.snippet.text`);
    }
    if (v.message !== undefined) message(v.message, `${path}.message`);
    propertyBag(v.properties, `${path}.properties`);
  }

  function location(v, path) {
    if (!keys(v, "location", path)) return;
    if (v.id !== undefined && !isInt(v.id, -1)) err(`${path}.id`, "expected integer >= -1");
    if (v.physicalLocation !== undefined) {
      const p = v.physicalLocation;
      const pp = `${path}.physicalLocation`;
      if (keys(p, "physicalLocation", pp)) {
        if (p.address === undefined && p.artifactLocation === undefined) {
          err(pp, "needs address or artifactLocation");
        }
        if (p.artifactLocation !== undefined) artifactLocation(p.artifactLocation, `${pp}.artifactLocation`);
        if (p.region !== undefined) region(p.region, `${pp}.region`);
        propertyBag(p.properties, `${pp}.properties`);
      }
    }
    if (v.logicalLocations !== undefined) {
      if (!Array.isArray(v.logicalLocations)) {
        err(`${path}.logicalLocations`, "expected array");
      } else {
        v.logicalLocations.forEach((l, i) => {
          const lp = `${path}.logicalLocations[${i}]`;
          if (!keys(l, "logicalLocation", lp)) return;
          for (const k of ["name", "fullyQualifiedName", "decoratedName", "kind"]) str(l[k], `${lp}.${k}`);
          propertyBag(l.properties, `${lp}.properties`);
        });
      }
    }
    if (v.message !== undefined) message(v.message, `${path}.message`);
    propertyBag(v.properties, `${path}.properties`);
  }

  function stringMap(v, path) {
    if (v === undefined) return;
    if (!isObj(v)) {
      err(path, "expected object of strings");
      return;
    }
    for (const [k, val] of Object.entries(v)) {
      if (typeof val !== "string") err(`${path}.${k}`, "expected string");
    }
  }

  function rule(v, path) {
    if (!keys(v, "reportingDescriptor", path)) return;
    str(v.id, `${path}.id`, { required: true });
    str(v.name, `${path}.name`);
    mfMessage(v.shortDescription, `${path}.shortDescription`);
    mfMessage(v.fullDescription, `${path}.fullDescription`);
    mfMessage(v.help, `${path}.help`);
    if (v.helpUri !== undefined) uriReference(v.helpUri, `${path}.helpUri`);
    if (v.shortDescription?.text && v.shortDescription.text.length > 1024) {
      err(`${path}.shortDescription.text`, "GitHub limit: at most 1024 characters");
    }
    if (v.defaultConfiguration !== undefined) {
      const c = v.defaultConfiguration;
      const cp = `${path}.defaultConfiguration`;
      if (keys(c, "reportingConfiguration", cp)) {
        if (c.level !== undefined && !LEVELS.has(c.level)) err(`${cp}.level`, `invalid level "${c.level}"`);
        if (c.enabled !== undefined && typeof c.enabled !== "boolean") err(`${cp}.enabled`, "expected boolean");
        if (c.rank !== undefined && !(typeof c.rank === "number" && c.rank >= -1 && c.rank <= 100)) {
          err(`${cp}.rank`, "expected number -1..100");
        }
      }
    }
    propertyBag(v.properties, `${path}.properties`);
    const props = v.properties ?? {};
    if (props["security-severity"] !== undefined) {
      const s = props["security-severity"];
      const n = Number(s);
      if (typeof s !== "string" || !/^\d+(?:\.\d+)?$/.test(s) || n < 0 || n > 10) {
        err(`${path}.properties.security-severity`, "GitHub expects a numeric string 0.0-10.0");
      }
    }
    if (Array.isArray(props.tags) && props.tags.length > GITHUB_MAX_TAGS_PER_RULE) {
      err(`${path}.properties.tags`, `GitHub limit: at most ${GITHUB_MAX_TAGS_PER_RULE} tags`);
    }
  }

  function result(v, path, rules) {
    if (!keys(v, "result", path)) return;
    str(v.ruleId, `${path}.ruleId`);
    if (v.ruleIndex !== undefined) {
      if (!isInt(v.ruleIndex, -1)) {
        err(`${path}.ruleIndex`, "expected integer >= -1");
      } else if (v.ruleIndex >= 0) {
        const target = rules[v.ruleIndex];
        if (!target) err(`${path}.ruleIndex`, `points past the end of driver.rules (${v.ruleIndex})`);
        else if (v.ruleId !== undefined && target.id !== v.ruleId) {
          err(`${path}.ruleIndex`, `rules[${v.ruleIndex}].id is "${target.id}", not "${v.ruleId}"`);
        }
      }
    }
    if (v.ruleId === undefined && v.rule === undefined) {
      err(path, "GitHub requires ruleId (or rule) on every result");
    }
    if (v.kind !== undefined && !KINDS.has(v.kind)) err(`${path}.kind`, `invalid kind "${v.kind}"`);
    if (v.level !== undefined && !LEVELS.has(v.level)) err(`${path}.level`, `invalid level "${v.level}"`);
    if (v.baselineState !== undefined && !BASELINE_STATES.has(v.baselineState)) {
      err(`${path}.baselineState`, `invalid baselineState "${v.baselineState}"`);
    }
    if (v.message === undefined) err(`${path}.message`, "is required");
    else message(v.message, `${path}.message`);
    if (v.locations !== undefined) {
      if (!Array.isArray(v.locations)) err(`${path}.locations`, "expected array");
      else {
        if (v.locations.length > GITHUB_MAX_LOCATIONS_PER_RESULT) err(`${path}.locations`, "GitHub limit exceeded");
        v.locations.forEach((l, i) => location(l, `${path}.locations[${i}]`));
      }
    }
    stringMap(v.partialFingerprints, `${path}.partialFingerprints`);
    stringMap(v.fingerprints, `${path}.fingerprints`);
    if (v.occurrenceCount !== undefined && !isInt(v.occurrenceCount, 1)) {
      err(`${path}.occurrenceCount`, "expected integer >= 1");
    }
    propertyBag(v.properties, `${path}.properties`);
  }

  if (!keys(log, "sarifLog", "$")) return errors;
  if (log.version !== "2.1.0") err("$.version", `must be "2.1.0" (got ${JSON.stringify(log.version)})`);
  if (log.$schema !== undefined) uriReference(log.$schema, "$.$schema");
  if (!Array.isArray(log.runs)) {
    err("$.runs", "is required and must be an array");
    return errors;
  }
  log.runs.forEach((run, ri) => {
    const rp = `$.runs[${ri}]`;
    if (!keys(run, "run", rp)) return;
    if (!keys(run.tool, "tool", `${rp}.tool`)) return;
    const driver = run.tool.driver;
    const dp = `${rp}.tool.driver`;
    if (!keys(driver, "toolComponent", dp)) return;
    str(driver.name, `${dp}.name`, { required: true });
    str(driver.version, `${dp}.version`);
    str(driver.semanticVersion, `${dp}.semanticVersion`);
    if (driver.informationUri !== undefined) uriReference(driver.informationUri, `${dp}.informationUri`);
    const rules = driver.rules ?? [];
    if (!Array.isArray(rules)) {
      err(`${dp}.rules`, "expected array");
    } else {
      if (rules.length > GITHUB_MAX_RULES_PER_RUN) err(`${dp}.rules`, "GitHub limit exceeded");
      const ids = new Set();
      rules.forEach((r, i) => {
        rule(r, `${dp}.rules[${i}]`);
        if (ids.has(r?.id)) err(`${dp}.rules[${i}].id`, `duplicate rule id "${r.id}"`);
        ids.add(r?.id);
      });
    }
    if (run.invocations !== undefined) {
      if (!Array.isArray(run.invocations)) err(`${rp}.invocations`, "expected array");
      else {
        run.invocations.forEach((inv, ii) => {
          const ip = `${rp}.invocations[${ii}]`;
          if (!keys(inv, "invocation", ip)) return;
          if (typeof inv.executionSuccessful !== "boolean") err(`${ip}.executionSuccessful`, "is required (boolean)");
          for (const listName of ["toolExecutionNotifications", "toolConfigurationNotifications"]) {
            const list = inv[listName];
            if (list === undefined) continue;
            if (!Array.isArray(list)) {
              err(`${ip}.${listName}`, "expected array");
              continue;
            }
            list.forEach((n, ni) => {
              const np = `${ip}.${listName}[${ni}]`;
              if (!keys(n, "notification", np)) return;
              if (n.message === undefined) err(`${np}.message`, "is required");
              else message(n.message, `${np}.message`);
              if (n.level !== undefined && !LEVELS.has(n.level)) err(`${np}.level`, `invalid level "${n.level}"`);
              if (n.descriptor !== undefined && keys(n.descriptor, "reportingDescriptorReference", `${np}.descriptor`)) {
                str(n.descriptor.id, `${np}.descriptor.id`);
              }
              propertyBag(n.properties, `${np}.properties`);
            });
          }
          propertyBag(inv.properties, `${ip}.properties`);
        });
      }
    }
    if (run.columnKind !== undefined && !COLUMN_KINDS.has(run.columnKind)) {
      err(`${rp}.columnKind`, `invalid columnKind "${run.columnKind}"`);
    }
    if (run.results !== undefined && run.results !== null) {
      if (!Array.isArray(run.results)) err(`${rp}.results`, "expected array");
      else {
        if (run.results.length > GITHUB_MAX_RESULTS_PER_RUN) err(`${rp}.results`, "GitHub limit exceeded");
        run.results.forEach((r, i) => result(r, `${rp}.results[${i}]`, Array.isArray(rules) ? rules : []));
      }
    }
    propertyBag(run.properties, `${rp}.properties`);
  });
  propertyBag(log.properties, "$.properties");
  return errors;
}
