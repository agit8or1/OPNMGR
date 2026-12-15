// Validate a CycloneDX 1.5 JSON SBOM (scripts/ci/sbom.php) against the official CycloneDX JSON schema.
//
//   node scripts/ci/sbom_validate.mjs <sbom.cdx.json>
//
// The schemas in scripts/ci/cyclonedx/ are copied unmodified from CycloneDX/specification at tag 1.7.2
// (commit 349314a9d7671d7d2ca5b711a725f49a73979da6, schema/). bom-1.5.schema.json is byte-identical to the copy at
// tag 1.5.1; bom-1.5, spdx and jsf-0.82 match the copies in @cyclonedx/cyclonedx-library 10.5.1 apart from that
// library's ".SNAPSHOT" file names and a relaxed "$schema" enum. Their SHA-256 hashes are pinned below, so an edited
// schema stops the check instead of quietly validating against something else. The schemas are Apache-2.0
// (CycloneDX; their licence is scripts/ci/cyclonedx/LICENSE, copied from the same commit) and used by CI only.
//
// The schema's "meta:enum" keyword is an annotation (text for enum values) and is registered as such.
// Formats: date-time and uri (used by jsf-0.82) come from ajv-formats. The schema also uses "iri-reference" and "idn-email", which ajv-formats
// does not provide; they are checked here (an IRI reference may not contain whitespace or control characters; an
// e-mail needs one "@" between non-empty parts). Every other keyword is checked by ajv in its default strict mode,
// except strictTypes/strictTuples, which the published schema does not satisfy.
//
// Exit 0 = valid. Exit 1 = invalid (each error printed). Exit 2 = the check could not run (missing file, schema hash
// mismatch, or the validator accepted a document that must fail: a broken validator never reports success).
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';

const here = join(dirname(fileURLToPath(import.meta.url)), 'cyclonedx');
const PINNED = {
  'bom-1.5.schema.json': '2d956c1d05c092695457a91f3b5c57c749793c013ec224a0935807cfc8ae4480',
  'spdx.schema.json': '4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359',
  'jsf-0.82.schema.json': '8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae',
};

function fail(code, msg) {
  process.stderr.write(`sbom_validate: ${msg}\n`);
  process.exit(code);
}

const file = process.argv[2];
if (!file) {
  fail(2, 'usage: node scripts/ci/sbom_validate.mjs <sbom.cdx.json>');
}

const schemas = {};
for (const [name, sha] of Object.entries(PINNED)) {
  let raw;
  try {
    raw = readFileSync(join(here, name));
  } catch {
    fail(2, `schema ${name} is missing`);
  }
  const got = createHash('sha256').update(raw).digest('hex');
  if (got !== sha) {
    fail(2, `schema ${name} has SHA-256 ${got}, expected ${sha}`);
  }
  schemas[name] = JSON.parse(raw.toString('utf8'));
}

const ajv = new Ajv({ allErrors: true, strictTypes: false, strictTuples: false });
ajv.addVocabulary(['meta:enum']);   // CycloneDX annotation (descriptions of enum values); validates nothing
addFormats(ajv, ['date-time', 'uri']);
ajv.addFormat('iri-reference', (s) => typeof s === 'string' && ![...s].some((ch) => ch.codePointAt(0) <= 0x20 || ch.codePointAt(0) === 0x7f || /\s/u.test(ch)));
ajv.addFormat('idn-email', (s) => typeof s === 'string' && /^[^\s@]+@[^\s@]+$/u.test(s));
ajv.addSchema(schemas['spdx.schema.json'], 'spdx.schema.json');
ajv.addSchema(schemas['jsf-0.82.schema.json'], 'jsf-0.82.schema.json');
let validate;
try {
  validate = ajv.compile(schemas['bom-1.5.schema.json']);
} catch (e) {
  fail(2, `the CycloneDX schema does not compile: ${e.message}`);
}

let bom;
try {
  bom = JSON.parse(readFileSync(file, 'utf8'));
} catch (e) {
  fail(2, `cannot read ${file}: ${e.message}`);
}

// Self-test: documents that must be refused. If any passes, the validator is not doing its job.
const mustFail = [
  ['no bomFormat', (b) => { delete b.bomFormat; }],
  ['unknown licence id', (b) => { b.components = [{ type: 'library', name: 'x', licenses: [{ license: { id: 'NOT-A-LICENSE' } }] }]; }],
  ['unknown component type', (b) => { b.components = [{ type: 'gadget', name: 'x' }]; }],
  ['malformed timestamp', (b) => { b.metadata = { ...(b.metadata ?? {}), timestamp: 'yesterday' }; }],
];
for (const [what, mutate] of mustFail) {
  const copy = structuredClone(bom);
  mutate(copy);
  if (validate(copy)) {
    fail(2, `self-test failed: a document with ${what} was accepted`);
  }
}

if (bom.specVersion !== '1.5') {
  fail(1, `specVersion is ${JSON.stringify(bom.specVersion)}; this check validates CycloneDX 1.5`);
}
if (!validate(bom)) {
  for (const err of validate.errors) {
    const params = err.params ? JSON.stringify(err.params) : '';
    process.stderr.write(`  ${err.instancePath || '/'} ${err.message}${params && params.length <= 200 ? ' ' + params : ''}\n`);
  }
  fail(1, `${file} is not valid CycloneDX 1.5 (${validate.errors.length} errors)`);
}
const n = Array.isArray(bom.components) ? bom.components.length : 0;
process.stdout.write(`SBOM valid: CycloneDX ${bom.specVersion}, ${n} components (schema bom-1.5.schema.json, SHA-256 pinned)\n`);
