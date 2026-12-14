import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createHash, generateKeyPairSync, sign, webcrypto } from "node:crypto";
import test from "node:test";
import vm from "node:vm";

const html = await readFile(new URL("../reader.html", import.meta.url), "utf8");
const engine = html.split('<script id="engine">')[1].split("</script>")[0];
const api = vm.runInNewContext(engine + "\n;({spec,issue,seal,review,enroll,previous,canonical,csv,sourceHash})", {
  crypto: webcrypto,
  TextEncoder,
  TextDecoder,
  Uint8Array,
  atob,
  btoa,
});
const source = await readFile(new URL("../runner/evidence.py", import.meta.url));
const sha = (x) => createHash("sha256").update(x).digest("hex");
const pem = (pair) => pair.publicKey.export({ type: "spki", format: "pem" });
const envelope = await api.enroll("synthetic test fixture only");
const start = Date.UTC(2026, 0, 1, 12),
  now = start + 2000,
  at = new Date(now).toISOString();
async function request(kind, target, roster, sourceKey = "", count = 1) {
  return api.issue(
    { client: "Example", approved: "Reviewer", cert: envelope.cert, procedure: api.spec(kind), target, sourceKey },
    "Test control",
    "Selected population",
    roster,
    start,
    60,
    count,
  );
}
async function pack(h, files, index = 0) {
  return api.seal(
    h.request,
    index,
    files.map((f) => Buffer.from(f)),
    envelope,
    "synthetic test fixture only",
    at,
  );
}
const employee = "employee_id,terminated_at\na,2025-12-30T12:00:00Z\nb,2025-12-30T12:00:00Z\n";
const access = "employee_id,status,revoked_at,observed_at\n";
const prompt = "a,revoked,2025-12-30T13:00:00Z," + at + "\n";
const late = "b,revoked,2026-01-01T10:00:00Z," + at + "\n";
const active = "b,active,," + at + "\n";
const people = () => request("departures", { systems: ["Directory", "GitHub"], hours: 24 }, employee);
test("HR cross-check retains late and active accounts alongside gaps", async () => {
  const h = await people();
  const p = await pack(h, [employee, access + prompt + late, access + active]);
  const { rows } = await api.review(h, [p], now);
  assert.equal(rows.find((r) => r.id === "a · Directory").state, "Met");
  assert.equal(rows.find((r) => r.id === "a · GitHub").state, "Gap");
  assert.ok(rows.filter((r) => r.id.startsWith("b ·")).every((r) => r.state === "Exception"));
  await assert.rejects(api.review(h, [p, p], now), /Duplicate response/);
  await assert.rejects(api.review(await people(), [p], now), /another request/);
  p.payload.files.reverse();
  await assert.rejects(api.review(h, [p], now), /signature failed/);
  assert.match(api.csv([{ window: 1, id: "=formula", detail: "value", state: "Gap" }]), /"'=formula"/);
});
test("revocation a microsecond after the deadline is late", async () => {
  const h = await people();
  const edge = access + prompt + late.replace("2026-01-01T10:00:00Z", "2025-12-31T12:00:00.000001Z");
  const { rows } = await api.review(h, [await pack(h, [employee, edge, edge])], now);
  assert.equal(rows.find((r) => r.id === "b · Directory").state, "Exception");
});
test("missing employees, duplicates, changed plan and missing observations", async () => {
  const h = await people();
  const { rows } = await api.review(h, [], start + 86400000);
  assert.equal(rows[0].detail, "Missing observation");
  const p = await pack(h, [employee, access + prompt + prompt, access]);
  await assert.rejects(api.review(h, [p], now), /duplicate employee/);
  h.plan.procedure.version++;
  await assert.rejects(api.review(h, [p], now), /Procedure changed/);
});
test("GitHub verifies DSSE, detects both differences and unknown visibility", async () => {
  const kp = generateKeyPairSync("ed25519"),
    members = "client/a\nclient/c\n",
    digest = sha(members);
  const h = await request("github", { org: "client" }, "client/a\nclient/b", pem(kp));
  const type = "application/vnd.in-toto+json";
  const data = Buffer.from(
    api.canonical({
      _type: "https://in-toto.io/Statement/v1",
      predicateType: "https://witness.dev/census/v1",
      subject: [{ name: "github:org/client/repositories", digest: { sha256: digest } }],
      predicate: {
        source: { kind: "github", scope: "org:client" },
        population: "repositories",
        observed_at: at,
        complete: true,
        traversal_complete: true,
        coverage: "unknown",
        members_digest: digest,
        count: 2,
      },
    }),
  );
  const sig = sign(
    null,
    Buffer.concat([Buffer.from("DSSEv1 " + type.length + " " + type + " " + data.length + " "), data]),
    kp.privateKey,
  );
  const encoded = JSON.stringify({
    payloadType: type,
    payload: data.toString("base64"),
    signatures: [{ sig: sig.toString("base64") }],
  });
  const { rows } = await api.review(h, [await pack(h, [encoded, members])], now);
  assert.equal(rows.find((r) => r.id === "client/b").detail, "Only in approved list");
  assert.equal(rows.find((r) => r.id === "client/c").detail, "Only in census");
  assert.equal(rows.find((r) => r.id === "client").state, "Gap");
  await assert.rejects(api.review(h, [await pack(h, [encoded, "client/a\nclient/b\n"])], now), /digest changed/);
});
test("AWS receipt binds reviewed collector, key, version, nonce, scope and window", async () => {
  assert.equal(api.sourceHash, sha(source));
  const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const target = {
    account: "111111111111",
    function: "arn:aws:lambda:us-east-1:111111111111:function:example:1",
    key: "arn:aws:kms:us-east-1:111111111111:key/example",
  };
  const scope = { "us-east-1": ["vpc-12345678"] },
    h = await request("aws", target, JSON.stringify(scope), pem(kp), 2);
  const body = {
    ...target,
    procedure: "aws.default-group.empty/v1",
    source: sha(source),
    request: "example",
    nonce: h.request.slots[0].nonce,
    start: at,
    end: at,
    regions: Object.keys(scope),
    observations: [
      {
        region: "us-east-1",
        vpcs: scope["us-east-1"],
        complete: true,
        groups: [{ vpc: "vpc-12345678", id: "sg-example", IpPermissions: 1, IpPermissionsEgress: 0 }],
      },
    ],
  };
  function signed(b) {
    return api.canonical({
      body: b,
      signature: sign("sha256", Buffer.from(api.canonical(b)), kp.privateKey).toString("base64"),
    });
  }
  const original = signed(body);
  const { rows } = await api.review(h, [await pack(h, [original])], now);
  assert.equal(rows[0].state, "Exception");
  assert.equal(rows[1].state, "Gap");
  const policy = { ...target, slots: [{ ...h.request.slots[0], scope }] };
  const check = (text) => api.previous(policy, pem(kp), [text], now);
  assert.equal((await check(original)).rows[0].state, "Exception");
  await assert.rejects(check(original.replace('"IpPermissions":1', '"IpPermissions":0')), /signature/);
  await assert.rejects(check(signed({ ...body, source: "changed" })), /source/);
  await assert.rejects(check(signed({ ...body, end: new Date(start + 86400000).toISOString() })), /window/);
  await assert.rejects(api.review(h, [await pack(h, [original], 1)], now), /challenge/);
  policy.slots[0].scope = { "us-east-1": [] };
  assert.ok((await check(original)).rows.some((r) => r.state === "Gap"));
});
