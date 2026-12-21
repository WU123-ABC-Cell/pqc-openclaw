// Shared read-only checks for the private lab observer and archiver.
import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual as equal } from "node:util";
import { check, hash, key } from "../migration/journal.mjs";

const stat = (p) => fs.lstatSync(p, { bigint: true, throwIfNoEntry: false });
const home = process.env.HOME ?? "";
const root = path.join(home, "extensions");
const records = path.join(home, "records");

function directory(p) {
  const st = stat(p);
  check(st?.isDirectory() && st.uid === BigInt(process.getuid()) && (st.mode & 63n) === 0n);
  return key(st);
}

function read(p) {
  const st = stat(p);
  check(st?.isFile() && st.nlink === 1n && st.uid === BigInt(process.getuid()));
  check((st.mode & 511n) === 384n && st.size > 0n && st.size <= 8192n);
  const fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    check(key(fs.fstatSync(fd, { bigint: true })) === key(st));
    const bytes = fs.readFileSync(fd);
    check(BigInt(bytes.length) === st.size);
    const text = bytes.toString("utf8");
    return { key: key(st), digest: hash(bytes), text, data: JSON.parse(text) };
  } finally {
    fs.closeSync(fd);
  }
}

function pair(value) {
  check(Array.isArray(value) && value.length === 2 && value.every(Number.isSafeInteger));
  return value.join(":");
}

export { stat, home, root, directory, read, pair };

export function evidence(owner, ticket, journal, counts) {
  const { id, base, history } = owner;
  owner.confirm();
  const box = path.join(history, "interrupted-" + ticket);
  const dirs = { root, records, slot: base, history, box };
  const keys = Object.fromEntries(Object.entries(dirs).map(([k, p]) => [k, directory(p)]));
  for (const name of [
    ".dependency-running",
    ".dependency-ready-" + id,
    ".dependency-failed-" + id,
  ]) {
    check(!stat(path.join(records, name)));
  }
  check(equal(fs.readdirSync(box).toSorted(), ["accepted", "settled.json"]));

  const receipt = read(path.join(box, "settled.json"));
  const { proof, digest } = receipt.data;
  check(proof.version === 2 && proof.state === "npm-complete");
  check(proof.ticket === ticket && proof.plugin === id && hash(JSON.stringify(proof)) === digest);
  check(JSON.stringify({ digest, proof }) === receipt.text);
  for (const [k, v] of Object.entries(keys)) {
    check(pair(proof[k]) === v);
  }
  check(proof.owner === read(path.join(base, "owner.json")).digest);
  const marker = read(path.join(box, "accepted"));
  check(pair(proof.marker[0]) === marker.key && proof.marker[1] === marker.digest);
  check(
    marker.data.version === 2 &&
      marker.data.ticket === ticket &&
      pair(marker.data.root) === keys.root,
  );
  check(directory(journal) === pair(proof.journal[0]));
  const files = fs.readdirSync(journal).toSorted();
  check(counts.includes(files.length));
  const frames = files.map((name, i) => {
    check(name === i + ".json");
    const frame = read(path.join(journal, name));
    check(frame.text === JSON.stringify({ data: frame.data.data, digest: frame.data.digest }));
    return [frame.key, frame.digest];
  });
  check(frames[0][1] === proof.frame);

  return { proof, frames, keys, receipt, marker };
}
