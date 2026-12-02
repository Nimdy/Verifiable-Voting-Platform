// Local transparency log of one election's board root. The file holds the root,
// the contest name, a signer-asserted time, and a Schnorr signature. It does
// not hold a ballot, a voter identity, or a private key. The host writes the
// validator key, so this witness is not an independent party. One local copy
// does not reveal a second conflicting history. Pass a head or a length that
// was pinned elsewhere to notice a dropped suffix. This is not a blockchain
// and it is not load-bearing.

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { AnchorLog, logHead, rootCommitment, verifyRootAnchored, type AnchorEntry } from '../../../reference/src/anchorlog.ts';
import type { Credential } from '../../../reference/src/credentials.ts';
import { issueCredential } from '../../../reference/src/credentials.ts';
import { G, inRange, mul, pointToHex } from '../../../reference/src/group.ts';

function loadValidator(anchorDir: string): Credential {
  mkdirSync(anchorDir, { recursive: true });
  const keyPath = path.join(anchorDir, 'validator.key');
  if (existsSync(keyPath)) {
    const text = readFileSync(keyPath, 'utf8').trim();
    if (!/^[1-9][0-9]*$/.test(text)) throw new Error('anchor validator key is malformed');
    const secret = BigInt(text);
    if (!inRange(secret) || secret === 0n) throw new Error('anchor validator key is malformed');
    return { secret, pub: mul(G, secret) };
  }
  const created = issueCredential();
  writeFileSync(keyPath, `${created.secret.toString(10)}\n`, { mode: 0o600 });
  chmodSync(keyPath, 0o600);
  return created;
}

/** Append the closed root once. A second call with the same root leaves the file. */
export function writeLocalAnchor(electionDir: string, contest: string, boardRoot: string, anchoredAt: string): { head: string; validatorPub: string } {
  if (!/^[0-9a-f]{64}$/.test(boardRoot)) throw new Error('board root must be 32-byte hex');
  if (!anchoredAt) throw new Error('anchor time is missing');
  const anchorDir = path.join(electionDir, 'anchor');
  const validator = loadValidator(anchorDir);
  const validatorPub = pointToHex(validator.pub);
  const logPath = path.join(anchorDir, 'log.json');
  if (existsSync(logPath)) {
    const entries = JSON.parse(readFileSync(logPath, 'utf8')) as AnchorEntry[];
    const verdict = verifyRootAnchored(entries, boardRoot, { validators: [validatorPub] });
    if (!verdict.ok) throw new Error('anchor log does not match this board root');
    return { head: logHead(entries), validatorPub };
  }
  const log = new AnchorLog();
  log.append(rootCommitment(contest, boardRoot, anchoredAt), validator);
  const entries = log.entries();
  const verdict = verifyRootAnchored(entries, boardRoot, { validators: [validatorPub], expectLength: entries.length, expectHead: log.head() });
  if (!verdict.ok) throw new Error('anchor log failed its own check');
  writeFileSync(logPath, `${JSON.stringify(entries)}\n`, { mode: 0o644 });
  return { head: log.head(), validatorPub };
}
