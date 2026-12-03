import { useEffect, useState } from 'react';
import { authorityPath, fetchJson as api, paths, type Election } from './api';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { sha256 } from '@noble/hashes/sha256';
import { audit, auditRanking, buildCastWasm, buildRankedCastWasm, freshCredential, governanceSignature } from './ballot';


const NAV = ['Elections', 'Administration', 'Voting', 'Trustees', 'Verification', 'Bulletin', 'Paper', 'Adversary', 'Research', 'System'] as const;
type Tab = (typeof NAV)[number];

interface LocalVoter { voterId: string; token: string; secret: string; pub: string }

export default function App() {
  const [tab, setTab] = useState<Tab>('Elections');
  const [elections, setElections] = useState<Election[]>([]);
  const [id, setId] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const selected = elections.find((e) => e.id === id) ?? null;

  const refresh = async () => {
    const list = await api<Election[]>('/api/elections');
    setElections(list);
  };
  useEffect(() => { refresh().catch((e) => setError(String(e.message ?? e))); }, []);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setError(null); setInfo(null);
    try { await fn(); await refresh(); }
    catch (err) { setError(err instanceof Error ? err.message : String(err)); }
    finally { setBusy(false); }
  };

  return (
    <div className="min-h-screen md:grid md:grid-cols-[220px_1fr]">
      <nav className="border-b border-line bg-surface p-3 md:border-b-0 md:border-r" aria-label="Workspaces">
        <p className="px-2 text-xs font-medium tracking-wide text-accent">VVP</p>
        <p className="px-2 pb-3 text-sm text-ink">Verifiable Voting</p>
        <div className="flex gap-2 overflow-x-auto md:flex-col">
          {NAV.map((name) => (
            <button key={name} className={`rounded px-3 py-2 text-left text-sm ${tab === name ? 'bg-accent-strong text-white' : 'text-ink-muted hover:bg-surface-2'}`} onClick={() => setTab(name)}>
              {name}
            </button>
          ))}
        </div>
      </nav>
      <main className="mx-auto w-full max-w-3xl p-4">
        <p className="mb-4 rounded border border-warn/40 bg-surface px-3 py-2 text-sm text-warn">
          Profile vvp-ristretto-1. Digital ballots are not software-independent and this system is not for binding government elections.
        </p>
        {error && <p role="alert" className="mb-3 rounded border border-fail/40 bg-surface px-3 py-2 text-sm text-fail">{error}</p>}
        {info && <p className="mb-3 break-all rounded border border-pass/40 bg-surface px-3 py-2 text-sm text-pass">{info}</p>}
        {busy && <p className="mb-3 text-sm text-ink-faint">Working…</p>}
        {tab === 'Elections' && <Elections onCreate={(body) => run(async () => {
          const record = body as { contest?: string };
          const contest = record.contest?.trim() ?? '';
          if (!contest) throw new Error('contest name cannot be blank');
          const created = await api<Election>(authorityPath('coordinator', '/api/elections'), { method: 'POST', body: JSON.stringify({ ...record, contest }) });
          setId(created.id);
          setInfo(`Created ${created.id}`);
        })} />}
        {tab === 'Administration' && <Admin election={selected} ids={elections.map((e) => e.id)} id={id} setId={setId} run={run} />}
        {tab === 'Voting' && <Vote election={selected} run={run} setInfo={setInfo} />}
        {tab === 'Trustees' && <Trustees election={selected} run={run} setInfo={setInfo} />}
        {tab === 'Verification' && <Verify election={selected} />}
        {tab === 'Bulletin' && <Board election={selected} />}
        {tab === 'Paper' && <Paper election={selected} run={run} />}
        {tab === 'Adversary' && <Adversary />}
        {tab === 'Research' && <Research />}
        {tab === 'System' && <System />}
      </main>
    </div>
  );
}

function Elections({ onCreate }: { onCreate: (b: object) => void }) {
  const [contest, setContest] = useState('Club chair');
  const [candidates, setCandidates] = useState('Ada, Grace');
  const [trustees, setTrustees] = useState(3);
  const [threshold, setThreshold] = useState(2);
  const [profile, setProfile] = useState('society');
  const [method, setMethod] = useState<'plurality' | 'borda'>('plurality');
  const [hierarchical, setHierarchical] = useState(false);
  return (
    <form className="space-y-3" onSubmit={(e) => {
      e.preventDefault();
      if (hierarchical) {
        onCreate({
          contest: contest.trim(),
          trustees,
          threshold,
          profile: 'society',
          spec: {
            title: contest.trim(),
            contests: [
              { id: 'officers', title: 'Officers', tags: ['club'] },
              { id: 'chair', title: 'Chair', tags: ['officers'], parent: 'officers', candidates: ['Ada', 'Grace'] },
              { id: 'budget', title: 'Budget', tags: ['officers'], parent: 'officers', candidates: ['Spend', 'Save'] },
            ],
          },
        });
        return;
      }
      onCreate({
        contest,
        candidates: candidates.split(',').map((s) => s.trim()).filter(Boolean),
        trustees,
        threshold,
        profile: method === 'borda' ? 'society' : profile,
        method: hierarchical ? 'plurality' : method,
      });
    }}>
      <h1 className="text-xl">Elections</h1>
      <label className="block text-sm">Contest<input className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" value={contest} onChange={(e) => setContest(e.target.value)} /></label>
      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" className="mt-1" checked={hierarchical} onChange={(e) => { setHierarchical(e.target.checked); if (e.target.checked) { setProfile('society'); setMethod('plurality'); } }} />
        <span>Two-contest club ballot. Chair is Ada or Grace. Budget is Spend or Save. One credential votes once in each contest. The candidate box is not used.</span>
      </label>
      <label className="block text-sm">Candidates, comma-separated<input className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" value={candidates} onChange={(e) => setCandidates(e.target.value)} disabled={hierarchical} /></label>
      <div className="flex gap-3">
        <label className="text-sm">Trustees<input className="mt-1 block w-24 rounded border border-line bg-surface-2 px-3 py-2" type="number" min={1} value={trustees} onChange={(e) => setTrustees(Number(e.target.value))} /></label>
        <label className="text-sm">Threshold<input className="mt-1 block w-24 rounded border border-line bg-surface-2 px-3 py-2" type="number" min={1} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} /></label>
      </div>
      <label className="block text-sm">Counting
        <select className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" value={hierarchical ? 'plurality' : method} onChange={(e) => setMethod(e.target.value as 'plurality' | 'borda')} disabled={hierarchical}>
          <option value="plurality">select candidates (secret)</option>
          <option value="borda">strict ranking, Borda count (secret)</option>
        </select>
      </label>
      <p className="text-xs text-ink-faint">Instant-runoff stays in the reference mixnet. It publishes the anonymized rankings, so this host does not offer it.</p>
      <label className="block text-sm">Profile
        <select className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" value={hierarchical || method === 'borda' ? 'society' : profile} onChange={(e) => setProfile(e.target.value)} disabled={hierarchical || method === 'borda'}>
          <option value="society">society (secret ballot)</option>
          <option value="governance">governance (public choice)</option>
          <option value="polling-place">polling-place (paper is the record)</option>
        </select>
      </label>
      <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white" type="submit">Create election</button>
    </form>
  );
}

function Admin({ election, ids, id, setId, run }: { election: Election | null; ids: string[]; id: string; setId: (s: string) => void; run: (fn: () => Promise<void>) => Promise<void> }) {
  const [roster, setRoster] = useState('ada\ngrace');
  const [tokens, setTokens] = useState<{ voterId: string; pickupToken: string }[]>([]);
  if (!ids.length) return <div className="space-y-3"><h1 className="text-xl">Administration</h1><p className="text-ink-muted">No elections yet. Create one first.</p></div>;
  return (
    <div className="space-y-3">
      <h1 className="text-xl">Administration</h1>
      <p className="text-sm text-ink-muted">Enrollment, casting, and tally run in separate processes on this host and share the kernel.</p>
      <label className="block text-sm">Election
        <select className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" value={id} onChange={(e) => setId(e.target.value)}>
          <option value="">Select</option>
          {ids.map((x) => <option key={x} value={x}>{x}</option>)}
        </select>
      </label>
      {election && <p className="font-mono text-sm text-ink-muted">Phase {election.phase}. Next: {election.nextPhase ?? 'none'}. Ballots recorded: {election.numBallots}.</p>}
      {election?.leaves && <ul className="text-sm text-ink-muted">{election.leaves.map((leaf) => <li key={leaf.id}>{leaf.title}: {leaf.candidates.join(', ')} · accepted {leaf.numBallots}</li>)}</ul>}
      {election?.nextPhase && <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white" onClick={() => run(async () => {
        const next = election.nextPhase;
        if (!next) return;
        if (next === 'opening') await api(authorityPath('registrar', `/api/elections/${election.id}/freeze`), { method: 'POST', body: '{}' });
        await api(authorityPath('coordinator', `/api/elections/${election.id}/transition`), { method: 'POST', body: JSON.stringify({ to: next }) });
        if (next === 'closed') await api(authorityPath('cast', `/api/elections/${election.id}/checkpoint`), { method: 'POST', body: '{}' });
      })}>Advance to {election.nextPhase}</button>}
      <label className="block text-sm">Voter ids, one per line
        <textarea className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" rows={4} value={roster} onChange={(e) => setRoster(e.target.value)} />
      </label>
      <button className="rounded border border-line px-4 py-2 text-sm" onClick={() => run(async () => {
        if (!election) throw new Error('select an election');
        const issued = await api<{ voterId: string; pickupToken: string }[]>(authorityPath('registrar', `/api/elections/${election.id}/roster`), { method: 'POST', body: JSON.stringify({ voterIds: roster.split(/\s+/).filter(Boolean) }) });
        setTokens(issued);
      })}>Issue pickup tokens</button>
      {tokens.length > 0 && <ul className="space-y-1 font-mono text-xs text-ink-muted">{tokens.map((t) => <li key={t.voterId}>{t.voterId} {t.pickupToken}</li>)}</ul>}
      <p className="text-xs text-ink-faint">Pickup tokens are shown once. The registrar stores only a hash, and it never receives the voter's secret.</p>
    </div>
  );
}

function rememberAcceptance(electionId: string, hash: string, sentence: string): string {
  try { sessionStorage.setItem(`vvp-acceptance:${electionId}`, hash); } catch { /* private mode */ }
  return sentence;
}

function credKey(electionId: string, voterId: string): string {
  return `vvp-cred:${electionId}:${voterId}`;
}

function readStored(electionId: string): Record<string, LocalVoter> {
  const out: Record<string, LocalVoter> = {};
  try {
    for (let i = 0; i < sessionStorage.length; i++) {
      const key = sessionStorage.key(i);
      if (!key?.startsWith(`vvp-cred:${electionId}:`)) continue;
      const parsed = JSON.parse(sessionStorage.getItem(key) ?? '') as LocalVoter;
      if (parsed?.voterId && parsed.secret && parsed.pub) out[parsed.voterId] = parsed;
    }
  } catch { /* private mode */ }
  return out;
}

function Vote({ election, run, setInfo }: { election: Election | null; run: (fn: () => Promise<void>) => Promise<void>; setInfo: (s: string) => void }) {
  const [voterId, setVoterId] = useState('ada');
  const [token, setToken] = useState('');
  const [held, setHeld] = useState<Record<string, LocalVoter>>({});
  const [engine, setEngine] = useState('Rust/WASM engine has not been checked.');
  useEffect(() => {
    if (!election) return;
    setHeld(readStored(election.id));
  }, [election?.id]);
  useEffect(() => {
    let cancelled = false;
    import('./wasm-crypto')
      .then((mod) => mod.loadWasmEngine())
      .then((report) => {
        if (!cancelled) setEngine(`Rust/WASM ${report.profile} loaded. Fixture hash ${report.hashBallotBitGH.slice(0, 16)}… Bit proofs and the exactly-one sum proof run in that module.`);
      })
      .catch((err: unknown) => {
        if (!cancelled) setEngine(`Rust/WASM failed closed: ${err instanceof Error ? err.message : String(err)}`);
      });
    return () => { cancelled = true; };
  }, []);
  if (!election) return <div className="space-y-3"><h1 className="text-xl">Voting</h1><p className="text-ink-muted">Select an election under Administration.</p></div>;
  const active = held[voterId] ?? null;
  return (
    <div className="space-y-3">
      <h1 className="text-xl">Voting</h1>
      <p className="text-sm text-ink-muted">{election.contest} · {election.phase} · {election.profile}{election.method === 'borda' ? ' · Borda ranking' : ''}</p>
      <p className="text-sm text-ink-muted">{engine}</p>
      <label className="block text-sm">Voter id<input className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" value={voterId} onChange={(e) => setVoterId(e.target.value)} /></label>
      <label className="block text-sm">Pickup token<input className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2 font-mono" value={token} onChange={(e) => setToken(e.target.value)} /></label>
      <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white" onClick={() => run(async () => {
        const cred = freshCredential();
        const pub = (await import('@engine')).pointToHex(cred.pub);
        await api(authorityPath('registrar', `/api/elections/${election.id}/claim`), { method: 'POST', body: JSON.stringify({ voterId, pickupToken: token, credentialPub: pub }) });
        const row = { voterId, token, secret: cred.secret.toString(), pub };
        try { sessionStorage.setItem(credKey(election.id, voterId), JSON.stringify(row)); } catch { /* private mode */ }
        setHeld((prev) => ({ ...prev, [voterId]: row }));
        setInfo('Credential created in this browser. The secret was not sent to the host.');
      })}>Create credential and claim</button>
      {Object.keys(held).length > 0 && <ul className="font-mono text-xs text-ink-faint">{Object.values(held).map((row) => <li key={row.voterId}>{row.voterId} {row.pub.slice(0, 24)}…</li>)}</ul>}
      {election.method === 'borda' ? (
        <RankedBallot election={election} active={active} run={run} setInfo={setInfo} />
      ) : election.leaves && election.leaves.length > 0 ? election.leaves.map((leaf) => (
        <section key={leaf.id} className="space-y-2 rounded border border-line p-3">
          <h2 className="text-base">{leaf.title}</h2>
          <p className="text-xs text-ink-faint">Accepted {leaf.numBallots}. {leaf.boardRoot ? `Published root ${leaf.boardRoot.slice(0, 16)}…` : 'Not on the public log yet.'}</p>
          <div className="flex flex-wrap gap-2">
            {leaf.candidates.map((name, choice) => (
              <button key={name} className="rounded border border-line bg-surface-2 px-4 py-3 text-sm" onClick={() => run(async () => {
                if (!active) throw new Error('claim a credential in this browser first');
                const cred = { secret: BigInt(active.secret), pub: (await import('@engine')).pointFromHex(active.pub) };
                const built = await buildCastWasm({
                  contest: leaf.id,
                  contestId: leaf.id,
                  candidates: leaf.candidates,
                  publicKey: election.publicKey,
                  selectionLimit: leaf.selectionLimit,
                }, cred, choice);
                const accepted = await api<{ acceptance?: { hash: string } }>(authorityPath('cast', `/api/elections/${election.id}/cast`), { method: 'POST', body: JSON.stringify(built.body) });
                const hash = accepted.acceptance?.hash;
                setInfo(hash
                  ? rememberAcceptance(election.id, hash, `${leaf.title}: encrypted ballot accepted. Signed acceptance ${hash} does not reveal the choice. It is not on the public log until close. The same credential can still vote in another contest.`)
                  : `${leaf.title}: encrypted ballot accepted. Ballot id ${built.id.slice(0, 16)}…`);
              })}>Vote {name}</button>
            ))}
          </div>
        </section>
      )) : <div className="flex flex-wrap gap-2">
        {election.candidates.map((name, choice) => (
          <button key={name} className="rounded border border-line bg-surface-2 px-4 py-3 text-sm" onClick={() => run(async () => {
            if (!active) throw new Error('claim a credential in this browser first');
            const cred = { secret: BigInt(active.secret), pub: (await import('@engine')).pointFromHex(active.pub) };
            if (election.profile === 'governance') {
              const sig = governanceSignature(election.id, election.contest, choice, cred);
              await api(authorityPath('cast', `/api/elections/${election.id}/governance-cast`), { method: 'POST', body: JSON.stringify({ voterId: active.voterId, choice, ...sig }) });
              setInfo(`Public governance vote for ${name} was signed and accepted. This profile reveals the choice.`);
              return;
            }
            const built = await buildCastWasm(election, cred, choice);
            const accepted = await api<{ acceptance?: { hash: string } }>(authorityPath('cast', `/api/elections/${election.id}/cast`), { method: 'POST', body: JSON.stringify(built.body) });
            const hash = accepted.acceptance?.hash;
            setInfo(hash
              ? rememberAcceptance(election.id, hash, `Encrypted ballot accepted. The host did not receive the choice. Signed acceptance ${hash} is evidence the ballot was accepted. It does not reveal the choice. Accepted ballots are published at close, ordered by credential. Check this hash on the bulletin.`)
              : `Encrypted ballot accepted. The host did not receive the choice. Ballot id ${built.id.slice(0, 16)}…`);
          })}>Vote {name}</button>
        ))}
      </div>}
      {election.profile !== 'governance' && election.method !== 'borda' && !election.leaves && <button className="rounded border border-line px-4 py-2 text-sm" onClick={() => run(async () => {
        if (!active) throw new Error('claim a credential in this browser first');
        const cred = { secret: BigInt(active.secret), pub: (await import('@engine')).pointFromHex(active.pub) };
        const built = await buildCastWasm(election, cred, 0);
        const honest = audit(election, built.selection, built.randomness, 0);
        const lied = audit(election, built.selection, built.randomness, 1);
        await api(authorityPath('cast', `/api/elections/${election.id}/spoil`), { method: 'POST', body: JSON.stringify({ ballotId: built.id }) });
        setInfo(`Challenge of a ballot encrypted as ${election.candidates[0]}: honest audit ${honest}, lied claim ${lied}. That ballot id is now spoiled and cannot be cast.`);
      })}>Challenge a ballot for {election.candidates[0]}</button>}
    </div>
  );
}

function RankedBallot({ election, active, run, setInfo }: {
  election: Election;
  active: LocalVoter | null;
  run: (fn: () => Promise<void>) => Promise<void>;
  setInfo: (s: string) => void;
}) {
  const [order, setOrder] = useState(election.candidates);
  useEffect(() => { setOrder(election.candidates); }, [election.id]);
  function move(index: number, direction: -1 | 1) {
    const next = index + direction;
    if (next < 0 || next >= order.length) return;
    const copy = order.slice();
    const [item] = copy.splice(index, 1);
    copy.splice(next, 0, item!);
    setOrder(copy);
  }
  const ranking = election.candidates.map((name) => order.indexOf(name));
  return (
    <section className="space-y-3 rounded border border-line p-3">
      <h2 className="text-base">Rank the candidates</h2>
      <p className="text-xs text-ink-faint">Place 1 is the first preference. Each matrix bit and each row and column sum proof is Rust/WASM. The host receives the matrix, not this order. Borda gives {Math.max(election.candidates.length - 1, 0)} points to first place and 0 to last. This is not instant-runoff.</p>
      <ol className="space-y-2">
        {order.map((name, index) => (
          <li key={name} className="flex flex-wrap items-center gap-2">
            <span className="w-6 text-sm text-ink-muted">{index + 1}</span>
            <span className="min-w-24 flex-1 text-sm">{name}</span>
            <button type="button" className="rounded border border-line px-3 py-2 text-sm" aria-label={`Move ${name} up`} disabled={index === 0} onClick={() => move(index, -1)}>Up</button>
            <button type="button" className="rounded border border-line px-3 py-2 text-sm" aria-label={`Move ${name} down`} disabled={index === order.length - 1} onClick={() => move(index, 1)}>Down</button>
          </li>
        ))}
      </ol>
      <div className="flex flex-wrap gap-2">
        <button type="button" className="rounded bg-accent-strong px-4 py-2 text-sm text-white" onClick={() => run(async () => {
          if (!active) throw new Error('claim a credential in this browser first');
          const cred = { secret: BigInt(active.secret), pub: (await import('@engine')).pointFromHex(active.pub) };
          const built = await buildRankedCastWasm(election, cred, ranking);
          if ('ranking' in built.body) throw new Error('the cast body included the ranking');
          const accepted = await api<{ acceptance?: { hash: string } }>(authorityPath('cast', `/api/elections/${election.id}/cast`), { method: 'POST', body: JSON.stringify(built.body) });
          const hash = accepted.acceptance?.hash;
          setInfo(hash
            ? rememberAcceptance(election.id, hash, `Encrypted ranking accepted. Signed acceptance ${hash} does not reveal the order. Accepted ballots are published at close, ordered by credential. Check this hash on the bulletin.`)
            : `Encrypted ranking accepted. Ballot id ${built.id.slice(0, 16)}…`);
        })}>Submit ranking</button>
        <button type="button" className="rounded border border-line px-4 py-2 text-sm" onClick={() => run(async () => {
          if (!active) throw new Error('claim a credential in this browser first');
          const cred = { secret: BigInt(active.secret), pub: (await import('@engine')).pointFromHex(active.pub) };
          const built = await buildRankedCastWasm(election, cred, ranking);
          const honest = auditRanking(election, built.ballot, built.randomness, ranking);
          const altered = ranking.map((rank) => (rank + 1) % election.candidates.length);
          const lied = auditRanking(election, built.ballot, built.randomness, altered);
          await api(authorityPath('cast', `/api/elections/${election.id}/spoil`), { method: 'POST', body: JSON.stringify({ ballotId: built.id }) });
          setInfo(`Challenge of the displayed ranking: honest audit ${honest}, shifted ranking ${lied}. That ballot id is spoiled and cannot be cast.`);
        })}>Challenge this ranking</button>
      </div>
    </section>
  );
}

function Trustees({ election, run, setInfo }: { election: Election | null; run: (fn: () => Promise<void>) => Promise<void>; setInfo: (s: string) => void }) {
  const [rows, setRows] = useState<{ index: number; verificationKey: string }[]>([]);
  useEffect(() => {
    if (!election) return;
    api<{ index: number; verificationKey: string }[]>(`/api/elections/${election.id}/trustees`).then(setRows).catch(() => setRows([]));
  }, [election?.id]);
  if (!election) return <div className="space-y-3"><h1 className="text-xl">Trustees</h1><p className="text-ink-muted">Select an election under Administration.</p></div>;
  return (
    <div className="space-y-3">
      <h1 className="text-xl">Trustees</h1>
      <p className="text-sm text-ink-muted">Public verification keys only. Shares stay in the trustee store. Threshold {election.threshold} of {election.trustees}.</p>
      <ul className="space-y-1 font-mono text-xs text-ink-muted">{rows.map((r) => <li key={r.index}>#{r.index} {r.verificationKey.slice(0, 32)}…</li>)}</ul>
      {rows.length === 0 && <p className="text-sm text-ink-faint">No trustee keys loaded.</p>}
      <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white disabled:opacity-40" disabled={election.phase !== 'tallying' && election.phase !== 'published'} onClick={() => run(async () => {
        const tallyPath = election.profile === 'governance' ? 'governance-tally' : 'tally';
        const tally = await api<{ results: number[]; contests?: { title: string; results: number[] }[] }>(authorityPath('coordinator', `/api/elections/${election.id}/${tallyPath}`), { method: 'POST', body: '{}' });
        setInfo(tally.contests
          ? tally.contests.map((leaf) => `${leaf.title} ${leaf.results.join(', ')}`).join(' · ')
          : `Tally ${tally.results.join(', ')}`);
      })}>Run tally</button>
    </div>
  );
}

function Verify({ election }: { election: Election | null }) {
  const [report, setReport] = useState<{ ok: boolean; checks: { name: string; ok: boolean; detail?: string }[]; results: number[] | null; contests?: { title: string; results: number[] }[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  if (!election) return <div className="space-y-3"><h1 className="text-xl">Verification</h1><p className="text-ink-muted">Select an election under Administration.</p></div>;
  return (
    <div className="space-y-3">
      <h1 className="text-xl">Verification</h1>
      <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white" onClick={async () => {
        setError(null);
        try { setReport(await api(`/api/elections/${election.id}/verify`)); }
        catch (err) { setReport(null); setError(err instanceof Error ? err.message : String(err)); }
      }}>Verify published tally</button>
      <a className="ml-3 text-sm text-accent" href={`/api/elections/${election.id}/transcript?download=1`}>Download transcript</a>
      {error && <p role="alert" className="text-sm text-fail">{error}</p>}
      {report && <ul className="space-y-1 text-sm">{report.checks.map((c) => <li key={c.name} className={c.ok ? 'text-pass' : 'text-fail'}>{c.ok ? 'Pass' : 'Fail'} — {c.name}{c.detail ? ` (${c.detail})` : ''}</li>)}</ul>}
      {report?.results && <p className="font-mono text-sm">Results {report.results.join(', ')}</p>}
      {report?.contests && <ul className="font-mono text-sm">{report.contests.map((leaf) => <li key={leaf.title}>{leaf.title}: {leaf.results.join(', ')}</li>)}</ul>}
    </div>
  );
}

function Board({ election }: { election: Election | null }) {
  const [view, setView] = useState<{ size: number; root: string; frozen: boolean; entries: { seq: number; payloadHex: string }[] } | null>(null);
  const [hash, setHash] = useState('');
  const [inclusion, setInclusion] = useState<string>('');
  const [inclusionError, setInclusionError] = useState<string | null>(null);
  useEffect(() => {
    if (!election) return;
    try {
      const stored = sessionStorage.getItem(`vvp-acceptance:${election.id}`);
      if (stored) setHash(stored);
    } catch { /* private mode */ }
  }, [election?.id]);
  if (!election) return <div className="space-y-3"><h1 className="text-xl">Bulletin board</h1><p className="text-ink-muted">Select an election under Administration.</p></div>;
  return (
    <div className="space-y-3">
      <h1 className="text-xl">Bulletin board</h1>
      {election.leaves && election.leaves.length > 0 ? (
        <div className="flex flex-wrap gap-2">
          {election.leaves.map((leaf) => (
            <button key={leaf.id} className="rounded border border-line px-4 py-2 text-sm" onClick={async () => setView(await api(`/api/elections/${election.id}/board?contest=${encodeURIComponent(leaf.id)}`))}>
              {leaf.title}{leaf.boardRoot ? ` ${leaf.boardRoot.slice(0, 8)}…` : ''}
            </button>
          ))}
        </div>
      ) : <button className="rounded border border-line px-4 py-2 text-sm" onClick={async () => setView(await api(`/api/elections/${election.id}/board`))}>Load board</button>}
      <form className="space-y-2" onSubmit={(event) => {
        event.preventDefault();
        setInclusion('');
        setInclusionError(null);
        api<{ hash: string; accepted: boolean; published: boolean; included: boolean; payloadHex: string | null; note: string }>(paths.inclusion(election.id, hash.trim()))
          .then((body) => {
            const payloadOk = body.payloadHex === null ? null : bytesToHex(sha256(hexToBytes(body.payloadHex))) === body.hash;
            setInclusion([
              `Accepted: ${body.accepted}. Published: ${body.published}. Included: ${body.included}.`,
              body.note,
              payloadOk === null ? 'No public payload yet, so this page did not hash one.' : (payloadOk ? 'This browser hashed the returned payload and it matches the acceptance hash.' : 'This browser hashed the returned payload and it does not match the acceptance hash.'),
            ].join('\n'));
          })
          .catch((err: unknown) => setInclusionError(err instanceof Error ? err.message : String(err)));
      }}>
        <label className="block text-sm">Acceptance hash
          <input className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2 font-mono text-xs" value={hash} onChange={(e) => setHash(e.target.value)} spellCheck={false} />
        </label>
        <button className="rounded border border-line px-4 py-2 text-sm" type="submit">Check inclusion</button>
      </form>
      {inclusionError && <p role="alert" className="text-sm text-fail">{inclusionError}</p>}
      {inclusion && <pre className="whitespace-pre-wrap rounded border border-line bg-surface-2 p-3 text-sm text-ink">{inclusion}</pre>}
      {!view && <p className="text-sm text-ink-faint">Nothing loaded.</p>}
      {view && <>
        <p className="break-all font-mono text-xs text-ink-muted">root {view.root || 'empty'} · frozen {String(view.frozen)} · entries {view.size}</p>
        <ul className="space-y-1 font-mono text-xs text-ink-faint">{view.entries.map((e) => <li key={e.seq}>{e.seq} {e.payloadHex.slice(0, 48)}…</li>)}</ul>
        {view.entries.length === 0 && <p className="text-sm text-ink-faint">No public entries yet. Secret ballots are sorted onto the board when the election closes.</p>}
      </>}
    </div>
  );
}

function Paper({ election, run }: { election: Election | null; run: (fn: () => Promise<void>) => Promise<void> }) {
  const [counts, setCounts] = useState('2, 1');
  const [out, setOut] = useState<string>('');
  if (!election) return <div className="space-y-3"><h1 className="text-xl">Paper record</h1><p className="text-ink-muted">Select an election under Administration.</p></div>;
  return (
    <div className="space-y-3">
      <h1 className="text-xl">Paper record</h1>
      <p className="text-sm text-ink-muted">The illustrative BRAVO check compares hand counts to the digital tally. It does not make a digital election software-independent, and it is not VotingWorks Arlo.</p>
      {election.leaves ? <p className="text-sm text-ink-muted">This election has separate contests. The comparison below is for one published tally, so it does not apply here.</p> : null}
      {election.method === 'borda' ? <p className="text-sm text-ink-muted">A Borda score is not a count of ballots. Ballot polling does not apply to this election.</p> : null}
      <label className="block text-sm">Paper counts, one integer per candidate
        <input className="mt-1 w-full rounded border border-line bg-surface-2 px-3 py-2" value={counts} onChange={(e) => setCounts(e.target.value)} />
      </label>
      <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white disabled:opacity-40" disabled={Boolean(election.leaves) || election.method === 'borda'} onClick={() => run(async () => {
        const paperCounts = counts.split(',').map((s) => Number(s.trim()));
        const audit = await api<{ confirmed: boolean; note: string; arloCsv: string }>(`/api/elections/${election.id}/paper`, { method: 'POST', body: JSON.stringify({ paperCounts }) });
        setOut(`${audit.confirmed ? 'BRAVO confirmed the reported winner on this illustrative sample' : 'BRAVO did not confirm — escalate to a full hand count'}\n${audit.note}\n\n${audit.arloCsv}`);
      })}>Compare paper</button>
      {out && <pre className="whitespace-pre-wrap rounded border border-line bg-surface-2 p-3 text-xs text-ink-muted">{out}</pre>}
    </div>
  );
}

function Adversary() {
  const [out, setOut] = useState('No experiment yet.');
  const [busy, setBusy] = useState(false);
  return (
    <div className="space-y-3">
      <h1 className="text-xl">Adversary lab</h1>
      <p className="text-sm text-ink-muted">The host builds a synthetic transcript in memory. It does not open an election directory. These checks are demonstrations, not formal proofs. Coercion resistance is unresolved.</p>
      <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white disabled:opacity-40" disabled={busy} onClick={() => {
        setBusy(true);
        api<{ passed: boolean; formallyVerified: boolean; coercionResistant: boolean; tally: number[]; checks: { property: string; detail: string; passed: boolean }[] }>('/api/adversary/run', {
          method: 'POST',
          body: JSON.stringify({ scenario: 'suite' }),
        }).then((body) => {
          setOut([
            `Passed: ${body.passed}. Formally verified: ${body.formallyVerified}. Coercion resistant: ${body.coercionResistant}.`,
            `Synthetic tally: ${body.tally.join(', ')}.`,
            ...body.checks.map((check) => `${check.passed ? 'ok' : 'FAIL'} ${check.property}: ${check.detail}`),
          ].join('\n'));
        }).catch((err: unknown) => {
          setOut(`Adversary run failed closed: ${err instanceof Error ? err.message : String(err)}`);
        }).finally(() => setBusy(false));
      }}>{busy ? 'Running…' : 'Run synthetic attacks'}</button>
      <pre className="whitespace-pre-wrap rounded border border-line bg-surface-2 p-3 text-sm text-ink">{out}</pre>
    </div>
  );
}

function Research() {
  const [atlas, setAtlas] = useState<{ id: string; disposition: string; statement: string; limitation: string }[] | null>(null);
  const [atlasError, setAtlasError] = useState<string | null>(null);
  const [catalog, setCatalog] = useState<{ checked: boolean; refinesImplementation: boolean; sorryCount: number; vacuousCount: number; proofClass: string; note: string; theorems: { name: string; module: string; bindsTo: string; assumptions: string; coverage: string; narrow: boolean; kind: string; vacuous: boolean; sourceProofMentions: string[] }[] } | null>(null);
  const [parameters, setParameters] = useState<{ profile: string; group: string; ballotEncryption: string; electionGuardCompatible: boolean; novelCipher: boolean; quantumResistantBallots: boolean; pedersenHLabel: string; pedersenHHex: string; scalarFieldOrderDecimal: string; fiatShamir: { hash: string; domainTag: string }; merkle: { hash: string; construction: string; leafPrefix: number; nodePrefix: number }; note: string } | null>(null);
  const [rows, setRows] = useState<{ t: number; magnitude: number }[] | null>(null);
  const [lab, setLab] = useState('No experiment in this session.');
  const [labBusy, setLabBusy] = useState(false);

  useEffect(() => {
    api<{ entries: { id: string; disposition: string; statement: string; limitation: string }[] }>('/api/research/atlas')
      .then((body) => setAtlas(body.entries))
      .catch((err: unknown) => setAtlasError(err instanceof Error ? err.message : String(err)));
    api<{ checked: boolean; refinesImplementation: boolean; sorryCount: number; vacuousCount: number; proofClass: string; note: string; theorems: { name: string; module: string; bindsTo: string; assumptions: string; coverage: string; narrow: boolean; kind: string; vacuous: boolean; sourceProofMentions: string[] }[] }>('/api/research/formal')
      .then((body) => setCatalog(body))
      .catch((err: unknown) => setAtlasError(err instanceof Error ? err.message : String(err)));
    api<{ profile: string; group: string; ballotEncryption: string; electionGuardCompatible: boolean; novelCipher: boolean; quantumResistantBallots: boolean; pedersenHLabel: string; pedersenHHex: string; scalarFieldOrderDecimal: string; fiatShamir: { hash: string; domainTag: string }; merkle: { hash: string; construction: string; leafPrefix: number; nodePrefix: number }; note: string }>('/api/research/parameters')
      .then((body) => setParameters(body))
      .catch((err: unknown) => setAtlasError(err instanceof Error ? err.message : String(err)));
  }, []);

  const runNamed = (experiment: string) => {
    setLabBusy(true);
    api<{ experiment: string; formallyVerified: boolean; refinesImplementation: boolean; record: { status: string; hypothesis: string; negativeResult: string; result: Record<string, unknown> } }>('/api/research/experiments', {
      method: 'POST',
      body: JSON.stringify({ experiment }),
    }).then((body) => {
      const result = body.record.result;
      setLab([
        `${body.experiment}: ${body.record.status}. Formally verified: ${body.formallyVerified}. Refines the voting code: ${body.refinesImplementation}.`,
        body.record.hypothesis,
        body.record.negativeResult ? `Negative result: ${body.record.negativeResult}` : 'The frozen sample met its own pass condition.',
        JSON.stringify(result, null, 2),
      ].join('\n\n'));
    }).catch((err: unknown) => {
      setLab(`Research run failed closed: ${err instanceof Error ? err.message : String(err)}`);
    }).finally(() => setLabBusy(false));
  };

  return (
    <div className="space-y-3">
      <h1 className="text-xl">Mathematics lab</h1>
      <p className="text-sm text-ink-muted">These controls ask the host research handler. That handler does not open an election directory. A number on this page is the handler&apos;s return value. None of these rows is a formal proof. A lake build checks the abstract model. It does not show that the voting code refines that model.</p>
      {parameters && (
        <section className="space-y-1 rounded border border-line p-3">
          <h2 className="text-base">Parameter inspector</h2>
          <p className="font-mono text-sm text-ink">{parameters.profile} · {parameters.group} · {parameters.ballotEncryption}</p>
          <p className="text-sm text-ink-muted">ElectionGuard compatible: {String(parameters.electionGuardCompatible)}. Novel cipher: {String(parameters.novelCipher)}. Quantum-resistant ballots: {String(parameters.quantumResistantBallots)}.</p>
          <p className="font-mono text-xs text-ink-muted">Pedersen H label {parameters.pedersenHLabel}</p>
          <p className="break-all font-mono text-xs text-ink-muted">Pedersen H {parameters.pedersenHHex}</p>
          <p className="text-sm text-ink-muted">Fiat–Shamir {parameters.fiatShamir.hash} tag {parameters.fiatShamir.domainTag}. Merkle {parameters.merkle.hash} {parameters.merkle.construction}, leaf prefix {parameters.merkle.leafPrefix}, node prefix {parameters.merkle.nodePrefix}.</p>
          <p className="break-all font-mono text-xs text-ink-muted">Scalar field order {parameters.scalarFieldOrderDecimal}</p>
          <p className="text-xs text-ink-muted">{parameters.note}</p>
        </section>
      )}
      <div className="flex flex-wrap gap-2">
        <button className="rounded border border-line px-4 py-2 text-sm" disabled={labBusy} onClick={() => runNamed('miller-bach')}>Run Miller–Bach sample</button>
        <button className="rounded border border-line px-4 py-2 text-sm" disabled={labBusy} onClick={() => runNamed('primality')}>Run primality sample</button>
        <button className="rounded border border-line px-4 py-2 text-sm" disabled={labBusy} onClick={() => runNamed('checkpoint')}>Run checkpoint sample</button>
        <button className="rounded border border-line px-4 py-2 text-sm" disabled={labBusy} onClick={() => runNamed('compression')}>Run compression sample</button>
        <button className="rounded border border-line px-4 py-2 text-sm" disabled={labBusy} onClick={() => runNamed('lean-foundations')}>Check Lean foundations</button>
        <button className="rounded border border-line px-4 py-2 text-sm" disabled={labBusy} onClick={() => runNamed('lean-invalid')}>Reject invalid Lean fixtures</button>
      </div>
      <pre className="whitespace-pre-wrap rounded border border-line bg-surface-2 p-3 text-sm text-ink">{labBusy ? 'Running research…' : lab}</pre>
      {atlasError && <p className="text-sm text-ink">{atlasError}</p>}
      {!atlas && !atlasError && <p className="text-sm text-ink-faint">Loading the atlas.</p>}
      {atlas && (
        <ul className="space-y-3">
          {atlas.map((entry) => (
            <li key={entry.id} className="rounded border border-line p-3">
              <p className="text-xs font-medium uppercase tracking-wide text-ink-faint">{entry.disposition}</p>
              <p className="mt-1 text-sm text-ink">{entry.statement}</p>
              <p className="mt-1 text-xs text-ink-muted">{entry.limitation}</p>
            </li>
          ))}
        </ul>
      )}
      {catalog && (
        <section className="space-y-2">
          <h2 className="text-base">Formal catalog</h2>
          <p className="text-sm text-ink-muted">Checked by lake: {String(catalog.checked)}. Proof class: {catalog.proofClass}. Refines the voting code: {String(catalog.refinesImplementation)}. Sorry count: {catalog.sorryCount}. Vacuous count: {catalog.vacuousCount}. {catalog.note}</p>
          <ul className="max-h-96 space-y-2 overflow-y-auto">
            {catalog.theorems.map((theorem) => (
              <li key={`${theorem.module}:${theorem.name}`} className="rounded border border-line px-3 py-2">
                <p className="font-mono text-sm text-ink">{theorem.module} · {theorem.name}</p>
                <p className="text-xs text-ink-muted">{theorem.kind} · {theorem.coverage}{theorem.narrow ? ' · narrow' : ''}{theorem.vacuous ? ' · vacuous' : ''}</p>
                <p className="text-xs text-ink-muted">{theorem.bindsTo}</p>
                <p className="text-xs text-ink-muted">{theorem.assumptions}</p>
                {theorem.sourceProofMentions.length > 0 && <p className="text-xs text-ink-faint">Proof text mentions {theorem.sourceProofMentions.join(', ')}. That is not a kernel axiom.</p>}
              </li>
            ))}
          </ul>
        </section>
      )}
      <button className="rounded bg-accent-strong px-4 py-2 text-sm text-white" onClick={() => {
        api<{ computed: boolean; terms: number; provesRh: boolean; rows: { t: number; magnitude: number }[] }>('/api/research/zeros?recompute=1&terms=80')
          .then((body) => { if (body.computed && body.provesRh === false) setRows(body.rows); })
          .catch((err: unknown) => setAtlasError(err instanceof Error ? err.message : String(err)));
      }}>Recompute magnitudes</button>
      {!rows && <p className="text-sm text-ink-faint">Zeta sample: not computed in this session.</p>}
      {rows && <ul className="font-mono text-sm text-ink-muted">{rows.map((row) => <li key={row.t}>t={row.t.toFixed(6)} |zeta|={row.magnitude.toExponential(3)} · computed by the host, 80 terms</li>)}</ul>}
    </div>
  );
}

function System() {
  const [health, setHealth] = useState<string>('Not loaded.');
  useEffect(() => {
    Promise.all([api('/api/health'), api('/api/status')]).then((pair) => setHealth(JSON.stringify(pair, null, 2))).catch((e) => setHealth(String(e.message ?? e)));
  }, []);
  return (
    <div className="space-y-3">
      <h1 className="text-xl">System</h1>
      <pre className="whitespace-pre-wrap rounded border border-line bg-surface-2 p-3 text-xs text-ink-muted">{health}</pre>
    </div>
  );
}
