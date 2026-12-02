import { useCallback, useEffect, useState } from 'react';
import { api, errorText, type CreateElectionBody } from '../api';
import { useElection } from '../election';
import { asElection, isRecord, listFrom, showField } from '../present';
import { Alert, Button, Card, Empty, JsonBlock, Label, Loading, controlClass } from '../ui';

const PROFILES = ['society', 'governance', 'polling-place'] as const;

function finiteOrNull(raw: string): number | null {
  if (raw.trim() === '') return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

export function ElectionsWorkspace() {
  const { setElectionId } = useElection();
  const [rows, setRows] = useState<unknown[] | null>(null);
  const [listMissing, setListMissing] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [contest, setContest] = useState('');
  const [candidates, setCandidates] = useState('');
  const [trustees, setTrustees] = useState('3');
  const [threshold, setThreshold] = useState('2');
  const [profile, setProfile] = useState<(typeof PROFILES)[number]>('society');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [created, setCreated] = useState<unknown>(undefined);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    setListMissing(false);
    try {
      const data = await api.listElections();
      const list = listFrom(data, ['elections', 'items']);
      if (list.status !== 'list') {
        setRows(null);
        setListMissing(true);
        return;
      }
      setRows(list.items);
    } catch (err) {
      setRows(null);
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  async function create(event: React.FormEvent) {
    event.preventDefault();
    const body: CreateElectionBody = {
      contest: contest.trim(),
      candidates: candidates.split(',').map((part) => part.trim()).filter((part) => part.length > 0),
      trustees: finiteOrNull(trustees),
      threshold: finiteOrNull(threshold),
      profile,
    };
    setCreating(true);
    setCreateError(null);
    try {
      const data = await api.createElection(body);
      setCreated(data);
      const election = asElection(data);
      if (election && typeof election.id === 'string') setElectionId(election.id);
      await refresh();
    } catch (err) {
      setCreateError(errorText(err));
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="space-y-5">
      <Card title="Elections">
        <div className="mb-3 flex items-center justify-between gap-3">
          <p className="text-sm text-ink-muted">List from GET /api/elections.</p>
          <Button type="button" onClick={() => void refresh()} disabled={loading}>{loading ? 'Loading…' : 'Refresh'}</Button>
        </div>
        {loading ? <Loading>Loading elections…</Loading> : null}
        {error ? <Alert>{error}</Alert> : null}
        {!loading && !error && listMissing ? <Empty>Election list not in response.</Empty> : null}
        {!loading && !error && rows && rows.length === 0 ? <Empty>No elections in the response.</Empty> : null}
        {rows && rows.length > 0 ? (
          <ul className="space-y-2">
            {rows.map((row, index) => {
              const id = showField(row, 'id');
              return (
                <li key={isRecord(row) && typeof row.id === 'string' ? row.id : index} className="rounded-lg border border-line bg-surface-2 p-3">
                  <dl className="grid gap-1 text-sm sm:grid-cols-2">
                    <div><dt className="text-ink-faint">id</dt><dd className="break-all font-mono">{id}</dd></div>
                    <div><dt className="text-ink-faint">phase</dt><dd className="font-mono">{showField(row, 'phase')}</dd></div>
                    <div><dt className="text-ink-faint">contest</dt><dd>{showField(row, 'contest')}</dd></div>
                    <div><dt className="text-ink-faint">profile</dt><dd className="font-mono">{showField(row, 'profile')}</dd></div>
                  </dl>
                  <Button
                    type="button"
                    className="mt-2"
                    disabled={!isRecord(row) || typeof row.id !== 'string'}
                    onClick={() => { if (isRecord(row) && typeof row.id === 'string') setElectionId(row.id); }}
                  >
                    Use this id
                  </Button>
                </li>
              );
            })}
          </ul>
        ) : null}
      </Card>

      <Card title="Create election">
        <form className="space-y-3" onSubmit={(event) => void create(event)}>
          <div>
            <Label htmlFor="contest">Contest</Label>
            <input id="contest" value={contest} onChange={(event) => setContest(event.target.value)} className={controlClass} />
          </div>
          <div>
            <Label htmlFor="candidates">Candidates, comma-separated</Label>
            <input id="candidates" value={candidates} onChange={(event) => setCandidates(event.target.value)} className={controlClass} />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <Label htmlFor="trustees">Trustees (n)</Label>
              <input id="trustees" inputMode="numeric" value={trustees} onChange={(event) => setTrustees(event.target.value)} className={controlClass} />
            </div>
            <div>
              <Label htmlFor="threshold">Threshold (k)</Label>
              <input id="threshold" inputMode="numeric" value={threshold} onChange={(event) => setThreshold(event.target.value)} className={controlClass} />
            </div>
          </div>
          <div>
            <Label htmlFor="profile">Profile</Label>
            <select id="profile" value={profile} onChange={(event) => setProfile(event.target.value as (typeof PROFILES)[number])} className={controlClass}>
              {PROFILES.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </div>
          <Button type="submit" variant="primary" disabled={creating}>{creating ? 'Creating…' : 'Create election'}</Button>
        </form>
        {creating ? <Loading>Creating election…</Loading> : null}
        {createError ? <Alert>{createError}</Alert> : null}
        {created !== undefined ? (
          <div role="status" className="mt-3 space-y-2">
            <p className="text-sm text-ink">Returned id: <span className="font-mono">{showField(asElection(created), 'id')}</span></p>
            <p className="text-sm text-ink">Returned phase: <span className="font-mono">{showField(asElection(created), 'phase')}</span></p>
            <JsonBlock value={created} />
          </div>
        ) : null}
      </Card>
    </div>
  );
}
