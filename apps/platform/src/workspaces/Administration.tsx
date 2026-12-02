import { useCallback, useEffect, useState } from 'react';
import { api, errorText } from '../api';
import { ElectionFacts, ElectionForm, useElection } from '../election';
import { PHASES } from '../nav';
import { isRecord, showField } from '../present';
import { Alert, Button, Card, Empty, JsonBlock, Label, Loading, Note, controlClass } from '../ui';

export function AdministrationWorkspace() {
  const { electionId } = useElection();
  const [election, setElection] = useState<unknown>(undefined);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [voters, setVoters] = useState('');
  const [rosterBusy, setRosterBusy] = useState(false);
  const [rosterError, setRosterError] = useState<string | null>(null);
  const [roster, setRoster] = useState<unknown>(undefined);
  const [transitionBusy, setTransitionBusy] = useState(false);
  const [transitionError, setTransitionError] = useState<string | null>(null);

  const load = useCallback(async (id: string) => {
    setLoading(true);
    setError(null);
    try {
      setElection(await api.getElection(id));
    } catch (err) {
      setElection(undefined);
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (electionId) void load(electionId);
    else setElection(undefined);
  }, [electionId, load]);

  const next = isRecord(election) && typeof election.nextPhase === 'string' && election.nextPhase.length > 0
    ? election.nextPhase
    : null;

  async function advance() {
    if (!electionId || !next) return;
    setTransitionBusy(true);
    setTransitionError(null);
    try {
      await api.transition(electionId, next);
      await load(electionId);
    } catch (err) {
      setTransitionError(errorText(err));
    } finally {
      setTransitionBusy(false);
    }
  }

  async function submitRoster(event: React.FormEvent) {
    event.preventDefault();
    if (!electionId) {
      setRosterError('Enter an election id.');
      return;
    }
    const voterIds = voters.split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length > 0);
    setRosterBusy(true);
    setRosterError(null);
    try {
      setRoster(await api.roster(electionId, voterIds));
    } catch (err) {
      setRoster(undefined);
      setRosterError(errorText(err));
    } finally {
      setRosterBusy(false);
    }
  }

  const phase = showField(election, 'phase');

  return (
    <div className="space-y-5">
      <Card title="Administration">
        <ElectionForm onLoad={(id) => void load(id)} busy={loading} />
        {loading ? <Loading>Loading election…</Loading> : null}
        {error ? <Alert>{error}</Alert> : null}
        {!electionId && !loading ? <Empty>No election id yet. Enter one and load it.</Empty> : null}
        {election !== undefined && !loading && !error ? <div className="mt-4"><ElectionFacts election={election} /></div> : null}
      </Card>

      <Card title="Phase">
        <p className="mb-3 text-sm text-ink-muted">Current phase: <span className="font-mono text-ink">{election === undefined ? 'not loaded' : phase}</span></p>
        <ol className="mb-4 flex flex-wrap gap-2">
          {PHASES.map((item) => (
            <li key={item} className={`rounded-md border px-2 py-1 font-mono text-xs ${phase === item ? 'border-accent bg-accent-soft text-accent-ink' : 'border-line text-ink-faint'}`}>{item}</li>
          ))}
        </ol>
        {election !== undefined && !('nextPhase' in (isRecord(election) ? election : {})) ? <Note>nextPhase not in response. No transition is offered.</Note> : null}
        {isRecord(election) && 'nextPhase' in election && election.nextPhase === null ? <Note>nextPhase is null. No legal next phase.</Note> : null}
        {next ? (
          <Button type="button" variant="primary" disabled={transitionBusy || !electionId} onClick={() => void advance()}>
            {transitionBusy ? 'Advancing…' : `Advance to ${next}`}
          </Button>
        ) : null}
        {transitionBusy ? <Loading>Posting transition…</Loading> : null}
        {transitionError ? <Alert>{transitionError}</Alert> : null}
      </Card>

      <Card title="Roster">
        <form className="space-y-3" onSubmit={(event) => void submitRoster(event)}>
          <div>
            <Label htmlFor="voters">Voter ids, one per line</Label>
            <textarea id="voters" rows={6} value={voters} onChange={(event) => setVoters(event.target.value)} className={controlClass} />
          </div>
          <Button type="submit" variant="primary" disabled={rosterBusy}>{rosterBusy ? 'Posting…' : 'Post roster'}</Button>
        </form>
        {rosterBusy ? <Loading>Posting roster…</Loading> : null}
        {rosterError ? <Alert>{rosterError}</Alert> : null}
        {roster === undefined ? null : <RosterTokens data={roster} />}
      </Card>
    </div>
  );
}

function RosterTokens({ data }: { data: unknown }) {
  const rows = Array.isArray(data) ? data : null;
  return (
    <div role="status" className="mt-3 space-y-3">
      <Note tone="warn">One-time pickup tokens from this response. They are not listed again.</Note>
      {rows === null ? <Empty>Pickup tokens not in response.</Empty> : null}
      {rows && rows.length === 0 ? <Empty>The roster response was an empty list.</Empty> : null}
      {rows && rows.length > 0 ? (
        <ul className="space-y-2">
          {rows.map((row, index) => (
            <li key={index} className="rounded-lg border border-line bg-surface-2 p-3 text-sm">
              <p>voterId: <span className="font-mono">{showField(row, 'voterId')}</span></p>
              <p className="break-all">pickupToken: <span className="font-mono">{showField(row, 'pickupToken')}</span></p>
            </li>
          ))}
        </ul>
      ) : null}
      <JsonBlock value={data} />
    </div>
  );
}
