import { useCallback, useEffect, useState } from 'react';
import { api, errorText } from '../api';
import { ElectionFacts, ElectionForm, useElection } from '../election';
import { isRecord, listFrom, showField } from '../present';
import { Alert, Button, Card, Empty, JsonBlock, Loading, Note } from '../ui';

export function TrusteesWorkspace() {
  const { electionId } = useElection();
  const [election, setElection] = useState<unknown>(undefined);
  const [trustees, setTrustees] = useState<unknown>(undefined);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tally, setTally] = useState<unknown>(undefined);
  const [tallying, setTallying] = useState(false);
  const [tallyError, setTallyError] = useState<string | null>(null);

  const load = useCallback(async (id: string) => {
    setLoading(true);
    setError(null);
    try {
      const [nextElection, nextTrustees] = await Promise.all([api.getElection(id), api.trustees(id)]);
      setElection(nextElection);
      setTrustees(nextTrustees);
    } catch (err) {
      setElection(undefined);
      setTrustees(undefined);
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (electionId) void load(electionId);
    else {
      setElection(undefined);
      setTrustees(undefined);
    }
  }, [electionId, load]);

  const phaseIsTallying = isRecord(election) && election.phase === 'tallying';
  const phaseKnown = isRecord(election) && 'phase' in election;
  const list = trustees === undefined ? null : listFrom(trustees, ['trustees', 'keys']);

  async function runTally() {
    if (!electionId || !phaseIsTallying) return;
    setTallying(true);
    setTallyError(null);
    try {
      setTally(await api.tally(electionId));
    } catch (err) {
      setTally(undefined);
      setTallyError(errorText(err));
    } finally {
      setTallying(false);
    }
  }

  return (
    <div className="space-y-5">
      <Card title="Trustees">
        <ElectionForm onLoad={(id) => void load(id)} busy={loading} />
        {loading ? <Loading>Loading trustees…</Loading> : null}
        {error ? <Alert>{error}</Alert> : null}
        {!electionId && !loading ? <Empty>No election id yet. Enter one and load it.</Empty> : null}
        {election !== undefined && !error ? <div className="mt-4"><ElectionFacts election={election} /></div> : null}
      </Card>
      <Card title="Public verification keys">
        <p className="mb-3 text-sm text-ink-muted">Indexes and verification keys only. Share material is not requested.</p>
        {list?.status === 'absent' ? <Empty>Trustee list not in response.</Empty> : null}
        {list?.status === 'not-list' ? <Empty>Trustee field was present but was not a list.</Empty> : null}
        {list?.status === 'list' && list.items.length === 0 ? <Empty>No trustees in the response.</Empty> : null}
        {list?.status === 'list' && list.items.length > 0 ? (
          <ul className="space-y-2">
            {list.items.map((row, index) => (
              <li key={index} className="rounded-lg border border-line bg-surface-2 p-3 text-sm">
                <p>index: <span className="font-mono">{showField(row, 'index')}</span></p>
                <p className="break-all">verificationKey: <span className="font-mono">{showField(row, 'verificationKey')}</span></p>
              </li>
            ))}
          </ul>
        ) : null}
        {trustees !== undefined ? <div className="mt-3"><JsonBlock value={trustees} /></div> : null}
        <div className="mt-4 space-y-2">
          <Button type="button" variant="primary" disabled={!phaseIsTallying || tallying} onClick={() => void runTally()}>
            {tallying ? 'Running tally…' : 'Run tally'}
          </Button>
          {!phaseKnown && election !== undefined ? <Note>phase not in response. Run tally stays disabled.</Note> : null}
          {phaseKnown && !phaseIsTallying ? <Note>Run tally is enabled only while phase is tallying. Current phase: {showField(election, 'phase')}.</Note> : null}
          {tallying ? <Loading>Posting tally…</Loading> : null}
          {tallyError ? <Alert>{tallyError}</Alert> : null}
          {tally !== undefined ? (
            <div role="status" className="space-y-2">
              <p className="text-sm">results: <span className="font-mono">{showField(tally, 'results')}</span></p>
              <p className="text-sm">ok: <span className="font-mono">{showField(tally, 'ok')}</span></p>
              <JsonBlock value={tally} />
            </div>
          ) : null}
        </div>
      </Card>
    </div>
  );
}
