import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { api, errorText } from './api';
import { isRecord, listFrom } from './present';
import { Alert, Button, Label, Loading, Meta, controlClass } from './ui';

const KEY = 'vvp-platform-election-id';

interface ElectionContextValue {
  electionId: string;
  setElectionId: (id: string) => void;
}

const Ctx = createContext<ElectionContextValue | null>(null);

export function ElectionProvider({ children }: { children: ReactNode }) {
  const [electionId, setElectionIdState] = useState(() => {
    try {
      return sessionStorage.getItem(KEY) ?? '';
    } catch {
      return '';
    }
  });
  const setElectionId = (id: string) => {
    setElectionIdState(id);
    try {
      sessionStorage.setItem(KEY, id);
    } catch {
      /* private mode */
    }
  };
  return <Ctx.Provider value={{ electionId, setElectionId }}>{children}</Ctx.Provider>;
}

export function useElection(): ElectionContextValue {
  const value = useContext(Ctx);
  if (!value) throw new Error('ElectionProvider missing');
  return value;
}

const FACTS = [
  'id', 'contest', 'candidates', 'phase', 'nextPhase', 'profile', 'trustees', 'threshold',
  'selectionLimit', 'boardRoot', 'publicKey', 'frozen', 'numBallots', 'softwareIndependent', 'disclaimer',
] as const;

export function ElectionFacts({ election }: { election: unknown }) {
  return (
    <dl className="space-y-1">
      {FACTS.map((name) => <Meta key={name} obj={election} name={name} label={name} />)}
    </dl>
  );
}

export function ElectionForm({ onLoad, busy }: { onLoad: (id: string) => void; busy?: boolean }) {
  const { electionId, setElectionId } = useElection();
  const [draft, setDraft] = useState(electionId);
  const [ids, setIds] = useState<string[] | null>(null);
  const [listState, setListState] = useState<'idle' | 'loading' | 'absent' | 'empty' | 'error'>('idle');
  const [listError, setListError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => setDraft(electionId), [electionId]);

  async function refreshIds() {
    setListState('loading');
    setListError(null);
    try {
      const data = await api.listElections();
      const list = listFrom(data, ['elections', 'items']);
      if (list.status !== 'list') {
        setIds(null);
        setListState('absent');
        return;
      }
      const found = list.items.flatMap((item) => (isRecord(item) && typeof item.id === 'string' ? [item.id] : []));
      setIds(found);
      setListState(found.length === 0 ? 'empty' : 'idle');
    } catch (err) {
      setListError(errorText(err));
      setListState('error');
    }
  }

  return (
    <form
      className="space-y-3"
      onSubmit={(event) => {
        event.preventDefault();
        const id = draft.trim();
        if (!id) {
          setFormError('Enter an election id.');
          return;
        }
        setFormError(null);
        setElectionId(id);
        onLoad(id);
      }}
    >
      <div>
        <Label htmlFor="election-id">Election id</Label>
        <input
          id="election-id"
          name="electionId"
          value={draft}
          autoComplete="off"
          spellCheck={false}
          onChange={(event) => setDraft(event.target.value)}
          className={controlClass}
        />
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Loading…' : 'Load election'}</Button>
        <Button type="button" onClick={() => void refreshIds()} disabled={listState === 'loading'}>
          {listState === 'loading' ? 'Loading…' : 'Refresh ids'}
        </Button>
      </div>
      {formError ? <Alert>{formError}</Alert> : null}
      {listError ? <Alert>{listError}</Alert> : null}
      {listState === 'loading' ? <Loading>Loading election ids…</Loading> : null}
      {listState === 'absent' ? <p className="text-sm text-ink-faint">Election list not in response.</p> : null}
      {listState === 'empty' ? <p className="text-sm text-ink-faint">No elections in the response.</p> : null}
      {ids && ids.length > 0 ? (
        <div>
          <Label htmlFor="election-pick">Pick a returned id</Label>
          <select
            id="election-pick"
            className={controlClass}
            value={ids.includes(draft) ? draft : ''}
            onChange={(event) => {
              const id = event.target.value;
              if (!id) return;
              setDraft(id);
              setElectionId(id);
              onLoad(id);
            }}
          >
            <option value="">Select an id</option>
            {ids.map((id) => <option key={id} value={id}>{id}</option>)}
          </select>
        </div>
      ) : null}
    </form>
  );
}
