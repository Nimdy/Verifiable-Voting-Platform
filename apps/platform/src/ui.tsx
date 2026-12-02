import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { showField } from './present';

export function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-surface p-5 shadow-card">
      <h2 className="mb-4 text-[17px] font-semibold tracking-tight text-ink">{title}</h2>
      {children}
    </section>
  );
}

const VARIANTS = {
  primary: 'bg-accent-strong text-white hover:opacity-90 disabled:bg-surface-2 disabled:text-ink-faint',
  ghost: 'border border-line bg-surface-2 text-ink hover:border-line-strong disabled:text-ink-faint',
  danger: 'border border-fail bg-fail-soft text-fail disabled:opacity-50',
} as const;

export function Button({
  variant = 'ghost',
  className = '',
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: keyof typeof VARIANTS }) {
  return (
    <button
      {...rest}
      className={`rounded-lg px-4 py-2 text-sm font-medium disabled:cursor-not-allowed ${VARIANTS[variant]} ${className}`}
    />
  );
}

export const controlClass = 'w-full rounded-lg border border-line bg-surface-2 px-3 py-2 text-sm text-ink';

export function Label({ htmlFor, children }: { htmlFor: string; children: ReactNode }) {
  return <label htmlFor={htmlFor} className="mb-1 block text-xs font-medium text-ink-faint">{children}</label>;
}

export function Loading({ children }: { children: ReactNode }) {
  return <p role="status" className="text-sm text-ink-muted">{children}</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="rounded-lg border border-dashed border-line bg-surface-2 px-3 py-3 text-sm text-ink-faint">{children}</p>;
}

export function Alert({ children }: { children: ReactNode }) {
  return <p role="alert" className="rounded-lg bg-fail-soft px-3 py-2 text-sm text-fail">{children}</p>;
}

export function Note({ children, tone = 'muted' }: { children: ReactNode; tone?: 'muted' | 'warn' | 'pass' }) {
  const toneClass = tone === 'warn' ? 'border-warn bg-warn-soft text-warn' : tone === 'pass' ? 'border-pass bg-pass-soft text-pass' : 'border-line bg-surface-2 text-ink-muted';
  return <p className={`rounded-lg border px-3 py-2 text-sm ${toneClass}`}>{children}</p>;
}

export function Meta({ obj, name, label }: { obj: unknown; name: string; label: string }) {
  return (
    <div className="grid grid-cols-[9rem_minmax(0,1fr)] gap-2 text-sm">
      <dt className="text-ink-faint">{label}</dt>
      <dd className="break-all font-mono text-ink">{showField(obj, name)}</dd>
    </div>
  );
}

export function JsonBlock({ value }: { value: unknown }) {
  return (
    <pre className="max-h-80 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs text-ink-muted">
      {value === undefined ? 'not in response' : JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function CheckList({ checks }: { checks: unknown[] }) {
  if (checks.length === 0) return <Empty>No checks in the response.</Empty>;
  return (
    <ul className="space-y-2">
      {checks.map((check, i) => {
        const name = showField(check, 'name');
        const okText = showField(check, 'ok');
        const detail = showField(check, 'detail');
        const ok = typeof check === 'object' && check !== null && 'ok' in check && (check as { ok: unknown }).ok === true;
        const bad = typeof check === 'object' && check !== null && 'ok' in check && (check as { ok: unknown }).ok === false;
        return (
          <li key={i} className="flex items-start gap-2 text-sm">
            <span className={ok ? 'text-pass' : bad ? 'text-fail' : 'text-ink-faint'}>{ok ? '✓' : bad ? '✗' : '·'}</span>
            <span className={bad ? 'text-fail' : 'text-ink-muted'}>
              <span className="text-ink">{name}</span>
              <span className="text-ink-faint"> — ok {okText}</span>
              {detail !== 'not in response' ? <span className="text-ink-faint"> — {detail}</span> : null}
            </span>
          </li>
        );
      })}
    </ul>
  );
}
