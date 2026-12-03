"use client";

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

export type ConfirmRequest = { title: string; body: ReactNode; confirm: string; cancel?: string };

/**
 * A modal "are you sure?" dialog (native `<dialog>`: focus trap, Esc closes = cancel).
 * `ask(req)` resolves to true only if the user presses the confirm button. Nothing is remembered.
 */
export function useConfirm(): [ReactNode, (req: ConfirmRequest) => Promise<boolean>] {
  const [req, setReq] = useState<ConfirmRequest | null>(null);
  const resolver = useRef<((ok: boolean) => void) | null>(null);
  const ref = useRef<HTMLDialogElement>(null);

  const ask = useCallback((r: ConfirmRequest) => {
    resolver.current?.(false);
    setReq(r);
    return new Promise<boolean>((resolve) => (resolver.current = resolve));
  }, []);

  const close = useCallback((ok: boolean) => {
    resolver.current?.(ok);
    resolver.current = null;
    ref.current?.close();
    setReq(null);
  }, []);

  useEffect(() => {
    if (req && ref.current && !ref.current.open) ref.current.showModal();
  }, [req]);

  const el = req ? (
    <dialog ref={ref} className="confirm" aria-labelledby="confirm-title" onCancel={() => close(false)}>
      <h3 id="confirm-title">⚠ {req.title}</h3>
      <div className="confirm-body">{req.body}</div>
      <div className="actions">
        <button className="btn" autoFocus onClick={() => close(false)}>
          {req.cancel ?? "Cancel"}
        </button>
        <button className="btn primary" onClick={() => close(true)}>
          {req.confirm}
        </button>
      </div>
    </dialog>
  ) : null;
  return [el, ask];
}
