"use client";

import { useEffect } from "react";
import { GLOSSARY } from "../lib/glossary";

export function GlossaryPanel({ onClose }: { onClose: () => void }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
  return (
    <div className="overlay" onClick={onClose}>
      <aside className="side-panel" role="dialog" aria-label="Glossary" onClick={(e) => e.stopPropagation()}>
        <div className="side-head">
          <h2>Glossary</h2>
          <button className="btn" onClick={onClose}>Close</button>
        </div>
        <dl className="glossary">
          {Object.entries(GLOSSARY).map(([k, g]) => (
            <div key={k}>
              <dt>{g.term}</dt>
              <dd>{g.def}</dd>
            </div>
          ))}
        </dl>
      </aside>
    </div>
  );
}
