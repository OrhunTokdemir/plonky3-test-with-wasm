"use client";

import type { ReactNode } from "react";
import { GLOSSARY, type TermKey } from "../lib/glossary";

/** A glossary word: dotted underline, definition on hover or keyboard/tap focus (CSS only). */
export function Term({ k, children }: { k: TermKey; children?: ReactNode }) {
  const g = GLOSSARY[k];
  return (
    <span className="term" tabIndex={0} aria-describedby={`term-${k}`}>
      {children ?? g.term}
      <span className="term-pop" role="tooltip" id={`term-${k}`}>
        <b>{g.term}</b>
        <br />
        {g.def}
      </span>
    </span>
  );
}
