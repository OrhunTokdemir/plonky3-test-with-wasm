"use client";

import { clock } from "../lib/format";
import type { AttackRow, AttackStage } from "../lib/types";
import { Spinner } from "./ui";

/** Results of the opt-in attacks: every row should read "rejected ✓". */
export function AttacksTable({ rows, stages, showStage }: { rows: AttackRow[]; stages?: AttackStage[]; showStage?: boolean }) {
  const shown = stages ? rows.filter((r) => stages.includes(r.stage)) : rows;
  if (!shown.length) return <p className="muted">No attacks tried yet. Each button above adds one row here.</p>;
  const rejected = shown.filter((r) => r.rejected === true).length;
  const accepted = shown.filter((r) => r.rejected === false).length;
  return (
    <>
      <p>
        {rejected}/{shown.length} rejected
        {accepted > 0 && <b className="bad-text"> · {accepted} ACCEPTED: vulnerability</b>}
      </p>
      <div className="table-scroll">
        <table className="grid">
          <thead>
            <tr>
              <th>time</th>
              {showStage && <th>stage</th>}
              <th>attack</th>
              <th>expected</th>
              <th>verdict</th>
              <th>actual result</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr key={r.id}>
                <td className="num">{clock(r.at).slice(0, 8)}</td>
                {showStage && <td>{r.stage}</td>}
                <td>{r.attack}</td>
                <td className="muted">{r.expected}</td>
                <td className="nowrap">
                  {r.rejected === null ? (
                    r.result.startsWith("could not run") ? <span className="muted">not run</span> : <><Spinner /> running</>
                  ) : r.rejected ? (
                    <span className="ok-text">rejected ✓</span>
                  ) : (
                    <b className="bad-text">ACCEPTED ✗</b>
                  )}
                </td>
                <td className="mono small wrap">{r.result}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
