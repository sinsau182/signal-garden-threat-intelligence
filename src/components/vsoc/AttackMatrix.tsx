import { useMemo, useState, type ReactNode } from "react";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { listAttackTechniques } from "@/lib/intel.functions";
import { ATTACK_MATRICES, buildMatrix, type AttackMatrixId } from "@/lib/attack-matrix";
import { rankActors } from "@/lib/threat-actors";
import { threatActorsQuery } from "@/components/vsoc/ThreatActors";
import { Tag } from "@/components/vsoc/ui";
import { AtmMatrix } from "@/components/vsoc/AtmMatrix";

const techniquesQuery = queryOptions({
  queryKey: ["attack-techniques"],
  queryFn: () => listAttackTechniques(),
  staleTime: 60 * 60_000,
});

const MATRIX_LABEL: Record<AttackMatrixId, string> = {
  enterprise: "Enterprise",
  ics: "ICS",
  mobile: "Mobile",
};
const select = "h-9 rounded border bg-background px-2 text-sm";
const PER_COLUMN = 12;

type MatrixChoice = AttackMatrixId | "atm";

/**
 * Threat matrix tab: MITRE ATT&CK (enterprise, ICS, mobile; heat from threat actors) or the
 * Auto-ISAC Automotive Threat Matrix (heat from our IDS detections).
 */
export function AttackMatrix({ ourCves }: { ourCves: ReadonlySet<string> }) {
  const [matrix, setMatrix] = useState<MatrixChoice>("atm");
  const picker = (
    <select
      className={select}
      aria-label="Threat matrix"
      value={matrix}
      onChange={(e) => setMatrix(e.target.value as MatrixChoice)}
    >
      <option value="atm">Auto-ISAC ATM (automotive)</option>
      {ATTACK_MATRICES.map((m) => (
        <option key={m} value={m}>
          ATT&CK {MATRIX_LABEL[m]}
        </option>
      ))}
    </select>
  );
  return matrix === "atm" ? (
    <AtmMatrix picker={picker} />
  ) : (
    <MitreMatrix ourCves={ourCves} matrix={matrix} picker={picker} />
  );
}

/**
 * MITRE ATT&CK matrix: tactics as columns, techniques as cells. Heat is the number of threat
 * actors using the technique: either the actors exploiting CVEs in our SBOMs, or every tracked
 * actor.
 */
function MitreMatrix({
  ourCves,
  matrix,
  picker,
}: {
  ourCves: ReadonlySet<string>;
  matrix: AttackMatrixId;
  picker: ReactNode;
}) {
  const techniques = useQuery(techniquesQuery);
  const actors = useQuery(threatActorsQuery);
  const [basis, setBasis] = useState<"ours" | "all">("ours");
  const [showAll, setShowAll] = useState(false);

  const ranked = useMemo(
    () => rankActors(actors.data?.actors ?? [], ourCves),
    [actors.data, ourCves],
  );
  const hitting = ranked.filter((a) => a.ourCves.length > 0);
  const columns = useMemo(
    () =>
      buildMatrix(techniques.data?.techniques ?? [], ranked, matrix).map((c) => ({
        ...c,
        cells: basis === "ours" ? c.cells.filter((x) => x.ours.length > 0) : c.cells,
      })),
    [techniques.data, ranked, matrix, basis],
  );
  const heatOf = (cell: (typeof columns)[number]["cells"][number]) =>
    basis === "ours" ? cell.ours.length : cell.all.length;
  const max = Math.max(1, ...columns.flatMap((c) => c.cells.map(heatOf)));
  const tone = basis === "ours" ? "var(--critical)" : "var(--intel)";
  const total = new Set(columns.flatMap((c) => c.cells.map((x) => x.technique.id))).size;

  const error = techniques.data?.error ?? actors.data?.error;
  const notice = (text: string, cls = "text-muted-foreground") => (
    <div>
      <div className="mb-3">{picker}</div>
      <p className={`text-sm ${cls}`}>{text}</p>
    </div>
  );
  if (techniques.isLoading || actors.isLoading) return notice("Loading ATT&CK…");
  if (error) return notice(`Could not read ATT&CK data: ${error}`, "text-critical");
  if ((techniques.data?.techniques.length ?? 0) === 0)
    return notice(
      "No ATT&CK techniques ingested yet. Enable the attack feed in config/threat-feeds.json and run the feed scheduler.",
    );

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        {picker}
        <select
          className={select}
          aria-label="Heat from"
          value={basis}
          onChange={(e) => setBasis(e.target.value as "ours" | "all")}
        >
          <option value="ours">Heat: actors exploiting your CVEs ({hitting.length})</option>
          <option value="all">Heat: all tracked actors ({ranked.length})</option>
        </select>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} />
          Show every technique per tactic
        </label>
        <span className="text-xs text-muted-foreground">{total} techniques</span>
      </div>

      {basis === "ours" && hitting.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
          Actors exploiting your CVEs:
          {hitting.map((a) => (
            <Tag key={a.id} tone="critical">
              {a.name} · {a.ourCves.join(", ")}
            </Tag>
          ))}
        </div>
      )}

      {columns.length === 0 ? (
        <p className="py-6 text-sm text-muted-foreground">
          {basis === "ours"
            ? `No actor that exploits CVEs in your SBOMs uses ${MATRIX_LABEL[matrix]} techniques. Switch the heat to all tracked actors.`
            : "No actor uses techniques of this matrix."}
        </p>
      ) : (
        <div className="overflow-x-auto pb-2">
          <div className="grid auto-cols-[minmax(9.5rem,1fr)] grid-flow-col gap-2">
            {columns.map((col) => {
              const cells = showAll ? col.cells : col.cells.slice(0, PER_COLUMN);
              return (
                <div key={col.tactic}>
                  <div className="label-caps mb-1">{col.label}</div>
                  <div className="mb-2 text-[10px] text-muted-foreground">
                    {col.cells.length} technique{col.cells.length === 1 ? "" : "s"}
                  </div>
                  <div className="space-y-1.5">
                    {cells.map((cell) => {
                      const heat = heatOf(cell);
                      const users = basis === "ours" ? cell.ours : cell.all;
                      const body = (
                        <>
                          <div className="flex items-center justify-between font-mono text-[10px] text-muted-foreground">
                            <span>{cell.technique.id}</span>
                            <span>{heat}</span>
                          </div>
                          <div className="leading-tight">{cell.technique.name}</div>
                        </>
                      );
                      const props = {
                        className: "block rounded border p-2 text-xs hover:border-primary/60",
                        style: {
                          background: `color-mix(in oklab, ${tone} ${Math.round(8 + (heat / max) * 52)}%, transparent)`,
                        },
                        title: `${cell.technique.id} ${cell.technique.name}\n${users.length} actor(s): ${users.slice(0, 12).join(", ")}${users.length > 12 ? ", …" : ""}`,
                      };
                      return cell.technique.url ? (
                        <a
                          key={cell.technique.id}
                          href={cell.technique.url}
                          target="_blank"
                          rel="noreferrer noopener"
                          {...props}
                        >
                          {body}
                        </a>
                      ) : (
                        <div key={cell.technique.id} {...props}>
                          {body}
                        </div>
                      );
                    })}
                    {!showAll && col.cells.length > PER_COLUMN && (
                      <button
                        type="button"
                        className="w-full text-left text-[11px] text-primary hover:underline"
                        onClick={() => setShowAll(true)}
                      >
                        +{col.cells.length - PER_COLUMN} more
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
      <p className="mt-3 text-xs text-muted-foreground">
        Heat = number of{" "}
        {basis === "ours" ? "threat actors exploiting CVEs in your SBOMs" : "tracked threat actors"}{" "}
        that use the technique or one of its sub-techniques (MITRE ATT&CK). Click a cell to open it
        on attack.mitre.org.
      </p>
    </div>
  );
}
