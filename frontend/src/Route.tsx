import { pct, riskColor } from "./api";

// tone: detection view colours a hop by whether it is watched; replay marks the hop being run and those ahead.
// note replaces the "via" and odds labels.
export type Leg = { p: number; via?: string; blocked?: boolean; tone?: "seen" | "partial" | "current" | "ahead"; note?: string };

/** An attack path as a row of assets joined by arrows, in the same style as the graph. Line weight and colour = likelihood.
 *  reached (replay only): assets past this index are not taken yet. */
export default function Route({ nodes, legs, safe, reached }: { nodes: string[]; legs: Leg[]; safe?: boolean; reached?: number }) {
  return (
    <div className="route" role="img" aria-label={`Route: ${nodes.join(" to ")}`}>
      {nodes.map((n, i) => {
        const leg: Leg = legs[i - 1] ?? { p: 0 };
        const plain = !leg.blocked && !leg.tone && leg.note == null;
        return (
          <div key={n} style={{ display: "contents" }}>
            {i > 0 && (
              <div className={`leg ${leg.blocked ? "blocked" : ""} ${leg.tone ?? ""}`} title={leg.via}
                style={{ "--w": `${2 + leg.p * 6}px`, color: plain ? riskColor(leg.p) : undefined } as React.CSSProperties}>
                <div className="via">{leg.blocked ? "blocked" : leg.note ?? leg.via}</div>
                <div className="line" />
                <div className="odds">{!leg.blocked && leg.note == null && pct(leg.p)}</div>
              </div>
            )}
            <div className={`stop ${i === 0 ? "origin" : i === nodes.length - 1 ? `jewel ${safe ? "safe" : ""}` : ""} ${reached != null && i > reached ? "ahead" : ""}`}>
              {n === "INTERNET" ? "Internet" : n}
            </div>
          </div>
        );
      })}
    </div>
  );
}
