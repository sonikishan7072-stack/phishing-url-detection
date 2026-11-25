import { animate, motion, useMotionValue, useTransform } from "framer-motion";
import { useEffect } from "react";

const CX = 110;
const CY = 112;
const R = 86;

const GREEN = "#00e676";
const AMBER = "#ffb74d";
const RED = "#ff3b3b";

function pt(deg: number, radius: number) {
  const rad = (deg * Math.PI) / 180;
  return {
    x: CX + radius * Math.cos(rad),
    y: CY - radius * Math.sin(rad),
  };
}

function arcPath(fromDeg: number, toDeg: number) {
  const p1 = pt(fromDeg, R);
  const p2 = pt(toDeg, R);
  // sweep 1: draw left → top → right over the top of the gauge
  return `M ${p1.x} ${p1.y} A ${R} ${R} 0 0 1 ${p2.x} ${p2.y}`;
}

const ZONES = [
  { color: GREEN, from: 180, to: 108, label: "Safe" },
  { color: AMBER, from: 108, to: 75.6, label: "Suspicious" },
  { color: RED, from: 75.6, to: 0, label: "Malicious" },
];

function zoneFor(score: number): string {
  if (score < 40) return GREEN;
  if (score < 58) return AMBER;
  return RED;
}

export function ThreatGauge({
  score,
  size = 250,
  className,
}: {
  score: number;
  size?: number;
  className?: string;
}) {
  const progress = useMotionValue(0);

  useEffect(() => {
    const controls = animate(progress, score / 100, {
      type: "spring",
      stiffness: 55,
      damping: 16,
    });
    return () => controls.stop();
  }, [score, progress]);

  const deg = useTransform(progress, (f) => 180 - 180 * f);
  const nx = useTransform(
    deg,
    (d) => CX + (R - 26) * Math.cos((d * Math.PI) / 180),
  );
  const ny = useTransform(
    deg,
    (d) => CY - (R - 26) * Math.sin((d * Math.PI) / 180),
  );
  const scoreText = useTransform(progress, (f) => String(Math.round(f * 100)));

  const activeZone = zoneFor(score);
  const verdictWord =
    score < 40 ? "SAFE" : score < 58 ? "SUSPICIOUS" : "MALICIOUS";
  const verdictColor = activeZone;

  const height = Math.round(size * (132 / 220));

  return (
    <svg
      viewBox="0 0 220 132"
      width={size}
      height={height}
      className={className}
      role="img"
      aria-label={`Threat score ${score} out of 100 — ${verdictWord}`}
    >
      {/* zone arcs */}
      {ZONES.map((z) => (
        <path
          key={z.label}
          d={arcPath(z.from, z.to)}
          fill="none"
          stroke={z.color}
          strokeWidth={12}
          strokeLinecap="round"
          opacity={z.color === activeZone ? 0.55 : 0.2}
        />
      ))}

      {/* ticks */}
      {Array.from({ length: 11 }, (_, i) => {
        const d = 180 - 18 * i;
        const p1 = pt(d, R + 6);
        const p2 = pt(d, R + 11);
        return (
          <line
            key={d}
            x1={p1.x}
            y1={p1.y}
            x2={p2.x}
            y2={p2.y}
            stroke="rgba(232,239,249,0.22)"
            strokeWidth={1.5}
            strokeLinecap="round"
          />
        );
      })}

      {/* progress arc */}
      <motion.path
        d={arcPath(180, 0)}
        fill="none"
        stroke="rgba(232,239,249,0.85)"
        strokeWidth={3}
        strokeLinecap="round"
        style={{ pathLength: progress, opacity: 0.9 }}
      />

      {/* needle */}
      <motion.line
        x1={CX}
        y1={CY}
        x2={nx}
        y2={ny}
        stroke={verdictColor}
        strokeWidth={2.5}
        strokeLinecap="round"
        style={{ filter: `drop-shadow(0 0 5px ${verdictColor}80)` }}
      />
      <circle cx={CX} cy={CY} r={5} fill="#e8eff9" stroke={verdictColor} strokeWidth={2} />

      {/* end labels */}
      <text
        x={16}
        y={126}
        fill={GREEN}
        fontSize={9}
        fontWeight={700}
        letterSpacing={1.5}
      >
        SAFE
      </text>
      <text
        x={204}
        y={126}
        fill={RED}
        fontSize={9}
        fontWeight={700}
        letterSpacing={1.5}
        textAnchor="end"
      >
        RISK
      </text>

      {/* center readout */}
      <motion.text
        x={CX}
        y={98}
        textAnchor="middle"
        fill="#e8eff9"
        fontSize={34}
        fontWeight={700}
        fontFamily="'JetBrains Mono', ui-monospace, monospace"
      >
        {scoreText}
      </motion.text>
      <text
        x={CX}
        y={118}
        textAnchor="middle"
        fill={verdictColor}
        fontSize={11}
        fontWeight={700}
        letterSpacing={2}
      >
        {verdictWord}
      </text>
    </svg>
  );
}
