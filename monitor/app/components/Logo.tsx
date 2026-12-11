/** Cordon mark "Ring": a dashed cordon around the core (the app) – in paper on an ink tile (design v7 look) */
export function Logo({ size = 22, title }: { size?: number; title?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 48 48" fill="none" role={title ? 'img' : undefined} aria-hidden={title ? undefined : true} aria-label={title}>
      <rect x="1" y="1" width="46" height="46" rx="8" style={{ fill: 'var(--ink-fill)' }} />
      <g transform="translate(9.75 9.75) scale(0.594)">
        <circle cx="24" cy="24" r="16" fill="none" strokeWidth="5" strokeLinecap="round" strokeDasharray="14.1 6.0" transform="rotate(-80 24 24)" style={{ stroke: 'var(--ink-on)' }} />
        <circle cx="24" cy="24" r="6" style={{ fill: 'var(--ink-on)' }} />
      </g>
    </svg>
  );
}
