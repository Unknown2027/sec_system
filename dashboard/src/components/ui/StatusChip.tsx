/** Chip de estado da API (.fcf-pill.fcf-pill--ok + .fcf-dot) do cabeçalho Sentinela. */
export type ApiHealth = 'online' | 'offline' | 'unknown'

export function StatusChip({ health }: { health: boolean | null }) {
  const state: ApiHealth = health === null ? 'unknown' : health ? 'online' : 'offline'
  const label = state === 'online' ? 'API online' : state === 'offline' ? 'API offline' : 'API a verificar…'
  return (
    <span
      className="fcf-pill fcf-pill--ok inline-flex items-center"
      title="GET /healthz do Control Plane"
      role="status"
    >
      <span className="fcf-dot" aria-hidden="true" />
      {label}
    </span>
  )
}
