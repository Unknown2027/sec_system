/** Secções do SOC (dados puros — separados do componente Layout por Fast Refresh). */

export type SectionId = 'overview' | 'posture' | 'deception' | 'tactical' | 'counter' | 'forensics'

export const SECTIONS: Array<{ id: SectionId; label: string; hint: string }> = [
  { id: 'overview', label: 'Visão Geral', hint: 'Saúde do SOC e indicadores em tempo real' },
  { id: 'posture', label: 'Postura & Onboarding', hint: 'Jurisdição, ativos protegidos e modo de resposta' },
  { id: 'deception', label: 'Opt-in & Deception', hint: 'UEBA, DLP, rede, canaries e tarpits' },
  { id: 'tactical', label: 'Consola Tática', hint: 'Incidentes, kill-chain, XAI e auditoria' },
  { id: 'counter', label: 'Contra-Ofensiva & Ledger', hint: '4 olhos, token legal, reversibilidade e kill-switch' },
  { id: 'forensics', label: 'Perícia & Atribuição', hint: 'Cadeia de custódia, trio anti-CGNAT e bundle' },
]
