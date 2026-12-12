/** Secções do SOC (dados puros — separados do componente Layout por Fast Refresh). */

export type SectionId = 'overview' | 'posture' | 'deception' | 'agents' | 'tactical' | 'counter' | 'forensics' | 'integrations' | 'onboarding' | 'reports'

export const SECTIONS: Array<{ id: SectionId; label: string; hint: string }> = [
  { id: 'overview', label: 'Visão Geral', hint: 'Saúde do SOC e indicadores em tempo real' },
  { id: 'posture', label: 'Postura & Onboarding', hint: 'Jurisdição, ativos protegidos e modo de resposta' },
  { id: 'deception', label: 'Opt-in & Deception', hint: 'UEBA, DLP, rede, canaries e tarpits' },
  { id: 'agents', label: 'Agentes', hint: 'Inventário e saúde dos agentes registados no Core' },
  { id: 'tactical', label: 'Consola Tática', hint: 'Incidentes, kill-chain, XAI e auditoria' },
  { id: 'counter', label: 'Contra-Ofensiva & Ledger', hint: '4 olhos, token legal, reversibilidade e kill-switch' },
  { id: 'forensics', label: 'Perícia & Atribuição', hint: 'Cadeia de custódia, trio anti-CGNAT e bundle' },
  { id: 'integrations', label: 'Integrações', hint: 'SIEM, SOAR, webhooks e alertas por tenant' },
  { id: 'onboarding', label: 'Onboarding Comercial', hint: 'Novo tenant: plano, edição, admin, KMS e primeiro agente' },
  { id: 'reports', label: 'Relatório Executivo', hint: 'Compliance, SLA/MTTR, consentimentos e cadeia de custódia' },
]
