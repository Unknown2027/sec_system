/**
 * Configuração da camada visual "Olho Onírico".
 *
 * Todos os parâmetros de intensidade dos efeitos vivem aqui — ajusta e a UI
 * inteira (olho, chão de ondas, equalizador, anéis, partículas) adapta-se
 * sem tocar em componentes. Nada disto altera lógica: é só apresentação.
 *
 * Nota (Tailwind v4): o projeto usa Tailwind v4 (@import "tailwindcss" +
 * @theme). Mantemos a API de classes v4 existente; o tema CSS em
 * src/styles/theme.css apenas re-aponta as variáveis para a identidade
 * surreal por modo (SIMULAÇÃO vs REAL) e por humor.
 */

export const FX = {
  /** Intensidade global dos efeitos (1 = normal). */
  intensity: 1,

  /** Chão de ondas. */
  floor: {
    /** Número de linhas em perspetiva (modo completo). */
    lines: 30,
    /** Nº de linhas no modo "leve" (FPS baixo sustentado). */
    linesLight: 14,
    /** Amplitude base em px no horizonte. */
    amplitude: 10,
    /** Nº de sinusoides sobrepostas por linha. */
    waves: 3,
    /** devicePixelRatio máximo do canvas. */
    maxDpr: 2,
    /** Máx. de ondulações (ripples) simultâneas do rato. */
    maxRipples: 8,
    /** Raio máximo de um ripple em px. */
    rippleRadius: 170,
    /** Duração da onda de um ripple em ms. */
    rippleMs: 2400,
    /** Pulso forte do clique no chão (raio, duração ms). */
    pulseRadius: 340,
    pulseMs: 1600,
    /** Altura do horizonte (% da altura do canvas). */
    horizonRatio: 0.64,
  },

  /** Equalizador de voz no horizonte. */
  eq: {
    /** Barras (envolvente em sino). */
    bars: 72,
    /** Barras no modo leve. */
    barsLight: 40,
    /** Altura máxima em px. */
    maxHeight: 90,
  },

  /** Olho vivo. */
  eye: {
    /** Deslocamento máximo da íris (px no viewBox 600×260). */
    gazeMaxX: 46,
    gazeMaxY: 22,
    /** Fator de easing do olhar (0–1, maior = mais rápido). */
    gazeEase: 0.08,
    /** Dilatação mínima/máxima da pupila. */
    pupilMin: 0.82,
    pupilMax: 1.18,
    /** Intervalo de piscadas espontâneas (ms). */
    blinkMinMs: 3000,
    blinkMaxMs: 7000,
    /** Duração de uma piscadela (ms). */
    blinkMs: 200,
    /** Probabilidade de piscar duplo. */
    doubleBlinkChance: 0.25,
    /** Segundos sem interação até ficar sonolento. */
    sleepAfterS: 20,
    /** Abertura das pálpebras quando sonolento (0–1; ~30% = 0.3). */
    sleepyOpen: 0.3,
  },

  /** Partículas de poeira de luz (opcional, desligável). */
  particles: {
    enabled: true,
    count: 48,
    countLight: 16,
  },

  /** Neblina no horizonte (opcional, desligável). */
  fog: {
    enabled: true,
  },

  /** Relâmpagos raríssimos no horizonte (opcional, desligável). */
  lightning: {
    enabled: true,
    /** Intervalo médio entre relâmpagos (ms). */
    meanIntervalMs: 26000,
  },

  /** Parallax suave (olho vs cartões em sentidos opostos). */
  parallax: {
    enabled: true,
    /** Deslocamento máximo do olho em px. */
    eyeMaxPx: 14,
    /** Deslocamento máximo dos cartões em px (sentido oposto). */
    cardsMaxPx: 10,
  },

  /** Modo "leve": ativa se o FPS médio ficar abaixo disto durante `sustainMs`. */
  perf: {
    fpsThreshold: 42,
    sustainMs: 4000,
  },

  /** Efeitos sonoros de UI (desligado por defeito; sem assets, WebAudio). */
  sound: {
    enabled: false,
  },
} as const

export type Fx = typeof FX

/** Cor do humor para o equalizador/anéis/linhas do chão (interpolação suave na UI). */
export const MOOD_COLORS = {
  normal: '#ffb27a',
  real: '#5eead4',
  loading: '#22d3ee',
  error: '#ff5d73',
  'v-listen': '#06b6d4',
  'v-proc': '#8b5cf6',
  'v-speak': '#f59e0b',
} as const

export type MoodColorKey = keyof typeof MOOD_COLORS
