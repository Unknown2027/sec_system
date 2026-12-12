/**
 * FloatingCard — cartão flutuante inclinado (-3° / 0° / +3°) que ao passar
 * o rato endireita, brilha e faz tilt 3D suave. Parallax oposto ao olho
 * (Layout passa o shift via CSS var --dream-parallax-x/y).
 */
import { useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { useReducedMotion } from '../../hooks/useReducedMotion'
import { cx } from '../../lib/format'

export interface FloatingCardProps {
  /** Ângulo base de inclinação em graus (-3, 0, +3). */
  tilt?: number
  title?: ReactNode
  actions?: ReactNode
  children: ReactNode
  className?: string
  /** Debug à direita / Ações à esquerda — usado só para styling rápido. */
  variant?: 'left' | 'center' | 'right'
  /** Aplica o parallax (sentido oposto ao olho). */
  parallax?: boolean
}

export function FloatingCard({
  tilt = 0,
  title,
  actions,
  children,
  className,
  variant,
  parallax = true,
}: FloatingCardProps) {
  const ref = useRef<HTMLElement | null>(null)
  const reduced = useReducedMotion()
  const [hover, setHover] = useState(false)
  const [local, setLocal] = useState({ rx: 0, ry: 0 })

  const onMove = (e: React.PointerEvent) => {
    if (reduced || !ref.current) return
    const r = ref.current.getBoundingClientRect()
    const px = (e.clientX - r.left) / Math.max(1, r.width) - 0.5
    const py = (e.clientY - r.top) / Math.max(1, r.height) - 0.5
    setLocal({ rx: -py * 6, ry: px * 8 })
  }

  const baseTilt = hover || reduced ? 0 : tilt
  const transform = `rotate(${baseTilt}deg) rotateX(${local.rx}deg) rotateY(${local.ry}deg) translate3d(0, ${hover && !reduced ? -2 : 0}px, 0)`

  return (
    <section
      ref={ref}
      data-variant={variant ?? ''}
      onPointerEnter={() => setHover(true)}
      onPointerLeave={() => {
        setHover(false)
        setLocal({ rx: 0, ry: 0 })
      }}
      onPointerMove={onMove}
      className={cx(
        'dream-card p-4 shadow-2xl shadow-black/40 transition-[box-shadow,border-color] duration-300',
        className,
      )}
      style={{
        transform,
        transformStyle: 'preserve-3d',
        transitionProperty: 'transform, box-shadow, border-color',
        transitionDuration: '380ms',
        transitionTimingFunction: 'cubic-bezier(0.22,1,0.36,1)',
        boxShadow: hover
          ? '0 24px 60px rgba(0,0,0,0.5), 0 0 34px var(--glow)'
          : undefined,
        borderColor: hover ? 'var(--accent-border)' : undefined,
      }}
    >
      {parallax ? <span aria-hidden="true" className="contents" /> : null}
      {title ? (
        <header className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div>{title}</div>
          {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
        </header>
      ) : null}
      {children}
    </section>
  )
}
