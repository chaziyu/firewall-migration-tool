import type { ReactNode } from 'react'
import styles from './StepWorkflowTemplate.module.css'

export type WorkflowStepItem = {
  id: string
  label: string
  status?: 'pending' | 'active' | 'done'
  disabled?: boolean
}

export type StepWorkflowTemplateProps = {
  title?: string
  description?: ReactNode
  steps: WorkflowStepItem[]
  activeStepId: string
  onSelectStep?: (id: string) => void
  actions?: ReactNode
  children: ReactNode
  className?: string
}

export function StepWorkflowTemplate({
  title,
  description,
  steps,
  activeStepId,
  onSelectStep,
  actions,
  children,
  className = '',
}: StepWorkflowTemplateProps) {
  return (
    <section className={[styles.workflow, className].filter(Boolean).join(' ')}>
      {(title || description || actions) && (
        <header className={styles.header}>
          <div className={styles.headerCopy}>
            {title && <h2 className={styles.title}>{title}</h2>}
            {description && <p className={styles.description}>{description}</p>}
          </div>
          {actions && <div className={styles.actions}>{actions}</div>}
        </header>
      )}

      <nav className={styles.stepper} aria-label="Workflow steps">
        {steps.map((step, index) => {
          const isActive = step.id === activeStepId || step.status === 'active'
          const isDone = !isActive && step.status === 'done'
          const stepClass = [
            styles.step,
            isActive ? styles.stepActive : '',
            isDone ? styles.stepDone : '',
          ]
            .filter(Boolean)
            .join(' ')

          return (
            <button
              key={step.id}
              type="button"
              className={stepClass}
              aria-current={isActive ? 'step' : undefined}
              disabled={step.disabled || !onSelectStep}
              onClick={() => onSelectStep?.(step.id)}
            >
              <span className={styles.stepIndex}>{isDone ? '✓' : index + 1}</span>
              <span>{step.label}</span>
            </button>
          )
        })}
      </nav>

      <div className={styles.content}>{children}</div>
    </section>
  )
}
