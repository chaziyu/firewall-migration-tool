import { AlertBox } from '../../../components/common/AlertBox'
import { Badge } from '../../../components/common/Badge'
import { Button } from '../../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { tabKeyboard } from '../../../components/common/tabKeyboard'
import type { PortableCliResponse, PortableCliSkippedSecret } from '../../source/types'
import { riskBadgeProps, type OutputTab } from '../hooks/usePortableCli'
import styles from '../PortableCliPanel.module.css'

const SECRET_COLUMNS: DataTableColumn<PortableCliSkippedSecret>[] = [
  { key: 'vdom', label: 'VDOM / Scope', cellText: (row) => row.vdom || 'root' },
  { key: 'section', label: 'Section', mono: true, sortable: true, cellText: (row) => row.section },
  { key: 'object_name', label: 'Object', mono: true, sortable: true, cellText: (row) => row.object_name || '—' },
  { key: 'key', label: 'Secret Field', mono: true, sortable: true, cellText: (row) => row.key },
]

interface PortableCliResultsProps {
  result: PortableCliResponse
  activeTab: OutputTab
  onTabChange: (tab: OutputTab) => void
  onCopy: (label: string, text: string) => void
  onDownload: () => void
}

export function PortableCliResults({
  result,
  activeTab,
  onTabChange,
  onCopy,
  onDownload,
}: PortableCliResultsProps) {
  return (
    <section className="fw-card" aria-label="Portable CLI output">
      {result.warnings.length > 0 && (
        <AlertBox tone="warn" title="Review before pasting onto target FortiGate">
          <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
            {result.warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </AlertBox>
      )}

      <div className={styles.actionsRow} style={{ marginTop: result.warnings.length > 0 ? 12 : 0 }}>
        <Button
          type="button"
          variant="primary"
          disabled={!result.combined_cli}
          onClick={() => onCopy('All Selected CLI', result.combined_cli)}
        >
          Copy All Selected CLI ({result.combined_line_count.toLocaleString()} lines)
        </Button>
        <Button
          type="button"
          variant="secondary"
          disabled={!result.combined_cli}
          onClick={onDownload}
        >
          Download {result.output_filename}
        </Button>
      </div>

      <nav className="report-object-tabs fw-tablist" style={{ marginTop: 14 }} role="tablist" aria-label="Portable CLI views" onKeyDown={tabKeyboard}>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'parts'}
          className={`fw-tab-btn${activeTab === 'parts' ? ' active' : ''}`}
          onClick={() => onTabChange('parts')}
        >
          By Part ({result.blocks.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'combined'}
          className={`fw-tab-btn${activeTab === 'combined' ? ' active' : ''}`}
          onClick={() => onTabChange('combined')}
        >
          Combined CLI
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'secrets'}
          className={`fw-tab-btn${activeTab === 'secrets' ? ' active' : ''}`}
          onClick={() => onTabChange('secrets')}
        >
          Guarded Secrets ({result.skipped_secrets.length})
        </button>
      </nav>

      <div style={{ marginTop: 12 }}>
        {activeTab === 'parts' ? (
          result.blocks.length === 0 ? (
            <p className={styles.note}>No matching configuration blocks found for the selected categories.</p>
          ) : (
            <div className={styles.blockList}>
              {result.blocks.map((block) => {
                const badge = riskBadgeProps(block.risk)
                return (
                  <article key={block.id} className={styles.blockCard}>
                    <div className={styles.blockHead}>
                      <div className={styles.blockTitle}>
                        <span>{block.label}</span>
                        <Badge variant={badge.variant}>{badge.text}</Badge>
                        <span className={styles.blockStats}>
                          {block.entry_count.toLocaleString()} entries · {block.line_count.toLocaleString()} lines
                          {block.secret_count > 0 ? ` · ${block.secret_count} secret(s) guarded` : ''}
                        </span>
                      </div>
                      <Button
                        type="button"
                        variant="secondary"
                        size="compact"
                        onClick={() => onCopy(block.label, block.cli_text)}
                      >
                        Copy {block.label} CLI
                      </Button>
                    </div>
                    <pre className={styles.codePreview}>{block.cli_text}</pre>
                  </article>
                )
              })}
            </div>
          )
        ) : activeTab === 'combined' ? (
          result.combined_cli ? (
            <pre className={styles.codePreview}>{result.combined_cli}</pre>
          ) : (
            <p className={styles.note}>No CLI commands generated for the selected categories.</p>
          )
        ) : result.skipped_secrets.length === 0 ? (
          <p className={styles.note}>No password, PSK, or certificate fields matched inside the selected sections.</p>
        ) : (
          <DataTable
            columns={SECRET_COLUMNS}
            rows={result.skipped_secrets}
            rowKey={(row, idx) => `${row.vdom}:${row.section}:${row.object_name}:${row.key}:${idx}`}
            emptyMessage="No guarded secrets."
          />
        )}
      </div>
    </section>
  )
}
