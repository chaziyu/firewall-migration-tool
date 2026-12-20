import { saveBlobWithFallback } from '../../platform/desktop/files'
import { reviewClassification } from './adapters/normalization'
import { buildConvertedSectionTables } from './migrationResultTables'
import type {
  UnifiedConversionResult,
  UnifiedMappingColumn,
  UnifiedMappingRow,
  UnifiedMatchField,
} from './adapters/contracts'

export type MigrationHtmlReportParams = {
  sourceVendor: string
  targetLabel: string
  baseline: string
  format: string
  result: UnifiedConversionResult
  mappingColumns: UnifiedMappingColumn[]
  mappingRows: UnifiedMappingRow[]
  globalFields: UnifiedMatchField[]
  matchValues: Record<string, string>
}

export function escapeHtml(value: unknown): string {
  const str = value === null || value === undefined ? '' : String(value)
  return str
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function vendorDisplayName(vendor: string): string {
  const normalized = vendor.toLowerCase()
  if (normalized === 'fortigate') return 'FortiGate FortiOS'
  if (normalized === 'palo_alto') return 'Palo Alto PAN-OS'
  return vendor ? vendor.replaceAll('_', ' ') : 'Source Firewall'
}

export function buildMigrationHtmlReport(params: MigrationHtmlReportParams): string {
  const {
    sourceVendor,
    targetLabel,
    baseline,
    format,
    result,
    mappingColumns,
    mappingRows,
    globalFields,
    matchValues,
  } = params

  const sourceTitle = vendorDisplayName(sourceVendor)
  const generatedAt = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
  const statusTone = result.status === 'READY' ? 'ready' : result.status === 'PARTIAL' ? 'partial' : 'neutral'
  const mappedInputCount = globalFields.length + mappingRows.length
  const hasScope = mappingRows.some((row) => Boolean(row.scope))

  const globalTable = globalFields.length > 0
    ? `
      <section class="card">
        <h2>Target Environment Settings</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Setting</th><th>Scope</th><th>Value</th></tr>
            </thead>
            <tbody>
              ${globalFields.map((field) => `
                <tr>
                  <td>${escapeHtml(field.label)}</td>
                  <td class="muted">${escapeHtml(field.scope ?? '—')}</td>
                  <td class="mono">${escapeHtml(matchValues[field.key] ?? field.value ?? '—')}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </section>
    `
    : ''

  const mappingTable = mappingRows.length > 0
    ? `
      <section class="card">
        <h2>Interface &amp; Zone Mappings (${mappingRows.length})</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                ${hasScope ? '<th>Scope</th>' : ''}
                ${mappingColumns.map((col) => `<th>${escapeHtml(col.label)}</th>`).join('')}
              </tr>
            </thead>
            <tbody>
              ${mappingRows.map((row) => `
                <tr>
                  <td class="mono strong">${escapeHtml(row.sourceName)}</td>
                  ${hasScope ? `<td class="muted">${escapeHtml(row.scope ?? '—')}</td>` : ''}
                  ${mappingColumns.map((col) => {
                    const field = row.fields[col.role]
                    const val = field ? (matchValues[field.key] ?? field.value ?? '') : ''
                    return `<td class="mono">${escapeHtml(val || '—')}</td>`
                  }).join('')}
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </section>
    `
    : ''

  const familyGrid = result.convertedFamilies.length > 0
    ? `
      <div class="family-grid">
        ${result.convertedFamilies.map((fam) => `
          <div class="family-tile">
            <span>${escapeHtml(fam.label)}</span>
            <strong class="mono">${escapeHtml(fam.count)}</strong>
          </div>
        `).join('')}
      </div>
    `
    : ''

  const convertedSections = buildConvertedSectionTables(result.convertedItems)

  function actionPillClass(val: string): string {
    const lower = val.trim().toLowerCase()
    if (lower === 'allow' || lower === 'permit' || lower === 'accept' || lower === 'create' || lower === 'configure' || lower === 'reuse') {
      return 'pill pill-ready'
    }
    if (lower === 'deny' || lower === 'drop' || lower === 'reject' || lower === 'block') {
      return 'pill pill-partial'
    }
    return 'pill pill-neutral'
  }

  const convertedPanelHtml = convertedSections.length > 0
    ? `
      <div class="sub-tabs" role="tablist">
        ${convertedSections.map((sec, idx) => `
          <button type="button" class="sub-tab-btn" role="tab" aria-selected="${idx === 0 ? 'true' : 'false'}" data-subtab="sec-${idx}">
            ${escapeHtml(sec.category)} (${escapeHtml(sec.count)})
          </button>
        `).join('')}
      </div>
      ${convertedSections.map((sec, idx) => `
        <div data-subpanel="sec-${idx}" class="${idx === 0 ? '' : 'hidden'}">
          <div class="toolbar">
            <input type="search" class="search" placeholder="Filter ${escapeHtml(sec.category.toLowerCase())}..." data-search="sec-${idx}" />
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  ${sec.columns.map((col) => `<th>${escapeHtml(col.label)}</th>`).join('')}
                </tr>
              </thead>
              <tbody data-tbody="sec-${idx}">
                ${sec.rows.map((row) => `
                  <tr data-filter-row>
                    ${sec.columns.map((col) => {
                      const val = row.cells[col.key] ?? '—'
                      if (col.badge) {
                        return `<td><span class="${actionPillClass(val)}">${escapeHtml(val)}</span></td>`
                      }
                      return `<td class="${col.mono ? 'mono strong' : ''}">${escapeHtml(val)}</td>`
                    }).join('')}
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>
      `).join('')}
    `
    : '<p class="muted">No converted items recorded.</p>'

  const excludedSummaryHtml = result.excludedReasons.length > 0
    ? `
      <div class="table-wrap summary-gap">
        <table>
          <thead>
            <tr><th>Category</th><th>Count</th><th>Reasons</th></tr>
          </thead>
          <tbody>
            ${result.excludedReasons.map((item) => `
              <tr>
                <td>${escapeHtml(item.label)}</td>
                <td class="mono strong">${escapeHtml(item.count)}</td>
                <td>${escapeHtml(item.reason)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `
    : ''

  const excludedRowsHtml = result.excludedItems.length > 0
    ? result.excludedItems.map((item) => `
      <tr data-filter-row>
        <td>${escapeHtml(item.category)}</td>
        <td class="mono strong">${escapeHtml(item.sourceName)}</td>
        <td><span class="pill pill-partial">${escapeHtml(reviewClassification(item))}</span></td>
        <td>${escapeHtml(item.detail)}<div class="muted">${escapeHtml(item.disposition)}</div></td>
      </tr>
    `).join('')
    : '<tr><td colspan="4" class="muted">No excluded or manual items.</td></tr>'

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(sourceTitle)} to ${escapeHtml(targetLabel)} — Migration Comparison Report</title>
  <style>
    :root {
      color-scheme: light;
    }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 24px; background: #f8fafc; color: #1e293b; font-family: system-ui, -apple-system, 'Segoe UI', Roboto, Arial, sans-serif; font-size: 14px; line-height: 1.5; }
    .page { max-width: 1200px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
    .card { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 16px 20px; }
    .header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; }
    h1 { margin: 0 0 4px; font-size: 20px; color: #0f172a; }
    h2 { margin: 0 0 12px; font-size: 15px; color: #0f172a; }
    .meta { margin: 0; color: #64748b; font-size: 13px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 14px; }
    .kpi { background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; }
    .kpi-label { display: block; font-size: 12px; font-weight: 600; color: #64748b; }
    .kpi-val { font-size: 20px; font-weight: 700; font-family: 'Cascadia Mono', 'JetBrains Mono', ui-monospace, Consolas, monospace; color: #0f172a; }
    .family-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px; margin-top: 12px; }
    .family-tile { display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 6px; background: #f1f5f9; font-size: 13px; }
    .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
    .pill-ready { background: #dcfce7; color: #166534; }
    .pill-partial { background: #fef3c7; color: #92400e; }
    .pill-neutral { background: #e2e8f0; color: #334155; }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; border-bottom: 1px solid #cbd5e1; padding-bottom: 10px; margin-bottom: 12px; }
    .tab-btn { border: 1px solid #cbd5e1; background: #f1f5f9; color: #1e293b; border-radius: 6px; padding: 6px 12px; font-size: 13px; font-weight: 600; cursor: pointer; }
    .tab-btn[aria-selected="true"] { background: #2563eb; border-color: #2563eb; color: #ffffff; }
    .sub-tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .sub-tab-btn { border: 1px solid #cbd5e1; background: #ffffff; color: #1e293b; border-radius: 6px; padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer; }
    .sub-tab-btn[aria-selected="true"] { background: #eff6ff; border-color: #2563eb; color: #0f172a; }
    .toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 10px; }
    .search { min-width: 240px; flex: 1 1 260px; max-width: 420px; height: 34px; padding: 0 10px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 13px; }
    .copy-btn { border: 1px solid #cbd5e1; background: #ffffff; color: #0f172a; border-radius: 6px; padding: 6px 12px; font-size: 13px; font-weight: 600; cursor: pointer; }
    .table-wrap { max-height: 560px; overflow: auto; border: 1px solid #cbd5e1; border-radius: 8px; }
    .summary-gap { margin-bottom: 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { padding: 8px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }
    thead th { position: sticky; top: 0; background: #f1f5f9; font-size: 12px; font-weight: 600; color: #0f172a; border-bottom: 1px solid #cbd5e1; }
    tbody tr:last-child td { border-bottom: 0; }
    .mono { font-family: 'Cascadia Mono', 'JetBrains Mono', ui-monospace, Consolas, monospace; }
    .strong { font-weight: 600; color: #0f172a; }
    .muted { color: #64748b; }
    pre { margin: 0; padding: 14px; border-radius: 8px; background: #0f172a; color: #f1f5f9; font-family: 'Cascadia Mono', 'JetBrains Mono', ui-monospace, Consolas, monospace; font-size: 12px; overflow: auto; max-height: 560px; white-space: pre-wrap; word-break: break-word; }
    .hidden { display: none; }
    @media print {
      body { padding: 0; background: #ffffff; }
      .tabs, .toolbar, .copy-btn { display: none; }
      .hidden { display: block !important; }
      .table-wrap, pre { max-height: none; overflow: visible; }
    }
  </style>
</head>
<body>
  <main class="page">
    <header class="card">
      <div class="header">
        <div>
          <h1>${escapeHtml(sourceTitle)} &rarr; ${escapeHtml(targetLabel)}</h1>
          <p class="meta">Baseline: ${escapeHtml(baseline)} &middot; Output Format: ${escapeHtml(format)} &middot; Generated: ${escapeHtml(generatedAt)}</p>
        </div>
        <span class="pill pill-${statusTone}">${escapeHtml(result.statusLabel)}</span>
      </div>
      <div class="kpi-grid">
        <div class="kpi"><span class="kpi-label">Converted Items</span><span class="kpi-val">${escapeHtml(result.convertedTotal)}</span></div>
        <div class="kpi"><span class="kpi-label">Review records</span><span class="kpi-val">${escapeHtml(result.excludedCount)}</span></div>
        <div class="kpi"><span class="kpi-label">Commands / Files</span><span class="kpi-val">${escapeHtml(result.commandCount)}</span></div>
        <div class="kpi"><span class="kpi-label">Mapped Inputs</span><span class="kpi-val">${escapeHtml(mappedInputCount)}</span></div>
      </div>
      ${familyGrid}
    </header>

    ${globalTable}
    ${mappingTable}

    <section class="card">
      <div class="tabs" role="tablist">
        <button type="button" class="tab-btn" role="tab" aria-selected="true" data-tab="converted">Converted Items (${escapeHtml(result.convertedItems.length)})</button>
        <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="excluded">Review records (${escapeHtml(result.excludedItems.length)})</button>
        <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="config">Generated Config (${escapeHtml(result.commandCount)})</button>
      </div>

      <div data-panel="converted">
        ${convertedPanelHtml}
      </div>

      <div data-panel="excluded" class="hidden">
        ${excludedSummaryHtml}
        <div class="toolbar">
          <input type="search" class="search" placeholder="Filter review records..." data-search="excluded" />
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Category</th><th>Source Name</th><th>Status</th><th>Reason</th></tr>
            </thead>
            <tbody data-tbody="excluded">
              ${excludedRowsHtml}
            </tbody>
          </table>
        </div>
      </div>

      <div data-panel="config" class="hidden">
        <div class="toolbar">
          <span class="meta">Generated target output (${escapeHtml(result.commandCount)} commands/files)</span>
          <button type="button" class="copy-btn" id="copy-config-btn">Copy output</button>
        </div>
        <pre><code id="generated-config-code">${escapeHtml(result.commandPreview || 'No generated commands.')}</code></pre>
      </div>
    </section>
  </main>
  <script>
    (function () {
      var tabs = document.querySelectorAll('[data-tab]');
      var panels = document.querySelectorAll('[data-panel]');
      tabs.forEach(function (btn) {
        btn.addEventListener('click', function () {
          var target = btn.getAttribute('data-tab');
          tabs.forEach(function (b) { b.setAttribute('aria-selected', b === btn ? 'true' : 'false'); });
          panels.forEach(function (p) {
            p.classList.toggle('hidden', p.getAttribute('data-panel') !== target);
          });
        });
      });
      var subTabs = document.querySelectorAll('[data-subtab]');
      var subPanels = document.querySelectorAll('[data-subpanel]');
      subTabs.forEach(function (btn) {
        btn.addEventListener('click', function () {
          var target = btn.getAttribute('data-subtab');
          subTabs.forEach(function (b) { b.setAttribute('aria-selected', b === btn ? 'true' : 'false'); });
          subPanels.forEach(function (p) {
            p.classList.toggle('hidden', p.getAttribute('data-subpanel') !== target);
          });
        });
      });
      document.querySelectorAll('[data-search]').forEach(function (input) {
        input.addEventListener('input', function () {
          var key = input.getAttribute('data-search');
          var query = input.value.trim().toLowerCase();
          var tbody = document.querySelector('[data-tbody="' + key + '"]');
          if (!tbody) return;
          tbody.querySelectorAll('tr[data-filter-row]').forEach(function (row) {
            var text = (row.textContent || '').toLowerCase();
            row.style.display = !query || text.indexOf(query) !== -1 ? '' : 'none';
          });
        });
      });
      var copyBtn = document.getElementById('copy-config-btn');
      var codeEl = document.getElementById('generated-config-code');
      if (copyBtn && codeEl) {
        copyBtn.addEventListener('click', function () {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(codeEl.textContent || '').then(function () {
              copyBtn.textContent = 'Copied';
              setTimeout(function () { copyBtn.textContent = 'Copy output'; }, 2000);
            });
          }
        });
      }
    })();
  </script>
</body>
</html>`
}

export function downloadHtmlReport(html: string, filename: string) {
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
  void saveBlobWithFallback(blob, filename)
}
