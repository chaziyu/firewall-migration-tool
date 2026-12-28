import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import * as jsxRuntime from 'react/jsx-runtime'
import * as presentation from '../../src/features/report/reportPresentation.ts'
import * as reportFormatting from '../../src/features/report/reportFormatting.ts'
const reportShared = { ...presentation, ...reportFormatting }

const compiledCache = new Map()
const TESTS_BASE = new URL('../', import.meta.url)

export function transpileCjs(relPath, append = '') {
  const key = `${relPath}\0${append}`
  if (!compiledCache.has(key)) {
    const source = readFileSync(new URL(relPath, TESTS_BASE), 'utf8')
    const input = append ? `${source}\n${append}` : source
    compiledCache.set(
      key,
      ts.transpileModule(input, {
        compilerOptions: {
          module: ts.ModuleKind.CommonJS,
          jsx: ts.JsxEmit.ReactJSX,
          target: ts.ScriptTarget.ES2022,
        },
      }).outputText,
    )
  }
  return compiledCache.get(key)
}

export function loadCjs(relPath, resolve, { append = '' } = {}) {
  const compiled = transpileCjs(relPath, append)
  const exports = {}
  const mod = { exports }
  const req = typeof resolve === 'function'
    ? resolve
    : (name) => {
        if (name.endsWith('/quickSearchNavigation') && !(name in resolve)) {
          return loadCjs('../src/features/report/quickSearchNavigation.ts', {})
        }
        if (name.endsWith('.css') && !(name in resolve)) {
          return new Proxy({}, { get: (_target, property) => String(property) })
        }
        assert.ok(name in resolve, `Unexpected import in ${relPath}: ${name}`)
        return resolve[name]
      }
  new Function('require', 'exports', 'module', compiled)(req, exports, mod)
  return mod.exports
}

export function nodes(node) {
  if (Array.isArray(node)) return node.flatMap(nodes)
  if (node && typeof node === 'object') {
    if (typeof node.type === 'function' && (node.type.__reportExpandable || node.type.__tsfExpandable || node.type.name === 'RelationshipBody')) {
      return [node, ...nodes(node.type(node.props))]
    }
    return [node, ...nodes(node.props?.children)]
  }
  return []
}

export function createHookHarness() {
  const slots = []
  const setters = new Map()
  let cursor = 0
  let pending = false
  let pendingEffects = []
  const hooks = {
    useState(initial) {
      const index = cursor++
      if (!(index in slots)) slots[index] = typeof initial === 'function' ? initial() : initial
      if (!setters.has(index)) setters.set(index, (value) => {
        const next = typeof value === 'function' ? value(slots[index]) : value
        if (!Object.is(next, slots[index])) {
          slots[index] = next
          pending = true
        }
      })
      return [slots[index], setters.get(index)]
    },
    useMemo(factory, dependencies) {
      const index = cursor++
      const previous = slots[index]
      if (!previous || !dependencies || dependencies.some((value, i) => !Object.is(value, previous.dependencies?.[i]))) {
        slots[index] = { dependencies, value: factory() }
      }
      return slots[index].value
    },
    useDeferredValue(value) {
      return value
    },
    useCallback(callback, dependencies) {
      return hooks.useMemo(() => callback, dependencies)
    },
    useRef(value) {
      return hooks.useMemo(() => ({ current: value }), [])
    },
    useId() {
      return hooks.useMemo(() => 'test-id', [])
    },
    useLayoutEffect(fn, dependencies) {
      hooks.useEffect(fn, dependencies)
    },
    useEffect(fn, dependencies) {
      const index = cursor++
      const previous = slots[index]
      if (!previous || !dependencies || dependencies.some((value, i) => !Object.is(value, previous.dependencies?.[i]))) {
        pendingEffects.push(() => {
          previous?.cleanup?.()
          const cleanup = fn()
          slots[index] = { dependencies, cleanup }
          return cleanup
        })
      }
    },
  }
  return {
    hooks,
    slots,
    resetCursor() { cursor = 0 },
    isPending() { return pending },
    clearPending() { pending = false },
    flushEffects() {
      const queued = pendingEffects
      pendingEffects = []
      return queued.map((fn) => fn()).filter((cleanup) => typeof cleanup === 'function')
    },
  }
}

export function createSourceReportMocks(hooks, overrides = {}) {
  const { getEvidenceIdentity } = loadCjs('../src/features/source/sourceApi.ts', {
    '../../api/client': {},
    '../conversion/conversionApi': {},
    './checkpointBackupApi': {},
  })
  const useVirtualRows = loadCjs('../src/components/common/useVirtualRows.ts', {
    react: hooks,
  }).useVirtualRows
  const DataTable = loadCjs('../src/components/common/DataTable.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    './DataTable.module.css': new Proxy({}, { get: (_t, prop) => String(prop) }),
    './useVirtualRows': { useVirtualRows },
  }).DataTable
  const KeyValueGrid = loadCjs('../src/components/common/KeyValueGrid.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
  }).KeyValueGrid
  const PropertyTable = loadCjs('../src/components/common/PropertyTable.tsx', {
    'react/jsx-runtime': jsxRuntime,
  }).PropertyTable
  const policyColumns = loadCjs('../src/features/report/schemas/policyColumns.ts', {
    '../reportFormatting.ts': reportShared,
  })
  const policyOrder = loadCjs('../src/features/report/presentation/policyOrder.ts', {
    '../schemas/policyColumns.ts': policyColumns,
  })
  const SingletonPropertyGrid = loadCjs('../src/features/report/SingletonPropertyGrid.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/DataTable': { DataTable },
    '../../components/common/KeyValueGrid': { KeyValueGrid },
    '../../components/common/PropertyTable': { PropertyTable },
    './presentation/columns': presentation,
    './presentation/singleton': presentation,
    './reportFormatting': reportShared,
    './reportPresentation': presentation,
  }).SingletonPropertyGrid
  const ReportTableLayout = loadCjs('../src/components/templates/ReportTableLayout.tsx', { 'react/jsx-runtime': jsxRuntime }).ReportTableLayout
  const FilterToolbar = loadCjs('../src/components/templates/FilterToolbar.tsx', { 'react/jsx-runtime': jsxRuntime }).FilterToolbar
  FilterToolbar.__reportExpandable = true
  const validationModule = loadCjs('../src/features/report/ValidationFindingsView.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/DataTable': { DataTable },
    '../../components/templates/ReportTableLayout': { ReportTableLayout },
    '../../components/templates/FilterToolbar': { FilterToolbar },
    '../../components/templates/ToolbarDisclosure': { ToolbarDisclosure: 'details' },
    './presentation/columns': presentation,
    './presentation/securityAudit': loadCjs('../src/features/report/presentation/securityAudit.ts', {}),
    './reportFormatting': reportShared,
    '../source/sourceApi': overrides['../source/sourceApi'] ?? {},
    '../source/exportNames': loadCjs('../src/features/source/exportNames.ts', {}),
    './validationTargets': presentation,
    './reportPresentation': presentation,
    './ReportDetails': {},
  })
  const objectTypes = loadCjs('../src/features/report/objects/objectTypes.ts', {})
  const SourceRowsTable = loadCjs('../src/features/report/SourceRowsTable.tsx', {
    './schemas/policyColumns': policyColumns,
    './objects/objectTypes': objectTypes,
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/DataTable': { DataTable },
    './presentation/columns': presentation,
    './presentation/securityAudit': loadCjs('../src/features/report/presentation/securityAudit.ts', {}),
    './reportFormatting': reportShared,
    './reportPresentation': presentation,
  }).SourceRowsTable
  const objectStyles = new Proxy({}, { get: (_target, property) => String(property) })
  const TabBar = loadCjs('../src/components/templates/TabBar.tsx', {
    'react/jsx-runtime': jsxRuntime,
    '../common/ScrollableStrip': { ScrollableStrip: 'div' },
    '../common/tabKeyboard': {},
    './TabBar.module.css': new Proxy({}, { get: (_target, property) => String(property) }),
  }).TabBar
  TabBar.__reportExpandable = true
  const ObjectFilterBar = loadCjs('../src/features/report/objects/ObjectFilterBar.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    './objectTypes': objectTypes,
    '../../../components/templates/TabBar': { TabBar },
    './ObjectExplorer.module.css': objectStyles,
  }).ObjectFilterBar
  const reportTypes = loadCjs('../src/features/report/types.ts', {})
  let resolveLazyImport = () => { throw new Error('React.lazy mock has not been initialized') }
  const testReact = {
    ...hooks,
    lazy: (loader) => resolveLazyImport(loader),
    Suspense: 'Suspense',
  }
  const categories = loadCjs('../src/features/report/securityProfiles/categories.ts', {})
  const identity = loadCjs('../src/features/report/identity/categories.ts', {})
  const fmcSettings = loadCjs('../src/features/report/fmcSettingsPresentation.ts', {})
  const baseMocks = {
    '../../../components/common/KeyValueGrid': { KeyValueGrid },
    '../../../components/common/PropertyTable': { PropertyTable },
    '../../../components/common/ScrollableStrip': { ScrollableStrip: 'div' },
    '../../../components/templates/TabBar': { TabBar },
    '../../../components/templates/ToolbarDisclosure': { ToolbarDisclosure: 'details' },
    '../../../components/templates/ReportTableLayout': { ReportTableLayout },
    '../../../components/templates/FilterToolbar': { FilterToolbar },
    './identity/categories': identity,
    '../identity/categories': identity,
    './fmcSettingsPresentation': fmcSettings,
    '../fmcSettingsPresentation': fmcSettings,
    '../identity/CertificateLifecycle': { CertificateLifecycle: 'CertificateLifecycle' },
    './securityProfiles/categories': categories,
    '../securityProfiles/categories': categories,
    react: testReact,
    'react/jsx-runtime': jsxRuntime,
    './presentation/columns': presentation,
    '../presentation/columns': presentation,
    './presentation/sectionGrouping': presentation,
    '../presentation/sectionGrouping': presentation,
    './presentation/singleton': presentation,
    '../presentation/singleton': presentation,
    './schemas/policyColumns': policyColumns,
    '../schemas/policyColumns': policyColumns,
    './presentation/policyOrder': policyOrder,
    '../presentation/policyOrder': policyOrder,
    './presentation/systemOverview': presentation,
    '../presentation/systemOverview': presentation,
    './presentation/topology': presentation,
    '../presentation/topology': presentation,
    './reportFormatting': reportShared,
    '../reportFormatting': reportShared,
    './reportPresentation': presentation,
    '../reportPresentation': presentation,
    './types': reportTypes,
    '../types': reportTypes,
    './ConfigDiffPanel': { ConfigDiffPanel: 'ConfigDiffPanel' },
    '../ConfigDiffPanel': { ConfigDiffPanel: 'ConfigDiffPanel' },
    '../cve/RelatedCvesPanel': { RelatedCvesPanel: 'RelatedCvesPanel' },
    './PacketTracePanel': { PacketTracePanel: 'PacketTracePanel' },
    '../PacketTracePanel': { PacketTracePanel: 'PacketTracePanel' },
    './PmLookupPanel': { PmLookupPanel: 'PmLookupPanel' },
    './PolicyLookupPanel': { PolicyLookupPanel: 'PolicyLookupPanel' },
    '../PolicyLookupPanel': { PolicyLookupPanel: 'PolicyLookupPanel' },
    './ReportDetails': overrides['./ReportDetails'] ?? {},
    '../ReportDetails': overrides['./ReportDetails'] ?? {},
    './RouteLookupPanel': { RouteLookupPanel: 'RouteLookupPanel' },
    '../RouteLookupPanel': { RouteLookupPanel: 'RouteLookupPanel' },
    './ExcelExportControls': {},
    './LifecycleCard': { isLifecycleCardData: () => false, LifecycleCard: 'LifecycleCard' },
    '../LifecycleCard': { isLifecycleCardData: () => false, LifecycleCard: 'LifecycleCard' },
    './WhereUsedPanel': { WhereUsedPanel: 'WhereUsedPanel' },
    './SdwanView': { SdwanView: 'SdwanView' },
    '../SdwanView': { SdwanView: 'SdwanView' },
    './SourceRowsTable': { SourceRowsTable },
    '../SourceRowsTable': { SourceRowsTable },
    './objects/objectTypes': objectTypes,
    '../objects/objectTypes': objectTypes,
    './objects/ObjectFilterBar': { ObjectFilterBar },
    '../objects/ObjectFilterBar': { ObjectFilterBar },
    './ValidationFindingsView': validationModule,
    '../ValidationFindingsView': validationModule,
    './VpnInspectorView': { VpnInspectorView: 'VpnInspectorView' },
    '../VpnInspectorView': { VpnInspectorView: 'VpnInspectorView' },
    '../relationships/RelationshipInspector': { RelationshipInspector: 'RelationshipInspector' },
    '../relationships/systemModel': { isSystemRelationshipSection: (vendor, section) => (vendor === 'fortigate' && section === 'ha_config') || (vendor === 'palo_alto' && ['ha_configs', 'system_settings'].includes(section)) },
    './SecurityAuditPanel': { PublicExposureCard: 'PublicExposureCard', SecurityAuditPanel: 'SecurityAuditPanel' },
    '../SecurityAuditPanel': { PublicExposureCard: 'PublicExposureCard', SecurityAuditPanel: 'SecurityAuditPanel' },
    './PublicExposureCard': { PublicExposureCard: 'PublicExposureCard' },
    './SingletonPropertyGrid': { SingletonPropertyGrid },
    '../SingletonPropertyGrid': { SingletonPropertyGrid },
    '../FmcSystemSettingsView': { FmcSystemSettingsView: 'FmcSystemSettingsView' },
    './SslToIpsecPanel': { SslToIpsecPanel: 'SslToIpsecPanel' },
    '../SslToIpsecPanel': { SslToIpsecPanel: 'SslToIpsecPanel' },
    '../conversion/ConversionWorkspace': { ConversionWorkspace: 'ConversionWorkspace' },
    '../../conversion/ConversionWorkspace': { ConversionWorkspace: 'ConversionWorkspace' },
    '../sanitizer/ConfigurationSanitizerPanel': { ConfigurationSanitizerPanel: 'ConfigurationSanitizerPanel' },
    '../../components/common/DataTable': { DataTable },
    '../../components/common/tabKeyboard': {},
    '../../../components/common/tabKeyboard': overrides['../../components/common/tabKeyboard'] ?? {},
    '../../components/common/ErrorBanner': {},
    '../../../components/common/ErrorBanner': overrides['../../components/common/ErrorBanner'] ?? {},
    '../../components/common/LoadingState': {},
    '../../../components/common/LoadingState': overrides['../../components/common/LoadingState'] ?? {},
    '../../components/common/Toast': { Toast: 'Toast' },
    '../../context/useWorkspace': { useWorkspaceOptional: () => null },
    '../../../context/useWorkspace': overrides['../../context/useWorkspace'] ?? { useWorkspaceOptional: () => null },
    '../../../storage/preferencesStore': { resetPreference: async () => true, updatePreferences: async () => true },
    '../../../storage/useUserPreferences': { useUserPreferences: () => ({ report_columns: {} }) },
    ...overrides,
    '../source/sourceApi': {
      getEvidenceIdentity,
      fetchObjectAnalysis: async () => ({ results: [] }),
      fetchSecurityAudit: async () => null,
      fetchOverviewAssessment: async () => ({ exposure: [], posture: { internet: 'Unknown', internet_sub: '', disk: 'Unknown', disk_sub: '' } }),
      ...overrides['../source/sourceApi'],
    },
    '../../source/exportNames': loadCjs('../src/features/source/exportNames.ts', {}),
    '../../source/sourceApi': {
      getEvidenceIdentity,
      fetchObjectAnalysis: async () => ({ results: [] }),
      fetchSecurityAudit: async () => null,
      fetchOverviewAssessment: async () => ({ exposure: [], posture: { internet: 'Unknown', internet_sub: '', disk: 'Unknown', disk_sub: '' } }),
      ...overrides['../source/sourceApi'],
    },
  }
  resolveLazyImport = (loader) => {
    const source = loader.toString()
    const path = source.match(/(?:import|require)\(['"]([^'"]+)['"]\)/)?.[1]
    const name = source.match(/default:\s*module\.(\w+)/)?.[1]
    assert.ok(path && name && baseMocks[path]?.[name], `Unexpected lazy import: ${source}`)
    return baseMocks[path][name]
  }
  const useReportFiltersMod = loadCjs('../src/features/report/hooks/useReportFilters.ts', baseMocks)
  const useReportSectionsMod = loadCjs('../src/features/report/hooks/useReportSections.ts', baseMocks)
  const useReportSelectionMod = loadCjs('../src/features/report/hooks/useReportSelection.ts', baseMocks)
  const ReportFiltersMod = loadCjs('../src/features/report/components/ReportFilters.tsx', baseMocks)
  const OverviewSectionMod = loadCjs('../src/features/report/components/OverviewSection.tsx', baseMocks)
  const SectionNavigationMod = loadCjs('../src/features/report/components/SectionNavigation.tsx', baseMocks)
  const SectionContentMod = loadCjs('../src/features/report/components/SectionContent.tsx', {
    ...baseMocks,
    './ReportFilters': ReportFiltersMod,
  })
  const juniperSchemaMod = loadCjs('../src/features/report/schemas/juniper.ts', {
    '../presentation/columns': presentation,
    '../reportFormatting': presentation,
    '../reportPresentation': presentation,
  })
  return {
    ...baseMocks,
    '../../components/common/AlertBox': { AlertBox: 'div' },
    './schemas/juniper': juniperSchemaMod,
    './hooks/useReportFilters': useReportFiltersMod,
    './hooks/useReportSections': useReportSectionsMod,
    './hooks/useReportSelection': useReportSelectionMod,
    './components/OverviewSection': OverviewSectionMod,
    './components/SectionNavigation': SectionNavigationMod,
    './components/ReportFilters': ReportFiltersMod,
    './components/SectionContent': SectionContentMod,
  }
}

export function loadSourceReport(hooks, { overrides = {}, extraExports = [] } = {}) {
  const mocks = createSourceReportMocks(hooks, overrides)
  const validationMod = mocks['./ValidationFindingsView'] ?? {}
  const sourceRowsMod = mocks['./SourceRowsTable'] ?? {}
  const fromValidation = {}
  const remaining = []
  for (const name of extraExports) {
    if (name in validationMod) fromValidation[name] = validationMod[name]
    else if (name in sourceRowsMod) fromValidation[name] = sourceRowsMod[name]
    else remaining.push(name)
  }
  const append = remaining.length ? `export { ${remaining.join(', ')} }` : ''
  return {
    ...fromValidation,
    ...loadCjs('../src/features/report/SourceReport.tsx', mocks, { append }),
  }
}

export { createSharedVite } from './viteTestServer.mjs'
