// Runs against the generated static artifact at the deployment base URL.
const { chromium } = require('playwright');
const projectUrl = process.env.SMOKE_BASE_URL || 'http://127.0.0.1:8765/firewall-migration-tool/';
const projectOrigin = new URL(projectUrl).origin;
const addressCount = Number(process.env.SMOKE_ADDRESS_COUNT || 1000);
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');

function syntheticFmcArchive() {
  // Host-side fixture creation only; no customer configuration or network use.
  return execFileSync(process.env.PYTHON || 'python', ['-c', [
    'import gzip, io, json, pathlib, sqlite3, sys, tarfile, tempfile',
    'def pack(entries):',
    '    out = io.BytesIO()',
    '    with tarfile.open(fileobj=out, mode="w") as t:',
    '        for name, data in entries:',
    '            member = tarfile.TarInfo(name); member.size = len(data)',
    '            t.addfile(member, io.BytesIO(data))',
    '    return out.getvalue()',
    'entries = []',
    'with tempfile.TemporaryDirectory() as directory:',
    '    for i in (1, 2):',
    '        path = pathlib.Path(directory) / f"{i}.db"',
    '        conn = sqlite3.connect(path)',
    '        for table in ("objects", "policies"):',
    '            conn.execute(f"CREATE TABLE {table}(uuid TEXT, name TEXT, type TEXT, data TEXT)")',
    '        uid = f"00000000-0000-4000-8000-{i:012d}"',
    '        name = f"synthetic-object-{i}"',
    '        conn.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (uid, name, "NetworkObject", json.dumps({"uuid": uid, "name": name, "isGroup": "false", "ip": [f"192.0.2.{i}"]})))',
    '        conn.commit(); conn.close()',
    '        prefix = f"var/opt/CSCOpx/files/vms/archive/devfiles/{i}/PRIMARY/RUNNING/1/"',
    '        entries.append((prefix + "assoc/policy_deployment.tgz", gzip.compress(pack([("deployment.db", path.read_bytes())]))))',
    '        entries.append((prefix + "config", f"hostname synthetic-fw-{i}\\ninterface Ethernet1/1\\n".encode()))',
    'sys.stdout.buffer.write(pack([("var/tmp/synthetic/0/vms/filebackup.tar.gz", gzip.compress(pack(entries)))]))',
  ].join('\n')], {maxBuffer: 1024 * 1024}).toString('base64');
}


(async () => {
  const browser = await chromium.launch({headless: true});
  try {
    const page = await browser.newPage();
    const forbidden = [];
    const cveRoot = 'https://security-cve-api.23120943.workers.dev/';
    const cveRelease = 'b'.repeat(64);
    const missingRelease = 'a'.repeat(64);
    const missingIndex = cveRoot + 'releases/' + missingRelease + '/index.json';
    let manifestReads = 0;
    const cveManifest = cveRoot + 'manifest.json';
    const cveIndex = cveRoot + 'releases/' + cveRelease + '/index.json';
    const cveRequests = [];
    await page.route(cveManifest, route => route.fulfill({json:{schemaVersion:1, release:++manifestReads === 1 ? missingRelease : cveRelease}, headers:{'Access-Control-Allow-Origin':'*'}}));
    await page.route(missingIndex, route => route.fulfill({status:404, body:'Not found', headers:{'Access-Control-Allow-Origin':'*'}}));
    await page.route(cveIndex, route => route.fulfill({json:{schemaVersion:2, release:cveRelease, records:[{id:'CVE-2026-12345', vendorId:'fortinet', title:'FortiOS synthetic advisory', cvss:8.1}]}, headers:{'Access-Control-Allow-Origin':'*'}}));
    page.on('request', request => {
      const url = new URL(request.url());
      if ([cveManifest, cveIndex, missingIndex].includes(url.href) && request.method() === 'GET') { cveRequests.push(url.href); return; }
      if (url.protocol.startsWith('http') && (url.origin !== projectOrigin ||
          url.pathname.startsWith('/api/') || request.method() !== 'GET')) forbidden.push(url.pathname);
    });
    const initialResponse = await page.goto(projectUrl);
    assert.ok(initialResponse.ok(), 'Initial document loads');
    if (process.env.EXPECT_CLOUDFLARE === '1') {
      assert.equal(initialResponse.headers()['cache-control'], 'no-store');
      assert.equal(initialResponse.headers()['x-frame-options'], 'DENY');
      assert.match(initialResponse.headers()['content-security-policy'], /frame-ancestors 'none'/);
    }
    const bootstrapUrl = await page.locator('script[src$="/bootstrap.js"]').evaluate(script => script.src);
    const runtimeManifestResponse = await page.request.get(new URL('manifest.json', bootstrapUrl).href);
    assert.ok(runtimeManifestResponse.ok(), 'Engine manifest is published');
    const runtimeManifest = await runtimeManifestResponse.json();
    const cacheScriptResponse = await page.request.get(new URL('static-cache.js', projectUrl).href);
    assert.ok(cacheScriptResponse.ok());
    const cacheScript = await cacheScriptResponse.text();
    const cacheBuckets = JSON.parse(cacheScript.split('\n', 1)[0].trimEnd().replace(/^const CACHE_BUCKETS = /, '').replace(/;$/, ''));
    for (const [name, entry] of Object.entries(runtimeManifest.packages)) {
      const bucket = cacheBuckets.find(item => item.name === 'package-' + name);
      assert.ok(bucket, 'Independent package cache: ' + name);
      assert.equal(bucket.version, entry.sha256.slice(0, 16));
      assert.deepEqual(bucket.assets, [entry.url.replace(/^\.\.\/\.\.\//, '')]);
    }
    const lifecycleUrl = new URL('lifecycle/manifest.json', projectUrl);
    const lifecycleResponse = await page.request.get(lifecycleUrl.href);
    assert.ok(lifecycleResponse.ok(), 'Lifecycle manifest is published');
    if (process.env.EXPECT_CLOUDFLARE === '1') assert.equal(lifecycleResponse.headers()['cache-control'], 'no-store');
    const lifecycleManifest = await lifecycleResponse.json();
    assert.equal(lifecycleManifest.schema_version, 1);
    assert.deepEqual(Object.keys(lifecycleManifest.files).sort(), ['cisco_asa_lifecycle.json',
      'fortigate_lifecycle.json', 'fortios_supported_models.json', 'paloalto_lifecycle.json']);
    for (const [name, entry] of Object.entries(lifecycleManifest.files)) {
      const assetResponse = await page.request.get(new URL(name, lifecycleUrl).href);
      assert.ok(assetResponse.ok(), 'Lifecycle catalog is published');
      const content = await assetResponse.body();
      assert.equal(content.length, entry.bytes);
      assert.equal(createHash('sha256').update(content).digest('hex'), entry.sha256);
    }
    assert.match(runtimeManifest.runtimeUrl, /\/runtime\/pyodide-[^/]+-[a-f0-9]{16}\/$/, 'Runtime assets have an immutable content-versioned URL');
    const lockResponse = await page.request.get(new URL('pyodide-lock.json', new URL(runtimeManifest.runtimeUrl, bootstrapUrl)).href);
    assert.ok(lockResponse.ok(), 'Versioned runtime lock is published');
    const manifestUrl = await page.locator('link[rel="manifest"]').evaluate(link => link.href);
    const appManifestResponse = await page.request.get(manifestUrl);
    assert.ok(appManifestResponse.ok(), 'PWA manifest resolves at the project subpath');
    const appManifest = await appManifestResponse.json();
    assert.equal(appManifest.short_name, 'Firewall Tool');
    assert.equal(new URL(appManifest.start_url, manifestUrl).href, page.url());
    for (const icon of appManifest.icons) {
      const response = await page.request.get(new URL(icon.src, manifestUrl).href);
      assert.ok(response.ok(), 'PWA icon is published');
      const body = await response.body();
      assert.equal(body.readUInt32BE(16), Number(icon.sizes.split('x')[0]));
      assert.equal(body.readUInt32BE(20), Number(icon.sizes.split('x')[1]));
    }
    const touchUrl = await page.locator('link[rel="apple-touch-icon"]').evaluate(link => link.href);
    const touchResponse = await page.request.get(touchUrl);
    assert.ok(touchResponse.ok());
    const touchBody = await touchResponse.body();
    assert.equal(touchBody.readUInt32BE(16), 180);
    assert.equal(touchBody.readUInt32BE(20), 180);
    const startupChoices = page.locator('.fw-read-source-options .fw-supported-chips');
    await startupChoices.locator('input[value="fmc_backup"]').waitFor({state:'attached'});
    assert.equal(await startupChoices.locator('input[value="tsf"]').count(), 1);
    const result = await page.evaluate(async () => {
      const caps = await fetch('/api/capabilities');
      if (!caps.ok) throw new Error('Capabilities: ' + caps.status + ' ' + (await caps.text()).slice(0, 500));
      const capabilities = await caps.json();
      const vendors = await fetch('/api/vendors');
      if (!vendors.ok) throw new Error('Vendors: ' + vendors.status + ' ' + (await vendors.text()).slice(0, 500));
      const sources = (await vendors.json()).sources;
      const form = new FormData();
      const source = '#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n' +
        'config system global\n set hostname "wasm-smoke"\nend\n' +
        'config system interface\n edit "wan1"\n  set role wan\n  set ip 8.8.8.8 255.255.255.0\n  set allowaccess https\n next\n' +
        ' edit "wan2"\n  set role wan\n  set ip 192.168.10.2 255.255.255.0\n  set allowaccess https\n next\n' +
        ' edit "internal-transit"\n  set role lan\n  set ip 9.9.9.9 255.255.255.252\n  set allowaccess https ssh\n next\nend\n' +
        'config firewall address\n edit "wasm-test"\n  set subnet 192.0.2.1 255.255.255.255\n next\nend\n';
      form.append('file', new File([source], 'synthetic.conf'));
      form.append('source_vendor', 'fortigate');
      form.append('defer_details', 'true');
      const preview = await fetch('/api/preview', {method: 'POST', body: form});
      if (!preview.ok) throw new Error('Preview: ' + preview.status + ' ' + (await preview.text()).slice(0, 500));
      const data = await preview.json();
      if (data.success === false || !data.source_digest) throw new Error('Preview contract failed');
      const lifecycle = await fetch('/api/lifecycle?vendor=fortigate&model=FG-60F&firmware=7.2.0');
      if (!lifecycle.ok) throw new Error('Lifecycle refresh: ' + lifecycle.status);
      const card = (await lifecycle.json()).lifecycle;
      if (card.source_label !== 'Online catalog' || card.needs_live_refresh || !card.last_successful_update) {
        throw new Error('Same-origin lifecycle catalog refresh did not resolve');
      }
      const asa = await fetch('/api/lifecycle?vendor=cisco_asa&version=9.22(2)');
      if (!asa.ok || (await asa.json()).lifecycle.source_label !== 'Online catalog') {
        throw new Error('ASA did not share resolved catalog');
      }
      const assessment = await fetch('/api/source/overview', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, source_name: 'synthetic.conf',
        })});
      if (!assessment.ok) throw new Error('Overview: ' + assessment.status + ' ' + (await assessment.text()).slice(0, 500));
      const exposure = (await assessment.json()).exposure.map(row => ({
        interface: row.interface, severity: row.severity, targets: row.targets.length,
      })).sort((a,b) => a.interface.localeCompare(b.interface));
      const previewPage = await fetch('/api/preview/section', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, section: 'addresses', page: {offset: 0, limit: 1, search: 'wasm-test'},
        })});
      if (!previewPage.ok || (await previewPage.json()).rows.length !== 1) throw new Error('Report page contract failed');
      if (globalThis.fwmigrateBrowserDiagnostics().some(row => row.excelPackageLoaded)) {
        throw new Error('Excel package was loaded before export');
      }
      const exportResponse = await fetch('/api/extract/excel', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, source_name: 'synthetic.conf', excel_profile: 'fast',
        })});
      if (!exportResponse.ok) throw new Error('Excel: ' + exportResponse.status + ' ' + (await exportResponse.text()).slice(0, 500));
      const bytes = new Uint8Array(await exportResponse.arrayBuffer());
      if (!globalThis.fwmigrateBrowserDiagnostics().some(row => row.excelPackageLoaded)) throw new Error('Excel package did not load on export');
      const fullResponse = await fetch('/api/extract/excel', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, source_name: 'synthetic.conf', excel_profile: 'full',
        })});
      if (!fullResponse.ok) throw new Error('Full Excel: ' + fullResponse.status + ' ' + (await fullResponse.text()).slice(0, 500));
      const fullBytes = new Uint8Array(await fullResponse.arrayBuffer());
      if (fullBytes[0] !== 80 || fullBytes[1] !== 75 || fullBytes[2] !== 3 || fullBytes[3] !== 4) {
        throw new Error('Full Excel ZIP signature missing');
      }
      for (const path of ['/api/fmc-backup/upload', '/api/checkpoint-backup/upload']) {
        const invalid = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/octet-stream'},
          body: new File(['invalid archive'], 'invalid.tar')});
        if (invalid.status !== 400) throw new Error('Mounted invalid archive status: ' + invalid.status + ' ' + (await invalid.text()).slice(0, 500));
      }
      const denied = await fetch('/api/collection/test', {method: 'POST'});
      const ai = [];
      for (const [path, method] of [
        ['/api/chat','GET'], ['/api/chat','POST'], ['/api/chat','DELETE'],
        ['/api/chat/provisioning','POST'], ['/api/chat/provisioning','DELETE'],
        ['/api/chat/test','POST'], ['/api/chat/settings','POST'],
        ['/api/chat/browser-context','POST'],
      ]) {
        const response = await fetch(path,{method});
        ai.push(response.status);
      }
      return {capabilities, exposure, vendors: sources.length, excel: [...bytes.slice(0, 4)], denied: denied.status, ai};
    });
    assert.equal(result.capabilities.live_device_access, false);
    assert.equal(result.capabilities.tsf_enabled, true);
    assert.equal(result.capabilities.tsf_max_zip_mb, 500);
    assert.deepEqual(result.capabilities.tsf_export_formats, ['text', 'excel', 'word', 'pdf']);
    if (process.env.EXPECT_WASM === '1') {
      const pending = Object.values(result.capabilities.acceleration).filter(item => item.fallback_reason === 'pending_package');
      assert.equal(pending.length, 8, 'WASM packages must not load during capability discovery');
    }
    assert.equal(result.capabilities.max_upload_mb, 500);
    assert.equal(result.capabilities.fmc_backup_enabled, true);
    assert.equal(result.capabilities.checkpoint_backup_enabled, true);
    assert.equal(await page.getByRole('button', {name: 'Check update'}).count(), 0);
    assert.ok(result.vendors > 0);
    assert.deepEqual(result.excel, [80, 75, 3, 4]);
    assert.deepEqual(result.exposure, [
      {interface:'wan1', severity:'critical', targets:1},
      {interface:'wan2', severity:'warn', targets:0},
    ]);
    assert.equal(result.denied, 403);
    assert.deepEqual(result.ai,Array(8).fill(403));
    assert.deepEqual(forbidden, []);
    // A valid two-device archive must discover both groups before mapping either.
    const fmc = await page.evaluate(async encoded => {
      const file = new File([Uint8Array.from(atob(encoded), c => c.charCodeAt(0))], 'synthetic-fmc.tar');
      const upload = await fetch('/api/fmc-backup/upload', {method: 'POST',
        headers: {'Content-Type': 'application/octet-stream'}, body: file});
      if (!upload.ok) throw new Error('FMC discovery: ' + upload.status + ' ' + await upload.text());
      const catalog = await upload.json();
      const jsonPost = async (path, body) => {
        const res = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(body)});
        if (!res.ok) throw new Error(path + ': ' + res.status + ' ' + await res.text());
        return res.json();
      };
      try {
        const report = await jsonPost('/api/fmc-backup/select', {backup_id: catalog.backup_id,
          archive_id: '2', revision: '1', cli_member: ''});
        const section = await jsonPost('/api/fmc-backup/section', {backup_id: catalog.backup_id,
          backup_revision_token: report.source_evidence.backup_revision_token, section: 'addresses'});
        return {groups: catalog.archive_groups, candidates: catalog.revisions.map(row => ({
          name: row.hostname_candidate, scope: row.profile_scope, hasCounts: 'source_rules' in row
        })), names: section.rows.map(row => row.name)};
      } finally {
        await fetch('/api/fmc-backup/' + encodeURIComponent(catalog.backup_id), {method: 'DELETE'});
      }
    }, syntheticFmcArchive());
    assert.equal(fmc.groups, 2);
    assert.deepEqual(fmc.candidates, [
      {name: 'synthetic-fw-1', scope: 'CATALOG_ONLY', hasCounts: false},
      {name: 'synthetic-fw-2', scope: 'CATALOG_ONLY', hasCounts: false},
    ]);
    assert.deepEqual(fmc.names, ['synthetic-object-2']);
    const tsfArchive = execFileSync(process.env.PYTHON || 'python', ['-c',
      'import io, zipfile, sys; b=io.BytesIO(); z=zipfile.ZipFile(b,"w"); z.writestr("show_system_info.txt","hostname: synthetic-tsf\\nmodel: PA-VM\\n"); z.close(); sys.stdout.buffer.write(b.getvalue())'
    ]).toString('base64');
    const tsf = await page.evaluate(async encoded => {
      const file = new File([Uint8Array.from(atob(encoded), c => c.charCodeAt(0))], 'synthetic-tsf.zip');
      const get = async (path, init) => {
        const response = await fetch(path, init);
        if (!response.ok) throw new Error(path + ': ' + response.status + ' ' + await response.text());
        return response;
      };
      const jsonPost = (path, payload) => get(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
      const upload = await (await get('/api/tsf/upload', {method:'POST',
        headers:{'Content-Type':'application/octet-stream'}, body:file})).json();
      const job = await (await get('/api/tsf/progress/' + upload.job_id)).json();
      if (job.status !== 'done') throw new Error('TSF job: ' + JSON.stringify(job));
      const sid = job.session_id;
      try {
        const files = await (await get('/api/tsf/files?session_id=' + sid)).json();
        const preview = await (await get('/api/tsf/file?session_id=' + sid + '&path=show_system_info.txt')).json();
        const downloaded = await (await get('/api/tsf/download?session_id=' + sid + '&path=show_system_info.txt')).text();
        const signatures = {};
        for (const format of ['excel','word','pdf']) {
          const out = await jsonPost('/api/tsf/health/export', {session_id:sid, format});
          signatures[format] = [...new Uint8Array(await out.arrayBuffer()).slice(0,4)];
        }
        return {files: files.files, signatures, preview: preview.lines, downloaded};
      } finally {
        await get('/api/tsf/session/' + sid, {method:'DELETE'});
      }
    }, tsfArchive);
    assert.ok(tsf.files.includes('show_system_info.txt'));
    assert.deepEqual(tsf.preview, [[1,'hostname: synthetic-tsf'],[2,'model: PA-VM']]);
    assert.ok(tsf.downloaded.includes('hostname: synthetic-tsf'));
    assert.deepEqual(tsf.signatures, {excel:[80,75,3,4],word:[80,75,3,4],pdf:[37,80,68,70]});
    if (process.env.EXPECT_WASM === '1') {
      const caps = await page.evaluate(async () => (await fetch('/api/capabilities')).json());
      const active = Object.values(caps.acceleration).filter(item => item.available && item.target === 'wasm');
      assert.equal(active.length, 8, 'All eight WASM extensions must import after their first feature request');
    }
    assert.deepEqual(forbidden, []);
    await page.locator('#root').waitFor({state: 'visible'});
    // Ask AI is a local explanatory dialog, not a provisioning or inference UI.
    await page.getByRole('button',{name:'Ask AI about the current workspace',exact:true}).click();
    const notice = page.getByRole('dialog',{name:'CTC Internal AI'});
    await notice.waitFor({state:'visible'});
    assert.ok(await notice.getByText('CTC AI is unavailable in Static Web.',{exact:true}).isVisible());
    assert.ok(await notice.getByRole('link',{name:'Download Desktop'}).isVisible());
    assert.ok(await notice.getByText(/Local Mode Web\.bat/).isVisible());
    assert.equal(await notice.locator('input,textarea,select').count(),0);
    await notice.getByRole('button',{name:'Close',exact:true}).click();
    await notice.waitFor({state:'hidden'});
    // Basic responsive smoke coverage, not a pixel-level layout specification.
    const strip = page.locator('.fw-read-source-options .fw-supported-chips');
    await strip.waitFor({state:'visible'});
    const viewport = page.viewportSize();
    const viewports = [
      {width:1366, height:768},
      {width:768, height:1024},
      {width:390, height:844},
    ];
    const assertNoOverflow = async () => {
      await page.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth + 2);
    };
    const checkOfflineModes = async (nav) => {
      for (const name of ['Read Config', 'Convert Config', 'Sanitize Config', 'Portable CLI']) {
        assert.ok(await nav.getByRole('tab', {name: new RegExp(name)}).isVisible());
      }
      assert.equal(await nav.getByRole('tab', {name:/Live Collect/}).count(), 0);
    };
    for (const size of viewports) {
      await page.setViewportSize(size);
      assert.ok(await strip.isVisible());
      await assertNoOverflow();
      if (size.width === 1366) {
        await checkOfflineModes(page.getByRole('complementary', {name:'Main navigation'}));
      } else if (size.width === 390) {
        await page.getByRole('button', {name:'Open navigation menu'}).click();
        const drawer = page.getByRole('complementary', {name:'Mobile navigation'});
        await drawer.waitFor({state:'visible'});
        await checkOfflineModes(drawer);
        await drawer.getByRole('button', {name:'Close navigation menu'}).click();
        await drawer.waitFor({state:'detached'});
      }
    }
    assert.equal(await strip.locator('input[value="fmc_backup"]').count(), 1);
    assert.equal(await strip.locator('input[value="tsf"]').count(), 1);
    assert.ok((await page.locator('.dropzone').innerText()).includes('FMC TAR'));
    // Safari's system picker can disable unknown extensions when accept is set.
    // All static configuration choices must leave the picker unrestricted.
    for (const vendor of ['fortigate', 'palo_alto', 'checkpoint', 'cisco_asa', 'juniper_srx']) {
      await strip.locator('label:has(input[value="' + vendor + '"])').click();
      assert.equal(await page.locator('#source-configuration input[type=file]').getAttribute('accept'), null);
    }
    await strip.locator('label:has(input[value="fortigate"])').click();
    const configInput = page.locator('#source-configuration input[type=file]');
    await configInput.setInputFiles({name:'invalid.pdf', mimeType:'application/pdf', buffer:Buffer.from('not a configuration')});
    await page.locator('#source-configuration .file-upload [role=alert]').waitFor({state:'visible'});
    assert.match(await page.locator('#source-configuration .file-upload [role=alert]').innerText(), /does not match FortiGate/);
    await strip.locator('label:has(input[value="auto"])').click();
    if (viewport) await page.setViewportSize(viewport);
    // The brand link must stay inside the project site, not navigate to the host root.
    const home = page.getByRole('link', {name: 'Firewall Tool home'});
    await home.waitFor({state: 'visible'});
    assert.equal(await home.evaluate(link => link.href), projectUrl);
    const navigation = page.waitForNavigation({waitUntil: 'domcontentloaded'});
    await home.click();
    const homeResponse = await navigation;
    assert.equal(homeResponse?.status(), 200);
    assert.equal(page.url(), projectUrl);
    assert.deepEqual(forbidden, []);
    // Exercise the real React conversion mount, not just the Python HTTP adapter.
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('crash', () => errors.push('Browser page crashed'));
    page.on('console', message => {
      if (/Maximum update depth exceeded|Too many re-renders/i.test(message.text())) errors.push(message.text());
    });
    await page.getByRole('tab', {name: /Convert Config/}).click();
    const upload = page.locator('#convert-config-panel input[type=file]');
    await page.waitForFunction(() => {
      const input = document.querySelector('#convert-config-panel input[type=file]');
      return input && !input.disabled;
    }, null, {timeout: 180000});
    const addresses = Array.from({length: addressCount}, (_, i) =>
      ' edit "wasm-host-' + i + '"\n set subnet 10.50.' + Math.floor(i / 256) + '.' + (i % 256) + ' 255.255.255.255\n next\n').join('');
    await upload.setInputFiles({
      name: 'synthetic-conversion.conf', mimeType: 'text/plain',
      buffer: Buffer.from('#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n' +
        'config system global\n set hostname "wasm-smoke"\nend\n' +
        'config firewall address\n' + addresses + 'end\n'),
    });
    const conversion = page.getByRole('region', {name: 'Convert Configuration'});
    await conversion.waitFor({state: 'visible', timeout: 120000});
    await conversion.getByText('PAN-OS', {exact: true}).waitFor({state: 'visible'});
    assert.equal(await conversion.getByLabel('Target', {exact: true}).count(), 0);
    assert.equal(await conversion.getByLabel('Scope', {exact: true}).count(), 0);
    assert.equal(await conversion.getByRole('button', {name: 'Convert', exact: true}).count(), 0);
    await conversion.getByRole('tab', {name: 'Configuration', exact: true}).waitFor({state: 'visible', timeout: 180000});
    const metrics = await page.evaluate(() => globalThis.fwmigrateBrowserDiagnostics());
    const startup = metrics.find(row => row.stage === 'startup');
    assert.ok(startup && startup.wasmReadyMs >= 0);
    for (const key of ['manifestReadyMs', 'runtimeModuleReadyMs', 'builtPackagesReadyMs',
      'archiveExtractionMs', 'pythonInitializationMs', 'backendImportMs', 'flaskCreationMs',
      'transportSetupMs', 'nativeConfigurationMs']) {
      assert.ok(Number.isFinite(startup[key]) && startup[key] >= 0, key);
    }
    assert.ok(metrics.some(row => row.stage === 'conversion' && row.status === 201 && row.responseBytes > 0));
    assert.ok(metrics.every(row => typeof row.elapsedMs === 'number'));
    console.log(JSON.stringify({engine: 'chromium', addressCount, metrics}));
    // Automatic mappings must be usable without an approval or PATCH.
    assert.equal(await conversion.locator('summary').filter({hasText: /^(Mapping overrides|Conversion findings)/}).count(), 0);
    await conversion.getByRole('tab', {name: /^General/}).click();
    const mappingFilter = conversion.getByRole('searchbox', {name: 'Filter configuration…'});
    await mappingFilter.fill("vdom 'root' → vsys");
    const mappingEvidence = conversion.locator('summary').filter({hasText: 'Edit mapping'}).first();
    await mappingEvidence.click();
    const vsysInput = conversion.getByLabel("vdom 'root' → vsys", {exact: true});
    await vsysInput.waitFor({state: 'visible'});
    assert.equal(await vsysInput.inputValue(), 'vsys1');
    await mappingEvidence.click();
    await mappingFilter.fill('');
    await conversion.getByRole('tab', {name: /^Addresses/}).click();
    const generatedMetrics = await page.evaluate(() => globalThis.fwmigrateBrowserDiagnostics());
    assert.equal(generatedMetrics.filter(row => row.stage === 'conversion' && row.status === 201).length, 1);
    assert.ok(generatedMetrics.every(row => row.status !== 413));
    console.log(JSON.stringify({engine: 'chromium', conversion: generatedMetrics}));
    // Verify the full inventory is navigable, not just the first 500 rows.
    const inventory = conversion.getByRole('region', {name: 'Converted configuration'});
    await inventory.waitFor({state: 'visible', timeout: 120000});
    assert.ok(Number(await inventory.getByRole('table').getAttribute('aria-rowcount')) >= addressCount + 1);
    const filter = conversion.getByRole('searchbox', {name: 'Filter configuration…'});
    await filter.fill('wasm-host-' + (addressCount - 1));
    await inventory.getByRole('row').filter({hasText: 'wasm-host-' + (addressCount - 1)}).waitFor({state: 'visible'});
    await filter.fill('');
    // Check tab navigation and export the exact retained revision.
    await conversion.getByRole('tab', {name: 'CLI', exact: true}).click();
    await conversion.getByRole('searchbox', {name: 'Find in CLI'}).waitFor({state: 'visible', timeout: 120000});
    await conversion.getByRole('tab', {name: 'Configuration', exact: true}).click();
    await conversion.locator('details > summary').filter({hasText: /^Export$/}).click();
    const downloaded = page.waitForEvent('download', {timeout: 120000});
    await conversion.getByRole('button', {name: /Export (partial config|Config)/i}).click();
    const download = await downloaded;
    assert.match(download.suggestedFilename(), /\.set$/);
    const chunks = [];
    for await (const chunk of await download.createReadStream()) chunks.push(chunk);
    const commands = Buffer.concat(chunks).toString('utf8');
    console.log(JSON.stringify({engine: 'chromium', addressCount, downloadBytes: Buffer.byteLength(commands)}));
    assert.ok(commands.includes('wasm-host-0'));
    assert.ok(commands.includes('wasm-host-' + (addressCount - 1)));
    assert.equal(await download.failure(), null);
    const reportEvent = page.waitForEvent('download', {timeout: 120000});
    await conversion.getByRole('button', {name: 'Export Report (.json)', exact: true}).click();
    const report = await reportEvent;
    assert.match(report.suggestedFilename(), /\.json$/);
    const reportChunks = [];
    for await (const chunk of await report.createReadStream()) reportChunks.push(chunk);
    const reportText = Buffer.concat(reportChunks).toString('utf8');
    assert.ok(Array.isArray(JSON.parse(reportText).evidence.items));
    assert.ok(reportText.includes('wasm-host-0') && reportText.includes('wasm-host-' + (addressCount - 1)));
    assert.equal(await report.failure(), null);
    // Return to the existing source analysis without a new upload.
    const switchStarted = performance.now();
    await page.getByRole('tab', {name: 'Read Config', exact: true}).click();
    await conversion.waitFor({state: 'detached'});
    await page.getByRole('tab', {name: 'Convert Config', exact: true}).click();
    await conversion.getByRole('tab', {name: 'Configuration', exact: true}).waitFor({state: 'visible', timeout: 120000});
    console.log(JSON.stringify({engine: 'chromium', workspaceRoundTripMs: performance.now() - switchStarted}));
    await page.getByRole('tab', {name: 'Read Config', exact: true}).click();
    await conversion.waitFor({state: 'detached'});
    assert.equal(page.url(), projectUrl);
    assert.equal(await page.locator('[data-browser-recovery]').count(), 0);
    // Verify the actual report rather than only testing CSS on the landing page.
    await page.setViewportSize({width:1366,height:768});
    await page.getByRole('tab', {name: /^Objects(?:\s|\(|$)/}).first().click();
    const addressesTab = page.locator('[id="subsection-tab-addresses"]');
    if (await addressesTab.count()) await addressesTab.click();
    await page.locator('[data-workspace-viewport="fill"][data-shared-table="true"]:visible').first().waitFor({state:'visible', timeout:120000});
    for (const size of viewports) {
      await page.setViewportSize(size);
      await assertNoOverflow();
      assert.ok(await page.locator('.page-header h1').isVisible());
      const reportControls = page.locator('[data-report-table-layout="controls"]:visible').first();
      await reportControls.waitFor({state:'visible'});
      const categoryRow = reportControls.locator('[data-report-categories="true"]');
      const filterInput = reportControls.getByRole('searchbox');
      if (await categoryRow.count()) {
        const categoryBounds = await categoryRow.boundingBox();
        const searchBounds = await filterInput.boundingBox();
        assert.ok(categoryBounds && searchBounds && categoryBounds.y + categoryBounds.height <= searchBounds.y + 1,
          'Category row must remain above the search toolbar at every viewport');
      }
    }
    // Mobile export uses the same controls and preferences as desktop.
    const header = page.locator('.page-header');
    const trigger = header.getByRole('button', {name:'Excel export options'});
    await trigger.click();
    const profile = header.getByLabel('Excel export profile');
    await profile.waitFor({state:'visible'});
    assert.ok(await header.getByRole('button', {name:'Excel', exact:true}).isEnabled());
    const nextProfile = (await profile.inputValue()) === 'fast' ? 'full' : 'fast';
    await profile.selectOption(nextProfile);
    // Preferences and header props update asynchronously.
    await page.waitForFunction(expected =>
      document.querySelector('.page-header select[aria-label="Excel export profile"]')?.value === expected,
      nextProfile, {timeout:10000});
    await page.keyboard.press('Escape');
    await profile.waitFor({state:'hidden'});
    await page.setViewportSize({width:1366,height:768});
    await page.getByRole('tab', {name:/^Overview(?:\s|\(|$)/}).first().click();
    await page.getByRole('tab', {name:'Compare Config',exact:true}).click();
    const compareInput = page.locator('.fw-compare-upload input[type=file]');
    await compareInput.waitFor({state:'attached'});
    assert.equal(await compareInput.getAttribute('accept'), null, 'Compare uses the same unrestricted static file picker');
    await compareInput.setInputFiles({name:'invalid.pdf', mimeType:'application/pdf', buffer:Buffer.from('not a configuration')});
    await page.locator('.fw-compare-upload [role=alert]').waitFor({state:'visible'});
    assert.match(await page.locator('.fw-compare-upload [role=alert]').innerText(), /supported native/);
    await compareInput.setInputFiles({
      name: 'comparison.CONF', mimeType: 'application/octet-stream',
      buffer: Buffer.from('#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n' +
        'config system global\n set hostname "wasm-smoke"\nend\n' +
        'config firewall address\n' + addresses + 'end\n'),
    });
    await page.getByRole('button', {name:'Replace file',exact:true}).waitFor({state:'visible', timeout:120000});
    await page.getByRole('tab', {name:'Related CVEs',exact:true}).click();
    await page.getByText('CVE-2026-12345', {exact:true}).waitFor({state:'visible'});
    assert.deepEqual(cveRequests, [cveManifest, missingIndex, cveManifest, cveIndex]);
    const deniedCve = await page.evaluate(async url => [
      (await fetch(url + '?data=synthetic')).status,
      (await fetch(url, {method:'POST', body:'synthetic'})).status,
      (await fetch(new URL('/releases/invalid/index.json', url))).status,
      (await fetch(new URL('/other.json', url))).status,
      (await fetch('https://chaziyu.github.io/security-cve-monitor/data/published/manifest.json')).status,
      (await fetch('https://example.com/')).status,
    ], cveManifest);
    assert.deepEqual(deniedCve, [403,403,403,403,403,403]);
    if (viewport) await page.setViewportSize(viewport);
    const cached = await page.evaluate(async () => {
      if (!('caches' in globalThis)) return [];
      const urls = [];
      for (const key of (await caches.keys()).filter(k => k.startsWith('fwmigrate-static-'))) {
        urls.push(...(await (await caches.open(key)).keys()).map(r => new URL(r.url).pathname));
      }
      return urls;
    });
    assert.ok(cached.every(path => /\/(?:runtime|packages|engine|assets|fonts)\//.test(path)));
    assert.deepEqual(errors, []);
    assert.deepEqual(forbidden, []);

    // Fresh navigation, normal reload, and reopening with existing browser storage.
    const startupContext = await browser.newContext();
    try {
      const first = await startupContext.newPage();
      const samples = [];
      async function measure(target, scenario, navigate) {
        const started = Date.now();
        await navigate();
        await target.locator('.fw-read-source-options input[value="fmc_backup"]').waitFor({state:'attached', timeout:60000});
        const capabilities = await target.evaluate(async () => {
          const response = await fetch('/api/capabilities');
          return {ok: response.ok, startup: globalThis.fwmigrateBrowserDiagnostics().find(row => row.stage === 'startup')};
        });
        assert.ok(capabilities.ok && capabilities.startup);
        samples.push({scenario, navigationToCapabilitiesMs: Date.now() - started, ...capabilities.startup});
      }
      await measure(first, 'fresh-context', () => first.goto(projectUrl));
      await measure(first, 'reload', () => first.reload());
      await first.close();
      const reopened = await startupContext.newPage();
      await measure(reopened, 'reopen', () => reopened.goto(projectUrl));
      // Report measurements, not brittle absolute time gates on shared runners.
      console.log(JSON.stringify({engine: 'chromium', startupSamples: samples}));
      assert.equal(await reopened.locator('#fmt-startup').count(), 0);
      await reopened.evaluate(() => window.dispatchEvent(new Event('vite:preloadError', {cancelable: true})));
      await reopened.getByText('Application file unavailable', {exact:true}).waitFor({state:'visible'});
      assert.equal(reopened.url(), projectUrl, 'Post-mount asset failure never forces navigation');
      assert.ok(await reopened.locator('.fw-read-source-options').isVisible(), 'The application shell survives an asset failure');
    } finally { await startupContext.close(); }

    // A failed first entry module should trigger one fresh navigation, not a blank page.
    const recoveryContext = await browser.newContext({serviceWorkers:'block'});
    try {
      const recovery = await recoveryContext.newPage();
      let failedOnce = false;
      const entry = await page.locator('script[type="module"][src]').first().getAttribute('src');
      assert.ok(entry, 'React entry module is present');
      const entryUrl = new URL(entry, projectUrl).href;
      await recovery.route(url => url.href === entryUrl, async route => {
        if (!failedOnce) {
          failedOnce = true;
          await route.abort('failed');
        } else await route.continue();
      });
      await recovery.goto(projectUrl).catch(error => {
        if (!String(error).includes('ERR_ABORTED')) throw error;
      });
      await recovery.locator('.fw-read-source-options input[value="fmc_backup"]').waitFor({state:'attached', timeout:60000});
      assert.ok(failedOnce, 'Initial script failure was exercised');
      await recovery.waitForFunction(() => !new URL(location.href).searchParams.has('__fmt_retry'));
      assert.equal(await recovery.locator('#fmt-startup').count(), 0);
      // Persistent failure is visible after one retry; never enter a reload loop.
      const broken = await recoveryContext.newPage();
      let documentRequests = 0;
      broken.on('request', request => { if (request.isNavigationRequest() && request.frame() === broken.mainFrame()) documentRequests++; });
      await broken.route(url => url.href === entryUrl, route => route.abort('failed'));
      await broken.goto(projectUrl).catch(error => {
        if (!String(error).includes('ERR_ABORTED')) throw error;
      });
      await broken.locator('#fmt-startup[role="alert"]').waitFor({state:'visible', timeout:35000});
      assert.equal(documentRequests, 2, 'Persistent entry failure triggers only one retry');
    } finally { await recoveryContext.close(); }
    console.log('Browser-local preview, Excel, home navigation and conversion workspace smoke passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
