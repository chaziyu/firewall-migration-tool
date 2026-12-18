// Runs against the actual generated Pages artifact at a project subpath.
const { chromium, webkit } = require('playwright');
const engine = process.env.BROWSER_ENGINE === 'webkit' ? webkit : chromium;
const addressCount = Number(process.env.SMOKE_ADDRESS_COUNT || 1000);
const assert = require('node:assert/strict');

(async () => {
  const browser = await engine.launch({headless: true});
  try {
    const page = await browser.newPage();
    const forbidden = [];
    page.on('request', request => {
      const url = new URL(request.url());
      if (url.protocol.startsWith('http') && (url.origin !== 'http://127.0.0.1:8765' ||
          url.pathname.startsWith('/api/') || request.method() !== 'GET')) forbidden.push(url.pathname);
    });
    await page.goto('http://127.0.0.1:8765/firewall-migration-tool/');
    const result = await page.evaluate(async () => {
      const caps = await fetch('/api/capabilities');
      if (!caps.ok) throw new Error('Capabilities: ' + caps.status);
      const capabilities = await caps.json();
      const vendors = await fetch('/api/vendors');
      if (!vendors.ok) throw new Error('Vendors: ' + vendors.status);
      const sources = (await vendors.json()).sources;
      const form = new FormData();
      const source = '#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n' +
        'config system global\n set hostname "wasm-smoke"\nend\n' +
        'config firewall address\n edit "wasm-test"\n  set subnet 192.0.2.1 255.255.255.255\n next\nend\n';
      form.append('file', new File([source], 'synthetic.conf'));
      form.append('source_vendor', 'fortigate');
      form.append('defer_details', 'true');
      const preview = await fetch('/api/preview', {method: 'POST', body: form});
      if (!preview.ok) throw new Error('Preview: ' + preview.status);
      const data = await preview.json();
      if (data.success === false || !data.source_digest) throw new Error('Preview contract failed');
      const exportResponse = await fetch('/api/extract/excel', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, source_name: 'synthetic.conf', excel_profile: 'fast',
        })});
      if (!exportResponse.ok) throw new Error('Excel: ' + exportResponse.status);
      const bytes = new Uint8Array(await exportResponse.arrayBuffer());
      const denied = await fetch('/api/collection/test', {method: 'POST'});
      const post = (path, payload) => fetch(path, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
      const initial = await (await fetch('/api/chat?scope=workspace&workspace_mode=general&context_revision=empty')).json();
      const profile = {schema_version:1,provider:'ctc',enabled:1,base_url:'http://10.1.2.3:18789/v1',model:'synthetic-model',api_key:'synthetic-test-token',allow_http:1};
      const invalid = await post('/api/chat/provisioning',{...profile,base_url:'http://example.invalid/v1'});
      const imported = await (await post('/api/chat/provisioning',profile)).json();
      const prompt = await (await post('/api/chat/browser-context',{provider:'ctc',question:'Describe objects',vendor:'fortigate',filename:'synthetic.conf',source_digest:data.source_digest,evidence_id:data.evidence_id,source_name:'synthetic.conf'})).json();
      const workspace = await (await post('/api/chat/browser-context',{provider:'ctc',question:'What does partial mean?',workspace_mode:'migration',context_revision:'synthetic-1',context:{stage:'matching',manual:1}})).json();
      const cleared = await (await fetch('/api/chat/provisioning',{method:'DELETE'})).json();
      return {capabilities, vendors: sources.length, excel: [...bytes.slice(0, 4)], denied: denied.status,
        ai:{initial:initial.browser_ctc_test && !initial.key_status.configured,invalid:invalid.status,imported:imported.ok && imported.key_status.configured && imported.ctc_insecure_http,
          source:prompt.ok && prompt.scope[0]==='source' && prompt.system_prompt.includes('wasm-test'),
          workspace:workspace.ok && workspace.scope[0]==='workspace' && workspace.system_prompt.includes('manual'),
          cleared:cleared.ok && !cleared.key_status.configured,
          noCredentialEcho:![initial,imported,prompt,workspace,cleared].some(row=>JSON.stringify(row).includes(profile.api_key))}};
    });
    assert.equal(result.capabilities.live_device_access, false);
    assert.equal(result.capabilities.tsf_enabled, false);
    assert.equal(result.capabilities.max_upload_mb, 16);
    assert.equal(await page.getByRole('button', {name: 'Check update'}).count(), 0);
    assert.ok(result.vendors > 0);
    assert.deepEqual(result.excel, [80, 75, 3, 4]);
    assert.equal(result.denied, 403);
    assert.deepEqual(result.ai,{initial:true,invalid:400,imported:true,source:true,workspace:true,cleared:true,noCredentialEcho:true});
    assert.deepEqual(forbidden, []);
    await page.locator('#root').waitFor({state: 'visible'});
    // Supported-format cards should fill the row even when a vendor is unavailable.
    const strip = page.locator('.fw-supported-chips').first();
    await strip.waitFor({state:'visible'});
    const viewport = page.viewportSize();
    await page.setViewportSize({width: 1920, height: 900});
    const desktopGrid = await strip.evaluate(grid => {
      const bounds = grid.getBoundingClientRect();
      const cards = [...grid.children].map(card => card.getBoundingClientRect());
      return {count:cards.length, sameRow:cards.every(card=>Math.abs(card.top-cards[0].top)<2),
        rightGap:bounds.right-cards.at(-1).right};
    });
    assert.ok(desktopGrid.count > 0 && desktopGrid.sameRow && Math.abs(desktopGrid.rightGap)<2,
      'Supported formats should fill the desktop row');
    await page.setViewportSize({width:390,height:844});
    const mobileGrid = await strip.evaluate(grid => {
      const bounds=grid.getBoundingClientRect();
      return [...grid.children].every(card=>card.getBoundingClientRect().right<=bounds.right+2);
    });
    assert.ok(mobileGrid,'Supported formats should wrap without overflowing');
    if (viewport) await page.setViewportSize(viewport);
    // The brand link must stay inside the project site, not navigate to the host root.
    const home = page.getByRole('link', {name: 'Firewall Tool home'});
    await home.waitFor({state: 'visible'});
    const projectUrl = 'http://127.0.0.1:8765/firewall-migration-tool/';
    assert.equal(await home.evaluate(link => link.href), projectUrl);
    const navigation = page.waitForNavigation({waitUntil: 'domcontentloaded'});
    await home.click();
    const homeResponse = await navigation;
    assert.equal(homeResponse?.status(), 200);
    assert.equal(page.url(), projectUrl);
    assert.deepEqual(forbidden, []);
    // Exercise the real React migration mount, not just the Python HTTP adapter.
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
      name: 'synthetic-migration.conf', mimeType: 'text/plain',
      buffer: Buffer.from('#config-version=FGT60F-7.2.0-FW-build1157-220331:opmode=0:vdom=0\n' +
        'config system global\n set hostname "wasm-smoke"\nend\n' +
        'config firewall address\n' + addresses + 'end\n'),
    });
    const target = page.getByRole('radiogroup', {name: 'Target platform'});
    await target.waitFor({state: 'visible', timeout: 120000});
    await page.getByRole('tab', {name: 'Review', exact: true}).waitFor({state: 'visible', timeout: 180000});
    const metrics = await page.evaluate(() => globalThis.fwmigrateBrowserDiagnostics());
    assert.ok(metrics.some(row => row.stage === 'startup' && row.wasmReadyMs >= 0));
    assert.ok(metrics.some(row => row.stage === 'migration' && row.status === 200 && row.responseBytes > 0));
    assert.ok(metrics.every(row => typeof row.elapsedMs === 'number'));
    console.log(JSON.stringify({engine: process.env.BROWSER_ENGINE || 'chromium', addressCount, metrics}));
    // The former feedback loop repeatedly recreated the sidebar DOM. Changing
    // review tabs and returning to Read Config must remain responsive.
    await page.getByRole('tab', {name: 'Mappings', exact: true}).click();
    await page.getByRole('tab', {name: 'Review', exact: true}).click();
    // Export the full filtered plan before generation, including virtual rows.
    await page.getByLabel('Plan status', {exact: true}).selectOption('all');
    const plannedCsvEvent = page.waitForEvent('download', {timeout: 120000});
    await page.getByRole('button', {name: 'Download planned review CSV'}).click();
    const plannedCsv = await plannedCsvEvent;
    assert.equal(plannedCsv.suggestedFilename(), 'migration_planned_review.csv');
    const plannedChunks = [];
    for await (const chunk of await plannedCsv.createReadStream()) plannedChunks.push(chunk);
    const plannedText = Buffer.concat(plannedChunks).toString('utf8');
    assert.ok(plannedText.includes('wasm-host-0') && plannedText.includes('wasm-host-' + (addressCount - 1)));
    await page.getByLabel('Plan status', {exact: true}).selectOption('attention');
    const generate = page.getByRole('button', {name: 'Generate config', exact: true});
    await generate.waitFor({state: 'visible'});
    await generate.click({timeout: 120000});
    await page.getByText('Generated config', {exact: true}).waitFor({state: 'visible', timeout: 180000});
    const generatedMetrics = await page.evaluate(() => globalThis.fwmigrateBrowserDiagnostics());
    assert.ok(generatedMetrics.some(row => row.stage === 'migration' && row.status === 200 && row.responseBytes > 0));
    assert.ok(generatedMetrics.every(row => row.status !== 413));
    console.log(JSON.stringify({engine: process.env.BROWSER_ENGINE || 'chromium', generation: generatedMetrics}));
    // ToolbarDisclosure uses native details/summary, not a button.
    await page.locator('details > summary').filter({hasText: /^Export$/}).click();
    const downloaded = page.waitForEvent('download', {timeout: 120000});
    await page.getByRole('button', {name: 'Configuration (.set)', exact: true}).click();
    const download = await downloaded;
    assert.match(download.suggestedFilename(), /\.set$/);
    const chunks = [];
    for await (const chunk of await download.createReadStream()) chunks.push(chunk);
    const commands = Buffer.concat(chunks).toString('utf8');
    console.log(JSON.stringify({engine: process.env.BROWSER_ENGINE || 'chromium', addressCount, downloadBytes: Buffer.byteLength(commands)}));
    assert.ok(commands.includes('wasm-host-0'));
    assert.ok(commands.includes('wasm-host-' + (addressCount - 1)));
    assert.equal(await download.failure(), null);
    await page.getByRole('tab', {name: /Review records/}).click();
    const finalCsv = page.getByRole('button', {name: 'Download final review CSV'});
    await finalCsv.waitFor({state: 'visible'});
    await page.getByLabel('Review status', {exact: true}).selectOption('all');
    if (await finalCsv.isEnabled()) {
      const event = page.waitForEvent('download', {timeout: 120000});
      await finalCsv.click();
      const csv = await event;
      assert.equal(csv.suggestedFilename(), 'migration_final_review.csv');
      assert.equal(await csv.failure(), null);
    }
    // Inspect is exposed in the sidebar in both review and results.
    await page.getByRole('button', {name: 'Inspect in Read Config'}).click();
    await target.waitFor({state: 'detached'});
    assert.equal(page.url(), projectUrl);
    assert.equal(await page.locator('[data-browser-recovery]').count(), 0);
    const cached = await page.evaluate(async () => {
      if (!('caches' in globalThis)) return [];
      const urls = [];
      for (const key of (await caches.keys()).filter(k => k.startsWith('fwmigrate-static-'))) {
        urls.push(...(await (await caches.open(key)).keys()).map(r => new URL(r.url).pathname));
      }
      return urls;
    });
    assert.ok(cached.every(path => /\/browser-runtime-[a-f0-9]{20}\//.test(path)));
    assert.deepEqual(errors, []);
    assert.deepEqual(forbidden, []);
    console.log('Browser-local preview, Excel, home navigation and migration workspace smoke passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
