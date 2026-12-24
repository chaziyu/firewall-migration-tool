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
        'config system interface\n edit "wan1"\n  set role wan\n  set ip 8.8.8.8 255.255.255.0\n  set allowaccess https\n next\n' +
        ' edit "wan2"\n  set role wan\n  set ip 192.168.10.2 255.255.255.0\n  set allowaccess https\n next\n' +
        ' edit "internal-transit"\n  set role lan\n  set ip 9.9.9.9 255.255.255.252\n  set allowaccess https ssh\n next\nend\n' +
        'config firewall address\n edit "wasm-test"\n  set subnet 192.0.2.1 255.255.255.255\n next\nend\n';
      form.append('file', new File([source], 'synthetic.conf'));
      form.append('source_vendor', 'fortigate');
      form.append('defer_details', 'true');
      const preview = await fetch('/api/preview', {method: 'POST', body: form});
      if (!preview.ok) throw new Error('Preview: ' + preview.status);
      const data = await preview.json();
      if (data.success === false || !data.source_digest) throw new Error('Preview contract failed');
      const assessment = await fetch('/api/source/overview', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, source_name: 'synthetic.conf',
        })});
      if (!assessment.ok) throw new Error('Overview: ' + assessment.status);
      const exposure = (await assessment.json()).exposure.map(row => ({
        interface: row.interface, severity: row.severity, targets: row.targets.length,
      })).sort((a,b) => a.interface.localeCompare(b.interface));
      const exportResponse = await fetch('/api/extract/excel', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, source_name: 'synthetic.conf', excel_profile: 'fast',
        })});
      if (!exportResponse.ok) throw new Error('Excel: ' + exportResponse.status);
      const bytes = new Uint8Array(await exportResponse.arrayBuffer());
      const fullResponse = await fetch('/api/extract/excel', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          source_vendor: 'fortigate', source_digest: data.source_digest,
          evidence_id: data.evidence_id, source_name: 'synthetic.conf', excel_profile: 'full',
        })});
      if (!fullResponse.ok) throw new Error('Full Excel: ' + fullResponse.status);
      const fullBytes = new Uint8Array(await fullResponse.arrayBuffer());
      if (fullBytes[0] !== 80 || fullBytes[1] !== 75 || fullBytes[2] !== 3 || fullBytes[3] !== 4) {
        throw new Error('Full Excel ZIP signature missing');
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
    assert.equal(result.capabilities.tsf_enabled, false);
    assert.equal(result.capabilities.max_upload_mb, 16);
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
    await page.locator('#root').waitFor({state: 'visible'});
    // Ask AI is a local explanatory dialog, not a provisioning or inference UI.
    await page.getByRole('button',{name:'Ask AI about the current workspace',exact:true}).click();
    const notice = page.getByRole('dialog',{name:'CTC Internal AI'});
    await notice.waitFor({state:'visible'});
    assert.ok(await notice.getByText('CTC AI is unavailable on GitHub Pages.',{exact:true}).isVisible());
    assert.ok(await notice.getByRole('link',{name:'Download Desktop'}).isVisible());
    assert.ok(await notice.getByText(/Local Mode Web\.bat/).isVisible());
    assert.equal(await notice.locator('input,textarea,select').count(),0);
    await notice.getByRole('button',{name:'Close',exact:true}).click();
    await notice.waitFor({state:'hidden'});
    // Read Config uses a responsive source selector, not a single-row format strip.
    // Column counts follow available workspace width rather than the viewport alone.
    const strip = page.locator('.fw-read-source-options .fw-supported-chips');
    await strip.waitFor({state:'visible'});
    const expectedModes = ['1. Read Config', '2. Convert Config', '3. Sanitize Config', '4. Portable CLI'];
    const checkOfflineModes = async (nav) => {
      const tabs = nav.getByRole('tab');
      assert.equal(await tabs.count(), expectedModes.length);
      for (const name of expectedModes) assert.equal(await nav.getByRole('tab', {name, exact:true}).count(), 1);
      assert.equal(await nav.getByRole('tab', {name:/Live Collect/}).count(), 0);
    };
    await checkOfflineModes(page.getByRole('complementary', {name:'Main navigation'}).getByRole('tablist', {name:'Workspace mode navigation'}));
    const viewport = page.viewportSize();
    for (const {width, height} of [
      {width:1920, height:900},
      {width:1194, height:834},
      {width:1000, height:900},
      {width:768, height:1024},
      {width:390, height:844},
      {width:320, height:568},
    ]) {
      await page.setViewportSize({width, height});
      const layout = await strip.evaluate(grid => {
        const bounds = grid.getBoundingClientRect();
        const cards = [...grid.children].map(card => card.getBoundingClientRect());
        const rows = [];
        for (const card of cards) {
          const last = rows.at(-1);
          if (!last || Math.abs(last.top-card.top)>=2) {
            rows.push({top:card.top, count:1, left:card.left, right:card.right});
          } else {
            last.count++;
            last.right = Math.max(last.right,card.right);
          }
        }
        return {
          count:cards.length,
          columns: getComputedStyle(grid).gridTemplateColumns.split(' ').length,
          width: bounds.width,
          rows:rows.map(row => ({
            count:row.count,
            leftGap:row.left-bounds.left,
            rightGap:bounds.right-row.right,
          })),
          contained:cards.every(card => card.width>0 && card.height>0 &&
            card.left>=bounds.left-2 && card.right<=bounds.right+2),
        };
      });
      const context = `Read Config source grid at ${width}px: ${JSON.stringify(layout)}`;
      assert.ok(layout.count > 0 && layout.contained, context);
      const columns = layout.width > 760 ? 4 : layout.width > 540 ? 3 : layout.width > 270 ? 2 : 1;
      assert.equal(layout.columns, columns, context);
      if (width <= 390) assert.equal(columns, 2, context);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2), context);
      if (width <= 900) {
        await page.getByRole('button', {name:'Open navigation menu'}).click();
        const drawer = page.getByRole('complementary', {name:'Mobile navigation'});
        assert.ok(await drawer.isVisible(), context);
        await checkOfflineModes(drawer.getByRole('tablist', {name:'Workspace mode navigation'}));
        await drawer.getByRole('button', {name:'Close navigation menu'}).click();
        assert.equal(await drawer.count(), 0, context);
      }
      const expectedRows = Array.from({length:Math.ceil(layout.count/columns)},
        (_, index) => Math.min(columns,layout.count-index*columns));
      assert.deepEqual(layout.rows.map(row => row.count), expectedRows, context);
      assert.ok(layout.rows.every(row => Math.abs(row.leftGap)<2 &&
        (row.count!==columns || Math.abs(row.rightGap)<2)), context);
    }
    assert.equal(await strip.locator('input[value="fmc_backup"], input[value="tsf"]').count(), 0);
    assert.ok(!(await page.locator('.dropzone').innerText()).includes('FMC TAR'));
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
    // Verify the actual report rather than only testing CSS on the landing page.
    await page.setViewportSize({width:1366,height:768});
    await page.getByRole('tab', {name: /^Objects(?:\s|\(|$)/}).first().click();
    const addressesTab = page.locator('[id="subsection-tab-addresses"]');
    if (await addressesTab.count()) await addressesTab.click();
    await page.locator('[data-workspace-viewport="fill"][data-shared-table="true"]:visible').first().waitFor({state:'visible', timeout:120000});
    for (const [width,height] of [[1920,1080],[1366,768],[1024,768],[768,1024],[390,844],[844,390]]) {
      await page.setViewportSize({width,height});
      await page.waitForFunction(() => {
        const main = document.querySelector('.app-content');
        const table = main?.querySelector('[data-workspace-viewport="fill"][data-shared-table="true"]');
        if (!main || !table || !main.dataset.workspaceLayout) return false;
        const fit = main.dataset.workspaceLayout === 'fit';
        if (table.dataset.tableLayout !== (fit ? 'fill' : 'flow')) return false;
        return fit
          ? document.documentElement.scrollHeight <= innerHeight + 2 && main.scrollHeight <= main.clientHeight + 2 && table.clientHeight > 0
          : table.scrollHeight <= table.clientHeight + 2;
      }, null, {timeout:15000});
      const geometry = await page.evaluate(() => {
        const main = document.querySelector('.app-content');
        const header = main.querySelector('.page-header');
        const leading = header.querySelector('.page-header-leading').getBoundingClientRect();
        const actions = header.querySelector('.page-header-actions').getBoundingClientRect();
        const bounds = header.getBoundingClientRect();
        const style = getComputedStyle(header);
        const innerLeft = bounds.left + parseFloat(style.paddingLeft);
        const innerRight = bounds.right - parseFloat(style.paddingRight);
        return {
          mode:main.dataset.workspaceLayout,
          overflowX:document.documentElement.scrollWidth - innerWidth,
          headerWidthGap: Math.abs(main.clientWidth - header.offsetWidth),
          leadingGap: Math.abs(leading.left - innerLeft),
          actionsGap: Math.abs(actions.right - innerRight),
          groupsOverlap: leading.right > actions.left + 2 && leading.bottom > actions.top + 2 && actions.bottom > leading.top + 2,
        };
      });
      assert.ok(geometry.overflowX <= 2, 'Unexpected page-level horizontal overflow at ' + width + 'x' + height);
      assert.ok(geometry.headerWidthGap <= 2, 'Header must fill the workspace at ' + width + 'x' + height);
      assert.ok(geometry.leadingGap <= 2, 'Header title must align left at ' + width + 'x' + height);
      assert.ok(geometry.actionsGap <= 2, 'Header actions must align right at ' + width + 'x' + height);
      assert.ok(!geometry.groupsOverlap, 'Header groups must not overlap at ' + width + 'x' + height);
      if (width >= 1366) assert.equal(geometry.mode, 'fit', 'Desktop primary table must own scrolling');
      if (width <= 600) {
        const header = page.locator('.page-header');
        const mobileFile = header.locator('.fw-mobile-workspace-file');
        assert.ok(await mobileFile.isVisible(), 'Mobile filename must remain visible');
        assert.equal(await header.locator('.fw-workspace-crumb > .fw-workspace-file').isVisible(), false);
        assert.equal(await header.locator('.fw-topbar-static-chat').isVisible(), false);
        const trigger = header.getByRole('button', {name:'Excel export options'});
        assert.ok(await trigger.isVisible());
        const title = await header.locator('h1').boundingBox();
        const icon = await trigger.boundingBox();
        const filename = await mobileFile.boundingBox();
        assert.ok(icon.height >= 44 && icon.width >= 44);
        assert.ok(title.y < icon.y + icon.height && icon.y < title.y + title.height, 'Title and actions must share first row');
        assert.ok(filename.y >= icon.y + icon.height - 1, 'Filename belongs on second row');
        const profile = header.getByLabel('Excel export profile');
        assert.equal(await profile.isVisible(), false);
        await trigger.click();
        assert.ok(await profile.isVisible());
        const before = await profile.inputValue();
        await profile.selectOption(before === 'fast' ? 'full' : 'fast');
        assert.notEqual(await profile.inputValue(), before);
        await profile.selectOption(before);
        await page.keyboard.press('Escape');
        assert.equal(await profile.isVisible(), false);
      }
    }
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
    console.log('Browser-local preview, Excel, home navigation and migration workspace smoke passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
