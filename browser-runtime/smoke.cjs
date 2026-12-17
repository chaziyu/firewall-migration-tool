// Runs against the actual generated Pages artifact at a project subpath.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({headless: true});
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
      return {capabilities, vendors: sources.length, excel: [...bytes.slice(0, 4)], denied: denied.status};
    });
    assert.equal(result.capabilities.live_device_access, false);
    assert.equal(result.capabilities.tsf_enabled, false);
    assert.ok(result.vendors > 0);
    assert.deepEqual(result.excel, [80, 75, 3, 4]);
    assert.equal(result.denied, 403);
    assert.deepEqual(forbidden, []);
    await page.locator('#root').waitFor({state: 'visible'});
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
    console.log('Browser-local capabilities, vendors, FortiGate preview, Excel and project home navigation smoke passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
