import{r as e,t}from"./vendor-Br0ptrPz.js";import{H as n,U as r,V as i,a,i as o,n as s,r as c,z as l}from"./index-Dokza253.js";import{t as u}from"./Badge-DYE6BTKD.js";import{t as d}from"./DataTable-CO6c4Q9i.js";var f=e(),p=[`Interfaces & Zones`,`Addresses & Groups`,`Services & Groups`,`Security Policies`,`NAT Rules`,`Routing`,`VPN & Schedules`],m=new Set([`source_kind`,`source_name`,`source_object_type`,`source_policy_id`,`source_vdom`,`source_scope`,`status`,`target_name`,`target_vsys`,`target_vdom`,`target_scope`,`warnings`,`source_contributors`]);function h(e){if(e==null)return``;if(typeof e==`boolean`)return e?`Yes`:`No`;if(typeof e==`number`)return String(e);if(typeof e==`string`)return e.trim();if(Array.isArray(e)){let t=e.map(e=>{if(e==null)return``;if(typeof e==`object`){let t=e;return String(t.ip??t.cidr??t.name??t.target_name??t.source_name??JSON.stringify(t))}return String(e).trim()}).filter(Boolean);return t.length===0?``:t.length<=6?t.join(`, `):`${t.slice(0,6).join(`, `)} (+${t.length-6} more)`}return typeof e==`object`?Object.entries(e).filter(([,e])=>e!=null&&String(e).trim()!==``).slice(0,4).map(([e,t])=>`${e}: ${h(t)}`).join(`, `):String(e)}function g(e,t){if(!e)return``;for(let n of t){if(!(n in e))continue;let t=h(e[n]);if(t)return t}return``}function _(e){let t=e.attributes;return g(t,[`target_vsys`,`target_vdom`,`target_scope`,`vsys`,`vdom`])||e.scope||`—`}function v(e){let t=e.attributes,n=e.family.toLowerCase(),r=n.includes(`zone`)?`Zone`:n.includes(`vlan`)?`VLAN`:n.includes(`loopback`)?`Loopback`:n.includes(`aggregate`)?`Aggregate`:`Interface`,i=g(t,[`interface_family`,`type`,`mode`])||r,a=g(t,[`ipv4_addresses`,`ip_addresses`,`ip`,`ip_address`,`cidr`,`subnet`,`interfaces`,`aggregate_members`,`members`])||`—`,o=g(t,[`zone`,`target_zone`,`security_zone`,`nameif`,`management_profile`,`tag`])||e.scope||`—`,s=g(t,[`virtual_router`,`routing_table`,`target_vdom`,`target_vsys`,`target_scope`])||`—`;return{source:e.sourceName,target:e.targetName,type:i,ip_members:a,zone_scope:o,vr_router:s,action:e.disposition}}function y(e){let t=e.attributes,n=e.family.toLowerCase().includes(`group`),r=g(t,[`address_type`,`type`,`object_type`])||(n?`group`:`address`),i=g(t,[`value`,`cidr`,`ip_netmask`,`subnet`,`fqdn`,`range`,`ip_range`,`members`,`static_members`])||`—`;return{target:e.targetName,source:e.sourceName,type:r,value_members:i,scope:_(e)}}function b(e){let t=e.attributes,n=e.family.toLowerCase().includes(`group`),r=g(t,[`protocol`,`proto`])||(n?`group`:`—`),i=g(t,[`destination_port`,`port`,`ports`,`tcp_portrange`,`udp_portrange`,`members`])||`—`;return{target:e.targetName,source:e.sourceName,protocol:r,port_members:i,scope:_(e)}}function x(e){let t=e.attributes,n=g(t,[`log_end`]),r=g(t,[`log_start`]),i=g(t,[`logtraffic`,`log`,`logging`])||(n===`Yes`?`Session End`:r===`Yes`?`Session Start`:n===`No`&&r===`No`?`No`:`—`),a=t?.negate_source===!0?` (negated)`:``,o=t?.negate_destination===!0?` (negated)`:``,s=(g(t,[`sources`,`source`,`source_addresses`,`srcaddr`])||`any`)+a,c=(g(t,[`destinations`,`destination`,`destination_addresses`,`dstaddr`])||`any`)+o;return{rule:e.targetName,from_zone:g(t,[`from_zones`,`from`,`source_zones`,`srcintf`])||`any`,source_addr:s,to_zone:g(t,[`to_zones`,`to`,`destination_zones`,`dstintf`])||`any`,dest_addr:c,service:g(t,[`services`,`service`,`applications`])||`any`,action:g(t,[`action`])||e.disposition,log:i}}function S(e){let t=e.attributes,n=g(t,[`source_addresses`,`original_source`,`sources`,`src`]),r=g(t,[`destination_addresses`,`original_destination`,`destinations`,`dst`]),i=g(t,[`service`,`original_service`]),a=[n&&`Src: ${n}`,r&&`Dst: ${r}`,i&&`Svc: ${i}`].filter(Boolean).join(` · `)||`—`,o=g(t,[`translated_addresses`,`source_interface_address`,`translation_interface`,`translated_source`]),s=g(t,[`destination_translated_address`,`translated_destination`]),c=g(t,[`destination_translated_port`,`translated_port`]),l=[o&&`Src: ${o}`,s&&`Dst: ${s}${c?`:${c}`:``}`,!s&&c&&`Port: ${c}`].filter(Boolean).join(` · `)||`—`,u=g(t,[`from_zones`,`from`,`srcintf`]),d=g(t,[`to_zones`,`to`,`to_interface`,`dstintf`]),f=u&&d?`${u} → ${d}`:u||d||`—`;return{rule:e.targetName,type:g(t,[`source_translation_type`,`nat_type`,`type`])||`NAT`,original:a,translated:l,zones:f}}function C(e){let t=e.attributes;return{destination:g(t,[`destination`,`dst`,`prefix`,`network`])||e.targetName,nexthop:g(t,[`nexthop`,`next_hop`,`gateway`])||`—`,interface:g(t,[`interface`,`device`,`egress_interface`])||`—`,vr_table:g(t,[`virtual_router`,`routing_table`,`vrf`,`target_vdom`,`target_vsys`])||`—`,metric:g(t,[`admin_distance`,`distance`,`metric`,`priority`])||`—`}}function w(e){let t=e.attributes,n=[];if(t)for(let[e,r]of Object.entries(t)){if(m.has(e))continue;let t=h(r);if(t&&(n.push(`${e.replaceAll(`_`,` `)}: ${t}`),n.length>=4))break}let r=n.join(` · `)||e.detail||(e.scope?`Scope: ${e.scope}`:`—`);return{category:e.family.replaceAll(`_`,` `),source:e.sourceName,target:e.targetName,action:e.disposition,summary:r}}function T(e){return e===`Interfaces & Zones`?{columns:[{key:`source`,label:`Source`,mono:!0},{key:`target`,label:`Target`,mono:!0},{key:`type`,label:`Type`},{key:`ip_members`,label:`IP / Members`,mono:!0},{key:`zone_scope`,label:`Zone / Scope`},{key:`vr_router`,label:`VR / Router`},{key:`action`,label:`Action`,badge:`status`}],mapRow:v}:e===`Addresses & Groups`?{columns:[{key:`target`,label:`Target Name`,mono:!0},{key:`source`,label:`Source Name`,mono:!0},{key:`type`,label:`Type`},{key:`value_members`,label:`Value / Members`,mono:!0},{key:`scope`,label:`Scope`}],mapRow:y}:e===`Services & Groups`?{columns:[{key:`target`,label:`Target Name`,mono:!0},{key:`source`,label:`Source Name`,mono:!0},{key:`protocol`,label:`Protocol`},{key:`port_members`,label:`Port / Members`,mono:!0},{key:`scope`,label:`Scope`}],mapRow:b}:e===`Security Policies`?{columns:[{key:`rule`,label:`Rule Name`,mono:!0},{key:`from_zone`,label:`From Zone`},{key:`source_addr`,label:`Source`,mono:!0},{key:`to_zone`,label:`To Zone`},{key:`dest_addr`,label:`Destination`,mono:!0},{key:`service`,label:`Service`,mono:!0},{key:`action`,label:`Action`,badge:`action`},{key:`log`,label:`Log`}],mapRow:x}:e===`NAT Rules`?{columns:[{key:`rule`,label:`Rule Name`,mono:!0},{key:`type`,label:`Type`},{key:`original`,label:`Original`,mono:!0},{key:`translated`,label:`Translated`,mono:!0},{key:`zones`,label:`Zones`}],mapRow:S}:e===`Routing`?{columns:[{key:`destination`,label:`Destination`,mono:!0},{key:`nexthop`,label:`Next Hop`,mono:!0},{key:`interface`,label:`Interface`,mono:!0},{key:`vr_table`,label:`VR / Table`},{key:`metric`,label:`Metric / Distance`,mono:!0}],mapRow:C}:{columns:[{key:`category`,label:`Category`},{key:`source`,label:`Source Name`,mono:!0},{key:`target`,label:`Target Name`,mono:!0},{key:`action`,label:`Action`,badge:`status`},{key:`summary`,label:`Summary`}],mapRow:w}}function ee(e){let t=new Map;for(let n of e){let e=t.get(n.category)??[];e.push(n),t.set(n.category,e)}return[...p.filter(e=>t.has(e)),...[...t.keys()].filter(e=>!p.includes(e)).sort((e,t)=>e.localeCompare(t))].map(e=>{let n=t.get(e)??[],{columns:r,mapRow:i}=T(e),a=n.map((t,n)=>{let r=i(t),a=[e,t.family,t.scope??``,...Object.values(r)].join(` `).toLowerCase();return{id:`${e}-${t.sourceName}-${n}`,cells:r,searchText:a}});return{category:e,count:a.length,columns:r,rows:a}})}function E(e){return(e==null?``:String(e)).replaceAll(`&`,`&amp;`).replaceAll(`<`,`&lt;`).replaceAll(`>`,`&gt;`).replaceAll(`"`,`&quot;`).replaceAll(`'`,`&#39;`)}function D(e){let t=e.toLowerCase();return t===`fortigate`?`FortiGate FortiOS`:t===`palo_alto`?`Palo Alto PAN-OS`:e?e.replaceAll(`_`,` `):`Source Firewall`}function te(e){let{sourceVendor:t,targetLabel:n,baseline:r,format:i,result:a,mappingColumns:o,mappingRows:s,globalFields:c,matchValues:l}=e,u=D(t),d=new Date().toISOString().replace(`T`,` `).slice(0,19)+` UTC`,f=a.status===`READY`?`ready`:a.status===`PARTIAL`?`partial`:`neutral`,p=c.length+s.length,m=s.some(e=>!!e.scope),h=c.length>0?`
      <section class="card">
        <h2>Target Environment Settings</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Setting</th><th>Scope</th><th>Value</th></tr>
            </thead>
            <tbody>
              ${c.map(e=>`
                <tr>
                  <td>${E(e.label)}</td>
                  <td class="muted">${E(e.scope??`—`)}</td>
                  <td class="mono">${E(l[e.key]??e.value??`—`)}</td>
                </tr>
              `).join(``)}
            </tbody>
          </table>
        </div>
      </section>
    `:``,g=s.length>0?`
      <section class="card">
        <h2>Interface &amp; Zone Mappings (${s.length})</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                ${m?`<th>Scope</th>`:``}
                ${o.map(e=>`<th>${E(e.label)}</th>`).join(``)}
              </tr>
            </thead>
            <tbody>
              ${s.map(e=>`
                <tr>
                  <td class="mono strong">${E(e.sourceName)}</td>
                  ${m?`<td class="muted">${E(e.scope??`—`)}</td>`:``}
                  ${o.map(t=>{let n=e.fields[t.role];return`<td class="mono">${E((n?l[n.key]??n.value??``:``)||`—`)}</td>`}).join(``)}
                </tr>
              `).join(``)}
            </tbody>
          </table>
        </div>
      </section>
    `:``,_=a.convertedFamilies.length>0?`
      <div class="family-grid">
        ${a.convertedFamilies.map(e=>`
          <div class="family-tile">
            <span>${E(e.label)}</span>
            <strong class="mono">${E(e.count)}</strong>
          </div>
        `).join(``)}
      </div>
    `:``,v=ee(a.convertedItems);function y(e){let t=e.trim().toLowerCase();return t===`allow`||t===`permit`||t===`accept`||t===`create`||t===`configure`||t===`reuse`?`pill pill-ready`:t===`deny`||t===`drop`||t===`reject`||t===`block`?`pill pill-partial`:`pill pill-neutral`}let b=v.length>0?`
      <div class="sub-tabs" role="tablist">
        ${v.map((e,t)=>`
          <button type="button" class="sub-tab-btn" role="tab" aria-selected="${t===0?`true`:`false`}" data-subtab="sec-${t}">
            ${E(e.category)} (${E(e.count)})
          </button>
        `).join(``)}
      </div>
      ${v.map((e,t)=>`
        <div data-subpanel="sec-${t}" class="${t===0?``:`hidden`}">
          <div class="toolbar">
            <input type="search" class="search" placeholder="Filter ${E(e.category.toLowerCase())}..." data-search="sec-${t}" />
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  ${e.columns.map(e=>`<th>${E(e.label)}</th>`).join(``)}
                </tr>
              </thead>
              <tbody data-tbody="sec-${t}">
                ${e.rows.map(t=>`
                  <tr data-filter-row>
                    ${e.columns.map(e=>{let n=t.cells[e.key]??`—`;return e.badge?`<td><span class="${y(n)}">${E(n)}</span></td>`:`<td class="${e.mono?`mono strong`:``}">${E(n)}</td>`}).join(``)}
                  </tr>
                `).join(``)}
              </tbody>
            </table>
          </div>
        </div>
      `).join(``)}
    `:`<p class="muted">No converted items recorded.</p>`,x=a.excludedReasons.length>0?`
      <div class="table-wrap summary-gap">
        <table>
          <thead>
            <tr><th>Category</th><th>Count</th><th>Primary Reason</th></tr>
          </thead>
          <tbody>
            ${a.excludedReasons.map(e=>`
              <tr>
                <td>${E(e.label)}</td>
                <td class="mono strong">${E(e.count)}</td>
                <td>${E(e.reason)}</td>
              </tr>
            `).join(``)}
          </tbody>
        </table>
      </div>
    `:``,S=a.excludedItems.length>0?a.excludedItems.map(e=>`
      <tr data-filter-row>
        <td>${E(e.category)}</td>
        <td class="mono strong">${E(e.sourceName)}</td>
        <td><span class="pill pill-partial">${E(e.disposition)}</span></td>
        <td>${E(e.detail)}</td>
      </tr>
    `).join(``):`<tr><td colspan="4" class="muted">No excluded or manual items.</td></tr>`;return`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${E(u)} to ${E(n)} — Migration Comparison Report</title>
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
          <h1>${E(u)} &rarr; ${E(n)}</h1>
          <p class="meta">Baseline: ${E(r)} &middot; Output Format: ${E(i)} &middot; Generated: ${E(d)}</p>
        </div>
        <span class="pill pill-${f}">${E(a.statusLabel)}</span>
      </div>
      <div class="kpi-grid">
        <div class="kpi"><span class="kpi-label">Converted Items</span><span class="kpi-val">${E(a.convertedTotal)}</span></div>
        <div class="kpi"><span class="kpi-label">Excluded / Manual</span><span class="kpi-val">${E(a.excludedCount)}</span></div>
        <div class="kpi"><span class="kpi-label">Commands / Files</span><span class="kpi-val">${E(a.commandCount)}</span></div>
        <div class="kpi"><span class="kpi-label">Mapped Inputs</span><span class="kpi-val">${E(p)}</span></div>
      </div>
      ${_}
    </header>

    ${h}
    ${g}

    <section class="card">
      <div class="tabs" role="tablist">
        <button type="button" class="tab-btn" role="tab" aria-selected="true" data-tab="converted">Converted Items (${E(a.convertedItems.length)})</button>
        <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="excluded">Manual / Excluded (${E(a.excludedItems.length)})</button>
        <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="config">Generated Config (${E(a.commandCount)})</button>
      </div>

      <div data-panel="converted">
        ${b}
      </div>

      <div data-panel="excluded" class="hidden">
        ${x}
        <div class="toolbar">
          <input type="search" class="search" placeholder="Filter excluded or manual items..." data-search="excluded" />
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Category</th><th>Source Name</th><th>Status</th><th>Reason</th></tr>
            </thead>
            <tbody data-tbody="excluded">
              ${S}
            </tbody>
          </table>
        </div>
      </div>

      <div data-panel="config" class="hidden">
        <div class="toolbar">
          <span class="meta">Generated target output (${E(a.commandCount)} commands/files)</span>
          <button type="button" class="copy-btn" id="copy-config-btn">Copy output</button>
        </div>
        <pre><code id="generated-config-code">${E(a.commandPreview||`No generated commands.`)}</code></pre>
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
  <\/script>
</body>
</html>`}function ne(e,t){let n=new Blob([e],{type:`text/html;charset=utf-8`});i(n,t)}var O={container:`_container_15wm7_1`,targetBar:`_targetBar_15wm7_17`,targetMeta:`_targetMeta_15wm7_43`,targetGrid:`_targetGrid_15wm7_55`,targetChip:`_targetChip_15wm7_67`,targetChipActive:`_targetChipActive_15wm7_103`,headerActions:`_headerActions_15wm7_117`,card:`_card_15wm7_131`,scopeCard:`_scopeCard_15wm7_133`,cardHeader:`_cardHeader_15wm7_159`,resultTitleRow:`_resultTitleRow_15wm7_175`,cardTitle:`_cardTitle_15wm7_189`,muted:`_muted_15wm7_203`,scopePills:`_scopePills_15wm7_215`,scopeChips:`_scopeChips_15wm7_229`,scopeChip:`_scopeChip_15wm7_229`,scopeMarker:`_scopeMarker_15wm7_265`,globalGrid:`_globalGrid_15wm7_275`,globalField:`_globalField_15wm7_287`,fieldLabel:`_fieldLabel_15wm7_299`,fieldScope:`_fieldScope_15wm7_311`,input:`_input_15wm7_321`,inputCompact:`_inputCompact_15wm7_345`,inputEdited:`_inputEdited_15wm7_367`,inputMissing:`_inputMissing_15wm7_377`,toolbar:`_toolbar_15wm7_387`,resultToolbar:`_resultToolbar_15wm7_389`,searchInput:`_searchInput_15wm7_403`,resultSearchInput:`_resultSearchInput_15wm7_427`,resultCount:`_resultCount_15wm7_455`,categorySelect:`_categorySelect_15wm7_469`,filterGroup:`_filterGroup_15wm7_489`,filterPill:`_filterPill_15wm7_501`,filterPillActive:`_filterPillActive_15wm7_533`,tableScroll:`_tableScroll_15wm7_545`,mappingTable:`_mappingTable_15wm7_565`,scopeTable:`_scopeTable_15wm7_567`,sourceCell:`_sourceCell_15wm7_643`,scopeCell:`_scopeCell_15wm7_657`,controlCell:`_controlCell_15wm7_667`,statusCell:`_statusCell_15wm7_675`,emptyState:`_emptyState_15wm7_683`,footerRow:`_footerRow_15wm7_705`,kpiStrip:`_kpiStrip_15wm7_725`,kpiTile:`_kpiTile_15wm7_737`,kpiTileActive:`_kpiTileActive_15wm7_787`,kpiLabel:`_kpiLabel_15wm7_797`,kpiValue:`_kpiValue_15wm7_817`,tabBar:`_tabBar_15wm7_839`,tabButton:`_tabButton_15wm7_853`,tabButtonActive:`_tabButtonActive_15wm7_909`,tabCount:`_tabCount_15wm7_921`,sectionSubTabs:`_sectionSubTabs_15wm7_949`,subTabBtn:`_subTabBtn_15wm7_963`,subTabBtnActive:`_subTabBtnActive_15wm7_1021`,subTabCount:`_subTabCount_15wm7_1035`,excludedSummary:`_excludedSummary_15wm7_1055`,excludedChip:`_excludedChip_15wm7_1067`,monoCell:`_monoCell_15wm7_1085`,previewWrap:`_previewWrap_15wm7_1095`,previewToolbar:`_previewToolbar_15wm7_1107`,previewBox:`_previewBox_15wm7_1121`,sidebarOtherGroup:`_sidebarOtherGroup_15wm7_1147`,sidebarOtherLabel:`_sidebarOtherLabel_15wm7_1165`},k=t();function A(e,t,n){return(t[e.key]??``).trim()!==(n[e.key]??``).trim()}function re(e){return Object.values(e.fields).filter(e=>!!e)}function ie(e){let t=e.trim().toLowerCase();return t===`allow`||t===`permit`||t===`accept`?`allow`:t===`deny`||t===`drop`||t===`reject`||t===`block`?`deny`:`info`}function ae(e,t,n){let r=t.trim().toLowerCase();return e.filter(e=>n&&e.category!==n?!1:!r||e.sourceName.toLowerCase().includes(r)||e.targetName.toLowerCase().includes(r)||e.category.toLowerCase().includes(r)||e.detail.toLowerCase().includes(r)||(e.scope?.toLowerCase().includes(r)??!1))}function j({preview:e,sourceEvidence:t,sourceKey:p,onSidebarSlotChange:m,onSwitchToReadConfig:h}){let g=(0,f.useMemo)(()=>s.filter(t=>t.sourceVendor===e.vendor),[e.vendor]),[_,v]=(0,f.useState)(()=>g[0]?.id??``),y=g.some(e=>e.id===_)?_:g[0]?.id??``,b=g.find(e=>e.id===y)??null,[x,S]=(0,f.useState)({}),[C,w]=(0,f.useState)({}),[T,E]=(0,f.useState)(null),[D,j]=(0,f.useState)(null),[M,N]=(0,f.useState)(`idle`),[oe,P]=(0,f.useState)(null),[se,ce]=(0,f.useState)(null),[le,F]=(0,f.useState)(``),[I,L]=(0,f.useState)(`all`),[ue,de]=(0,f.useState)(!1),[R,fe]=(0,f.useState)(`converted`),[pe,me]=(0,f.useState)(``),[z,B]=(0,f.useState)(``),[V,H]=(0,f.useState)(``),[he,ge]=(0,f.useState)(!1),U=(0,f.useRef)(0),_e=(0,f.useCallback)(e=>{e!==y&&(v(e),S({}),w({}),E(null),j(null),F(``),L(`all`),de(!1))},[y]);(0,f.useEffect)(()=>{m&&m({content:(0,k.jsxs)(`div`,{className:`fw-nav-group fw-nav-group-sections`,children:[(0,k.jsx)(`div`,{className:`fw-nav-label`,children:`Convert To`}),(0,k.jsx)(`nav`,{className:`fw-nav-list`,role:`radiogroup`,"aria-label":`Target platform`,children:g.map(e=>{let t=e.id===y;return(0,k.jsxs)(`button`,{type:`button`,role:`radio`,"aria-checked":t,className:`fw-nav-btn${t?` active`:``}`,onClick:()=>_e(e.id),children:[(0,k.jsx)(`span`,{className:`fw-nav-icon`,"aria-hidden":`true`,children:(0,k.jsx)(`svg`,{className:`fw-nav-svg`,viewBox:`0 0 24 24`,width:`15`,height:`15`,fill:`none`,stroke:`currentColor`,strokeWidth:`1.7`,strokeLinecap:`round`,strokeLinejoin:`round`,children:(0,k.jsx)(`path`,{d:`M5 12h14m-4-4 4 4-4 4`})})}),(0,k.jsx)(`span`,{className:`fw-nav-text`,children:e.targetLabel}),(0,k.jsx)(`span`,{className:`fw-nav-count`,children:e.format})]},e.id)})}),h&&(0,k.jsxs)(`div`,{className:O.sidebarOtherGroup,role:`group`,"aria-label":`Workspace navigation`,children:[(0,k.jsx)(`div`,{className:O.sidebarOtherLabel,children:`OTHER`}),(0,k.jsxs)(`button`,{type:`button`,className:`fw-nav-btn`,onClick:h,children:[(0,k.jsx)(`span`,{className:`fw-nav-icon`,"aria-hidden":`true`,children:(0,k.jsx)(`svg`,{className:`fw-nav-svg`,viewBox:`0 0 24 24`,width:`15`,height:`15`,fill:`none`,stroke:`currentColor`,strokeWidth:`1.7`,strokeLinecap:`round`,strokeLinejoin:`round`,children:(0,k.jsx)(`path`,{d:`M6 4h9l4 4v12H6zM14 4v4h4M9 12h6M9 16h4`})})}),(0,k.jsx)(`span`,{className:`fw-nav-text`,children:`Inspect in Read Config`})]})]})]})})},[m,g,y,_e,h]),(0,f.useEffect)(()=>{if(m)return()=>m(null)},[m]);let ve=(0,f.useCallback)(async(e,n,r=!1)=>{let i=++U.current;P(null),j(null),ge(!1),fe(`converted`),me(``),B(``),H(``),N(`preparing`);try{let o=await a(e,t,n);if(i!==U.current)return;E(o);let s={...n},l={};for(let e of o.fields)!s[e.key]?.trim()&&e.value.trim()&&(s[e.key]=e.value),l[e.key]=e.value.trim();if(S(s),r||w(l),o.fields.length===0||r){if(o.fields.some(e=>!s[e.key]?.trim())){N(`matching`);return}N(`converting`);let n=await c(e,t,o,s);if(i!==U.current)return;j(n),N(`done`)}else N(`matching`)}catch(e){if(i!==U.current)return;P(e instanceof Error?e.message:`Conversion preparation failed`),N(T?`matching`:`idle`)}},[t,T]);(0,f.useEffect)(()=>{if(!y)return;let e=!0;return queueMicrotask(()=>{e&&ve(y,{})}),()=>{e=!1}},[y,p]);let W=(0,f.useMemo)(()=>o(T?.fields??[]),[T?.fields]),ye=(0,f.useMemo)(()=>(T?.fields??[]).filter(e=>!(x[e.key]??``).trim()).length,[T?.fields,x]),be=(0,f.useMemo)(()=>(T?.fields??[]).filter(e=>A(e,x,C)).length,[T?.fields,x,C]),xe=(0,f.useMemo)(()=>W.mappingRows.some(e=>!!e.scope),[W.mappingRows]),G=(0,f.useMemo)(()=>{let e=0,t=0;for(let n of W.mappingRows){let r=re(n);r.some(e=>!(x[e.key]??``).trim())&&(e+=1),r.some(e=>A(e,x,C))&&(t+=1)}return{total:W.mappingRows.length,missing:e,edited:t}},[W.mappingRows,x,C]),Se=(0,f.useMemo)(()=>{let e=le.trim().toLowerCase();return W.mappingRows.filter(t=>{let n=re(t),r=n.some(e=>!(x[e.key]??``).trim()),i=n.some(e=>A(e,x,C));return I===`missing`&&!r||I===`edited`&&!i?!1:!e||t.sourceName.toLowerCase().includes(e)||t.scope?.toLowerCase().includes(e)?!0:n.some(t=>(x[t.key]??``).toLowerCase().includes(e))})},[W.mappingRows,x,C,I,le]),K=(0,f.useMemo)(()=>ee(D?.convertedItems??[]),[D?.convertedItems]),q=(0,f.useMemo)(()=>K.find(e=>e.category===pe)??K[0]??null,[K,pe]),J=(0,f.useMemo)(()=>{if(!q)return[];let e=z.trim().toLowerCase();return e?q.rows.filter(t=>t.searchText.includes(e)):q.rows},[q,z]),Ce=(0,f.useMemo)(()=>{if(!q)return[];let e=new Set([`type`,`action`,`log`,`metric`,`vr`,`protocol`,`ports`]),t=new Set([`source`,`target`,`rule`]);return q.columns.map(n=>({key:n.key,label:n.label,mono:n.mono,widthKind:n.badge||e.has(n.key)?`short`:t.has(n.key)?`identity`:`content`,cellText:e=>e.cells[n.key]??`—`,renderCell:n.badge===`action`?(e,t,n)=>(0,k.jsx)(u,{variant:ie(n),children:n}):n.badge===`status`?(e,t,n)=>(0,k.jsx)(u,{variant:`allow`,children:n}):void 0}))},[q]),Y=(0,f.useMemo)(()=>D?.excludedItems??[],[D?.excludedItems]),we=(0,f.useMemo)(()=>{let e=new Set;for(let t of Y)e.add(t.category);return[...e].sort((e,t)=>e.localeCompare(t))},[Y]),X=(0,f.useMemo)(()=>ae(Y,z,V),[Y,z,V]),Te=(0,f.useMemo)(()=>[{key:`category`,label:`Category`,widthKind:`short`,cellText:e=>e.category},{key:`sourceName`,label:`Source Name`,widthKind:`identity`,mono:!0,cellText:e=>e.sourceName},{key:`disposition`,label:`Status`,widthKind:`short`,cellText:e=>e.disposition,renderCell:(e,t,n)=>(0,k.jsx)(u,{variant:`warn`,children:n})},{key:`detail`,label:`Reason`,widthKind:`content`,cellText:e=>e.detail||`—`}],[]);if(!g.length||!b)return(0,k.jsxs)(`section`,{className:O.card,"aria-label":`Migration`,children:[(0,k.jsx)(`h3`,{className:O.cardTitle,children:`Migration`}),(0,k.jsx)(`p`,{className:O.muted,children:`Automated target conversion is currently available for FortiGate, Palo Alto PAN-OS, and Cisco ASA source configurations.`})]});async function Z(){y&&await ve(y,x,!0)}async function Ee(e){ce(e.id),P(null);try{let t=await e.download();await i(t,e.filename)}catch(e){P(e instanceof Error?e.message:`Download failed`)}finally{ce(null)}}function De(){D&&b&&ne(te({sourceVendor:e.vendor??b.sourceVendor,targetLabel:b.targetLabel,baseline:b.baseline,format:b.format,result:D,mappingColumns:W.mappingColumns,mappingRows:W.mappingRows,globalFields:W.globalFields,matchValues:x}),`migration_${b.id}_report.html`)}function Oe(){S({...C}),L(`all`),F(``)}async function ke(e){try{await navigator.clipboard?.writeText(e),ge(!0),window.setTimeout(()=>ge(!1),2e3)}catch{}}function Q(e){fe(e),B(``),H(``)}function Ae(e,t=!1){let n=x[e.key]??``,r=!n.trim(),i=A(e,x,C),a=[O.input,t?O.inputCompact:``,r?O.inputMissing:i?O.inputEdited:``].filter(Boolean).join(` `);return e.choices?.length?(0,k.jsxs)(`select`,{className:a,"aria-label":e.label,value:n,onChange:t=>S(n=>({...n,[e.key]:t.target.value})),children:[(0,k.jsx)(`option`,{value:``,children:`Select…`}),e.choices.map(e=>(0,k.jsx)(`option`,{value:e,children:e},e))]}):(0,k.jsx)(`input`,{className:a,type:`text`,"aria-label":e.label,placeholder:e.placeholder??`Enter value`,value:n,onChange:t=>S(n=>({...n,[e.key]:t.target.value}))})}let $=ye>0;return(0,k.jsxs)(`section`,{className:O.container,"aria-label":`Convert configuration`,children:[(!m||M!==`done`)&&(0,k.jsxs)(`div`,{className:O.targetBar,children:[(0,k.jsxs)(`div`,{className:O.targetMeta,children:[(0,k.jsx)(`h3`,{className:O.cardTitle,children:m?`Target: ${b.targetLabel}`:`Target Platform`}),(0,k.jsxs)(`p`,{className:O.muted,children:[`Baseline: `,b.baseline,` · Output: `,b.format]})]}),!m&&(0,k.jsx)(`div`,{className:O.targetGrid,role:`radiogroup`,"aria-label":`Target platform`,children:g.map(e=>{let t=e.id===y;return(0,k.jsx)(`button`,{type:`button`,role:`radio`,"aria-checked":t,className:`${O.targetChip} ${t?O.targetChipActive:``}`,onClick:()=>_e(e.id),children:(0,k.jsx)(`span`,{children:e.targetLabel})},e.id)})}),M===`matching`&&T&&(0,k.jsxs)(`div`,{className:O.headerActions,children:[(0,k.jsx)(u,{variant:$?`warn`:`allow`,children:$?`Missing ${ye}`:`Ready · Auto-filled`}),(0,k.jsxs)(n,{type:`button`,disabled:$,onClick:()=>void Z(),children:[`Convert to `,b.targetLabel]})]})]}),oe&&(0,k.jsx)(r,{message:oe}),(M===`preparing`||M===`converting`)&&(0,k.jsx)(`div`,{className:O.card,children:(0,k.jsx)(l,{label:M===`preparing`?`Analyzing ${b.targetLabel} mappings…`:`Converting configuration to ${b.targetLabel}…`})}),M===`matching`&&T&&(0,k.jsxs)(k.Fragment,{children:[T.totalCount>0&&(0,k.jsxs)(`div`,{className:O.scopeCard,children:[(0,k.jsxs)(`div`,{className:O.cardHeader,children:[(0,k.jsxs)(`div`,{children:[(0,k.jsx)(`h4`,{className:O.cardTitle,children:`Conversion Scope Preview`}),(0,k.jsxs)(`p`,{className:O.muted,children:[`Estimated conversion readiness before running (`,T.totalCount,` total items).`]})]}),T.scopeFamilies.length>0&&(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,onClick:()=>de(e=>!e),children:ue?`Hide breakdown`:`Show breakdown`})]}),(0,k.jsxs)(`div`,{className:O.scopePills,children:[(0,k.jsxs)(u,{variant:`allow`,children:[`Ready: `,T.readyCount]}),(0,k.jsxs)(u,{variant:T.blockedCount>0?`info`:`muted`,children:[`Needs mapping: `,T.blockedCount]}),(0,k.jsxs)(u,{variant:T.manualCount>0?`warn`:`muted`,children:[`Manual / Unsupported: `,T.manualCount]})]}),T.scopeFamilies.length>0&&(0,k.jsx)(`div`,{className:O.scopeChips,"aria-label":`Scope by category`,children:T.scopeFamilies.map(e=>(0,k.jsxs)(`span`,{className:O.scopeChip,children:[(0,k.jsxs)(`span`,{children:[e.label,`:`]}),(0,k.jsx)(`strong`,{children:e.ready+e.needsMapping}),e.needsMapping>0&&(0,k.jsx)(`span`,{className:O.scopeMarker,children:`*`})]},e.family))}),ue&&T.scopeFamilies.length>0&&(0,k.jsx)(`div`,{className:O.tableScroll,children:(0,k.jsxs)(`table`,{className:O.scopeTable,children:[(0,k.jsx)(`thead`,{children:(0,k.jsxs)(`tr`,{children:[(0,k.jsx)(`th`,{scope:`col`,children:`Category`}),(0,k.jsx)(`th`,{scope:`col`,children:`Ready`}),(0,k.jsx)(`th`,{scope:`col`,children:`Needs Mapping`}),(0,k.jsx)(`th`,{scope:`col`,children:`Manual / Unsupported`}),(0,k.jsx)(`th`,{scope:`col`,children:`Total`})]})}),(0,k.jsx)(`tbody`,{children:T.scopeFamilies.map(e=>(0,k.jsxs)(`tr`,{children:[(0,k.jsx)(`td`,{children:e.label}),(0,k.jsx)(`td`,{className:O.monoCell,children:e.ready}),(0,k.jsx)(`td`,{className:O.monoCell,children:e.needsMapping}),(0,k.jsx)(`td`,{className:O.monoCell,children:e.manual}),(0,k.jsx)(`td`,{className:O.monoCell,children:e.total})]},e.family))})]})})]}),W.globalFields.length>0&&(0,k.jsxs)(`div`,{className:O.card,children:[(0,k.jsxs)(`div`,{className:O.cardHeader,children:[(0,k.jsxs)(`div`,{children:[(0,k.jsx)(`h4`,{className:O.cardTitle,children:`1. Target Environment`}),(0,k.jsx)(`p`,{className:O.muted,children:`Global target context and baseline settings applied to the converted configuration.`})]}),(0,k.jsxs)(u,{variant:`info`,children:[W.globalFields.length,` settings`]})]}),(0,k.jsx)(`div`,{className:O.globalGrid,children:W.globalFields.map(e=>(0,k.jsxs)(`label`,{className:O.globalField,children:[(0,k.jsx)(`span`,{className:O.fieldLabel,children:e.label}),e.scope&&(0,k.jsxs)(`span`,{className:O.fieldScope,children:[`Scope: `,e.scope]}),Ae(e)]},e.key))})]}),W.mappingRows.length>0&&(0,k.jsxs)(`div`,{className:O.card,children:[(0,k.jsxs)(`div`,{className:O.cardHeader,children:[(0,k.jsxs)(`div`,{children:[(0,k.jsxs)(`h4`,{className:O.cardTitle,children:[W.globalFields.length>0?`2. `:``,`Interface & Zone Mappings (`,W.mappingRows.length,`)`]}),(0,k.jsx)(`p`,{className:O.muted,children:`Each source interface is grouped into one row with vendor-conventional defaults pre-filled.`})]}),(0,k.jsx)(u,{variant:$?`warn`:`info`,children:$?`${G.missing} rows need input`:`Auto-filled · Editable`})]}),(0,k.jsxs)(`div`,{className:O.toolbar,children:[(0,k.jsx)(`input`,{type:`search`,className:O.searchInput,"aria-label":`Filter mappings`,placeholder:`Filter by source, target, or scope…`,value:le,onChange:e=>F(e.target.value)}),(0,k.jsxs)(`div`,{className:O.filterGroup,role:`group`,"aria-label":`Mapping filter`,children:[(0,k.jsxs)(`button`,{type:`button`,className:`${O.filterPill} ${I===`all`?O.filterPillActive:``}`,onClick:()=>L(`all`),children:[`All (`,G.total,`)`]}),(0,k.jsxs)(`button`,{type:`button`,className:`${O.filterPill} ${I===`missing`?O.filterPillActive:``}`,onClick:()=>L(`missing`),children:[`Missing (`,G.missing,`)`]}),(0,k.jsxs)(`button`,{type:`button`,className:`${O.filterPill} ${I===`edited`?O.filterPillActive:``}`,onClick:()=>L(`edited`),children:[`Edited (`,G.edited,`)`]})]}),(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,disabled:be===0,onClick:Oe,children:`Reset defaults`})]}),Se.length===0?(0,k.jsxs)(`div`,{className:O.emptyState,children:[(0,k.jsx)(`p`,{className:O.muted,children:`No mappings match the current filter.`}),(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,onClick:()=>{F(``),L(`all`)},children:`Clear filters`})]}):(0,k.jsx)(`div`,{className:O.tableScroll,children:(0,k.jsxs)(`table`,{className:O.mappingTable,children:[(0,k.jsx)(`thead`,{children:(0,k.jsxs)(`tr`,{children:[(0,k.jsx)(`th`,{scope:`col`,children:`Source`}),xe&&(0,k.jsx)(`th`,{scope:`col`,children:`Scope`}),W.mappingColumns.map(e=>(0,k.jsx)(`th`,{scope:`col`,children:e.label},e.role)),(0,k.jsx)(`th`,{scope:`col`,children:`Status`})]})}),(0,k.jsx)(`tbody`,{children:Se.map(e=>{let t=re(e),n=t.some(e=>!(x[e.key]??``).trim()),r=t.some(e=>A(e,x,C));return(0,k.jsxs)(`tr`,{children:[(0,k.jsx)(`td`,{className:O.sourceCell,children:e.sourceName}),xe&&(0,k.jsx)(`td`,{className:O.scopeCell,children:e.scope??`—`}),W.mappingColumns.map(t=>{let n=e.fields[t.role];return(0,k.jsx)(`td`,{className:O.controlCell,children:n?Ae(n,!0):(0,k.jsx)(`span`,{className:O.muted,children:`—`})},t.role)}),(0,k.jsx)(`td`,{className:O.statusCell,children:(0,k.jsx)(u,{variant:n?`warn`:r?`info`:`allow`,children:n?`Missing`:r?`Edited`:`Auto`})})]},e.id)})})]})}),(0,k.jsxs)(`div`,{className:O.footerRow,children:[(0,k.jsxs)(`span`,{className:O.muted,children:[T.fields.length,` total fields · `,be,` edited`]}),(0,k.jsxs)(n,{type:`button`,disabled:$,onClick:()=>void Z(),children:[`Convert to `,b.targetLabel]})]})]}),W.globalFields.length===0&&W.mappingRows.length===0&&(0,k.jsx)(`div`,{className:O.card,children:(0,k.jsxs)(`div`,{className:O.footerRow,children:[(0,k.jsx)(`span`,{className:O.muted,children:`All required target mappings were resolved automatically.`}),(0,k.jsxs)(n,{type:`button`,onClick:()=>void Z(),children:[`Convert to `,b.targetLabel]})]})})]}),M===`done`&&D&&(0,k.jsxs)(`div`,{className:O.card,children:[(0,k.jsxs)(`div`,{className:O.cardHeader,children:[(0,k.jsxs)(`div`,{children:[(0,k.jsxs)(`div`,{className:O.resultTitleRow,children:[(0,k.jsx)(`h4`,{className:O.cardTitle,children:b.targetLabel}),(0,k.jsx)(u,{variant:D.status===`READY`?`allow`:D.status===`PARTIAL`?`warn`:`info`,children:D.status===`READY`?`Ready`:D.status===`PARTIAL`?`Partial`:`No changes`})]}),(0,k.jsxs)(`p`,{className:O.muted,children:[`Baseline: `,b.baseline,` · `,b.format,` · `,D.statusLabel]})]}),(0,k.jsxs)(`div`,{className:O.headerActions,children:[D.downloads.map(e=>(0,k.jsx)(n,{type:`button`,size:`compact`,variant:e.primary?`primary`:`secondary`,disabled:se!==null,onClick:()=>void Ee(e),children:se===e.id?`Downloading…`:e.label},e.id)),(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,disabled:se!==null,onClick:De,children:`HTML report (.html)`}),(T?.fields.length??0)>0&&(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,onClick:()=>N(`matching`),children:`Edit mappings`})]})]}),(0,k.jsxs)(`div`,{className:O.kpiStrip,"aria-label":`Conversion metrics`,children:[(0,k.jsxs)(`button`,{type:`button`,className:`${O.kpiTile} ${R===`converted`?O.kpiTileActive:``}`,onClick:()=>Q(`converted`),children:[(0,k.jsx)(`span`,{className:O.kpiLabel,children:`Converted`}),(0,k.jsx)(`span`,{className:O.kpiValue,children:D.convertedTotal})]}),(0,k.jsxs)(`button`,{type:`button`,className:`${O.kpiTile} ${R===`excluded`?O.kpiTileActive:``}`,onClick:()=>Q(`excluded`),children:[(0,k.jsx)(`span`,{className:O.kpiLabel,children:`Excluded / Manual`}),(0,k.jsx)(`span`,{className:O.kpiValue,children:D.excludedCount})]}),(0,k.jsxs)(`button`,{type:`button`,className:`${O.kpiTile} ${R===`config`?O.kpiTileActive:``}`,onClick:()=>Q(`config`),children:[(0,k.jsx)(`span`,{className:O.kpiLabel,children:`Commands / Files`}),(0,k.jsx)(`span`,{className:O.kpiValue,children:D.commandCount})]})]}),(0,k.jsxs)(`div`,{className:O.tabBar,role:`tablist`,"aria-label":`Conversion result details`,children:[(0,k.jsxs)(`button`,{type:`button`,role:`tab`,"aria-selected":R===`converted`,className:`${O.tabButton} ${R===`converted`?O.tabButtonActive:``}`,onClick:()=>Q(`converted`),children:[(0,k.jsx)(`span`,{children:`Converted Items`}),(0,k.jsx)(`span`,{className:O.tabCount,children:D.convertedItems.length})]}),(0,k.jsxs)(`button`,{type:`button`,role:`tab`,"aria-selected":R===`excluded`,className:`${O.tabButton} ${R===`excluded`?O.tabButtonActive:``}`,onClick:()=>Q(`excluded`),children:[(0,k.jsx)(`span`,{children:`Manual / Excluded`}),(0,k.jsx)(`span`,{className:O.tabCount,children:D.excludedItems.length})]}),(0,k.jsxs)(`button`,{type:`button`,role:`tab`,"aria-selected":R===`config`,className:`${O.tabButton} ${R===`config`?O.tabButtonActive:``}`,onClick:()=>Q(`config`),children:[(0,k.jsx)(`span`,{children:`Generated Config`}),(0,k.jsx)(`span`,{className:O.tabCount,children:D.commandCount})]})]}),R===`converted`&&(K.length===0||!q?(0,k.jsx)(`div`,{className:O.emptyState,children:(0,k.jsx)(`p`,{className:O.muted,children:`No converted items in this export.`})}):(0,k.jsxs)(k.Fragment,{children:[(0,k.jsx)(`div`,{className:O.sectionSubTabs,role:`tablist`,"aria-label":`Converted firewall sections`,children:K.map(e=>{let t=e.category===q.category;return(0,k.jsxs)(`button`,{type:`button`,role:`tab`,"aria-selected":t,className:`${O.subTabBtn} ${t?O.subTabBtnActive:``}`,onClick:()=>{me(e.category),B(``)},children:[(0,k.jsx)(`span`,{children:e.category}),(0,k.jsx)(`span`,{className:O.subTabCount,children:e.count})]},e.category)})}),(0,k.jsxs)(`div`,{className:O.resultToolbar,children:[(0,k.jsx)(`input`,{type:`search`,className:O.resultSearchInput,"aria-label":`Filter ${q.category}`,placeholder:`Filter ${q.category.toLowerCase()}…`,value:z,onChange:e=>B(e.target.value)}),(0,k.jsx)(`span`,{className:O.resultCount,children:J.length===q.rows.length?`${q.rows.length} items`:`${J.length} of ${q.rows.length} items`})]}),J.length===0?(0,k.jsxs)(`div`,{className:O.emptyState,children:[(0,k.jsx)(`p`,{className:O.muted,children:`No items match the current search filter.`}),z&&(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,onClick:()=>B(``),children:`Clear filter`})]}):(0,k.jsx)(d,{rows:J,columns:Ce,rowKey:e=>e.id,resizable:!0,resetKey:`${y}:${q.category}:${z}`,ariaLabel:q.category})]})),R===`excluded`&&(0,k.jsxs)(k.Fragment,{children:[D.excludedReasons.length>0&&(0,k.jsx)(`div`,{className:O.excludedSummary,children:D.excludedReasons.map(e=>(0,k.jsxs)(`div`,{className:O.excludedChip,children:[(0,k.jsxs)(`strong`,{children:[e.label,` (`,e.count,`):`]}),` `,(0,k.jsx)(`span`,{children:e.reason})]},e.label))}),(0,k.jsxs)(`div`,{className:O.resultToolbar,children:[(0,k.jsx)(`input`,{type:`search`,className:O.resultSearchInput,"aria-label":`Filter excluded items`,placeholder:`Filter by name or reason…`,value:z,onChange:e=>B(e.target.value)}),(0,k.jsxs)(`select`,{className:O.categorySelect,"aria-label":`Filter excluded by category`,value:V,onChange:e=>H(e.target.value),children:[(0,k.jsxs)(`option`,{value:``,children:[`All categories (`,Y.length,`)`]}),we.map(e=>(0,k.jsx)(`option`,{value:e,children:e},e))]}),(0,k.jsx)(`span`,{className:O.resultCount,children:X.length===Y.length?`${Y.length} items`:`${X.length} of ${Y.length} items`})]}),X.length===0?(0,k.jsxs)(`div`,{className:O.emptyState,children:[(0,k.jsx)(`p`,{className:O.muted,children:Y.length===0?`No excluded or manual items.`:`No items match the current search or category filter.`}),(z||V)&&(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,onClick:()=>{B(``),H(``)},children:`Clear filters`})]}):(0,k.jsx)(d,{rows:X,columns:Te,rowKey:(e,t)=>`${e.family}-${e.sourceName}-${t}`,resizable:!0,wrapRows:!0,resetKey:`${y}:excluded:${V}:${z}`,ariaLabel:`Manual or excluded items`})]}),R===`config`&&(0,k.jsxs)(`div`,{className:O.previewWrap,children:[(0,k.jsxs)(`div`,{className:O.previewToolbar,children:[(0,k.jsxs)(`span`,{className:O.muted,children:[`Generated target output (`,D.commandCount,` commands/files)`]}),(0,k.jsx)(n,{type:`button`,variant:`secondary`,size:`compact`,disabled:!D.commandPreview,onClick:()=>void ke(D.commandPreview),children:he?`Copied`:`Copy output`})]}),(0,k.jsx)(`textarea`,{className:O.previewBox,readOnly:!0,rows:14,"aria-label":`Generated conversion output`,value:D.commandPreview||`No generated output.`})]})]})]})}export{j as UnifiedMigrationWorkflow};