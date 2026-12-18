/* Adapts existing chat API to a single tab, with local Python context preparation. */
let worker, sequence = 0, configured = false, insecure = false, history = [], scope = '', epoch = 0, busy = false;
const pending = new Map();
const json = (data, status = 200) => new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
const settings = () => ({provider:'ctc',browser_ctc_test:true,ctc_import_allowed:true,ctc_available:configured,ctc_imported:configured,
  ctc_insecure_http:insecure,can_remember:false,lan_ctc_test:false,lan_ctc_host:false,
  key_status:{configured,source:configured?'session':null,masked:configured?'****':null,remembered:false}});
const fail = (error,status=400) => json({ok:false,error,...settings()},status);
function rpc(action, payload = {}) {
  if (!worker) {
    worker = new Worker(new URL('./ctc-worker.mjs',import.meta.url),{type:'module'});
    worker.onmessage = ({data}) => { const entry = pending.get(data.id); if (entry) { pending.delete(data.id); entry.resolve(data); } };
    const failed = () => {
      worker?.terminate(); worker = undefined; configured = insecure = false; history = []; scope = ''; epoch++;
      for (const entry of pending.values()) entry.resolve({ok:false,error:'Browser AI worker failed. Import the provider again.'});
      pending.clear();
    };
    worker.onerror = failed; worker.onmessageerror = failed;
  }
  const id = ++sequence;
  return new Promise(resolve => { pending.set(id,{resolve}); worker.postMessage({id,action,...payload}); });
}
const scopeOf = params => params.get('scope') === 'source'
  ? JSON.stringify(['source',params.get('vendor'),params.get('filename'),params.get('source_digest'),params.get('evidence_id')])
  : JSON.stringify(['workspace',params.get('workspace_mode'),params.get('context_revision')]);
function boundedHistory() {
  let remaining = 12000;
  const rows = [];
  for (let i=history.length-1;i>=0 && rows.length<20;i--) {
    const row = history[i];
    if (row.content.length > remaining) break;
    rows.unshift(row); remaining -= row.content.length;
  }
  return rows;
}
async function clear() {
  epoch++; history = []; scope = '';
  if (worker) await rpc('reset');
}
addEventListener('pagehide', () => {
  epoch++; history = []; scope = ''; configured = insecure = false;
  worker?.terminate(); worker = undefined;
  for (const entry of pending.values()) entry.resolve({ok:false,error:'Browser AI session ended.'});
  pending.clear();
});
export async function handleChatRequest(request) {
  const url = new URL(request.url);
  const path = url.pathname, method = request.method;
  if (path === '/api/chat' && method === 'DELETE') { await clear(); return json({ok:true}); }
  if (path === '/api/chat' && method === 'GET') {
    return json({...settings(),history:scope === scopeOf(url.searchParams) ? history : [],vendor_mismatch:null});
  }
  if (busy) return fail('AI chat is busy. Retry when the request finishes.',409);
  if (path === '/api/chat/provisioning' && method === 'DELETE') {
    await clear(); if (worker) await rpc('remove'); configured = insecure = false; return json({ok:true,...settings()});
  }
  if (method !== 'POST') return fail('Unsupported browser AI operation.',405);
  const raw = await request.text();
  if (raw.length > 32 * 1024 * 1024) return fail('AI request is too large.',413);
  let payload;
  try { payload=JSON.parse(raw); } catch { return fail('Invalid AI JSON.'); }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return fail('Invalid AI request.');
  if (path === '/api/chat/provisioning') {
    if (raw.length > 16384) return fail('Provider JSON exceeds 16 KB.',413);
    busy=true;
    try {
      const result=await rpc('import',{payload});
      if (!result.ok) return fail(result.error);
      configured=result.configured; insecure=result.insecure; epoch++; history=[]; scope='';
      return json({ok:true,...settings()});
    } finally {busy=false;}
  }
  if (path === '/api/chat/settings' || path === '/api/chat/key') return fail('Browser CTC credentials must be imported using approved provider JSON.',403);
  if (path !== '/api/chat/test' && path !== '/api/chat') return fail('Unknown browser AI operation.',404);
  if (!configured || payload.provider !== 'ctc') return fail('Import an approved CTC provider first.',403);
  if ('api_key' in payload) return fail('Use the imported inference credential.',400);
  busy=true; const current=epoch, started=performance.now();
  try {
    if (path === '/api/chat/test') {
      const result=await rpc('test');
      return result.ok ? json({ok:true,...settings()}) : fail(result.error,502);
    }
    // No outbound call until the shared Python code resolves the source and builds the safe summary.
    if (typeof payload.question !== 'string' || !payload.question.trim() || payload.question.length>16000) return fail('Question is empty or too long.');
    const contextResponse=await fetch('/api/chat/browser-context',{method:'POST',headers:{'Content-Type':'application/json'},body:raw});
    if (!contextResponse.ok) return contextResponse;
    const ctx=await contextResponse.json();
    if (!ctx.ok || typeof ctx.system_prompt !== 'string' || !Array.isArray(ctx.scope)) return fail('Could not prepare local AI context.');
    if (current !== epoch) return fail('Configuration changed; start a new conversation.',409);
    const nextScope=JSON.stringify(ctx.scope);
    if (scope !== nextScope) { history=[]; scope=nextScope; }
    const inferenceStart=performance.now();
    const result=await rpc('ask',{messages:[{role:'system',content:ctx.system_prompt},...boundedHistory(),{role:'user',content:payload.question.trim()}],maxTokens:ctx.max_tokens});
    if (current !== epoch) return fail('Configuration changed; start a new conversation.',409);
    if (!result.ok) return fail(result.error,502);
    history=[...history,{role:'user',content:result.question},{role:'assistant',content:result.reply}].slice(-20);
    while (history.length>2 && history.reduce((n,row)=>n+row.content.length,0)>100_000) history.splice(0,2);
    return json({ok:true,reply:result.reply,history,vendor_mismatch:ctx.vendor_mismatch,
      timing:{context_ms:ctx.context_ms,inference_ms:Math.round(performance.now()-inferenceStart),total_ms:Math.round(performance.now()-started),context_chars:ctx.context_chars,context_cache_hit:ctx.context_cache_hit},...settings()});
  } finally {busy=false;}
}
