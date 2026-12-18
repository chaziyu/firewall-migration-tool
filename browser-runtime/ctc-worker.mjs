/* Opt-in CTC-only inference worker. No arbitrary proxy, no persistence. */
const FIELDS = new Set(['schema_version','provider','enabled','base_url','model','timeout','allow_http','api_key']);
const MAX_REPLY_BYTES = 2_000_000;
const privateIPv4 = host => {
  const parts = host.split('.');
  if (parts.length !== 4 || parts.some(p => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255)) return false;
  const [a,b] = parts.map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
};
export function parseProvisioning(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || Object.keys(payload).some(k => !FIELDS.has(k)) ||
      payload.schema_version !== 1 || payload.provider !== 'ctc' || String(payload.enabled) !== '1') throw Error('Invalid provider schema.');
  if (Object.values(payload).some(v => typeof v !== 'string' && typeof v !== 'number')) throw Error('Invalid provider settings.');
  const {base_url, model, api_key} = payload;
  if (typeof base_url !== 'string' || base_url.length > 2048 || /[\s\x00-\x1f\x7f%\\|]/.test(base_url) ||
      typeof model !== 'string' || !model.trim() || model.length > 256 || /[\x00-\x1f\x7f|]/.test(model) ||
      typeof api_key !== 'string' || !/^[!-~]{1,4096}$/.test(api_key)) throw Error('Invalid endpoint, model or API token.');
  // Require canonical RFC1918 literals before URL normalization (reject hex, integer, octal and DNS).
  const match = /^(https?):\/\/([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?::[0-9]+)?\//.exec(base_url);
  if (!match || !privateIPv4(match[2])) throw Error('Use an approved private IPv4 API base URL.');
  let url;
  try { url = new URL(base_url); } catch { throw Error('Invalid API base URL.'); }
  const path = url.pathname.replace(/\/+$/, '');
  if (url.hostname !== match[2] || url.username || url.password || url.search || url.hash || url.port === '0' ||
      !path || path.endsWith('/chat/completions') || (url.protocol === 'http:' && String(payload.allow_http) !== '1')) throw Error('Invalid API base URL or HTTP opt-in.');
  const timeout = Number(payload.timeout ?? 300);
  if (!Number.isFinite(timeout) || timeout < 1 || timeout > 300) throw Error('Invalid provider timeout.');
  return {endpoint: url.origin + path + '/chat/completions', model: model.trim(), key: api_key, timeout,
    insecure: url.protocol === 'http:'};
}
const errorMessage = status => ({401:'Authentication failed. Check the approved API token.',403:'Access denied by the AI provider.',404:'AI endpoint or model unavailable.',429:'AI provider rate limit reached.'}[status] || 'AI provider request failed (HTTP ' + status + ').');
export async function infer(profile, messages, maxTokens, fetchImpl = globalThis.fetch, signal) {
  const controller = new AbortController();
  const abort = () => controller.abort();
  signal?.addEventListener('abort', abort, {once:true});
  if (signal?.aborted) abort();
  const timer = setTimeout(abort, profile.timeout * 1000);
  try {
    const safe = messages.map(row => ({role: row.role, content: row.content.split(profile.key).join('[REDACTED]')}));
    let response;
    try {
      response = await fetchImpl(profile.endpoint, {
        method:'POST', mode:'cors', credentials:'omit', redirect:'error', cache:'no-store', referrerPolicy:'no-referrer',
        targetAddressSpace:'local', headers:{'Content-Type':'application/json','Authorization':'Bearer ' + profile.key},
        body:JSON.stringify({model:profile.model, messages:safe, temperature:0.1, max_tokens:maxTokens, stream:false}), signal:controller.signal,
      });
    } catch {
      throw Error(controller.signal.aborted ? 'AI request cancelled or timed out.' : 'Cannot reach CTC AI. Check LAN/VPN, browser local-network permission, CORS, and HTTP compatibility.');
    }
    if (!response.ok) { await response.body?.cancel().catch(() => {}); throw Error(errorMessage(response.status)); }
    const reader = response.body?.getReader();
    if (!reader) throw Error('AI returned an invalid response.');
    const decoder = new TextDecoder();
    let bytes = 0, text = '';
    try {
      while (true) {
        const {done,value} = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > MAX_REPLY_BYTES) throw Error('AI response too large.');
        text += decoder.decode(value,{stream:true});
      }
      text += decoder.decode();
    } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
    let content;
    try { content = JSON.parse(text)?.choices?.[0]?.message?.content; } catch { throw Error('AI returned an invalid response.'); }
    if (typeof content !== 'string' || !content.trim()) throw Error('AI returned an empty response.');
    return content.trim().split(profile.key).join('[REDACTED]');
  } finally { clearTimeout(timer); signal?.removeEventListener('abort', abort); }
}
if (typeof WorkerGlobalScope !== 'undefined' && self instanceof WorkerGlobalScope) {
  let profile = null, active = null, revision = 0;
  const status = () => ({configured:!!profile, insecure:!!profile?.insecure});
  self.onmessage = async ({data}) => {
    const {id, action} = data || {};
    const reply = (value) => self.postMessage({id,...value});
    try {
      if (action === 'remove' || action === 'reset') {
        revision++; active?.abort(); active = null;
        if (action === 'remove') profile = null;
        return reply({ok:true,...status()});
      }
      if (action === 'import') {
        const next = parseProvisioning(data.payload);
        revision++; active?.abort(); active = null; profile = next;
        return reply({ok:true,...status()});
      }
      if (action !== 'test' && action !== 'ask') return reply({ok:false,error:'Unsupported AI operation.'});
      if (!profile) return reply({ok:false,error:'Import an approved CTC provider first.'});
      if (active) return reply({ok:false,error:'AI chat is busy. Retry when the request finishes.'});
      const own = new AbortController(); active = own;
      const epoch = revision;
      try {
        const messages = action === 'test' ? [{role:'user',content:'Reply OK.'}] : data.messages;
        if (!Array.isArray(messages) || messages.length > 22 || messages.some(row => !row || !['system','user','assistant'].includes(row.role) || typeof row.content !== 'string') ||
            messages.reduce((n,row) => n + row.content.length,0) > 100_000) throw Error('Invalid or oversized AI context.');
        const answer = await infer(profile,messages,action === 'test' ? 16 : Math.max(1,Math.min(2048,Number(data.maxTokens)||1024)),globalThis.fetch,own.signal);
        if (epoch !== revision) return reply({ok:false,error:'AI session changed. Retry.'});
        return reply({ok:true, ...(action === 'ask' ? {reply:answer, question:messages.at(-1).content.split(profile.key).join('[REDACTED]')} : {})});
      } finally { if (active === own) active = null; }
    } catch (err) { reply({ok:false,error:err instanceof Error ? err.message : 'AI operation failed.'}); }
  };
}
