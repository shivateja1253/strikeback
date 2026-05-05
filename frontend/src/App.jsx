import { useState, useEffect, useRef, useCallback } from 'react'

// ─── Config ──────────────────────────────────────────────────────────────────
const HOST     = window.location.hostname
const API      = `http://${HOST}:8000`
const WS       = `ws://${HOST}:8000/ws`
const HONEYPOT = `http://${HOST}:8080`

// ─── Colour maps ─────────────────────────────────────────────────────────────
const SEV_C  = { critical:'#ff2d6b', high:'#ff6b35', medium:'#ffd700', low:'#00d4ff' }
const SEV_BG = { critical:'rgba(255,45,107,.14)', high:'rgba(255,107,53,.12)', medium:'rgba(255,215,0,.10)', low:'rgba(0,212,255,.08)' }
const TYPE_C = {
  PORT_SCAN:'#00d4ff', SYN_FLOOD:'#ff2d6b', ICMP_FLOOD:'#fb923c', ARP_SPOOFING:'#ff2d6b',
  SQL_INJECTION:'#ff6b35', XSS_ATTEMPT:'#ffd700', LFI_ATTEMPT:'#ff6b35',
  RFI_ATTEMPT:'#ff6b35', SSRF_ATTEMPT:'#ff8c42', XXE_ATTEMPT:'#c084fc',
  COMMAND_INJECTION:'#ff2d6b', NOSQL_INJECTION:'#fb923c', SSTI_ATTEMPT:'#fb7185',
  DESERIALIZATION:'#ff2d6b', JWT_ATTACK:'#f472b6', SCANNER_DETECTED:'#94a3b8',
  DIR_BRUTEFORCE:'#fbbf24', BRUTE_FORCE:'#ff2d6b', SSH_COMMAND:'#00ff88',
  HONEYPOT_HIT:'#818cf8', API_ABUSE:'#e879f9', OPEN_REDIRECT:'#64748b',
  // lowercase variants from honeypot log
  sql_injection:'#ff6b35', command_injection:'#ff2d6b', xss:'#ffd700',
  lfi:'#ff6b35', ssrf:'#ff8c42', xxe:'#c084fc', ssti:'#fb7185',
  nosql_injection:'#fb923c', jwt_attack:'#f472b6', scanner:'#94a3b8', probe:'#4a6080'
}

const STRIKES = [
  { id:'block',         label:'⛔ BLOCK',        color:'#ff2d6b', desc:'iptables DROP all traffic' },
  { id:'isolate',       label:'🔒 ISOLATE',       color:'#ff2d6b', desc:'All chains both directions' },
  { id:'tarpit',        label:'🕸 TARPIT',         color:'#ff6b35', desc:'TCP RST all connections' },
  { id:'throttle',      label:'🐢 THROTTLE',       color:'#fb923c', desc:'Cap bandwidth 64kbps' },
  { id:'rate_limit',    label:'📉 RATE LIMIT',     color:'#fbbf24', desc:'Max 10 pkts/sec' },
  { id:'blackhole',     label:'🕳 BLACKHOLE',       color:'#a855f7', desc:'Kernel null route' },
  { id:'redirect',      label:'↪ REDIRECT',        color:'#ffd700', desc:'NAT → honeypot :8080' },
  { id:'honeytrap',     label:'🍯 HONEYTRAP',       color:'#f59e0b', desc:'Canary data + fake creds' },
  { id:'fake_response', label:'🎭 FAKE RESP',       color:'#10b981', desc:'Canary token injection' },
  { id:'scan_back',     label:'🔍 SCAN BACK',       color:'#00d4ff', desc:'nc passive recon' },
  { id:'reset_conn',    label:'✂ RESET CONN',      color:'#38bdf8', desc:'ss -K kill sessions' },
  { id:'tag',           label:'🏷 TAG',             color:'#94a3b8', desc:'Flag for analyst' },
  { id:'report',        label:'📋 REPORT',          color:'#94a3b8', desc:'Full threat report' },
  { id:'unblock',       label:'✅ UNBLOCK',         color:'#22c55e', desc:'Remove iptables rules' },
  { id:'geo_block',     label:'🌍 GEO BLOCK',       color:'#64748b', desc:'ipset region block' },
]

// ─── Tiny shared components ──────────────────────────────────────────────────
function Badge({ text, color, bg }) {
  return (
    <span style={{ display:'inline-block', padding:'1px 7px', borderRadius:2,
      fontSize:10, fontFamily:'var(--font-mono)', fontWeight:700, letterSpacing:1,
      color, background:bg||color+'18', border:`1px solid ${color}44`,
      textTransform:'uppercase', whiteSpace:'nowrap' }}>
      {text}
    </span>
  )
}

function StatCard({ label, value, accent, sub }) {
  return (
    <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)',
      borderTop:`2px solid ${accent}`, borderRadius:4, padding:'12px 16px', flex:1, minWidth:120 }}>
      <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)',
        letterSpacing:2, textTransform:'uppercase', marginBottom:4 }}>{label}</div>
      <div style={{ fontFamily:'var(--font-hud)', fontSize:28, fontWeight:900, color:accent, lineHeight:1 }}>{value}</div>
      {sub && <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)', marginTop:3 }}>{sub}</div>}
    </div>
  )
}

function SectionHeader({ title, accent, count, extra }) {
  return (
    <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between',
      padding:'8px 14px', background:'var(--bg-2)', borderBottom:'1px solid var(--border)' }}>
      <div style={{ fontFamily:'var(--font-mono)', fontSize:10, letterSpacing:2, color:accent }}>
        <span style={{ opacity:.4, marginRight:6 }}>▶</span>{title}
      </div>
      <div style={{ display:'flex', alignItems:'center', gap:10 }}>
        {extra}
        {count !== undefined && (
          <span style={{ fontFamily:'var(--font-hud)', fontSize:13, color:accent, fontWeight:700 }}>{count}</span>
        )}
      </div>
    </div>
  )
}

// ─── Bulletproof WebSocket hook ──────────────────────────────────────────────
function useWS(onMsg) {
  const [status, setStatus] = useState('connecting')
  const ref   = useRef(null)
  const retry = useRef(null)
  const delay = useRef(1000)
  const dead  = useRef(false)

  const connect = useCallback(() => {
    if (ref.current) {
      ref.current.onopen = ref.current.onclose =
      ref.current.onerror = ref.current.onmessage = null
      try { ref.current.close() } catch(_) {}
    }
    if (dead.current) return
    setStatus('connecting')
    let ws
    try { ws = new WebSocket(WS) } catch(_) { schedule(); return }
    ref.current = ws
    ws.onopen    = () => { setStatus('connected'); delay.current = 1000 }
    ws.onerror   = () => setStatus('error')
    ws.onclose   = () => { setStatus('disconnected'); schedule() }
    ws.onmessage = e => {
      try { const m = JSON.parse(e.data); if (m.type !== 'ping') onMsg(m) } catch(_) {}
    }
  }, [onMsg])

  function schedule() {
    if (dead.current) return
    clearTimeout(retry.current)
    retry.current = setTimeout(() => { if (!dead.current) connect() }, delay.current)
    delay.current = Math.min(delay.current * 2, 5000)
  }

  useEffect(() => {
    dead.current = false; connect()
    return () => {
      dead.current = true; clearTimeout(retry.current)
      if (ref.current) {
        ref.current.onopen = ref.current.onclose =
        ref.current.onerror = ref.current.onmessage = null
        try { ref.current.close() } catch(_) {}
      }
    }
  }, [])

  return status
}

// ─── LIVE ATTACK FEED item ────────────────────────────────────────────────────
function AttackRow({ a, isNew, onTarget, onInspect }) {
  const c = TYPE_C[a.attack_type] || '#8fa3c0'
  return (
    <tr className={isNew ? 'new-row' : ''}
      style={{ borderBottom:'1px solid var(--border)',
        background:isNew ? 'rgba(0,212,255,.05)' : 'transparent',
        transition:'background .3s' }}>
      <td style={{ padding:'5px 10px', color:'var(--text-2)', whiteSpace:'nowrap', fontFamily:'var(--font-mono)', fontSize:11 }}>
        {new Date(a.timestamp).toLocaleTimeString()}
      </td>
      <td style={{ padding:'5px 10px', whiteSpace:'nowrap' }}>
        <button onClick={() => onTarget(a.src_ip)}
          style={{ background:'none', border:'none', color:'var(--accent)',
            cursor:'pointer', fontFamily:'var(--font-mono)', fontSize:12, fontWeight:700, padding:0 }}
          title="Click to target this IP in StrikeBack">
          {a.src_ip}
        </button>
      </td>
      <td style={{ padding:'5px 10px' }}><Badge text={a.attack_type.replace(/_/g,' ')} color={c}/></td>
      <td style={{ padding:'5px 10px' }}>
        <Badge text={a.severity} color={SEV_C[a.severity]||'#8fa3c0'} bg={SEV_BG[a.severity]}/>
      </td>
      <td style={{ padding:'5px 10px', color:'var(--text-1)', fontFamily:'var(--font-mono)', fontSize:11,
        maxWidth:300, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
        {a.summary}
      </td>
      <td style={{ padding:'5px 10px' }}>
        <button onClick={() => onInspect(a.id)}
          style={{ background:'rgba(0,212,255,.1)', border:'1px solid var(--accent)',
            color:'var(--accent)', borderRadius:2, padding:'2px 8px', fontSize:9,
            cursor:'pointer', fontFamily:'var(--font-mono)', letterSpacing:1 }}>
          INSPECT
        </button>
      </td>
    </tr>
  )
}

// ─── ATTACKER VIEW single entry ───────────────────────────────────────────────
function RawEntry({ e, onTarget }) {
  const [open, setOpen] = useState(false)
  const at    = e.attack_type || 'probe'
  const color = TYPE_C[at] || '#8fa3c0'

  return (
    <div style={{ border:`1px solid ${color}33`, borderRadius:4, overflow:'hidden', marginBottom:8 }}>

      {/* ── Collapsed header ── */}
      <div onClick={() => setOpen(o => !o)}
        style={{ display:'flex', alignItems:'center', gap:8, padding:'9px 12px',
          background:'var(--bg-2)', cursor:'pointer', flexWrap:'wrap' }}>
        <span style={{ fontFamily:'var(--font-mono)', fontSize:10, color:'var(--text-2)', whiteSpace:'nowrap' }}>
          {new Date(e.timestamp).toLocaleTimeString()}
        </span>
        <button onClick={ev => { ev.stopPropagation(); onTarget(e.ip) }}
          style={{ background:'none', border:'1px solid var(--accent)', color:'var(--accent)',
            borderRadius:2, padding:'1px 7px', cursor:'pointer',
            fontFamily:'var(--font-mono)', fontSize:11, fontWeight:700 }}>
          {e.ip}
        </button>
        <span style={{ fontFamily:'var(--font-mono)', fontSize:10,
          color: e.method==='POST'?'#fb923c':'var(--text-2)' }}>
          {e.method}
        </span>
        <span style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--accent)',
          flex:1, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
          {e.path}{e.query_string ? '?' + e.query_string.slice(0,60) : ''}
        </span>
        <Badge text={at.replace(/_/g,' ')} color={color}/>
        <Badge text={e.severity||'low'} color={SEV_C[e.severity]||'#8fa3c0'}/>
        <span style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)' }}>
          {e.response_ms}ms
        </span>
        <span style={{ color: open ? 'var(--accent)' : 'var(--text-2)', fontSize:11 }}>
          {open ? '▼' : '▶'}
        </span>
      </div>

      {/* ── Expanded detail ── */}
      {open && (
        <div style={{ padding:12, display:'flex', flexDirection:'column', gap:10 }}>

          {/* What page the attacker was attacking */}
          <div style={{ background:'rgba(0,0,0,.3)', borderRadius:4, padding:'8px 12px',
            fontFamily:'var(--font-mono)', fontSize:11 }}>
            <div style={{ fontSize:9, color:'var(--text-2)', letterSpacing:1, marginBottom:6 }}>
              🌐 PAGE BEING ATTACKED ON HONEYPOT WEBSITE
            </div>
            <span style={{ color:'#00d4ff' }}>{e.method}</span>
            <span style={{ color:'#fff', marginLeft:8 }}>http://{HOST}:8080{e.path}</span>
            {e.query_string && (
              <span style={{ color:'#ffd700' }}>?{e.query_string}</span>
            )}
          </div>

          {/* What the attacker sent */}
          <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:10 }}>

            <div style={{ background:'rgba(255,45,107,.05)', border:'1px solid rgba(255,45,107,.2)',
              borderRadius:4, padding:'10px 12px' }}>
              <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'#ff2d6b',
                letterSpacing:1, marginBottom:8 }}>
                📥 WHAT ATTACKER SENT
              </div>

              {e.query_string && (
                <div style={{ marginBottom:6 }}>
                  <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)', marginBottom:2 }}>
                    QUERY STRING (attack payload):
                  </div>
                  <div style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'#ffd700',
                    wordBreak:'break-all', background:'rgba(0,0,0,.3)', padding:'6px 8px', borderRadius:3 }}>
                    {decodeURIComponent(e.query_string)}
                  </div>
                </div>
              )}

              {e.body && (
                <div style={{ marginBottom:6 }}>
                  <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)', marginBottom:2 }}>
                    POST BODY (credentials / payload):
                  </div>
                  <div style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'#ff6b35',
                    wordBreak:'break-all', background:'rgba(0,0,0,.3)', padding:'6px 8px', borderRadius:3 }}>
                    {e.body.slice(0, 400)}
                  </div>
                </div>
              )}

              {e.cookies && Object.keys(e.cookies).length > 0 && (
                <div>
                  <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)', marginBottom:2 }}>COOKIES:</div>
                  <div style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'#ffd700' }}>
                    {JSON.stringify(e.cookies)}
                  </div>
                </div>
              )}
            </div>

            <div style={{ background:'rgba(0,212,255,.04)', border:'1px solid rgba(0,212,255,.2)',
              borderRadius:4, padding:'10px 12px' }}>
              <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'#00d4ff',
                letterSpacing:1, marginBottom:8 }}>
                🌐 ATTACKER'S HTTP HEADERS
              </div>
              {Object.entries(e.headers || {}).slice(0, 10).map(([k, v]) => (
                <div key={k} style={{ fontFamily:'var(--font-mono)', fontSize:10, marginBottom:3,
                  wordBreak:'break-all' }}>
                  <span style={{ color:'var(--text-2)' }}>{k}: </span>
                  <span style={{
                    color: k.toLowerCase() === 'user-agent' ? '#ffd700'
                         : k.toLowerCase() === 'authorization' ? '#ff2d6b'
                         : k.toLowerCase() === 'cookie' ? '#fb923c'
                         : 'var(--text-1)'
                  }}>
                    {String(v).slice(0, 100)}
                  </span>
                </div>
              ))}
              {e.user_agent && (
                <div style={{ marginTop:6, padding:'5px 8px',
                  background:'rgba(255,215,0,.07)', borderRadius:3,
                  fontFamily:'var(--font-mono)', fontSize:10 }}>
                  <span style={{ color:'var(--text-2)' }}>🔧 Tool detected: </span>
                  <span style={{ color:'#ffd700' }}>{e.user_agent.slice(0, 120)}</span>
                </div>
              )}
            </div>
          </div>

          {/* What honeypot gave back */}
          <div style={{ background:'rgba(0,255,136,.04)', border:'1px solid rgba(0,255,136,.2)',
            borderRadius:4, padding:'10px 12px' }}>
            <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'#00ff88',
              letterSpacing:1, marginBottom:6 }}>
              📤 WHAT HONEYPOT SERVED BACK TO ATTACKER
            </div>
            <div style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'#00ff88', marginBottom: e.fake_data ? 6 : 0 }}>
              {e.response}
            </div>
            {e.fake_data && (
              <div style={{ fontFamily:'var(--font-mono)', fontSize:11,
                color:'#ffd700', padding:'6px 8px',
                background:'rgba(255,215,0,.06)', borderRadius:3 }}>
                🎭 Fake data included: {e.fake_data}
              </div>
            )}
          </div>

          {/* Attack classification */}
          <div style={{ background:'var(--bg-2)', borderRadius:4, padding:'8px 12px',
            fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text-1)' }}>
            📋 <span style={{ color:'var(--text-2)' }}>Classified as: </span>
            <Badge text={at.replace(/_/g,' ')} color={color}/>
            {'  '}
            <span style={{ color:'var(--text-2)' }}>Severity: </span>
            <Badge text={e.severity||'low'} color={SEV_C[e.severity]||'#8fa3c0'}/>
            {'  '}
            <span style={{ color:'var(--text-2)', marginLeft:8 }}>{e.summary}</span>
          </div>
        </div>
      )}
    </div>
  )
}

// ─── Attack detail modal ──────────────────────────────────────────────────────
function DetailModal({ entry, onClose, onTarget }) {
  if (!entry) return null
  return (
    <div style={{ position:'fixed', inset:0, background:'rgba(0,0,0,.85)',
      zIndex:1000, display:'flex', alignItems:'center',
      justifyContent:'center', padding:20 }}
      onClick={onClose}>
      <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)',
        borderRadius:6, padding:24, maxWidth:820, width:'100%',
        maxHeight:'88vh', overflowY:'auto' }}
        onClick={e => e.stopPropagation()}>

        <div style={{ display:'flex', justifyContent:'space-between',
          alignItems:'center', marginBottom:18 }}>
          <div style={{ fontFamily:'var(--font-hud)', fontSize:13,
            color:'var(--accent)', letterSpacing:2 }}>
            🔍 FULL ATTACK INSPECTION
          </div>
          <button onClick={onClose}
            style={{ background:'none', border:'1px solid var(--border)',
              color:'var(--text-2)', borderRadius:3, padding:'4px 12px',
              cursor:'pointer', fontFamily:'var(--font-mono)', fontSize:11 }}>
            ✕ CLOSE
          </button>
        </div>

        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr 1fr 1fr',
          gap:12, marginBottom:16 }}>
          {[
            ['SOURCE IP',    entry.src_ip,    'var(--accent)'],
            ['ATTACK TYPE',  (entry.attack_type||'').replace(/_/g,' '), TYPE_C[entry.attack_type]||'#8fa3c0'],
            ['SEVERITY',     entry.severity,  SEV_C[entry.severity]||'#8fa3c0'],
            ['THREAT SCORE', entry.threat_score||0, entry.threat_score>50?'#ff2d6b':entry.threat_score>20?'#ff6b35':'#ffd700'],
          ].map(([l, v, c]) => (
            <div key={l} style={{ background:'var(--bg-2)', borderRadius:4, padding:'10px 12px' }}>
              <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)',
                letterSpacing:1, marginBottom:4 }}>{l}</div>
              <div style={{ fontFamily:'var(--font-hud)', fontSize:16,
                fontWeight:700, color:c }}>{v}</div>
            </div>
          ))}
        </div>

        <div style={{ marginBottom:12 }}>
          <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)',
            letterSpacing:1, marginBottom:6 }}>SUMMARY</div>
          <div style={{ background:'var(--bg-2)', padding:'10px 12px', borderRadius:4,
            color:'var(--text-1)', fontFamily:'var(--font-mono)', fontSize:12,
            lineHeight:1.6 }}>{entry.summary}</div>
        </div>

        {entry.raw_payload && (
          <div style={{ marginBottom:12 }}>
            <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)',
              letterSpacing:1, marginBottom:6 }}>RAW PAYLOAD ATTACKER SENT</div>
            <div style={{ background:'#0d1117', padding:'12px', borderRadius:4,
              color:'#ff6b35', wordBreak:'break-all', lineHeight:1.7,
              fontFamily:'var(--font-mono)', fontSize:12,
              maxHeight:200, overflowY:'auto' }}>
              {entry.raw_payload}
            </div>
          </div>
        )}

        {entry.attacker_history?.length > 0 && (
          <div>
            <div style={{ fontFamily:'var(--font-mono)', fontSize:9, color:'var(--text-2)',
              letterSpacing:1, marginBottom:8 }}>
              COMPLETE ATTACK HISTORY FROM {entry.src_ip} ({entry.attacker_history.length} events)
            </div>
            <div style={{ maxHeight:220, overflowY:'auto',
              border:'1px solid var(--border)', borderRadius:4 }}>
              <table style={{ width:'100%', borderCollapse:'collapse',
                fontFamily:'var(--font-mono)', fontSize:11 }}>
                <thead style={{ position:'sticky', top:0, background:'var(--bg-2)' }}>
                  <tr>{['TIME','TYPE','SEV','SUMMARY'].map(h => (
                    <th key={h} style={{ padding:'6px 10px', textAlign:'left',
                      color:'var(--text-2)', fontWeight:400, fontSize:9,
                      letterSpacing:1.5, borderBottom:'1px solid var(--border)' }}>{h}</th>
                  ))}</tr>
                </thead>
                <tbody>
                  {entry.attacker_history.map((h, i) => (
                    <tr key={i} style={{ borderBottom:'1px solid var(--border)' }}>
                      <td style={{ padding:'4px 10px', color:'var(--text-2)' }}>
                        {new Date(h.timestamp).toLocaleTimeString()}
                      </td>
                      <td style={{ padding:'4px 10px' }}>
                        <Badge text={(h.attack_type||'?').replace(/_/g,' ')}
                          color={TYPE_C[h.attack_type]||'#8fa3c0'}/>
                      </td>
                      <td style={{ padding:'4px 10px' }}>
                        <Badge text={h.severity} color={SEV_C[h.severity]||'#8fa3c0'}/>
                      </td>
                      <td style={{ padding:'4px 10px', color:'var(--text-1)',
                        maxWidth:340, overflow:'hidden',
                        textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
                        {h.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        <div style={{ marginTop:16 }}>
          <button onClick={() => { onTarget(entry.src_ip); onClose() }}
            style={{ background:'rgba(255,45,107,.1)', border:'1px solid #ff2d6b',
              color:'#ff2d6b', borderRadius:3, padding:'9px 20px',
              cursor:'pointer', fontFamily:'var(--font-mono)',
              fontSize:11, letterSpacing:1 }}>
            ⛔ TARGET THIS IP IN STRIKEBACK
          </button>
        </div>
      </div>
    </div>
  )
}

// ─── Main App ─────────────────────────────────────────────────────────────────
export default function App() {
  const [attacks,    setAttacks]    = useState([])
  const [rawLog,     setRawLog]     = useState([])
  const [metrics,    setMetrics]    = useState({ total_attacks:0, active_sessions:0, blocked_ips:0, strikeback_count:0, by_type:[], top_ips:[] })
  const [strikeLog,  setStrikeLog]  = useState([])
  const [blockedIPs, setBlockedIPs] = useState([])
  const [intel,      setIntel]      = useState([])
  const [strikeIP,   setStrikeIP]   = useState('')
  const [newIds,     setNewIds]     = useState(new Set())
  const [tab,        setTab]        = useState('attacks')
  const [autoLog,    setAutoLog]    = useState([])
  const [toast,      setToast]      = useState(null)
  const [modal,      setModal]      = useState(null)
  const [splitView,  setSplitView]  = useState(false)
  const toastRef = useRef(null)

  // ── Fetchers ─────────────────────────────────────────────────────────────
  const loadAttacks  = useCallback(async () => { try { const r=await fetch(`${API}/api/attacks?limit=200`); if(r.ok) setAttacks(await r.json()) } catch(_){} },[])
  const loadMetrics  = useCallback(async () => { try { const r=await fetch(`${API}/api/metrics`); if(r.ok) setMetrics(await r.json()) } catch(_){} },[])
  const loadBlocked  = useCallback(async () => { try { const r=await fetch(`${API}/api/blocked-ips`); if(r.ok) setBlockedIPs(await r.json()) } catch(_){} },[])
  const loadIntel    = useCallback(async () => { try { const r=await fetch(`${API}/api/threat-intel`); if(r.ok) setIntel(await r.json()) } catch(_){} },[])
  const loadStrikes  = useCallback(async () => { try { const r=await fetch(`${API}/api/strikeback-log`); if(r.ok) setStrikeLog(await r.json()) } catch(_){} },[])
  const loadRaw      = useCallback(async () => { try { const r=await fetch(`${API}/api/raw-log?limit=100`); if(r.ok) setRawLog(await r.json()) } catch(_){} },[])

  const handleMsg = useCallback(msg => {
    if (msg.type==='new_attack' && msg.data) {
      const a=msg.data
      setAttacks(p => p.some(x=>x.id===a.id)?p:[a,...p].slice(0,200))
      setNewIds(p => { const s=new Set(p); s.add(a.id); return s })
      setTimeout(()=>setNewIds(p=>{ const s=new Set(p); s.delete(a.id); return s }),3000)
      loadMetrics(); loadRaw()
    }
    if (msg.type==='strikeback' && msg.data) {
      const d=msg.data
      setStrikeLog(p=>[{timestamp:new Date().toISOString(),target_ip:d.ip,action:d.action,result:d.message,success:d.success},...p].slice(0,100))
      showToast(d.success, d.message, d.action)
      loadBlocked()
    }
    if (msg.type==='strikeback_auto' && msg.data)
      setAutoLog(p=>[{ts:new Date().toLocaleTimeString(),...msg.data},...p].slice(0,30))
    if (msg.type==='strikeback_bulk') { loadBlocked(); loadStrikes(); loadMetrics() }
  }, [loadMetrics, loadBlocked, loadRaw])

  const wsStatus = useWS(handleMsg)

  useEffect(() => {
    loadAttacks(); loadMetrics(); loadBlocked(); loadIntel(); loadStrikes(); loadRaw()
    const t1=setInterval(loadMetrics,15000)
    const t2=setInterval(loadBlocked,30000)
    const t3=setInterval(loadIntel,30000)
    const t4=setInterval(loadAttacks,20000)
    const t5=setInterval(loadRaw,6000)
    return()=>{ clearInterval(t1);clearInterval(t2);clearInterval(t3);clearInterval(t4);clearInterval(t5) }
  },[])

  const showToast = (ok, text, action) => {
    clearTimeout(toastRef.current)
    setToast({ ok, text, action })
    toastRef.current = setTimeout(()=>setToast(null), 5000)
  }

  const doStrike = async (action, ip) => {
    const target = ip || strikeIP.trim()
    if (!target) { alert('Enter a target IP — click any IP address in the table'); return }
    try {
      const r = await fetch(`${API}/api/strike`, {
        method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({ ip:target, action })
      })
      const d = await r.json()
      setStrikeLog(p=>[{timestamp:new Date().toISOString(),target_ip:target,action,result:d.message,success:d.success},...p].slice(0,100))
      showToast(d.success, d.message, action)
      loadBlocked(); loadIntel()
    } catch(e) { showToast(false, `Error: ${e.message}`, action) }
  }

  const doBulk = async action => {
    const ips=[...new Set(attacks.filter(a=>Date.now()-new Date(a.timestamp).getTime()<5*60*1000).map(a=>a.src_ip))]
    if (!ips.length) { alert('No active IPs in last 5 minutes'); return }
    if (!confirm(`Apply [${action.toUpperCase()}] to ${ips.length} IP(s)?\n\n${ips.join('\n')}`)) return
    await fetch(`${API}/api/strike/bulk`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ips,action})}).catch(()=>{})
    loadBlocked(); loadStrikes(); loadMetrics()
  }

  const openModal = async id => {
    try {
      const r = await fetch(`${API}/api/attacks/${id}/detail`)
      if (r.ok) setModal(await r.json())
    } catch(_) {}
  }

  const wsColor   = {connected:'#00ff88',connecting:'#ffd700',disconnected:'#ff2d6b',error:'#ff2d6b'}[wsStatus]||'#ffd700'
  const recentIPs = [...new Set(attacks.filter(a=>Date.now()-new Date(a.timestamp).getTime()<5*60*1000).map(a=>a.src_ip))]
  const hasData   = attacks.length > 0

  const TABS = [
    { id:'attacks',    label:'🔴 LIVE ATTACKS',  badge:hasData?attacks.length:0,  bc:'var(--critical)' },
    { id:'attacker',   label:'👁 ATTACKER VIEW',  badge:rawLog.length||0,         bc:'#ff6b35' },
    { id:'strikeback', label:'⚡ STRIKEBACK LOG', badge:strikeLog.length||0,      bc:'var(--accent)' },
    { id:'blocked',    label:'🚫 BLOCKED IPs',    badge:blockedIPs.length||0,     bc:'var(--high)' },
    { id:'intel',      label:'🧠 THREAT INTEL',   badge:intel.length||0,          bc:'#a855f7' },
  ]

  return (
    <div style={{ minHeight:'100vh', background:'var(--bg-0)' }}>

      {/* Scanline */}
      <div style={{ position:'fixed',inset:0,pointerEvents:'none',zIndex:9999,
        background:'repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.025) 2px,rgba(0,0,0,.025) 4px)'}}/>

      {/* Modal */}
      {modal && <DetailModal entry={modal} onClose={()=>setModal(null)} onTarget={ip=>{setStrikeIP(ip);setTab('attacks')}}/>}

      {/* Toast */}
      {toast && (
        <div style={{ position:'fixed',top:60,right:18,zIndex:2000,
          background:toast.ok?'rgba(0,255,136,.1)':'rgba(255,45,107,.1)',
          border:`1px solid ${toast.ok?'#00ff88':'#ff2d6b'}`,
          borderRadius:4,padding:'10px 14px',maxWidth:440,
          fontFamily:'var(--font-mono)',fontSize:11,animation:'fade-up .3s ease' }}>
          <div style={{ fontWeight:700,marginBottom:3,color:toast.ok?'#00ff88':'#ff2d6b' }}>
            {toast.ok?'✓':'✗'} {toast.action?.toUpperCase()}
          </div>
          <div style={{ color:'var(--text-1)',fontSize:10,wordBreak:'break-word' }}>{toast.text}</div>
        </div>
      )}

      {/* Header */}
      <header style={{ background:'var(--bg-1)',borderBottom:'1px solid var(--border)',
        padding:'0 18px',height:50,display:'flex',alignItems:'center',
        justifyContent:'space-between',position:'sticky',top:0,zIndex:100 }}>
        <div style={{ display:'flex',alignItems:'center',gap:10 }}>
          <div style={{ width:22,height:22,background:'var(--accent)',
            clipPath:'polygon(50% 0%,100% 50%,50% 100%,0% 50%)' }}/>
          <div>
            <div style={{ fontFamily:'var(--font-hud)',fontSize:13,fontWeight:900,
              letterSpacing:3,color:'var(--accent)' }}>STRIKEBACK</div>
            <div style={{ fontFamily:'var(--font-mono)',fontSize:7,color:'var(--text-2)',letterSpacing:2 }}>
              LINUX · {HOST} · DEMO:OFF
            </div>
          </div>
        </div>
        <div style={{ display:'flex',alignItems:'center',gap:12 }}>
          {autoLog.length>0 && (
            <div style={{ fontFamily:'var(--font-mono)',fontSize:9,color:'var(--critical)',
              animation:'blink 1s infinite',letterSpacing:1 }}>
              ⚡ AUTO-BLOCK ({autoLog.length})
            </div>
          )}
          {/* Split-screen toggle */}
          <button onClick={() => setSplitView(v => !v)}
            style={{ background: splitView?'rgba(0,212,255,.15)':'var(--bg-2)',
              border:`1px solid ${splitView?'var(--accent)':'var(--border)'}`,
              color: splitView?'var(--accent)':'var(--text-2)',
              borderRadius:3, padding:'4px 10px', cursor:'pointer',
              fontFamily:'var(--font-mono)', fontSize:9, letterSpacing:1 }}
            title="Toggle split-screen: see honeypot website + attacks side by side">
            ⊞ SPLIT VIEW {splitView?'ON':'OFF'}
          </button>
          <a href={HONEYPOT} target="_blank" rel="noreferrer"
            style={{ fontFamily:'var(--font-mono)',fontSize:9,color:'var(--accent)',
              textDecoration:'none',border:'1px solid var(--accent)',
              borderRadius:3,padding:'4px 10px',letterSpacing:1 }}>
            🌐 OPEN HONEYPOT
          </a>
          <div style={{ display:'flex',alignItems:'center',gap:5 }}>
            <div style={{ width:6,height:6,borderRadius:'50%',background:wsColor,
              boxShadow:wsStatus==='connected'?'0 0 8px #00ff88':'none' }}/>
            <span style={{ fontFamily:'var(--font-mono)',fontSize:8,color:wsColor,
              textTransform:'uppercase',letterSpacing:1 }}>{wsStatus}</span>
          </div>
        </div>
      </header>

      {/* SPLIT VIEW — honeypot iframe + attack feed side by side */}
      {splitView && (
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr',
          height:'calc(100vh - 50px)', overflow:'hidden' }}>

          {/* Left: honeypot website */}
          <div style={{ borderRight:'2px solid var(--border)', display:'flex', flexDirection:'column' }}>
            <div style={{ background:'var(--bg-2)', padding:'6px 12px', borderBottom:'1px solid var(--border)',
              fontFamily:'var(--font-mono)', fontSize:10, color:'#ff6b35', letterSpacing:2,
              display:'flex', alignItems:'center', justifyContent:'space-between' }}>
              <span>🌐 HONEYPOT WEBSITE — ATTACKER SEES THIS</span>
              <a href={HONEYPOT} target="_blank" rel="noreferrer"
                style={{ color:'var(--accent)', fontSize:9, textDecoration:'none' }}>
                ↗ Open full
              </a>
            </div>
            <iframe
              src={HONEYPOT}
              style={{ flex:1, border:'none', background:'#fff' }}
              title="Honeypot website"
            />
          </div>

          {/* Right: live attack feed */}
          <div style={{ display:'flex', flexDirection:'column', overflow:'hidden' }}>
            <div style={{ background:'var(--bg-2)', padding:'6px 12px',
              borderBottom:'1px solid var(--border)',
              fontFamily:'var(--font-mono)', fontSize:10,
              color:'var(--critical)', letterSpacing:2 }}>
              🔴 LIVE ATTACKS — REAL TIME
            </div>
            <div style={{ flex:1, overflowY:'auto', padding:10 }}>
              {rawLog.length === 0 ? (
                <div style={{ padding:40, textAlign:'center', color:'var(--text-2)',
                  fontFamily:'var(--font-mono)', fontSize:12 }}>
                  Attack the website on the left to see data here.<br/><br/>
                  <span style={{ opacity:.6 }}>Try clicking Login, Search, Admin, /.env</span>
                </div>
              ) : rawLog.map((e, i) => (
                <RawEntry key={i} e={e} onTarget={setStrikeIP}/>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* NORMAL VIEW */}
      {!splitView && (
        <main style={{ padding:'12px 18px', maxWidth:1800, margin:'0 auto' }}>

          {/* Stat cards */}
          {hasData && (
            <div style={{ display:'flex', gap:10, marginBottom:12, flexWrap:'wrap' }}>
              <StatCard label="Attacks (24h)"    value={metrics.total_attacks}    accent="var(--critical)" sub="rolling window"/>
              <StatCard label="Active IPs (5m)"  value={metrics.active_sessions}  accent="var(--accent)"   sub="live attackers"/>
              <StatCard label="IPs Blocked"      value={metrics.blocked_ips}      accent="var(--high)"     sub="iptables rules"/>
              <StatCard label="StrikeBack (24h)" value={metrics.strikeback_count} accent="var(--green)"    sub="actions fired"/>
              <StatCard label="Top Threat"
                value={(metrics.by_type[0]?.type||'—').replace(/_/g,' ')}
                accent="#a855f7"
                sub={metrics.by_type[0]?`${metrics.by_type[0].count}x`:''}/>
            </div>
          )}

          <div style={{ display:'grid', gridTemplateColumns:'1fr 300px', gap:12, alignItems:'start' }}>

            {/* LEFT */}
            <div style={{ display:'flex', flexDirection:'column', gap:12 }}>

              {/* Tabs */}
              <div style={{ display:'flex', borderBottom:'1px solid var(--border)', flexWrap:'wrap' }}>
                {TABS.map(t => (
                  <button key={t.id} onClick={() => setTab(t.id)} style={{
                    background:'none', border:'none',
                    borderBottom: tab===t.id?'2px solid var(--accent)':'2px solid transparent',
                    color: tab===t.id?'var(--accent)':'var(--text-2)',
                    fontFamily:'var(--font-mono)', fontSize:10, letterSpacing:1.5,
                    padding:'7px 14px', cursor:'pointer', transition:'color .15s' }}>
                    {t.label}
                    {t.badge>0 && (
                      <span style={{ marginLeft:5, background:t.bc, color:'#000',
                        borderRadius:2, padding:'0 4px', fontSize:8, fontWeight:700 }}>
                        {t.badge}
                      </span>
                    )}
                  </button>
                ))}
              </div>

              {/* ── LIVE ATTACKS ─────────────────────────────────────────── */}
              {tab==='attacks' && (
                <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                  {!hasData ? (
                    <div style={{ padding:'80px 40px', textAlign:'center', display:'flex',
                      flexDirection:'column', alignItems:'center', gap:16 }}>
                      <div style={{ fontSize:52, opacity:.18 }}>🛡</div>
                      <div style={{ fontFamily:'var(--font-hud)', fontSize:18,
                        color:'var(--text-2)', letterSpacing:3 }}>SYSTEM SECURE</div>
                      <div style={{ fontFamily:'var(--font-mono)', fontSize:12,
                        color:'var(--text-2)', maxWidth:380, lineHeight:1.8 }}>
                        No attacks detected yet.<br/>
                        Attack the honeypot from your attacker machine:<br/>
                        <span style={{ color:'var(--accent)' }}>http://{HOST}:8080</span><br/><br/>
                        <span style={{ opacity:.6 }}>Or click ⊞ SPLIT VIEW to see the website + attacks side by side</span>
                      </div>
                      <div style={{ display:'flex', alignItems:'center', gap:6 }}>
                        <div style={{ width:7, height:7, borderRadius:'50%',
                          background:wsColor, boxShadow:wsStatus==='connected'?'0 0 8px #00ff88':'none' }}/>
                        <span style={{ fontFamily:'var(--font-mono)', fontSize:10,
                          color:wsColor, letterSpacing:1 }}>{wsStatus.toUpperCase()}</span>
                      </div>
                    </div>
                  ) : (
                    <div style={{ overflowX:'auto', maxHeight:560, overflowY:'auto' }}>
                      <table style={{ width:'100%', borderCollapse:'collapse' }}>
                        <thead style={{ position:'sticky', top:0, background:'var(--bg-2)', zIndex:1 }}>
                          <tr>{['TIME','SRC IP','TYPE','SEV','SUMMARY','INSPECT'].map(h => (
                            <th key={h} style={{ padding:'7px 10px', textAlign:'left',
                              color:'var(--text-2)', fontWeight:400,
                              fontSize:9, letterSpacing:1.5,
                              borderBottom:'1px solid var(--border)',
                              fontFamily:'var(--font-mono)' }}>{h}</th>
                          ))}</tr>
                        </thead>
                        <tbody>
                          {attacks.map(a => (
                            <AttackRow key={a.id} a={a}
                              isNew={newIds.has(a.id)}
                              onTarget={setStrikeIP}
                              onInspect={openModal}/>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* ── ATTACKER VIEW ─────────────────────────────────────────── */}
              {tab==='attacker' && (
                <div>
                  <div style={{ background:'rgba(255,107,53,.07)',
                    border:'1px solid rgba(255,107,53,.3)',
                    borderRadius:4, padding:'10px 14px', marginBottom:10,
                    fontFamily:'var(--font-mono)', fontSize:11, color:'#ff6b35',
                    lineHeight:1.6 }}>
                    <strong>👁 ATTACKER VIEW</strong> — Click any row to expand and see:<br/>
                    • <span style={{ color:'#ffd700' }}>Exact URL and page being attacked</span>
                    &nbsp;&nbsp;•&nbsp;
                    <span style={{ color:'#ff6b35' }}>Full payload the attacker sent</span>
                    &nbsp;&nbsp;•&nbsp;
                    <span style={{ color:'#00d4ff' }}>Every HTTP header including User-Agent / Authorization</span>
                    &nbsp;&nbsp;•&nbsp;
                    <span style={{ color:'#00ff88' }}>What fake data the honeypot served back</span>
                  </div>
                  {rawLog.length===0 ? (
                    <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)',
                      borderRadius:4, padding:'60px 40px', textAlign:'center',
                      color:'var(--text-2)', fontFamily:'var(--font-mono)', fontSize:12 }}>
                      No requests yet.<br/><br/>
                      Send attacks to: <span style={{ color:'var(--accent)' }}>http://{HOST}:8080</span><br/>
                      Or click <strong>⊞ SPLIT VIEW</strong> to see website + attacks side by side.
                    </div>
                  ) : (
                    rawLog.map((e, i) => <RawEntry key={i} e={e} onTarget={setStrikeIP}/>)
                  )}
                </div>
              )}

              {/* ── STRIKEBACK LOG ────────────────────────────────────────── */}
              {tab==='strikeback' && (
                <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                  {strikeLog.length===0 ? (
                    <div style={{ padding:60, textAlign:'center', color:'var(--text-2)',
                      fontFamily:'var(--font-mono)', fontSize:12 }}>
                      No StrikeBack actions yet.<br/>Enter a target IP and click an action button.
                    </div>
                  ) : (
                    <div style={{ overflowX:'auto', maxHeight:560, overflowY:'auto' }}>
                      <table style={{ width:'100%', borderCollapse:'collapse', fontFamily:'var(--font-mono)', fontSize:11 }}>
                        <thead style={{ position:'sticky', top:0, background:'var(--bg-2)', zIndex:1 }}>
                          <tr>{['TIME','TARGET IP','ACTION','RESULT','STATUS'].map(h => (
                            <th key={h} style={{ padding:'7px 10px', textAlign:'left',
                              color:'var(--text-2)', fontWeight:400,
                              fontSize:9, letterSpacing:1.5,
                              borderBottom:'1px solid var(--border)' }}>{h}</th>
                          ))}</tr>
                        </thead>
                        <tbody>
                          {strikeLog.map((s,i) => (
                            <tr key={i} style={{ borderBottom:'1px solid var(--border)' }}>
                              <td style={{ padding:'5px 10px', color:'var(--text-2)' }}>
                                {new Date(s.timestamp).toLocaleTimeString()}
                              </td>
                              <td style={{ padding:'5px 10px', color:'var(--accent)' }}>{s.target_ip}</td>
                              <td style={{ padding:'5px 10px' }}>
                                <Badge text={s.action} color={s.success?'#00d4ff':'#ff2d6b'}/>
                              </td>
                              <td style={{ padding:'5px 10px', color:'var(--text-1)',
                                maxWidth:400, overflow:'hidden',
                                textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
                                {s.result}
                              </td>
                              <td style={{ padding:'5px 10px' }}>
                                <Badge text={s.success?'OK':'FAIL'}
                                  color={s.success?'#00ff88':'#ff2d6b'}/>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* ── BLOCKED IPs ───────────────────────────────────────────── */}
              {tab==='blocked' && (
                <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                  <SectionHeader title="BLOCKED IPs — ACTIVE IPTABLES DROP RULES" accent="var(--critical)"/>
                  {blockedIPs.length===0 ? (
                    <div style={{ padding:60, textAlign:'center', color:'var(--text-2)',
                      fontFamily:'var(--font-mono)', fontSize:12 }}>No IPs blocked yet.</div>
                  ) : (
                    <table style={{ width:'100%', borderCollapse:'collapse',
                      fontFamily:'var(--font-mono)', fontSize:11 }}>
                      <thead><tr>
                        {['IP ADDRESS','BLOCKED AT','REASON','ACTION'].map(h => (
                          <th key={h} style={{ padding:'7px 10px', textAlign:'left',
                            color:'var(--text-2)', fontWeight:400, fontSize:9,
                            letterSpacing:1.5, borderBottom:'1px solid var(--border)' }}>{h}</th>
                        ))}
                      </tr></thead>
                      <tbody>
                        {blockedIPs.map(b => (
                          <tr key={b.ip} style={{ borderBottom:'1px solid var(--border)' }}>
                            <td style={{ padding:'5px 10px', color:'var(--critical)' }}>{b.ip}</td>
                            <td style={{ padding:'5px 10px', color:'var(--text-2)' }}>
                              {new Date(b.blocked_at).toLocaleString()}
                            </td>
                            <td style={{ padding:'5px 10px', color:'var(--text-1)' }}>{b.reason}</td>
                            <td style={{ padding:'5px 10px' }}>
                              <button onClick={() => doStrike('unblock', b.ip)}
                                style={{ background:'rgba(34,197,94,.1)',
                                  border:'1px solid #22c55e', color:'#22c55e',
                                  borderRadius:2, padding:'3px 10px', fontSize:9,
                                  cursor:'pointer', fontFamily:'var(--font-mono)' }}>
                                ✓ UNBLOCK
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {/* ── THREAT INTEL ──────────────────────────────────────────── */}
              {tab==='intel' && (
                <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                  <SectionHeader title="THREAT INTELLIGENCE — ADVERSARY SCORING" accent="#a855f7"/>
                  {intel.length===0 ? (
                    <div style={{ padding:60, textAlign:'center', color:'var(--text-2)',
                      fontFamily:'var(--font-mono)', fontSize:12 }}>
                      No threat intel yet.
                    </div>
                  ) : (
                    <table style={{ width:'100%', borderCollapse:'collapse',
                      fontFamily:'var(--font-mono)', fontSize:11 }}>
                      <thead><tr>
                        {['IP','SCORE','TYPES','FIRST SEEN','LAST SEEN','TARGET'].map(h => (
                          <th key={h} style={{ padding:'7px 10px', textAlign:'left',
                            color:'var(--text-2)', fontWeight:400, fontSize:9,
                            letterSpacing:1.5, borderBottom:'1px solid var(--border)' }}>{h}</th>
                        ))}
                      </tr></thead>
                      <tbody>
                        {intel.map(t => {
                          const sc=t.score||0
                          const sc_c=sc>50?'#ff2d6b':sc>20?'#ff6b35':sc>10?'#ffd700':'#00d4ff'
                          return (
                            <tr key={t.ip} style={{ borderBottom:'1px solid var(--border)' }}>
                              <td style={{ padding:'5px 10px', color:'var(--accent)' }}>{t.ip}</td>
                              <td style={{ padding:'5px 10px' }}>
                                <span style={{ fontFamily:'var(--font-hud)', fontSize:17,
                                  fontWeight:700, color:sc_c }}>{sc}</span>
                              </td>
                              <td style={{ padding:'5px 10px', color:'var(--text-1)',
                                maxWidth:180, overflow:'hidden', textOverflow:'ellipsis' }}>
                                {[...new Set(t.tags||[])].slice(0,3).join(', ')}
                              </td>
                              <td style={{ padding:'5px 10px', color:'var(--text-2)' }}>
                                {new Date(t.first_seen).toLocaleDateString()}
                              </td>
                              <td style={{ padding:'5px 10px', color:'var(--text-2)' }}>
                                {new Date(t.last_seen).toLocaleTimeString()}
                              </td>
                              <td style={{ padding:'5px 10px' }}>
                                <button onClick={() => setStrikeIP(t.ip)}
                                  style={{ background:'rgba(255,45,107,.1)',
                                    border:'1px solid #ff2d6b', color:'#ff2d6b',
                                    borderRadius:2, padding:'3px 8px', fontSize:9,
                                    cursor:'pointer', fontFamily:'var(--font-mono)' }}>
                                  TARGET
                                </button>
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {/* Attack breakdown chips */}
              {hasData && metrics.by_type.length > 0 && (
                <div style={{ display:'flex', flexWrap:'wrap', gap:8 }}>
                  {metrics.by_type.map(t => {
                    const c = TYPE_C[t.type] || '#8fa3c0'
                    return (
                      <div key={t.type} style={{ background:'var(--bg-1)',
                        border:`1px solid ${c}44`, borderRadius:4,
                        padding:'7px 12px', display:'flex',
                        flexDirection:'column', alignItems:'center',
                        gap:2, minWidth:76 }}>
                        <span style={{ fontFamily:'var(--font-hud)', fontSize:18,
                          fontWeight:700, color:c }}>{t.count}</span>
                        <span style={{ fontFamily:'var(--font-mono)', fontSize:7.5,
                          color:'var(--text-2)', letterSpacing:.5,
                          textAlign:'center' }}>
                          {t.type.replace(/_/g,' ')}
                        </span>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>

            {/* RIGHT — StrikeBack + active IPs */}
            <div style={{ display:'flex', flexDirection:'column', gap:12 }}>

              {/* StrikeBack panel */}
              <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                <SectionHeader title="STRIKEBACK ACTIONS" accent="var(--critical)"/>
                <div style={{ padding:12 }}>
                  <div style={{ fontFamily:'var(--font-mono)', fontSize:9,
                    color:'var(--text-2)', letterSpacing:1, marginBottom:4 }}>
                    TARGET IP <span style={{ opacity:.5 }}>(click any IP in table)</span>
                  </div>
                  <input value={strikeIP} onChange={e=>setStrikeIP(e.target.value)}
                    placeholder="e.g. 192.168.1.100"
                    style={{ background:'var(--bg-2)', border:'1px solid var(--border)',
                      borderRadius:3, padding:'8px 10px', color:'var(--accent)',
                      fontFamily:'var(--font-mono)', fontSize:12,
                      width:'100%', outline:'none', boxSizing:'border-box',
                      marginBottom:10 }}/>
                  <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:4 }}>
                    {STRIKES.map(({ id, label, color, desc }) => (
                      <button key={id} onClick={() => doStrike(id)} title={desc}
                        style={{ background:'var(--bg-2)', border:`1px solid ${color}44`,
                          borderRadius:3, color, fontFamily:'var(--font-ui)',
                          fontWeight:700, fontSize:9.5, padding:'7px 2px',
                          cursor:'pointer', transition:'all .12s', whiteSpace:'nowrap' }}
                        onMouseOver={e=>{e.currentTarget.style.background=color+'1a';e.currentTarget.style.borderColor=color}}
                        onMouseOut={e=>{e.currentTarget.style.background='var(--bg-2)';e.currentTarget.style.borderColor=color+'44'}}>
                        {label}
                      </button>
                    ))}
                  </div>
                  <div style={{ marginTop:10, paddingTop:10, borderTop:'1px solid var(--border)' }}>
                    <div style={{ fontFamily:'var(--font-mono)', fontSize:9,
                      color:'var(--text-2)', letterSpacing:1, marginBottom:5 }}>
                      BULK — all active IPs (last 5m)
                    </div>
                    <div style={{ display:'flex', gap:5 }}>
                      {['block','isolate','throttle'].map(a => (
                        <button key={a} onClick={() => doBulk(a)}
                          style={{ flex:1, background:'rgba(255,45,107,.07)',
                            border:'1px solid var(--critical)', color:'var(--critical)',
                            fontFamily:'var(--font-mono)', fontSize:9, padding:'5px 0',
                            cursor:'pointer', borderRadius:3, letterSpacing:1 }}>
                          {a.toUpperCase()}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </div>

              {/* Active attackers */}
              <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                <SectionHeader title="ACTIVE ATTACKERS (5m)" accent="var(--green)" count={recentIPs.length}/>
                <div style={{ padding:12 }}>
                  {recentIPs.length===0 ? (
                    <div style={{ fontFamily:'var(--font-mono)', fontSize:11,
                      color:'var(--text-2)', padding:'6px 0' }}>No active attackers</div>
                  ) : recentIPs.map(ip => {
                    const blocked = blockedIPs.some(b=>b.ip===ip)
                    return (
                      <div key={ip} style={{ display:'flex', justifyContent:'space-between',
                        alignItems:'center', padding:'5px 0',
                        borderBottom:'1px solid var(--border)',
                        fontFamily:'var(--font-mono)', fontSize:11 }}>
                        <div style={{ display:'flex', alignItems:'center', gap:6 }}>
                          <span style={{ color:blocked?'var(--critical)':'var(--accent)' }}>{ip}</span>
                          {blocked && <Badge text="BLOCKED" color="#ff2d6b"/>}
                        </div>
                        <button onClick={() => setStrikeIP(ip)}
                          style={{ background:'rgba(255,45,107,.1)',
                            border:'1px solid var(--critical)', color:'var(--critical)',
                            borderRadius:2, padding:'2px 6px', fontSize:8,
                            cursor:'pointer', fontFamily:'var(--font-mono)' }}>
                          TARGET
                        </button>
                      </div>
                    )
                  })}
                </div>
              </div>

              {/* Auto-block log */}
              {autoLog.length > 0 && (
                <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                  <SectionHeader title="AUTO-BLOCK FIRED" accent="var(--critical)"/>
                  <div style={{ padding:12 }}>
                    {autoLog.slice(0,5).map((l,i) => (
                      <div key={i} style={{ fontFamily:'var(--font-mono)', fontSize:10,
                        color:'var(--critical)', padding:'3px 0',
                        borderBottom:'1px solid var(--border)' }}>
                        <span style={{ color:'var(--text-2)' }}>{l.ts}</span>
                        {' '}⚡ {l.ip} auto-blocked
                        <div style={{ color:'var(--text-2)', fontSize:9 }}>
                          trigger: {l.trigger}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Top attackers */}
              {metrics.top_ips.length > 0 && (
                <div style={{ background:'var(--bg-1)', border:'1px solid var(--border)', borderRadius:4, overflow:'hidden' }}>
                  <SectionHeader title="TOP ATTACKERS (24h)" accent="var(--high)"/>
                  <div style={{ padding:12 }}>
                    {metrics.top_ips.map(t => (
                      <div key={t.ip} style={{ display:'flex', justifyContent:'space-between',
                        alignItems:'center', padding:'4px 0',
                        borderBottom:'1px solid var(--border)',
                        fontFamily:'var(--font-mono)', fontSize:11 }}>
                        <button onClick={() => setStrikeIP(t.ip)}
                          style={{ background:'none', border:'none', color:'var(--accent)',
                            cursor:'pointer', fontFamily:'inherit',
                            fontSize:'inherit', padding:0 }}>
                          {t.ip}
                        </button>
                        <span style={{ color:'var(--high)', fontFamily:'var(--font-hud)',
                          fontSize:15, fontWeight:700 }}>
                          {t.count}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </main>
      )}
    </div>
  )
}
