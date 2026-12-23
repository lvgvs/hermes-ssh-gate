// Hermes SSH Gate — Desktop half. A page where the user adds devices and opens, extends, shortens and closes
// the agent's SSH session on each. All work happens in dashboard/plugin_api.py through ctx.rest; a password
// is sent once per open/extend request and never kept here (the field is cleared right after sending).
import { Button, Input, ROUTES_AREA, SIDEBAR_NAV_AREA } from '@hermes/plugin-sdk'
import { useEffect, useState } from 'react'
import { jsx, jsxs } from 'react/jsx-runtime'

const PATH = '/ssh-gate'
const POLL_MS = 5_000
const PRESETS = [15, 30, 60, 120]

const CSS = `
.sg-page{height:100%;overflow:auto;color:var(--ui-text-primary)}
.sg-inner{display:flex;flex-direction:column;gap:16px;padding:28px 32px 40px;max-width:820px}
.sg-page h1{font-size:20px;font-weight:600;margin:0}
.sg-sub{color:var(--ui-text-tertiary);font-size:13px;line-height:1.5}
.sg-card{border:1px solid var(--ui-stroke-secondary);border-radius:6px;padding:16px;display:flex;flex-direction:column;gap:12px;background:var(--ui-bg-card, transparent)}
.sg-card h2{font-size:14px;font-weight:600;margin:0}
.sg-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.sg-state{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}
.sg-dot{width:9px;height:9px;border-radius:50%;display:inline-block;background:var(--ui-text-tertiary);flex-shrink:0}
.sg-dot[data-open=true]{background:var(--ui-green)}
.sg-dot[data-alert=true]{background:var(--ui-yellow)}
.sg-big{font-size:28px;font-weight:600;font-variant-numeric:tabular-nums}
.sg-mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}
.sg-err{border:1px solid var(--ui-red);color:var(--ui-red);border-radius:6px;padding:10px 12px;font-size:13px}
.sg-warn{border:1px solid var(--ui-yellow);border-radius:6px;padding:12px;font-size:13px;display:flex;flex-direction:column;gap:8px}
.sg-warn b{color:var(--ui-yellow)}
.sg-label{font-size:12px;color:var(--ui-text-secondary)}
.sg-list{display:flex;flex-direction:column;border:1px solid var(--ui-stroke-secondary);border-radius:6px;overflow:hidden}
.sg-item{display:flex;align-items:center;gap:10px;padding:10px 14px;background:none;border:0;border-top:1px solid var(--ui-stroke-tertiary);color:inherit;text-align:left;cursor:pointer;font:inherit}
.sg-item:first-child{border-top:0}
.sg-item:hover{background:var(--ui-row-hover-background)}
.sg-item[data-selected=true]{background:var(--ui-row-active-background)}
.sg-item .sg-name{font-weight:600;min-width:110px}
.sg-item .sg-target{flex:1;color:var(--ui-text-tertiary);font-size:12.5px}
.sg-item .sg-when{font-variant-numeric:tabular-nums;font-size:12.5px;color:var(--ui-text-secondary)}
.sg-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.sg-form label{display:flex;flex-direction:column;gap:4px}
.sg-foot{display:flex;gap:12px;flex-wrap:wrap}
`

function clock(seconds) {
  const s = Math.max(0, Math.floor(seconds))
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const sec = String(s % 60).padStart(2, '0')
  return h ? `${h}:${String(m).padStart(2, '0')}:${sec}` : `${m}:${sec}`
}

function timeOfDay(epoch) {
  return new Date(epoch * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

function MinutesField({ value, onChange, disabled }) {
  return jsxs('div', {
    className: 'sg-row',
    children: [
      jsx(Input, {
        type: 'number', min: 1, max: 1440, placeholder: 'Minutes', value, disabled,
        style: { width: 110 }, onChange: e => onChange(e.target.value)
      }),
      ...PRESETS.map(m =>
        jsx(Button, { key: m, variant: 'outline', size: 'xs', disabled, onClick: () => onChange(String(m)), children: m < 60 ? `${m} min` : `${m / 60} h` }))
    ]
  })
}

function AddDeviceCard({ ctx, run, busy, onAdded }) {
  const [id, setId] = useState('')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [user, setUser] = useState('root')
  const add = () => run(async () => {
    const r = await ctx.rest('/devices', { method: 'POST', body: { id: id.trim().toLowerCase(), host: host.trim(), port: Number(port) || 22, user: user.trim() || 'root' } })
    if (r && !r.error) { onAdded(r.id); setId(''); setHost('') }
    return r
  })
  const field = (label, input) => jsxs('label', { children: [jsx('span', { className: 'sg-label', children: label }), input] })
  return jsxs('div', {
    className: 'sg-card',
    children: [
      jsx('h2', { children: 'Add a device' }),
      jsx('div', { className: 'sg-sub', children: 'The name is how you and the agent refer to the device, for example proxmox or nas. Lowercase letters, digits and dashes.' }),
      jsxs('div', {
        className: 'sg-form',
        children: [
          field('Name', jsx(Input, { value: id, placeholder: 'proxmox', disabled: busy, onChange: e => setId(e.target.value) })),
          field('Host', jsx(Input, { value: host, placeholder: 'IP or hostname', disabled: busy, onChange: e => setHost(e.target.value) })),
          field('SSH port', jsx(Input, { type: 'number', min: 1, max: 65535, value: port, disabled: busy, onChange: e => setPort(e.target.value) })),
          field('User', jsx(Input, { value: user, disabled: busy, onChange: e => setUser(e.target.value) }))
        ]
      }),
      jsx('div', { className: 'sg-row', children: jsx(Button, { disabled: busy || !id.trim() || !host.trim(), onClick: add, children: 'Add device' }) })
    ]
  })
}

function CopyButton({ ctx, text }) {
  const [label, setLabel] = useState('Copy command')
  const copy = async () => {
    let ok = false
    try { ok = await ctx.os.writeClipboard(text) } catch (_) { ok = false }
    if (!ok) {
      try { await navigator.clipboard.writeText(text); ok = true } catch (_) { ok = false }
    }
    setLabel(ok ? 'Copied' : 'Copy failed')
    setTimeout(() => setLabel('Copy command'), 2000)
  }
  return jsx(Button, { variant: 'outline', size: 'xs', onClick: copy, children: label })
}

function HostKeyCard({ ctx, api, st, run, busy }) {
  const [key, setKey] = useState(null)
  const scan = () => run(async () => {
    const r = await api('/hostkey/scan', { method: 'POST', timeoutMs: 40_000 })
    if (r && r.fingerprint) setKey(r)
    return r && r.fingerprint ? null : r
  })
  const trust = () => run(() => api('/hostkey/trust', { method: 'POST' }))
  return jsxs('div', {
    className: 'sg-card',
    children: [
      jsx('h2', { children: 'Confirm the server' }),
      jsx('div', {
        className: 'sg-sub',
        children: `Before the first login, check that ${st.host} is really your server. Fetch its host key, then compare the fingerprint with the one the server itself prints.`
      }),
      key
        ? jsxs('div', {
          className: 'sg-row',
          style: { flexDirection: 'column', alignItems: 'flex-start', gap: 4 },
          children: [
            jsx('div', { className: 'sg-mono', children: `${key.type}  ${key.fingerprint}` }),
            jsx('div', { className: 'sg-label', style: { marginTop: 8 }, children: 'Run this in the server\'s own console (on Proxmox: web UI → your node → Shell). The fingerprint must be exactly the same:' }),
            jsxs('div', {
              className: 'sg-row',
              children: [
                jsx('span', { className: 'sg-mono', children: key.verify_command }),
                jsx(CopyButton, { ctx, text: key.verify_command })
              ]
            })
          ]
        })
        : null,
      jsxs('div', {
        className: 'sg-row',
        children: [
          jsx(Button, { variant: key ? 'outline' : 'default', disabled: busy, onClick: scan, children: key ? 'Fetch again' : 'Fetch host key' }),
          key ? jsx(Button, { disabled: busy, onClick: trust, children: 'It matches, trust it' }) : null
        ]
      })
    ]
  })
}

function OpenCard({ api, run, busy }) {
  const [password, setPassword] = useState('')
  const [minutes, setMinutes] = useState('')
  const open = () => {
    const pw = password
    setPassword('')
    run(() => api('/open', { method: 'POST', body: { password: pw, minutes: Number(minutes) }, timeoutMs: 60_000 }))
  }
  return jsxs('div', {
    className: 'sg-card',
    children: [
      jsx('h2', { children: 'Open a session' }),
      jsx('div', { className: 'sg-label', children: 'Password' }),
      jsx(Input, {
        type: 'password', autoComplete: 'new-password', value: password, disabled: busy,
        onChange: e => setPassword(e.target.value),
        onKeyDown: e => { if (e.key === 'Enter' && password && minutes) open() }
      }),
      jsx('div', { className: 'sg-label', children: 'How long' }),
      jsx(MinutesField, { value: minutes, onChange: setMinutes, disabled: busy }),
      jsx('div', { className: 'sg-row', children: jsx(Button, { disabled: busy || !password || !minutes, loading: busy, onClick: open, children: 'Open' }) })
    ]
  })
}

function SessionCard({ api, st, run, busy, now }) {
  const [password, setPassword] = useState('')
  const [extendBy, setExtendBy] = useState('')
  const [shortenBy, setShortenBy] = useState('')
  const left = st.expires_at ? st.expires_at - now : 0
  const extend = () => {
    const pw = password
    setPassword('')
    run(() => api('/extend', { method: 'POST', body: { password: pw, minutes: Number(extendBy) }, timeoutMs: 60_000 }))
  }
  const shorten = () => run(() => api('/shorten', { method: 'POST', body: { minutes: Number(shortenBy) } }))
  const close = () => run(() => api('/close', { method: 'POST', timeoutMs: 30_000 }))
  return jsxs('div', {
    className: 'sg-card',
    children: [
      jsxs('div', {
        className: 'sg-state',
        children: [
          jsx('span', { className: 'sg-dot', 'data-open': 'true', style: { alignSelf: 'center' } }),
          jsx('span', { className: 'sg-big', children: clock(left) }),
          jsx('span', { className: 'sg-sub', children: `left · closes at ${timeOfDay(st.expires_at)}` })
        ]
      }),
      jsx('div', { className: 'sg-sub', children: `The agent can run commands on ${st.user}@${st.host} until then.` }),
      jsx('div', { className: 'sg-row', children: jsx(Button, { variant: 'destructive', disabled: busy, onClick: close, children: 'Close now' }) }),

      jsx('h2', { style: { marginTop: 8 }, children: 'Extend' }),
      jsx('div', { className: 'sg-sub', children: 'Adds time to the current deadline. Needs the password again.' }),
      jsx(Input, { type: 'password', autoComplete: 'new-password', placeholder: 'Password', value: password, disabled: busy, onChange: e => setPassword(e.target.value) }),
      jsx(MinutesField, { value: extendBy, onChange: setExtendBy, disabled: busy }),
      jsx('div', { className: 'sg-row', children: jsx(Button, { variant: 'outline', disabled: busy || !password || !extendBy, onClick: extend, children: 'Extend' }) }),

      jsx('h2', { style: { marginTop: 8 }, children: 'Shorten' }),
      jsx('div', { className: 'sg-sub', children: 'Takes time off the current deadline. If that reaches now, the session closes.' }),
      jsx(MinutesField, { value: shortenBy, onChange: setShortenBy, disabled: busy }),
      jsx('div', { className: 'sg-row', children: jsx(Button, { variant: 'outline', disabled: busy || !shortenBy, onClick: shorten, children: 'Shorten' }) })
    ]
  })
}

function DevicePanel({ ctx, st, run, busy, now, onRemoved }) {
  const api = (path, opts) => ctx.rest(`/devices/${encodeURIComponent(st.id)}${path}`, opts)
  const parts = []
  if (st.error) parts.push(jsx('div', { className: 'sg-err', children: st.error }, 'derr'))
  if (st.keys_alert) {
    parts.push(jsxs('div', {
      className: 'sg-warn',
      children: [
        jsx('b', { children: 'Watched files changed' }),
        jsx('div', { children: st.keys_alert.message }),
        jsx('div', { className: 'sg-row', children: jsx(Button, { variant: 'outline', size: 'xs', disabled: busy, onClick: () => run(() => api('/alert/ack', { method: 'POST' })), children: 'I checked, dismiss' }) })
      ]
    }, 'alert'))
  }
  if (!st.trusted) parts.push(jsx(HostKeyCard, { ctx, api, st, run, busy }, 'hostkey'))
  else if (st.open) parts.push(jsx(SessionCard, { api, st, run, busy, now }, 'session'))
  else parts.push(jsx(OpenCard, { api, run, busy }, 'open'))

  const remove = () => run(async () => {
    if (!window.confirm(`Remove ${st.id}? Its trusted host key is deleted too.`)) return null
    const r = await ctx.rest(`/devices/${encodeURIComponent(st.id)}/remove`, { method: 'POST' })
    if (r && !r.error) onRemoved()
    return r
  })
  if (!st.open) {
    parts.push(jsxs('div', {
      className: 'sg-foot',
      children: [
        st.trusted ? jsx(Button, { variant: 'link', size: 'xs', disabled: busy, onClick: () => run(() => api('/hostkey/forget', { method: 'POST' })), children: 'Forget the trusted host key' }) : null,
        jsx(Button, { variant: 'link', size: 'xs', disabled: busy, onClick: remove, children: 'Remove this device' })
      ]
    }, 'foot'))
  }
  return jsxs('div', {
    style: { display: 'flex', flexDirection: 'column', gap: 12 },
    children: [
      jsxs('div', { children: [jsx('h2', { style: { fontSize: 16, fontWeight: 600, margin: 0 }, children: st.id }), jsx('div', { className: 'sg-sub', children: `${st.user}@${st.host}:${st.port}` })] }),
      ...parts
    ]
  })
}

function DeviceList({ devices, selected, onSelect, now }) {
  return jsx('div', {
    className: 'sg-list',
    children: devices.map(d => jsxs('button', {
      type: 'button',
      className: 'sg-item',
      'data-selected': String(d.id === selected),
      onClick: () => onSelect(d.id),
      children: [
        jsx('span', { className: 'sg-dot', 'data-open': String(!!d.open), 'data-alert': String(!!d.keys_alert && !d.open) }),
        jsx('span', { className: 'sg-name', children: d.id }),
        jsx('span', { className: 'sg-target', children: `${d.user}@${d.host}:${d.port}` }),
        jsx('span', { className: 'sg-when', children: d.open ? `open · ${clock(d.expires_at - now)}` : (d.trusted ? 'closed' : 'host key not confirmed') })
      ]
    }, d.id))
  })
}

function Page({ ctx }) {
  const [devices, setDevices] = useState(null)
  const [selected, setSelected] = useState(null)
  const [adding, setAdding] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [now, setNow] = useState(Date.now() / 1000)

  const refresh = async () => {
    try {
      const r = await ctx.rest('/devices')
      if (r && r.error) setError(r.error)
      else if (r && r.devices) setDevices(r.devices)
    } catch (e) {
      setError(`Backend unavailable: ${(e && e.message) || e}`)
    }
  }
  const run = async action => {
    setBusy(true)
    setError('')
    try {
      const r = await action()
      if (r && r.error) setError(r.error)
      await refresh()
    } catch (e) {
      setError(String((e && e.message) || e))
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    refresh()
    const poll = setInterval(refresh, POLL_MS)
    const tick = setInterval(() => setNow(Date.now() / 1000), 1000)
    return () => { clearInterval(poll); clearInterval(tick) }
  }, [])

  const list = devices || []
  const current = list.find(d => d.id === selected) || (adding ? null : list[0]) || null
  const showAdd = adding || (devices !== null && list.length === 0)

  return jsx('div', {
    className: 'sg-page',
    children: jsxs('div', {
      className: 'sg-inner',
      children: [
        jsxs('div', {
          children: [
            jsx('h1', { children: 'SSH Gate' }),
            jsx('div', { className: 'sg-sub', children: 'Root SSH for your agent, only while you allow it. Each device has its own session.' })
          ]
        }),
        error ? jsx('div', { className: 'sg-err', children: error }) : null,
        devices === null ? jsx('div', { className: 'sg-sub', children: 'Loading…' }) : null,
        list.length ? jsx(DeviceList, { devices: list, selected: current && current.id, onSelect: id => { setSelected(id); setAdding(false) }, now }) : null,
        list.length && !showAdd ? jsx('div', { className: 'sg-row', children: jsx(Button, { variant: 'outline', size: 'xs', onClick: () => setAdding(true), children: 'Add a device' }) }) : null,
        showAdd ? jsx(AddDeviceCard, { ctx, run, busy, onAdded: id => { setSelected(id); setAdding(false) } }) : null,
        current && !showAdd ? jsx(DevicePanel, { key: current.id, ctx, st: current, run, busy, now, onRemoved: () => setSelected(null) }) : null
      ]
    })
  })
}

export default {
  id: 'hermes-ssh-gate',
  name: 'Hermes SSH Gate',
  register(ctx) {
    const style = document.createElement('style')
    style.textContent = CSS
    document.head.appendChild(style)
    ctx.onDispose(() => style.remove())

    ctx.registerMany([
      { id: 'page', area: ROUTES_AREA, data: { path: PATH }, render: () => jsx(Page, { ctx }) },
      { id: 'nav', area: SIDEBAR_NAV_AREA, data: { path: PATH, label: 'SSH Gate', codicon: 'lock' } }
    ])
  }
}
