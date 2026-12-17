// Lógica del servidor: guarda y entrega cada amigo invisible ("ronda").
// El servidor nunca sabe quién le regala a quién: las parejas llegan cifradas
// con el código de cada link personal, y la lista de links del organizador
// llega cifrada con su clave. Acá solo se guardan y se validan.
import { createHash, randomBytes } from 'node:crypto'

const ID_RE = /^[a-z0-9]{10}$/
const KEY_RE = /^[A-Za-z0-9_-]{24,64}$/
const MAX_BODY = 4_000_000
const AB = 'abcdefghijkmnpqrstuvwxyz23456789'

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  })
const sha = (s) => createHash('sha256').update(s).digest('hex')
const newId = () => Array.from(randomBytes(10), (b) => AB[b % 32]).join('')
const str = (v, n) => typeof v === 'string' && v.length <= n
const strArr = (v, max, n) => Array.isArray(v) && v.length <= max && v.every((x) => str(x, n))
const PHOTO_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/

// Revisa la forma de la ronda antes de guardarla (no su contenido secreto).
export function validState(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return false
  if (!strArr(s.names, 80, 40)) return false
  for (const k of ['ev', 'bud', 'date']) if (s[k] != null && !str(s[k], 80)) return false
  if (s.msg != null && !str(s.msg, 2000)) return false
  if (s.photos != null) {
    if (typeof s.photos !== 'object' || Array.isArray(s.photos)) return false
    for (const [n, u] of Object.entries(s.photos)) if (!str(n, 40) || !str(u, 700_000) || !PHOTO_RE.test(u)) return false
  }
  if (s.ex != null && !(Array.isArray(s.ex) && s.ex.length <= 200)) return false
  if (s.th != null && !strArr(s.th, 80, 128)) return false
  if (s.pairs != null && !strArr(s.pairs, 80, 2000)) return false
  if (s.salt != null && !str(s.salt, 64)) return false
  if (s.id != null && !str(s.id, 64)) return false
  return true
}

export async function handle(req, store) {
  const url = new URL(req.url)
  const id = (url.searchParams.get('id') || '').toLowerCase()

  if (req.method === 'GET') {
    if (!ID_RE.test(id)) return json({ error: 'id' }, 400)
    const r = await store.get(id, { type: 'json' })
    if (!r) return json({ error: 'not_found' }, 404)
    return json({ state: r.state, vault: r.vault || null })
  }

  if (req.method === 'POST' || req.method === 'PUT') {
    const key = req.headers.get('x-admin-key') || ''
    if (!KEY_RE.test(key)) return json({ error: 'key' }, 401)
    const raw = await req.text()
    if (raw.length > MAX_BODY) return json({ error: 'too_big' }, 413)
    let body
    try { body = JSON.parse(raw) } catch { return json({ error: 'json' }, 400) }
    if (!body || !validState(body.state)) return json({ error: 'state' }, 400)
    const vault = str(body.vault, 400_000) ? body.vault : undefined
    const now = Date.now()

    if (req.method === 'POST') {
      let nid = newId()
      for (let i = 0; i < 3 && (await store.get(nid, { type: 'json' })); i++) nid = newId()
      await store.setJSON(nid, { state: body.state, vault: vault || null, kh: sha(key), created: now, updated: now })
      return json({ id: nid }, 201)
    }

    if (!ID_RE.test(id)) return json({ error: 'id' }, 400)
    const cur = await store.get(id, { type: 'json' })
    if (!cur) return json({ error: 'not_found' }, 404)
    if (cur.kh !== sha(key)) return json({ error: 'forbidden' }, 403)
    await store.setJSON(id, { ...cur, state: body.state, vault: vault === undefined ? cur.vault : vault, updated: now })
    return json({ id })
  }

  return json({ error: 'method' }, 405)
}
