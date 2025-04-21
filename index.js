import { Router } from 'itty-router'

const SALT = 'your-secret-salt'
const COOKIE_NAME = 'ipcheck'

async function sha256(input) {
  const encoder = new TextEncoder()
  const data = encoder.encode(input)
  const hashBuffer = await crypto.subtle.digest('SHA-256', data)
  const hashArray = Array.from(new Uint8Array(hashBuffer))
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('')
}

const router = Router()

router.all('*', async (request, env, ctx) => {
  const ip = request.headers.get('CF-Connecting-IP') || '0.0.0.0'
  const cookieHeader = request.headers.get('Cookie') || ''
  const cookies = Object.fromEntries(cookieHeader.split('; ').map(c => c.split('=')))
  const expectedHash = await sha256(ip + SALT)
  const storedHash = cookies[COOKIE_NAME]
  const ua = request.headers.get('User-Agent') || 'unknown'
  const now = new Date().toISOString()
  const headers = new Headers()

  // Case 1: No cookie yet
  if (!storedHash) {
    headers.set(
      'Set-Cookie',
      `${COOKIE_NAME}=${expectedHash}; Path=/; HttpOnly; Secure; Max-Age=31536000`
    )
    return new Response(JSON.stringify({
      message: 'cookie did not exist. Assigning cookie',
      ip,
      hash: expectedHash,
    }, null, 2), { status: 200, headers })
  }

  // Case 2: Cookie exists but does not match current IP
  if (storedHash !== expectedHash) {
    const logKey = `ip-swap/${now}-${crypto.randomUUID()}`
    const logData = {
      message: 'IP address changed',
      oldHash: storedHash,
      newHash: expectedHash,
      ip,
      ua,
      timestamp: now,
    }
    await env.LOG_KV.put(logKey, JSON.stringify(logData), { expirationTtl: 3600 })

    return new Response(JSON.stringify(logData, null, 2), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    })
  }
  else {
      return new Response(JSON.stringify({
        message: 'client has cookie, and Cookie matches current IP',
        ip,
        hash: storedHash,
      }, null, 2), { status: 200, headers })
  }


})

export default {...router}