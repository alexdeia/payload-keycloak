import { mongooseAdapter } from '@payloadcms/db-mongodb'
import {
  buildConfig,
  type Endpoint,
  handleEndpoints,
  mergeHeaders,
  type PayloadHandler,
  type PayloadRequest,
  type SanitizedConfig,
} from 'payload'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'

import { createEndpoints } from '../src/endpoints.js'
import { keycloakAuth } from '../src/index.js'
import { COOKIE, scopes, testContext } from './helpers/context.js'
import { fakeKeycloak, type FakeKeycloak, KC, OIDC } from './helpers/keycloak.js'
import { makeTestReq } from './helpers/payload.js'

const SERVER = 'https://app.test'
const BASE = '/sub-path'

let fake: FakeKeycloak
let handlers: Record<string, PayloadHandler>

/** The handler alone, its response merged with `req.responseHeaders` the way Payload does it. */
const call = async (
  path: string,
  query = '',
  headers: Record<string, string> = {},
  on: Record<string, PayloadHandler> = handlers,
) => {
  const req = await makeTestReq({
    headers: new Headers(headers),
    url: `${SERVER}${BASE}/api${path}${query}`,
  } as Partial<PayloadRequest>)
  const { headers: own, status } = await on[path](req)
  return new Response(null, {
    headers: mergeHeaders(req.responseHeaders ?? new Headers(), own),
    status,
  })
}

const cookieValue = (response: Response, name: string) =>
  response.headers
    .getSetCookie()
    .find((cookie) => cookie.startsWith(`${name}=`))
    ?.split(';')[0]
    .slice(name.length + 1)

const endpointsFor = (basePath: string): Record<string, PayloadHandler> =>
  Object.fromEntries(
    createEndpoints(
      testContext(fake.getKey, {
        allowedOrigins: [SERVER],
        basePath,
        cookieSettings: { sameSite: 'Lax', secure: true },
        serverURL: SERVER,
      }),
    ).map((endpoint: Endpoint) => [endpoint.path, endpoint.handler]),
  )

beforeAll(async () => {
  fake = await fakeKeycloak()
  handlers = endpointsFor(BASE)
})

beforeEach(() => {
  fake.calls.length = 0
  fake.tokens = null
})

afterAll(() => fake.restore())

describe('GET /auth/login', () => {
  it('302 to Keycloak with PKCE, state and the callback redirect_uri; state/verifier/redirect in an httpOnly cookie', async () => {
    const res = await call('/auth/login', '?redirect=%2Fadmin%2Fcollections%2Fposts')
    expect(res.status).toBe(302)

    const location = new URL(res.headers.get('location')!)
    expect(location.origin + location.pathname).toBe(`${OIDC}/auth`)
    expect(location.searchParams.get('client_id')).toBe(KC.clientId)
    expect(location.searchParams.get('redirect_uri')).toBe(`${SERVER}${BASE}/api/auth/callback`)
    expect(location.searchParams.get('code_challenge_method')).toBe('S256')

    const raw = cookieValue(res, COOKIE.login)
    const saved = JSON.parse(decodeURIComponent(raw!))
    expect(saved.state).toBe(location.searchParams.get('state'))
    expect(saved.verifier).toHaveLength(43)
    expect(saved.redirect).toBe('/admin/collections/posts')
    expect(res.headers.getSetCookie()[0]).toContain('HttpOnly; SameSite=Lax; Secure')
  })

  it('an external or protocol-relative redirect falls back to /admin', async () => {
    for (const bad of ['https://evil.example/', '//evil.example', 'admin']) {
      const res = await call('/auth/login', `?redirect=${encodeURIComponent(bad)}`)
      expect(JSON.parse(decodeURIComponent(cookieValue(res, COOKIE.login)!)).redirect).toBe('/admin')
    }
  })
})

describe('GET /auth/callback', () => {
  const loginCookie = (state = 'st-1', redirect = '/admin/x') =>
    `${COOKIE.login}=${encodeURIComponent(JSON.stringify({ redirect, state, verifier: 'ver-1' }))}`

  it('a missing cookie or mismatched state lands on the login view with state_mismatch and clears the cookie', async () => {
    const noCookie = await call('/auth/callback', '?code=c&state=st-1')
    expect(noCookie.headers.get('location')).toBe(
      `${SERVER}${BASE}/admin/login?error=state_mismatch`,
    )

    const mismatch = await call('/auth/callback', '?code=c&state=other', { cookie: loginCookie() })
    expect(mismatch.status).toBe(302)
    expect(mismatch.headers.get('location')).toContain('error=state_mismatch')
    expect(mismatch.headers.getSetCookie().some((c) => c.startsWith(`${COOKIE.login}=; `))).toBe(
      true,
    )
    expect(fake.calls).toHaveLength(0)
  })

  it('an error from Keycloak is passed through', async () => {
    const res = await call('/auth/callback', '?error=access_denied&state=st-1', {
      cookie: loginCookie(),
    })
    expect(res.headers.get('location')).toBe(`${SERVER}${BASE}/admin/login?error=access_denied`)
  })

  it('success: the code is exchanged with the verifier, three session cookies, redirect to the saved path', async () => {
    const access = await fake.sign({ sub: 'sub-1' })
    fake.tokens = {
      access_token: access,
      expires_in: 300,
      id_token: 'id-1',
      refresh_expires_in: 1800,
      refresh_token: 'rt-1',
    }

    const res = await call('/auth/callback', '?code=c-1&state=st-1', {
      cookie: loginCookie('st-1', '/admin/x'),
    })
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe(`${SERVER}${BASE}/admin/x`)

    const body = new URLSearchParams(fake.calls.at(-1)?.body)
    expect(body.get('code')).toBe('c-1')
    expect(body.get('code_verifier')).toBe('ver-1')
    expect(body.get('redirect_uri')).toBe(`${SERVER}${BASE}/api/auth/callback`)

    // A session from before the paths were narrowed is dropped on / and set anew on its own path.
    expect(scopes(res.headers.getSetCookie())).toEqual([
      `${COOKIE.access}=; Path=/; Max-Age=0`,
      `${COOKIE.access}=${access}; Path=${BASE}; Max-Age=1800`,
      `${COOKIE.refresh}=; Path=/; Max-Age=0`,
      `${COOKIE.refresh}=rt-1; Path=${BASE}; Max-Age=1800`,
      `${COOKIE.idToken}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=id-1; Path=${BASE}/api/auth; Max-Age=1800`,
      `${COOKIE.login}=; Path=${BASE}/api/auth; Max-Age=0`,
    ])
  })

  it('a failed code exchange lands on the login view with code_exchange_failed', async () => {
    fake.fetchMock.mockImplementationOnce(() =>
      Promise.resolve(new Response('{"error":"invalid_grant"}', { status: 400 })),
    )
    const res = await call('/auth/callback', '?code=bad&state=st-1', { cookie: loginCookie() })
    expect(res.headers.get('location')).toBe(
      `${SERVER}${BASE}/admin/login?error=code_exchange_failed`,
    )
    expect(res.headers.getSetCookie().some((c) => c.startsWith(`${COOKIE.access}=`))).toBe(false)
  })
})

describe('custom admin login route', () => {
  it('a failure redirects to admin.routes.login, not a hardcoded /login', async () => {
    const custom = Object.fromEntries(
      createEndpoints(
        testContext(fake.getKey, {
          allowedOrigins: [SERVER],
          basePath: BASE,
          cookieSettings: { sameSite: 'Lax', secure: true },
          loginRoute: '/sign-in',
          serverURL: SERVER,
        }),
      ).map((endpoint: Endpoint) => [endpoint.path, endpoint.handler]),
    )
    const res = await call('/auth/callback', '?error=access_denied&state=x', {}, custom)
    expect(res.headers.get('location')).toBe(`${SERVER}${BASE}/admin/sign-in?error=access_denied`)
  })
})

describe('GET /auth/logout', () => {
  it('clears the session cookies and leaves for end_session with id_token_hint', async () => {
    const res = await call('/auth/logout', '', {
      cookie: `${COOKIE.idToken}=id-1; ${COOKIE.access}=a`,
    })
    expect(res.status).toBe(302)

    const location = new URL(res.headers.get('location')!)
    expect(location.origin + location.pathname).toBe(`${OIDC}/logout`)
    expect(location.searchParams.get('id_token_hint')).toBe('id-1')
    expect(location.searchParams.get('post_logout_redirect_uri')).toBe(`${SERVER}${BASE}/admin`)

    expect(scopes(res.headers.getSetCookie())).toEqual([
      `${COOKIE.access}=; Path=/; Max-Age=0`,
      `${COOKIE.access}=; Path=${BASE}; Max-Age=0`,
      `${COOKIE.refresh}=; Path=/; Max-Age=0`,
      `${COOKIE.refresh}=; Path=${BASE}; Max-Age=0`,
      `${COOKIE.idToken}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=; Path=${BASE}/api/auth; Max-Age=0`,
    ])
  })

  it('without a basePath access and refresh stay on /, only id-token has a narrower path', async () => {
    const res = await call('/auth/logout', '', {}, endpointsFor(''))
    expect(scopes(res.headers.getSetCookie())).toEqual([
      `${COOKIE.access}=; Path=/; Max-Age=0`,
      `${COOKIE.refresh}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=; Path=/api/auth; Max-Age=0`,
    ])
  })
})

describe('login cookie path', () => {
  const setCookieFor = (response: Response, name: string) =>
    response.headers.getSetCookie().find((cookie) => cookie.startsWith(`${name}=`))

  it('is scoped to the auth routes and cleared on the same path', async () => {
    const withBase = await call('/auth/login', '', {}, endpointsFor(BASE))
    expect(setCookieFor(withBase, COOKIE.login)).toContain(`Path=${BASE}/api/auth;`)

    const withoutBase = await call('/auth/login', '', {}, endpointsFor(''))
    expect(setCookieFor(withoutBase, COOKIE.login)).toContain('Path=/api/auth;')

    // Cleared on the same Path, otherwise the browser leaves the cookie in place.
    const cleared = await call('/auth/callback', '?code=c&state=nope', {}, endpointsFor(BASE))
    expect(setCookieFor(cleared, COOKIE.login)).toBe(
      `${COOKIE.login}=; Path=${BASE}/api/auth; Max-Age=0; HttpOnly; SameSite=Lax; Secure`,
    )
  })
})

/*
 * The whole request path: the strategy refreshes the expired session before the handler runs, and
 * Payload appends the cookies it wrote after the ones on the handler's own response.
 */
describe('through handleEndpoints with an expired access token', () => {
  let config: SanitizedConfig

  beforeAll(async () => {
    config = await buildConfig({
      collections: [{ slug: 'users', auth: true, fields: [] }],
      db: mongooseAdapter({ url: process.env.DATABASE_URL! }),
      plugins: [keycloakAuth({ ...KC, basePath: BASE, getKey: fake.getKey, serverURL: SERVER })],
      secret: 'test',
      // Its request at init would take the stubbed refresh response.
      telemetry: false,
      typescript: { autoGenerate: false },
    })
  })

  const tokens = (name: string, access: string) => ({
    access_token: access,
    expires_in: 300,
    id_token: `${name}-id`,
    refresh_expires_in: 1800,
    refresh_token: `${name}-refresh`,
  })

  /** Sends the request with an expired session that the strategy refreshes to `refreshed-*`. */
  const send = async (path: string, refreshToken: string, cookie = '') => {
    const expired = await fake.sign({ sub: 'sub-endpoints' }, { expiresIn: -60 })
    const refreshed = tokens('refreshed', await fake.sign({ sub: 'sub-endpoints' }))
    fake.fetchMock.mockImplementationOnce(() => Promise.resolve(Response.json(refreshed)))
    const response = await handleEndpoints({
      config,
      payloadInstanceCacheKey: 'endpoints',
      request: new Request(`${SERVER}/api${path}`, {
        headers: {
          cookie: `${COOKIE.access}=${expired}; ${COOKIE.refresh}=${refreshToken}; ${COOKIE.idToken}=old-id; ${cookie}`,
        },
      }),
    })
    // Without the refresh there is nothing to override and the cases below would pass on their own.
    expect(response.headers.getSetCookie().join()).toContain('refreshed-refresh')
    return response
  }

  /** What a browser is left with: later headers win, `Max-Age=0` removes. */
  const jar = (response: Response) => {
    const kept = new Map<string, string>()
    for (const cookie of scopes(response.headers.getSetCookie())) {
      const [pair, path, maxAge] = cookie.split('; ')
      const [name, value] = pair.split('=')
      if (maxAge === 'Max-Age=0') {
        kept.delete(`${name}; ${path}`)
      } else {
        kept.set(`${name}; ${path}`, value)
      }
    }
    return Object.fromEntries(kept)
  }

  it('logout leaves no session cookie and keeps the id_token_hint from the request', async () => {
    const response = await send('/auth/logout', 'logout-rt')
    expect(response.status).toBe(302)
    expect(new URL(response.headers.get('location')!).searchParams.get('id_token_hint')).toBe(
      'old-id',
    )
    expect(jar(response)).toEqual({})
  })

  it('callback leaves the new session, not the refreshed old one', async () => {
    const access = await fake.sign({ name: 'new', sub: 'sub-endpoints' })
    fake.tokens = tokens('new', access)
    const login = encodeURIComponent(
      JSON.stringify({ redirect: '/admin', state: 'st-1', verifier: 'ver-1' }),
    )
    const response = await send(
      '/auth/callback?code=c-1&state=st-1',
      'callback-rt',
      `${COOKIE.login}=${login}`,
    )
    expect(response.headers.get('location')).toBe(`${SERVER}${BASE}/admin`)
    expect(jar(response)).toEqual({
      [`${COOKIE.access}; Path=${BASE}`]: access,
      [`${COOKIE.idToken}; Path=${BASE}/api/auth`]: 'new-id',
      [`${COOKIE.refresh}; Path=${BASE}`]: 'new-refresh',
    })
  })
})
