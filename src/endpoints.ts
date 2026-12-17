import type { Endpoint, PayloadHandler, PayloadRequest } from 'payload'

import { randomBytes } from 'node:crypto'

import type { PluginContext } from './types.js'

import { clearCookie, clearSessionCookies, readCookie, sessionCookies, setCookie } from './cookies.js'
import { appendCookies } from './hooks.js'
import { pkce } from './keycloak.js'

const LOGIN_TTL_SECONDS = 600

type LoginState = { redirect: string; state: string; verifier: string }

/**
 * Cookies go through `req.responseHeaders`, not the response: Payload appends the former after the
 * latter, so a session the strategy has just refreshed would override what the endpoint sets.
 */
const redirectTo = (req: PayloadRequest, location: string, cookies: string[]): Response => {
  appendCookies(req, cookies)
  return new Response(null, { headers: { Location: location }, status: 302 })
}

const parseLoginState = (raw: string | undefined): LoginState | undefined => {
  if (!raw) {
    return undefined
  }
  try {
    return JSON.parse(raw) as LoginState
  } catch {
    return undefined
  }
}

export function createEndpoints(ctx: PluginContext): Endpoint[] {
  const {
    adminRoute,
    apiRoute,
    basePath,
    cookiePaths,
    cookies,
    cookieSettings,
    keycloak,
    loginRoute,
    serverURL,
  } = ctx
  const absolute = (path: string) => `${serverURL}${basePath}${path}`
  const callbackUri = absolute(`${apiRoute}/auth/callback`)

  // In-app paths only: an open redirect here would hand the fresh session to a third party.
  const safeRedirect = (value: null | string) =>
    value && value.startsWith('/') && !value.startsWith('//') ? value : adminRoute

  // LoginRedirect stops auto-redirecting when `error` is present, so a broken IdP cannot loop.
  const loginFailed = (req: PayloadRequest, reason: string) =>
    redirectTo(req, absolute(`${adminRoute}${loginRoute}?error=${encodeURIComponent(reason)}`), [
      clearCookie(cookies.login, cookieSettings, cookiePaths.login),
    ])

  const login: PayloadHandler = (req) => {
    const { challenge, verifier } = pkce()
    const state: LoginState = {
      redirect: safeRedirect(req.searchParams.get('redirect')),
      state: randomBytes(16).toString('hex'),
      verifier,
    }
    return redirectTo(
      req,
      keycloak.authorizationUrl({
        codeChallenge: challenge,
        redirectUri: callbackUri,
        state: state.state,
      }),
      [
        setCookie(cookies.login, JSON.stringify(state), {
          maxAge: LOGIN_TTL_SECONDS,
          path: cookiePaths.login,
          settings: cookieSettings,
        }),
      ],
    )
  }

  const callback: PayloadHandler = async (req) => {
    const error = req.searchParams.get('error')
    if (error) {
      return loginFailed(req, error)
    }
    const saved = parseLoginState(readCookie(req.headers, cookies.login))
    const code = req.searchParams.get('code')
    const state = req.searchParams.get('state')
    if (!saved || !code || !state || state !== saved.state) {
      return loginFailed(req, 'state_mismatch')
    }
    try {
      const tokens = await keycloak.exchangeCode(code, callbackUri, saved.verifier)
      return redirectTo(req, absolute(saved.redirect), [
        ...sessionCookies(tokens, cookies, cookiePaths, cookieSettings),
        clearCookie(cookies.login, cookieSettings, cookiePaths.login),
      ])
    } catch (err) {
      req.payload.logger.error({ err, msg: '[keycloak-auth] code exchange failed' })
      return loginFailed(req, 'code_exchange_failed')
    }
  }

  const logout: PayloadHandler = (req) =>
    redirectTo(
      req,
      keycloak.endSessionUrl({
        idToken: readCookie(req.headers, cookies.idToken),
        postLogoutRedirectUri: absolute(adminRoute),
      }),
      clearSessionCookies(cookies, cookiePaths, cookieSettings),
    )

  return [
    { handler: login, method: 'get', path: '/auth/login' },
    { handler: callback, method: 'get', path: '/auth/callback' },
    { handler: logout, method: 'get', path: '/auth/logout' },
  ]
}
