import type { TokenSet } from './keycloak.js'

export type CookieNames = {
  access: string
  idToken: string
  login: string
  refresh: string
}

/**
 * Names derive from Payload's `cookiePrefix`, so the access token lands in the cookie Payload itself
 * looks for.
 */
export const cookieNames = (prefix: string): CookieNames => ({
  access: `${prefix}-token`,
  idToken: `${prefix}-id-token`,
  login: `${prefix}-oidc-login`,
  refresh: `${prefix}-refresh`,
})

export type CookiePaths = Record<keyof CookieNames, string>

/**
 * Each cookie is scoped to the routes that read it, so apps sharing a host do not receive each
 * other's tokens: the whole app for the session, `/auth/*` for the two only those endpoints read.
 */
export const cookiePaths = (basePath: string, apiRoute: string): CookiePaths => {
  const app = basePath || '/'
  const auth = `${basePath}${apiRoute}/auth`
  return { access: app, idToken: auth, login: auth, refresh: app }
}

/**
 * The auth collection's `auth.cookies`, shared with Payload so that the access cookie Payload clears
 * on logout carries the same `domain` as the one written here — otherwise they are two different
 * cookies of the same name.
 */
export type CookieSettings = {
  domain?: string
  sameSite?: 'Lax' | 'None' | 'Strict' | boolean
  secure?: boolean
}

export type CookieOptions = { maxAge: number; path?: string; settings: CookieSettings }

export function readCookie(headers: Headers, name: string): string | undefined {
  for (const part of headers.get('cookie')?.split(';') ?? []) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) {
      const raw = rest.join('=')
      // The Cookie header is client-controlled: a malformed value must not throw on the request path.
      try {
        return decodeURIComponent(raw)
      } catch {
        return raw
      }
    }
  }
  return undefined
}

export function setCookie(
  name: string,
  value: string,
  { maxAge, path = '/', settings }: CookieOptions,
): string {
  // `SameSite=None` without `Secure` is rejected by browsers; Payload forces the pair the same way.
  const secure = settings.secure || settings.sameSite === 'None'
  let cookie = `${name}=${encodeURIComponent(value)}; Path=${path}`
  if (settings.domain) {
    cookie += `; Domain=${settings.domain}`
  }
  cookie += `; Max-Age=${maxAge}; HttpOnly`
  if (settings.sameSite) {
    cookie += `; SameSite=${settings.sameSite}`
  }
  return secure ? `${cookie}; Secure` : cookie
}

export const clearCookie = (name: string, settings: CookieSettings, path?: string): string =>
  setCookie(name, '', { maxAge: 0, path, settings })

const SESSION = ['access', 'refresh', 'idToken'] as const

/**
 * Up to 1.0.1 the session cookies lived on `/`. A browser keeps such a cookie next to the new one of
 * the same name for as long as the refresh token lives, so every write drops it first.
 */
const clearLegacyCookie = (name: string, path: string, settings: CookieSettings): string[] =>
  path === '/' ? [] : [clearCookie(name, settings, '/')]

/** Cookie lifetime follows the refresh token; the access token inside carries its own exp. */
export function sessionCookies(
  tokens: TokenSet,
  names: CookieNames,
  paths: CookiePaths,
  settings: CookieSettings,
): string[] {
  const maxAge = tokens.refresh_expires_in || tokens.expires_in
  const values = {
    access: tokens.access_token,
    idToken: tokens.id_token,
    refresh: tokens.refresh_token,
  }
  return SESSION.flatMap((key) => {
    const value = values[key]
    // Nothing to replace it with: the cookie the browser already has stays, wherever it lives.
    if (!value) {
      return []
    }
    return [
      ...clearLegacyCookie(names[key], paths[key], settings),
      setCookie(names[key], value, { maxAge, path: paths[key], settings }),
    ]
  })
}

export const clearSessionCookies = (
  names: CookieNames,
  paths: CookiePaths,
  settings: CookieSettings,
): string[] =>
  SESSION.flatMap((key) => [
    ...clearLegacyCookie(names[key], paths[key], settings),
    clearCookie(names[key], settings, paths[key]),
  ])
