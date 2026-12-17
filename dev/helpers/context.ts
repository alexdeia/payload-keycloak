import type { JWTVerifyGetKey } from 'jose'

import type { PluginContext } from '../../src/types.js'

import { cookieNames, cookiePaths } from '../../src/cookies.js'
import { createKeycloak } from '../../src/keycloak.js'
import { KC } from './keycloak.js'

export const COOKIE = cookieNames('payload')

/** `name=value; Path=…; Max-Age=…`: the part of each `Set-Cookie` the path rules are about, in order. */
export const scopes = (cookies: string[] = []): string[] =>
  cookies.map((cookie) => cookie.split('; HttpOnly')[0])

/** A PluginContext wired to the fake IdP, carrying the defaults the plugin itself applies. */
export const testContext = (
  getKey: JWTVerifyGetKey,
  overrides: Partial<PluginContext> = {},
): PluginContext => ({
  adminRoute: '/admin',
  allowedOrigins: ['http://localhost:3000'],
  apiRoute: '/api',
  basePath: '',
  cookiePaths: cookiePaths(overrides.basePath ?? '', overrides.apiRoute ?? '/api'),
  cookies: COOKIE,
  cookieSettings: { sameSite: 'Lax', secure: false },
  internalHosts: [],
  keycloak: createKeycloak({ ...KC, getKey }),
  loginRoute: '/login',
  messages: { signIn: '', signInFailed: '', signOut: '' },
  permissionsClaim: 'permissions',
  serverURL: 'http://localhost:3000',
  usersSlug: 'users',
  ...overrides,
})
