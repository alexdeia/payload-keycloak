import type { PayloadRequest } from 'payload'

import { Forbidden } from 'payload'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'

import type { PluginContext } from '../src/types.js'

import { createAfterLogoutHook, createMeHook, createRefreshHook } from '../src/hooks.js'
import { createKeycloak, expiresAt } from '../src/keycloak.js'
import { COOKIE, scopes, testContext } from './helpers/context.js'
import { fakeKeycloak, type FakeKeycloak, KC } from './helpers/keycloak.js'
import { getTestPayload, makeTestReq } from './helpers/payload.js'

let fake: FakeKeycloak
let ctx: PluginContext
let ctxWithBase: PluginContext
const user = { id: 1, collection: 'users' } as never

type WithExp = { exp: number } | undefined
const reqWith = (cookie: string) =>
  makeTestReq({ headers: new Headers({ cookie }) } as Partial<PayloadRequest>)

beforeAll(async () => {
  fake = await fakeKeycloak()
  ctx = testContext(fake.getKey)
  ctxWithBase = testContext(fake.getKey, { basePath: '/sub-path' })
})

beforeEach(() => {
  fake.tokens = null
  ctx.keycloak = createKeycloak({ ...KC, getKey: fake.getKey })
  ctxWithBase.keycloak = createKeycloak({ ...KC, getKey: fake.getKey })
})

afterAll(() => fake.restore())

describe('hooks.me', () => {
  it('takes exp from the refresh token, falling back to the access token', async () => {
    const access = await fake.sign({ sub: 's' }, { expiresIn: 300 })
    const refresh = await fake.sign({ sub: 's', typ: 'Refresh' }, { expiresIn: 1800 })
    const me = createMeHook(ctx)

    const both = (await me({
      args: {
        req: await reqWith(`${COOKIE.access}=${access}; ${COOKIE.refresh}=${refresh}`),
      } as never,
      user,
    })) as WithExp
    expect(both?.exp).toBe(Math.floor(expiresAt(refresh)! / 1000))

    const accessOnly = (await me({
      args: { req: await reqWith(`${COOKIE.access}=${access}`) } as never,
      user,
    })) as WithExp
    expect(accessOnly?.exp).toBe(Math.floor(expiresAt(access)! / 1000))

    expect(await me({ args: { req: await reqWith('') } as never, user })).toBeUndefined()
    expect(
      await me({
        args: { req: await reqWith(`${COOKIE.access}=${access}`) } as never,
        user: null as never,
      }),
    ).toBeUndefined()
  })
})

describe('hooks.refresh', () => {
  it('without a refresh cookie it is Forbidden, so Payload never mints its own JWT', async () => {
    const refresh = createRefreshHook(ctx)
    await expect(
      refresh({ args: { req: await reqWith('') } as never, user }),
    ).rejects.toBeInstanceOf(Forbidden)
  })

  const rotatedTokens = async () => {
    const access = await fake.sign({ sub: 's' }, { expiresIn: 300 })
    const rotated = await fake.sign({ sub: 's', typ: 'Refresh' }, { expiresIn: 1800 })
    fake.tokens = {
      access_token: access,
      expires_in: 300,
      id_token: 'id-2',
      refresh_expires_in: 1800,
      refresh_token: rotated,
    }
    return { access, rotated }
  }

  it('writes all three cookies itself and hands Payload neither the token nor the cookie', async () => {
    const { access, rotated } = await rotatedTokens()

    const req = await reqWith(`${COOKIE.refresh}=rt-old`)
    const result = (await createRefreshHook(ctx)({ args: { req } as never, user })) as WithExp

    expect(result).toMatchObject({ refreshedToken: '', setCookie: false, user })
    expect(result?.exp).toBe(Math.floor(expiresAt(rotated)! / 1000))
    expect(scopes(req.responseHeaders?.getSetCookie())).toEqual([
      `${COOKIE.access}=${access}; Path=/; Max-Age=1800`,
      `${COOKIE.refresh}=${rotated}; Path=/; Max-Age=1800`,
      `${COOKIE.idToken}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=id-2; Path=/api/auth; Max-Age=1800`,
    ])
    expect(new URLSearchParams(fake.calls.at(-1)?.body).get('refresh_token')).toBe('rt-old')
  })

  /*
   * Runs Payload's own refresh-token handler, so it pins the contract the hook relies on: with
   * `setCookie: false` Payload writes no cookie, and nothing strips `refreshedToken` from the body.
   */
  it('through the Payload handler: no access token in the body, no cookie but ours', async () => {
    const { access, rotated } = await rotatedTokens()
    const payload = await getTestPayload()
    const { config } = payload.collections.users
    const doc = await payload.create({
      collection: 'users',
      data: { keycloakSub: '__hooks_test_refresh' },
    })
    const hooks = config.hooks.refresh
    config.hooks.refresh = [createRefreshHook(ctxWithBase)]
    try {
      const req = await makeTestReq({
        headers: new Headers({ cookie: `${COOKIE.refresh}=rt-old` }),
        routeParams: { collection: 'users' },
        url: 'http://localhost:3000/api/users/refresh-token',
        user: { ...doc, _strategy: 'keycloak', collection: 'users' },
      } as Partial<PayloadRequest>)
      const endpoint = (config.endpoints || []).find(({ path }) => path === '/refresh-token')
      const response = await endpoint!.handler(req)

      expect(response.status).toBe(200)
      const body = await response.text()
      expect(JSON.parse(body).user.id).toBe(doc.id)
      expect(body).not.toContain(access)
      expect(response.headers.getSetCookie()).toEqual([])
      expect(scopes(req.responseHeaders?.getSetCookie())).toEqual([
        `${COOKIE.access}=; Path=/; Max-Age=0`,
        `${COOKIE.access}=${access}; Path=/sub-path; Max-Age=1800`,
        `${COOKIE.refresh}=; Path=/; Max-Age=0`,
        `${COOKIE.refresh}=${rotated}; Path=/sub-path; Max-Age=1800`,
        `${COOKIE.idToken}=; Path=/; Max-Age=0`,
        `${COOKIE.idToken}=id-2; Path=/sub-path/api/auth; Max-Age=1800`,
      ])
    } finally {
      config.hooks.refresh = hooks
      await payload.delete({ id: doc.id, collection: 'users' })
    }
  })
})

describe('hooks.afterLogout', () => {
  const clearedBy = async (context: PluginContext) => {
    const req = await reqWith(`${COOKIE.refresh}=rt; ${COOKIE.idToken}=id`)
    createAfterLogoutHook(context)({ collection: {} as never, context: {}, req })
    return scopes(req.responseHeaders?.getSetCookie())
  }

  it('clears all three cookies: Payload clears the access one on / only', async () => {
    expect(await clearedBy(ctxWithBase)).toEqual([
      `${COOKIE.access}=; Path=/; Max-Age=0`,
      `${COOKIE.access}=; Path=/sub-path; Max-Age=0`,
      `${COOKIE.refresh}=; Path=/; Max-Age=0`,
      `${COOKIE.refresh}=; Path=/sub-path; Max-Age=0`,
      `${COOKIE.idToken}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=; Path=/sub-path/api/auth; Max-Age=0`,
    ])
    expect(await clearedBy(ctx)).toEqual([
      `${COOKIE.access}=; Path=/; Max-Age=0`,
      `${COOKIE.refresh}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=; Path=/; Max-Age=0`,
      `${COOKIE.idToken}=; Path=/api/auth; Max-Age=0`,
    ])
  })
})
