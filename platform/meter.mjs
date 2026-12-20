// SPDX-License-Identifier: GPL-3.0-only
import { isLoopback, platformFetch } from './network.mjs'

// This service must implement the provider's actual tokenizer and chat template.
// Send precisely the prepared payload, including tools and reasoning history.
export function inputMeter({ tokenCountEndpoint, tokenCountKeyEnv, meterVersion }) {
  if (!tokenCountEndpoint) return null
  const url = new URL(tokenCountEndpoint)
  if (url.username || url.password || url.hash || url.search ||
      !(url.protocol === 'https:' || url.protocol === 'http:' && isLoopback(url.hostname))) throw Error('INVALID_TOKEN_COUNT_ENDPOINT')
  return {
    fingerprint: () => meterVersion ?? url.href,
    async measureInput(payload, { signal } = {}) {
      const headers = { 'content-type': 'application/json' }
      if (tokenCountKeyEnv) {
        const key = process.env[tokenCountKeyEnv]
        if (!key) throw Error('TOKEN_COUNT_CREDENTIAL_MISSING')
        headers.authorization = 'Bearer ' + key
      }
      const res = await platformFetch(url, { method: 'POST', headers, signal, redirect: 'error', body: JSON.stringify(payload) })
      if (!res.ok) {
        await res.body?.cancel()
        throw Object.assign(Error('TOKEN_COUNT_HTTP_ERROR'), { httpStatus: res.status })
      }
      const { tokens, method, meterVersion: actual } = await res.json()
      if (!Number.isSafeInteger(tokens) || tokens < 0 || method !== 'exact' || typeof actual !== 'string' ||
          !actual || (meterVersion && actual !== meterVersion)) throw Error('EXACT_TOKEN_COUNT_REQUIRED')
      return { tokens, method, meterVersion: actual }
    },
  }
}
