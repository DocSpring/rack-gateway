import { describe, expect, it } from 'vitest'

import { getSettingValue } from './source-indicator'

describe('getSettingValue', () => {
  it('returns the default for a setting the gateway sends as null (not configured)', () => {
    expect(getSettingValue({ source: 'default', value: null }, '')).toBe('')
  })

  it('returns the default for a missing setting or value', () => {
    expect(getSettingValue(undefined, 'main')).toBe('main')
    expect(getSettingValue({ source: 'default' }, true)).toBe(true)
  })

  it('returns a stored value, falsy ones included', () => {
    expect(getSettingValue({ source: 'db', value: 'acme/web' }, '')).toBe('acme/web')
    expect(getSettingValue({ source: 'db', value: false }, true)).toBe(false)
    expect(getSettingValue({ source: 'db', value: '' }, 'main')).toBe('')
  })
})
