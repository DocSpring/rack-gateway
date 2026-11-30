import { getRackGatewayAPI } from '@/api/generated'
import type { DbDeviceKey, HandlersStatusResponse } from '@/api/schemas'
import { pathSegment } from '@/lib/api-path'

const gateway = getRackGatewayAPI()

/** A phone's device key: it signs deploy approvals with the phone's Face ID or fingerprint. */
export type DeviceKey = DbDeviceKey

export const listDeviceKeys = async (): Promise<DeviceKey[]> => (await gateway.getDeviceKeys()).data

/** Confirms the phone's waiting key with the code the phone shows. Needs MFA on the request. */
export const confirmDeviceKey = async (id: string, code: string): Promise<DeviceKey> =>
  (await gateway.postDeviceKeysIdConfirm(pathSegment(id), { code })).data

export const deleteDeviceKey = async (id: string): Promise<HandlersStatusResponse> =>
  (await gateway.deleteDeviceKeysId(pathSegment(id))).data
