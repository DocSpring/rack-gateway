import { getRackGatewayAPI } from '@/api/generated'
import type { DbDeviceKey, HandlersStatusResponse } from '@/api/schemas'
import { pathSegment } from '@/lib/api-path'

const gateway = getRackGatewayAPI()

/** A phone's device key: it signs deploy approvals with the phone's Face ID or fingerprint. */
export type DeviceKey = DbDeviceKey

export const listDeviceKeys = async (): Promise<DeviceKey[]> => (await gateway.getDeviceKeys()).data

export const deleteDeviceKey = async (id: string): Promise<HandlersStatusResponse> =>
  (await gateway.deleteDeviceKeysId(pathSegment(id))).data
