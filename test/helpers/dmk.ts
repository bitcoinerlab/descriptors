// Copyright (c) 2026 Jose-Luis Landabaso - https://bitcoinerlab.com
// Distributed under the MIT software license

// The shared test tsconfig uses legacy `moduleResolution: "node"`, which does
// not resolve package `exports` maps. Import the published declaration entry
// directly for strict type checking while loading the packages at runtime.
import type * as DmkModule from '@ledgerhq/device-management-kit/lib/types';
import type * as NodeHidDmkModule from '@ledgerhq/device-transport-kit-node-hid/lib/types';

export type DeviceManagementKit = DmkModule.DeviceManagementKit;
export type DiscoveredDevice = DmkModule.DiscoveredDevice;

export function loadDmk(): typeof DmkModule {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  return require('@ledgerhq/device-management-kit') as typeof DmkModule;
}

export function loadNodeHidDmk(): typeof NodeHidDmkModule {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  return require('@ledgerhq/device-transport-kit-node-hid') as typeof NodeHidDmkModule;
}
