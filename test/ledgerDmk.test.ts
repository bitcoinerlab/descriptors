// Copyright (c) 2026 Jose-Luis Landabaso - https://bitcoinerlab.com
// Distributed under the MIT software license

import * as ledgerBitcoinApi from '@ledgerhq/ledger-bitcoin';
import {
  loadDmk,
  loadNodeHidDmk,
  type DeviceManagementKit,
  type DiscoveredDevice
} from './helpers/dmk';
import { toHex } from 'uint8array-tools';
import { networks } from '../dist';
import {
  connect,
  getVersion,
  getXpub,
  type LedgerDeviceManagementKit,
  type LedgerDmkApduResponse,
  type Store
} from '../dist/ledger';

const NETWORK = networks.regtest;
const MASTER_FINGERPRINT_HEX = '73c5da0a';
const MASTER_FINGERPRINT_BYTES = Uint8Array.from([0x73, 0xc5, 0xda, 0x0a]);
const SAMPLE_XPUB =
  'tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M';

function encodeAppInfoPayload(name: string, version: string): Uint8Array {
  const nameBytes = Buffer.from(name, 'ascii');
  const versionBytes = Buffer.from(version, 'ascii');
  const flags = Uint8Array.from([0x00]);
  return Uint8Array.from([
    0x01,
    nameBytes.length,
    ...nameBytes,
    versionBytes.length,
    ...versionBytes,
    flags.length,
    ...flags
  ]);
}

function okResponse(
  data: Uint8Array = new Uint8Array(0)
): LedgerDmkApduResponse {
  return {
    data,
    statusCode: Uint8Array.from([0x90, 0x00])
  };
}

function createMockApduHandler({
  appName = 'Bitcoin Test',
  appVersion = '2.6.0',
  fingerprint = MASTER_FINGERPRINT_BYTES,
  xpub = SAMPLE_XPUB
}: {
  appName?: string;
  appVersion?: string;
  fingerprint?: Uint8Array;
  xpub?: string;
} = {}) {
  return jest.fn(
    async ({
      apdu
    }: {
      sessionId: string;
      apdu: Uint8Array;
      abortTimeout?: number;
    }): Promise<LedgerDmkApduResponse> => {
      const [cla, ins] = apdu;
      // BOLOS GET_APP_AND_VERSION
      if (cla === 0xb0 && ins === 0x01) {
        return okResponse(encodeAppInfoPayload(appName, appVersion));
      }
      // Bitcoin app GET_MASTER_FINGERPRINT
      if (cla === 0xe1 && ins === 0x05) {
        return okResponse(fingerprint);
      }
      // Bitcoin app GET_PUBKEY
      if (cla === 0xe1 && ins === 0x00) {
        return okResponse(Uint8Array.from(Buffer.from(xpub, 'ascii')));
      }
      return {
        data: new Uint8Array(0),
        statusCode: Uint8Array.from([0x6d, 0x00])
      };
    }
  );
}

describe('Ledger DMK connector', () => {
  test('connects with { dmk, device }, disables refresher, exchanges APDUs via real AppClient, and disconnects on close', async () => {
    const sendApdu = createMockApduHandler();
    const connectDmk = jest.fn(async () => 'dmk-session-1');
    const disconnectDmk = jest.fn(async () => undefined);
    const device = { id: 'ble-nano-x-1', transport: 'RN_BLE' };

    const dmk: LedgerDeviceManagementKit<typeof device> = {
      sendApdu,
      connect: connectDmk,
      disconnect: disconnectDmk
    };
    const store: Store = {};

    const session = await connect({
      driver: {
        dmk,
        device,
        bitcoinApi: ledgerBitcoinApi,
        app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
      },
      network: NETWORK,
      store
    });

    expect(connectDmk).toHaveBeenCalledTimes(1);
    expect(connectDmk).toHaveBeenCalledWith({
      device,
      sessionRefresherOptions: { isRefresherDisabled: true }
    });
    expect(store.masterFingerprint).toBe(MASTER_FINGERPRINT_HEX);

    // Verify exact APDU framing sent to DMK:
    // 1) assertLedgerApp -> b0 01 00 00 00
    // 2) getMasterFingerprint -> e1 05 00 01 00
    expect(toHex(sendApdu.mock.calls[0]![0].apdu)).toBe('b001000000');
    expect(toHex(sendApdu.mock.calls[1]![0].apdu)).toBe('e105000100');

    await expect(getVersion({ session })).resolves.toBe('2.6.0');
    await expect(getXpub({ originPath: "/84'/1'/0'", session })).resolves.toBe(
      SAMPLE_XPUB
    );

    // close() is idempotent and disconnects exactly once
    await session.close();
    await session.close();
    expect(disconnectDmk).toHaveBeenCalledTimes(1);
    expect(disconnectDmk).toHaveBeenCalledWith({ sessionId: 'dmk-session-1' });
  });

  test('auto-discovers first device via listenToAvailableDevices when device is omitted', async () => {
    const sendApdu = createMockApduHandler();
    const connectDmk = jest.fn(async () => 'dmk-auto-session');
    const disconnectDmk = jest.fn(async () => undefined);
    const unsubscribe = jest.fn();
    const discoveredDevice = { id: 'usb-nano-s-plus', transport: 'RN_HID' };

    const listenToAvailableDevices = jest.fn(
      (_args: { transport?: string }) => ({
        subscribe(observer: {
          next?: (devices: readonly (typeof discoveredDevice)[]) => void;
        }) {
          // Simulate initial empty scan result followed by discovered device
          setTimeout(() => observer.next?.([]), 5);
          setTimeout(() => observer.next?.([discoveredDevice]), 15);
          return { unsubscribe };
        }
      })
    );

    const dmk: LedgerDeviceManagementKit<typeof discoveredDevice> = {
      sendApdu,
      connect: connectDmk,
      disconnect: disconnectDmk,
      listenToAvailableDevices
    };

    const session = await connect({
      driver: {
        dmk,
        transportIdentifier: 'RN_HID',
        listenTimeout: 2000,
        bitcoinApi: ledgerBitcoinApi
      },
      network: NETWORK,
      store: {}
    });

    expect(listenToAvailableDevices).toHaveBeenCalledWith({
      transport: 'RN_HID'
    });
    expect(unsubscribe).toHaveBeenCalledTimes(1);
    expect(connectDmk).toHaveBeenCalledWith({
      device: discoveredDevice,
      sessionRefresherOptions: { isRefresherDisabled: true }
    });

    await session.close();
    expect(disconnectDmk).toHaveBeenCalledWith({
      sessionId: 'dmk-auto-session'
    });
  });

  test('handles synchronous device emission from listenToAvailableDevices', async () => {
    const sendApdu = createMockApduHandler();
    const unsubscribe = jest.fn();
    const device = { id: 'sync-device' };

    const dmk: LedgerDeviceManagementKit<typeof device> = {
      sendApdu,
      connect: jest.fn(async () => 'dmk-sync-session'),
      disconnect: jest.fn(async () => undefined),
      listenToAvailableDevices: () => ({
        subscribe(observer) {
          observer.next?.([device]);
          return { unsubscribe };
        }
      })
    };

    const session = await connect({
      driver: { dmk, bitcoinApi: ledgerBitcoinApi },
      network: NETWORK,
      store: {}
    });

    expect(unsubscribe).toHaveBeenCalledTimes(1);
    await session.close();
  });

  test('rejects on listenTimeout and when discovery completes without devices', async () => {
    const unsubscribe = jest.fn();
    const slowDmk: LedgerDeviceManagementKit<{ id: string }> = {
      sendApdu: createMockApduHandler(),
      connect: jest.fn(async () => 'never'),
      disconnect: jest.fn(async () => undefined),
      listenToAvailableDevices: () => ({
        subscribe() {
          return { unsubscribe };
        }
      })
    };

    await expect(
      connect({
        driver: {
          dmk: slowDmk,
          listenTimeout: 20,
          bitcoinApi: ledgerBitcoinApi
        },
        network: NETWORK,
        store: {}
      })
    ).rejects.toThrow('Timed out waiting for a Ledger device after 20ms');
    expect(unsubscribe).toHaveBeenCalledTimes(1);

    const emptyDmk: LedgerDeviceManagementKit<{ id: string }> = {
      sendApdu: createMockApduHandler(),
      connect: jest.fn(async () => 'never'),
      disconnect: jest.fn(async () => undefined),
      listenToAvailableDevices: () => ({
        subscribe(observer) {
          observer.next?.([]);
          observer.complete?.();
          return { unsubscribe: jest.fn() };
        }
      })
    };

    await expect(
      connect({
        driver: { dmk: emptyDmk, bitcoinApi: ledgerBitcoinApi },
        network: NETWORK,
        store: {}
      })
    ).rejects.toThrow('No Ledger device found');
  });

  test('attaches to pre-opened { dmk, sessionId }, pauses refresher, and preserves session on close by default', async () => {
    const sendApdu = createMockApduHandler();
    const disconnectDmk = jest.fn(async () => undefined);
    const reenableRefresher = jest.fn();
    const disableDeviceSessionRefresher = jest.fn(() => reenableRefresher);

    const session = await connect({
      driver: {
        dmk: {
          sendApdu,
          disconnect: disconnectDmk,
          disableDeviceSessionRefresher
        },
        sessionId: 'existing-session-42',
        bitcoinApi: ledgerBitcoinApi,
        app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
      },
      network: NETWORK,
      store: {}
    });

    expect(disableDeviceSessionRefresher).toHaveBeenCalledTimes(1);
    expect(disableDeviceSessionRefresher).toHaveBeenCalledWith({
      sessionId: 'existing-session-42',
      blockerId: expect.stringMatching(/^bitcoinerlab-descriptors-\d+$/)
    });
    expect(reenableRefresher).not.toHaveBeenCalled();

    await session.close();
    expect(reenableRefresher).toHaveBeenCalledTimes(1);
    expect(disconnectDmk).not.toHaveBeenCalled();
  });

  test('disconnects pre-opened sessionId on close when disconnectOnClose is true', async () => {
    const sendApdu = createMockApduHandler();
    const disconnectDmk = jest.fn(async () => undefined);
    const reenableRefresher = jest.fn();

    const session = await connect({
      driver: {
        dmk: {
          sendApdu,
          disconnect: disconnectDmk,
          disableDeviceSessionRefresher: () => reenableRefresher
        },
        sessionId: 'owned-session-99',
        disconnectOnClose: true,
        bitcoinApi: ledgerBitcoinApi
      },
      network: NETWORK,
      store: {}
    });

    await session.close();
    expect(disconnectDmk).toHaveBeenCalledTimes(1);
    expect(disconnectDmk).toHaveBeenCalledWith({
      sessionId: 'owned-session-99'
    });
    expect(reenableRefresher).not.toHaveBeenCalled();
  });

  test('cleans up DMK session or refresher when validation fails during connect', async () => {
    // 1) Managed DMK disconnects on wrong app
    const wrongAppSend = createMockApduHandler({ appName: 'BOLOS' });
    const disconnectManaged = jest.fn(async () => undefined);

    await expect(
      connect({
        driver: {
          dmk: {
            sendApdu: wrongAppSend,
            connect: jest.fn(async () => 'bad-app-session'),
            disconnect: disconnectManaged
          },
          device: { id: 'dev-1' },
          bitcoinApi: ledgerBitcoinApi,
          app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
        },
        network: NETWORK,
        store: {}
      })
    ).rejects.toThrow('Open the Bitcoin Test app and try again');
    expect(disconnectManaged).toHaveBeenCalledWith({
      sessionId: 'bad-app-session'
    });

    // 2) Pre-opened session re-enables refresher without disconnecting on fingerprint mismatch
    const reenable = jest.fn();
    const disconnectExisting = jest.fn(async () => undefined);
    await expect(
      connect({
        driver: {
          dmk: {
            sendApdu: createMockApduHandler(),
            disconnect: disconnectExisting,
            disableDeviceSessionRefresher: () => reenable
          },
          sessionId: 'existing-mismatch',
          bitcoinApi: ledgerBitcoinApi
        },
        network: NETWORK,
        store: { masterFingerprint: 'deadbeef' }
      })
    ).rejects.toThrow('does not match store fingerprint deadbeef');
    expect(reenable).toHaveBeenCalledTimes(1);
    expect(disconnectExisting).not.toHaveBeenCalled();
  });

  test('throws TransportStatusError with numeric statusCode on non-OK APDU status', async () => {
    const sendApdu = jest.fn(async () => ({
      data: new Uint8Array(0),
      statusCode: Uint8Array.from([0x69, 0x85])
    }));

    let thrown: unknown;
    try {
      await connect({
        driver: {
          dmk: { sendApdu },
          sessionId: 'status-test',
          bitcoinApi: ledgerBitcoinApi
        },
        network: NETWORK,
        store: {}
      });
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).name).toBe('TransportStatusError');
    expect((thrown as Error & { statusCode?: number }).statusCode).toBe(0x6985);
  });

  test('supports 0xe000 SW_INTERRUPTED_EXECUTION continuation loops through AppClient', async () => {
    const sendApdu = jest.fn(
      async ({
        apdu
      }: {
        sessionId: string;
        apdu: Uint8Array;
      }): Promise<LedgerDmkApduResponse> => {
        const [cla, ins] = apdu;
        if (cla === 0xe1 && ins === 0x05) {
          return okResponse(MASTER_FINGERPRINT_BYTES);
        }
        // Simulate interrupted execution returning 0xe000 followed by 0x9000
        if (cla === 0xe1 && ins === 0x00) {
          return {
            data: Uint8Array.from([0x01]),
            statusCode: Uint8Array.from([0xe0, 0x00])
          };
        }
        return okResponse(Uint8Array.from(Buffer.from(SAMPLE_XPUB, 'ascii')));
      }
    );

    const session = await connect({
      driver: {
        dmk: { sendApdu },
        sessionId: 'interrupted-test',
        bitcoinApi: ledgerBitcoinApi
      },
      network: NETWORK,
      store: {}
    });

    // AppClient.getExtendedPubkey calls makeRequest without a cci callback, so
    // seeing 0xe000 proves our DMK bridge allowed 0xe000 in statusList and
    // returned a Buffer where AppClient called response.readUInt16BE().
    await expect(
      getXpub({ originPath: "/84'/1'/0'", session })
    ).rejects.toThrow('Unexpected SW_INTERRUPTED_EXECUTION');
    await session.close();
  });

  test('rejects invalid driver combinations and keeps classic driver.transport working', async () => {
    const classicClose = jest.fn(async () => undefined);
    const classicTransport = {
      send: jest.fn(async (cla: number, ins: number) => {
        if (cla === 0xb0 && ins === 0x01) {
          return Buffer.concat([
            Buffer.from(encodeAppInfoPayload('Bitcoin Test', '2.6.0')),
            Buffer.from([0x90, 0x00])
          ]);
        }
        if (cla === 0xe1 && ins === 0x05) {
          return Buffer.concat([
            Buffer.from(MASTER_FINGERPRINT_BYTES),
            Buffer.from([0x90, 0x00])
          ]);
        }
        throw new Error(`Unexpected APDU ${cla}:${ins}`);
      }),
      close: classicClose
    };
    const classicModule = {
      default: {
        create: jest.fn(async () => classicTransport),
        open: jest.fn(async () => classicTransport)
      }
    };

    const session = await connect({
      driver: {
        transport: classicModule,
        bitcoinApi: ledgerBitcoinApi as unknown as Parameters<
          typeof connect
        >[0]['driver']['bitcoinApi'],
        app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
      },
      network: NETWORK,
      store: {}
    });
    expect(session.store.masterFingerprint).toBe(MASTER_FINGERPRINT_HEX);
    await session.close();
    expect(classicClose).toHaveBeenCalledTimes(1);

    await expect(
      connect({
        driver: {
          transport: classicModule,
          dmk: { sendApdu: createMockApduHandler() },
          bitcoinApi: ledgerBitcoinApi
        } as unknown as Parameters<typeof connect>[0]['driver'],
        network: NETWORK,
        store: {}
      })
    ).rejects.toThrow('cannot specify both transport and dmk');

    await expect(
      connect({
        driver: {
          dmk: { sendApdu: createMockApduHandler() },
          sessionId: 'abc',
          device: { id: 'dev' },
          bitcoinApi: ledgerBitcoinApi
        } as unknown as Parameters<typeof connect>[0]['driver'],
        network: NETWORK,
        store: {}
      })
    ).rejects.toThrow('cannot specify both sessionId and device');
  });

  test('runs end-to-end against real @ledgerhq/device-management-kit and type-checks without casts', async () => {
    const {
      ApduResponse,
      DeviceManagementKitBuilder,
      DeviceModelId,
      TransportConnectedDevice
    } = loadDmk();
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { firstValueFrom, of } = require('rxjs') as typeof import('rxjs');
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { Right } = require('purify-ts') as {
      Right: <T>(value: T) => unknown;
    };

    const mockApdu = createMockApduHandler();
    const disconnectedIds: string[] = [];
    const transportId = 'IN_MEMORY_TEST';

    const dmk: DeviceManagementKit = new DeviceManagementKitBuilder()
      .addTransport(({ deviceModelDataSource }) => {
        const deviceModel =
          deviceModelDataSource
            .getAllDeviceModels()
            .find(model => model.id === DeviceModelId.NANO_X) ??
          deviceModelDataSource.getAllDeviceModels()[0]!;
        const discovered = {
          id: 'in-memory-nano-x',
          deviceModel,
          transport: transportId,
          name: 'Nano X Test'
        };
        return {
          getIdentifier: () => transportId,
          isSupported: () => true,
          startDiscovering: () => of(discovered),
          stopDiscovering: () => undefined,
          listenToAvailableDevices: () => of([discovered]),
          connect: async ({ deviceId }) =>
            Right(
              new TransportConnectedDevice({
                id: deviceId,
                deviceModel,
                type: 'USB',
                transport: transportId,
                sendApdu: async (apdu: Uint8Array) => {
                  const res = await mockApdu({ sessionId: deviceId, apdu });
                  return Right(
                    new ApduResponse({
                      data: res.data,
                      statusCode: res.statusCode
                    })
                  ) as never;
                }
              })
            ) as never,
          disconnect: async ({ connectedDevice }) => {
            disconnectedIds.push(connectedDevice.id);
            return Right(undefined) as never;
          }
        };
      })
      .build();

    // 1) Real DMK managed flow: auto-discover -> connect(isRefresherDisabled) -> AppClient -> disconnect
    const managedStore: Store = {};
    const managedSession = await connect({
      driver: {
        dmk,
        bitcoinApi: ledgerBitcoinApi,
        listenTimeout: 2000,
        app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
      },
      network: NETWORK,
      store: managedStore
    });
    expect(managedStore.masterFingerprint).toBe(MASTER_FINGERPRINT_HEX);
    await expect(getVersion({ session: managedSession })).resolves.toBe(
      '2.6.0'
    );
    await expect(
      getXpub({ originPath: "/84'/1'/0'", session: managedSession })
    ).resolves.toBe(SAMPLE_XPUB);
    await managedSession.close();
    expect(disconnectedIds).toEqual(['in-memory-nano-x']);

    // 2) Real DMK pre-opened sessionId flow: pauses real DMK refresher and keeps session open on close
    const [realDevice] = await firstValueFrom(dmk.listenToAvailableDevices({}));
    const rawSessionId = await dmk.connect({
      device: realDevice!,
      sessionRefresherOptions: { isRefresherDisabled: false }
    });
    const attachedSession = await connect({
      driver: {
        dmk,
        sessionId: rawSessionId,
        bitcoinApi: ledgerBitcoinApi,
        app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
      },
      network: NETWORK,
      store: {}
    });
    expect(attachedSession.store.masterFingerprint).toBe(
      MASTER_FINGERPRINT_HEX
    );
    await attachedSession.close();
    // Pre-opened session stays connected until the caller disconnects it
    expect(disconnectedIds).toEqual(['in-memory-nano-x']);
    await dmk.disconnect({ sessionId: rawSessionId });
    expect(disconnectedIds).toEqual(['in-memory-nano-x', 'in-memory-nano-x']);
    dmk.close();

    // Compile-time verification only: never executes a physical connection.
    const classicTypeCheck = () =>
      connect({
        driver: {
          transport: import('@ledgerhq/hw-transport-node-hid'),
          bitcoinApi: import('@ledgerhq/ledger-bitcoin'),
          app: { name: 'Bitcoin', minVersion: '2.1.0' }
        },
        network: NETWORK,
        store: {}
      });
    const realDmkNodeHidTypeCheck = () => {
      const { nodeHidTransportFactory } = loadNodeHidDmk();
      const nodeDmk: DeviceManagementKit = new DeviceManagementKitBuilder()
        .addTransport(nodeHidTransportFactory)
        .build();
      return connect({
        driver: {
          dmk: nodeDmk,
          listenTimeout: 5000,
          bitcoinApi: import('@ledgerhq/ledger-bitcoin'),
          app: { name: 'Bitcoin', minVersion: '2.1.0' }
        },
        network: NETWORK,
        store: {}
      });
    };
    const realDmkDeviceTypeCheck = (
      dmkInstance: DeviceManagementKit,
      device: DiscoveredDevice
    ) =>
      connect({
        driver: {
          dmk: dmkInstance,
          device,
          bitcoinApi: import('@ledgerhq/ledger-bitcoin'),
          app: { name: 'Bitcoin', minVersion: '2.1.0' }
        },
        network: NETWORK,
        store: {}
      });

    expect(typeof classicTypeCheck).toBe('function');
    expect(typeof realDmkNodeHidTypeCheck).toBe('function');
    expect(typeof realDmkDeviceTypeCheck).toBe('function');
  });
});
