// Copyright (c) 2026 Jose-Luis Landabaso - https://bitcoinerlab.com
// Distributed under the MIT software license

import type { Network } from '../networks';
import { assertLedgerApp } from './client';
import type {
  LedgerBitcoinApi,
  LedgerDeviceManagementKit,
  LedgerDmkSubscription,
  LedgerSession,
  LedgerStore,
  LedgerTransport
} from './types';

type LedgerTransportModule<TDevice, TTransport extends LedgerTransport> = {
  default: {
    create(openTimeout?: number, listenTimeout?: number): Promise<TTransport>;
    open(device: TDevice, openTimeout?: number): Promise<TTransport>;
  };
};

type LedgerAppRequirement = {
  name: string;
  minVersion: string;
};

type LedgerClassicDriver<TDevice, TTransport extends LedgerTransport> = {
  /** Imported classic Ledger transport module, or its import promise. */
  transport:
    | LedgerTransportModule<TDevice, TTransport>
    | Promise<LedgerTransportModule<TDevice, TTransport>>;
  /** Imported `@ledgerhq/ledger-bitcoin` module, or its import promise. */
  bitcoinApi:
    | LedgerBitcoinApi<TTransport>
    | Promise<LedgerBitcoinApi<TTransport>>;
  /** Device descriptor returned by the transport's discovery API. */
  device?: TDevice;
  /** Timeout passed to the transport while opening a device. */
  openTimeout?: number;
  /** Timeout passed to automatic transport discovery. */
  listenTimeout?: number;
  /** Optional Ledger app name and minimum version check. */
  app?: LedgerAppRequirement;
  dmk?: undefined;
  sessionId?: undefined;
};

type LedgerDmkManagedDriver<TDevice, TTransport extends LedgerTransport> = {
  /** App-owned `@ledgerhq/device-management-kit` instance. */
  dmk: LedgerDeviceManagementKit<TDevice>;
  /** Imported `@ledgerhq/ledger-bitcoin` module, or its import promise. */
  bitcoinApi:
    | LedgerBitcoinApi<TTransport>
    | Promise<LedgerBitcoinApi<TTransport>>;
  /**
   * Discovered device returned by `dmk.listenToAvailableDevices(...)`.
   * When omitted, `connect(...)` listens for the first available device.
   */
  device?: TDevice;
  /**
   * Optional DMK transport identifier forwarded to
   * `dmk.listenToAvailableDevices({ transport })` when `device` is omitted.
   */
  transportIdentifier?: string;
  /** Timeout in milliseconds while waiting for a device when `device` is omitted. */
  listenTimeout?: number;
  /** Optional Ledger app name and minimum version check. */
  app?: LedgerAppRequirement;
  sessionId?: undefined;
  transport?: undefined;
};

type LedgerDmkSessionDriver<TTransport extends LedgerTransport> = {
  /** App-owned `@ledgerhq/device-management-kit` instance. */
  dmk: Pick<
    LedgerDeviceManagementKit,
    'sendApdu' | 'disconnect' | 'disableDeviceSessionRefresher'
  >;
  /** Already-open DMK session id returned by `dmk.connect(...)`. */
  sessionId: string;
  /** Imported `@ledgerhq/ledger-bitcoin` module, or its import promise. */
  bitcoinApi:
    | LedgerBitcoinApi<TTransport>
    | Promise<LedgerBitcoinApi<TTransport>>;
  /**
   * Whether `session.close()` should call `dmk.disconnect({ sessionId })`.
   * Defaults to `false` because the caller owns the pre-opened DMK session.
   */
  disconnectOnClose?: boolean;
  /** Optional Ledger app name and minimum version check. */
  app?: LedgerAppRequirement;
  device?: undefined;
  transport?: undefined;
};

export type LedgerDriver<
  TDevice = unknown,
  TTransport extends LedgerTransport = LedgerTransport
> =
  | LedgerClassicDriver<TDevice, TTransport>
  | LedgerDmkManagedDriver<TDevice, TTransport>
  | LedgerDmkSessionDriver<TTransport>;

type BufferConstructorLike = {
  from(
    arrayBuffer: ArrayBufferLike,
    byteOffset?: number,
    length?: number
  ): Uint8Array;
};

let dmkRefresherBlockerSeq = 0;

function createTransportStatusError(
  statusCode: number
): Error & { statusCode: number } {
  const hex = statusCode.toString(16).padStart(4, '0');
  const error = new Error(`Ledger device: status 0x${hex}`) as Error & {
    statusCode: number;
  };
  error.name = 'TransportStatusError';
  error.statusCode = statusCode;
  return error;
}

function createDmkTransport({
  dmk,
  sessionId,
  close
}: {
  dmk: Pick<LedgerDeviceManagementKit, 'sendApdu'>;
  sessionId: string;
  close: () => Promise<void>;
}): LedgerTransport {
  return {
    async send(
      cla: number,
      ins: number,
      p1: number,
      p2: number,
      data: Uint8Array = new Uint8Array(0),
      statusList: readonly number[] = [0x9000],
      options?: { abortTimeoutMs?: number }
    ): Promise<Uint8Array> {
      if (data.length >= 256)
        throw new Error(
          `APDU data length exceeds 255 bytes limit. Got: ${data.length}`
        );

      const apdu = new Uint8Array(5 + data.length);
      apdu[0] = cla;
      apdu[1] = ins;
      apdu[2] = p1;
      apdu[3] = p2;
      apdu[4] = data.length;
      apdu.set(data, 5);

      const response = await dmk.sendApdu({
        sessionId,
        apdu,
        ...(options?.abortTimeoutMs !== undefined
          ? { abortTimeout: options.abortTimeoutMs }
          : {})
      });

      if (
        !(response.data instanceof Uint8Array) ||
        !(response.statusCode instanceof Uint8Array) ||
        response.statusCode.length !== 2
      )
        throw new Error(`Ledger DMK returned an invalid APDU response`);

      const sw = (response.statusCode[0]! << 8) | response.statusCode[1]!;
      if (!statusList.includes(sw)) throw createTransportStatusError(sw);

      const combined = new Uint8Array(response.data.length + 2);
      combined.set(response.data, 0);
      combined.set(response.statusCode, response.data.length);

      // @ledgerhq/ledger-bitcoin AppClient expects Buffer methods such as
      // readUInt16BE() and toString('ascii') on transport.send() responses.
      const BufferCtor = (globalThis as { Buffer?: BufferConstructorLike })
        .Buffer;
      return BufferCtor
        ? BufferCtor.from(
            combined.buffer,
            combined.byteOffset,
            combined.byteLength
          )
        : combined;
    },
    close
  };
}

function discoverFirstDmkDevice<TDevice>({
  dmk,
  transportIdentifier,
  listenTimeout
}: {
  dmk: LedgerDeviceManagementKit<TDevice>;
  transportIdentifier?: string;
  listenTimeout?: number;
}): Promise<TDevice> {
  const listenToAvailableDevices = dmk.listenToAvailableDevices;
  if (typeof listenToAvailableDevices !== 'function')
    throw new Error(
      `Ledger DMK driver must expose listenToAvailableDevices() when device is omitted`
    );
  if (
    listenTimeout !== undefined &&
    (!Number.isFinite(listenTimeout) || listenTimeout <= 0)
  )
    throw new Error(`Ledger DMK listenTimeout must be a positive number`);

  return new Promise<TDevice>((resolve, reject) => {
    let settled = false;
    let subscription: LedgerDmkSubscription | undefined;
    let pendingUnsubscribe = false;
    let timeoutId: ReturnType<typeof setTimeout> | undefined;

    const cleanup = () => {
      if (timeoutId !== undefined) {
        clearTimeout(timeoutId);
        timeoutId = undefined;
      }
      if (subscription) subscription.unsubscribe();
      else pendingUnsubscribe = true;
    };

    const finishResolve = (device: TDevice) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(device);
    };

    const finishReject = (error: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };

    if (listenTimeout !== undefined) {
      timeoutId = setTimeout(() => {
        finishReject(
          new Error(
            `Timed out waiting for a Ledger device after ${listenTimeout}ms`
          )
        );
      }, listenTimeout);
    }

    try {
      subscription = listenToAvailableDevices
        .call(
          dmk,
          transportIdentifier !== undefined
            ? { transport: transportIdentifier }
            : {}
        )
        .subscribe({
          next: devices => {
            const firstDevice = devices[0];
            if (firstDevice !== undefined) finishResolve(firstDevice);
          },
          error: error => finishReject(error),
          complete: () => finishReject(new Error(`No Ledger device found`))
        });
      if (pendingUnsubscribe) subscription.unsubscribe();
    } catch (error) {
      finishReject(error);
    }
  });
}

function assertBitcoinApi(
  bitcoinApi: LedgerBitcoinApi<never>
): asserts bitcoinApi is LedgerBitcoinApi<never> {
  if (
    typeof bitcoinApi.AppClient !== 'function' ||
    typeof bitcoinApi.WalletPolicy !== 'function' ||
    typeof bitcoinApi.DefaultWalletPolicy !== 'function'
  )
    throw new Error(`Ledger bitcoinApi is missing required constructors`);
}

async function openClassicTransport<
  TDevice,
  TTransport extends LedgerTransport
>(
  driver: LedgerClassicDriver<TDevice, TTransport>
): Promise<{
  transport: TTransport;
  bitcoinApi: LedgerBitcoinApi<TTransport>;
}> {
  const [transportModule, bitcoinApi] = await Promise.all([
    driver.transport,
    driver.bitcoinApi
  ]);
  const Transport = transportModule.default;
  if (!Transport)
    throw new Error(`Ledger driver must have a default transport export`);
  assertBitcoinApi(bitcoinApi as LedgerBitcoinApi<never>);

  const transport =
    driver.device === undefined
      ? driver.listenTimeout !== undefined
        ? await Transport.create(
            driver.openTimeout ?? 3000,
            driver.listenTimeout
          )
        : driver.openTimeout !== undefined
          ? await Transport.create(driver.openTimeout)
          : await Transport.create()
      : driver.openTimeout !== undefined
        ? await Transport.open(driver.device, driver.openTimeout)
        : await Transport.open(driver.device);

  if (typeof transport.close !== 'function')
    throw new Error(`Ledger transport must have a close method`);

  return { transport, bitcoinApi };
}

async function openDmkTransport<TDevice, TTransport extends LedgerTransport>(
  driver:
    | LedgerDmkManagedDriver<TDevice, TTransport>
    | LedgerDmkSessionDriver<TTransport>
): Promise<{
  transport: LedgerTransport;
  bitcoinApi: LedgerBitcoinApi<TTransport>;
}> {
  const bitcoinApi = await driver.bitcoinApi;
  assertBitcoinApi(bitcoinApi as LedgerBitcoinApi<never>);

  if (!driver.dmk || typeof driver.dmk.sendApdu !== 'function')
    throw new Error(`Ledger DMK driver must provide a dmk with sendApdu()`);

  if (driver.sessionId !== undefined) {
    const { dmk, sessionId } = driver;
    if ('device' in driver && driver.device !== undefined)
      throw new Error(
        `Ledger DMK driver cannot specify both sessionId and device`
      );
    if (typeof sessionId !== 'string' || sessionId.length === 0)
      throw new Error(`Ledger DMK sessionId must be a non-empty string`);

    const disconnectOnClose = driver.disconnectOnClose === true;
    if (disconnectOnClose && typeof dmk.disconnect !== 'function')
      throw new Error(
        `Ledger DMK driver must expose disconnect() when disconnectOnClose is true`
      );

    const reenableRefresher =
      typeof dmk.disableDeviceSessionRefresher === 'function'
        ? dmk.disableDeviceSessionRefresher({
            sessionId,
            blockerId: `bitcoinerlab-descriptors-${++dmkRefresherBlockerSeq}`
          })
        : undefined;

    const transport = createDmkTransport({
      dmk,
      sessionId,
      close: async () => {
        if (disconnectOnClose) {
          await dmk.disconnect!({ sessionId });
          return;
        }
        try {
          reenableRefresher?.();
        } catch {
          // Ignore refresher cleanup errors if the caller closed the DMK session.
        }
      }
    });
    return { transport, bitcoinApi };
  }

  const { dmk } = driver;
  if (typeof dmk.connect !== 'function')
    throw new Error(
      `Ledger DMK driver must expose connect() when sessionId is omitted`
    );
  if (typeof dmk.disconnect !== 'function')
    throw new Error(
      `Ledger DMK driver must expose disconnect() when sessionId is omitted`
    );

  const device =
    driver.device !== undefined
      ? driver.device
      : await discoverFirstDmkDevice({
          dmk,
          ...(driver.transportIdentifier !== undefined
            ? { transportIdentifier: driver.transportIdentifier }
            : {}),
          ...(driver.listenTimeout !== undefined
            ? { listenTimeout: driver.listenTimeout }
            : {})
        });

  // Disable DMK's background session refresher so polling APDUs do not
  // interleave with interactive Bitcoin app commands such as signPsbt().
  const sessionId = await dmk.connect({
    device,
    sessionRefresherOptions: { isRefresherDisabled: true }
  });

  const transport = createDmkTransport({
    dmk,
    sessionId,
    close: () => dmk.disconnect!({ sessionId })
  });
  return { transport, bitcoinApi };
}

/**
 * Opens a Ledger connection supplied by the application and builds a session.
 *
 * Supports both:
 * - **Classic `@ledgerhq/hw-transport-*` modules** via `driver.transport` and
 *   `driver.bitcoinApi` (pass literal imports so Metro and other bundlers see
 *   both dependencies).
 * - **Ledger Device Management Kit (DMK)** via `driver.dmk` and
 *   `driver.bitcoinApi`, either by letting `connect(...)` open and close a DMK
 *   session (`device` optional, auto-discovered via `listenToAvailableDevices`
 *   when omitted) or by attaching to an already-open `sessionId`.
 *
 * Always call `session.close()` when finished. For classic transports and
 * DMK connections opened by `connect(...)`, `session.close()` closes or
 * disconnects the underlying device connection. When passing an already-open
 * DMK `sessionId`, `session.close()` re-enables DMK's session refresher
 * without disconnecting unless `disconnectOnClose: true` is set.
 */
export async function connect<
  TDevice = unknown,
  TTransport extends LedgerTransport = LedgerTransport
>({
  driver,
  network,
  store
}: {
  /** Everything specific to the selected Ledger transport/DMK and Bitcoin API. */
  driver: LedgerDriver<TDevice, TTransport>;
  /** Bitcoin network used for descriptors and policies. */
  network: Network;
  /** App-owned JSON store for cached keys and Ledger policy receipts. */
  store: LedgerStore;
}): Promise<LedgerSession> {
  const hasTransport = 'transport' in driver && driver.transport !== undefined;
  const hasDmk = 'dmk' in driver && driver.dmk !== undefined;
  if (hasTransport && hasDmk)
    throw new Error(`Ledger driver cannot specify both transport and dmk`);
  if (!hasTransport && !hasDmk)
    throw new Error(`Ledger driver must specify either transport or dmk`);

  const { transport, bitcoinApi } = hasDmk
    ? await openDmkTransport(
        driver as
          | LedgerDmkManagedDriver<TDevice, TTransport>
          | LedgerDmkSessionDriver<TTransport>
      )
    : await openClassicTransport(
        driver as LedgerClassicDriver<TDevice, TTransport>
      );

  try {
    if (driver.app)
      await assertLedgerApp({
        transport,
        name: driver.app.name,
        minVersion: driver.app.minVersion
      });

    const client = new bitcoinApi.AppClient(transport as never);
    const masterFingerprint = (
      await client.getMasterFingerprint()
    ).toLowerCase();
    if (!/^[0-9a-f]{8}$/.test(masterFingerprint))
      throw new Error(`Ledger returned an invalid master fingerprint`);
    if (
      store.masterFingerprint !== undefined &&
      store.masterFingerprint.toLowerCase() !== masterFingerprint
    )
      throw new Error(
        `Connected Ledger fingerprint ${masterFingerprint} does not match store fingerprint ${store.masterFingerprint}`
      );
    store.masterFingerprint = masterFingerprint;

    let closing: Promise<void> | undefined;
    return {
      client,
      bitcoinApi,
      network,
      store,
      close: () => {
        closing ??= Promise.resolve().then(() => transport.close());
        return closing;
      }
    };
  } catch (error) {
    try {
      await transport.close();
    } catch {
      // Keep the connection or validation error that caused cleanup.
    }
    throw error;
  }
}
