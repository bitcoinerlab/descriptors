// Copyright (c) 2026 Jose-Luis Landabaso - https://bitcoinerlab.com
// Distributed under the MIT software license

import * as ecc from '@bitcoinerlab/secp256k1';
import * as btc from '@scure/btc-signer';
import { base64 } from '@scure/base';
import { Psbt, Transaction as BitcoinjsTransaction } from 'bitcoinjs-lib';
import { compare, toHex } from 'uint8array-tools';
import { DescriptorsFactory, keyExpressionBIP32, networks } from '../dist';
import { createBitcoinjsLib } from '../dist/bitcoinjs';
import { createScureLib } from '../dist/scure';
import { createMasterNode } from './helpers/keys';
import { createPsbt, isScurePsbt, psbtToBase64 } from './helpers/psbt';

const NETWORK = networks.regtest;
const isScure = process.env['BITCOIN_LIB'] === 'scure';
const { Output } = DescriptorsFactory(
  isScure ? createScureLib() : createBitcoinjsLib(ecc)
);

const MNEMONIC_A =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const MNEMONIC_B = 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong';
const RAW_PUBKEY_HEX =
  '03c6e26fdf91debe78458853f1ba08d8de71b7672a099e1be5b6204dab83c046e5';

const masterA = createMasterNode(MNEMONIC_A, NETWORK, isScure);
const masterB = createMasterNode(MNEMONIC_B, NETWORK, isScure);

function createFundedPsbt(strictScure = false) {
  const fundingKey = keyExpressionBIP32({
    masterNode: masterA,
    originPath: "/84'/1'/0'",
    change: 0,
    index: 0
  });
  const fundingOutput = new Output({
    descriptor: `wpkh(${fundingKey})`,
    network: NETWORK
  });
  const fundingTx = new BitcoinjsTransaction();
  fundingTx.addInput(new Uint8Array(32).fill(1), 0xffffffff);
  fundingTx.addOutput(fundingOutput.getScriptPubKey(), 200_000n);

  const psbt = strictScure
    ? isScure
      ? new btc.Transaction()
      : new Psbt({ network: NETWORK })
    : createPsbt(isScure, NETWORK);

  fundingOutput.updatePsbtAsInput({
    psbt,
    txHex: fundingTx.toHex(),
    vout: 0
  });

  return psbt;
}

function decodePsbtOutput(psbt: Psbt | btc.Transaction, index: number) {
  // Always decode through bitcoinjs-lib Psbt so assertions verify canonical
  // BIP 174 / BIP 371 wire serialization for both bitcoinjs and Scure backends.
  const decoded = Psbt.fromBase64(psbtToBase64(psbt));
  const output = decoded.data.outputs[index];
  if (!output) throw new Error(`Missing PSBT output ${index}`);
  return output;
}

describe('Output.updatePsbtAsOutput metadata', () => {
  test('omits metadata by default and when includeMetadata is false', () => {
    const wpkhKey = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/84'/1'/0'",
      change: 1,
      index: 0
    });
    const trKey = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/86'/1'/0'",
      change: 1,
      index: 0
    });
    const leafKey = keyExpressionBIP32({
      masterNode: masterB,
      originPath: "/86'/1'/0'",
      change: 0,
      index: 0
    });

    const wpkhOutput = new Output({
      descriptor: `wpkh(${wpkhKey})`,
      network: NETWORK
    });
    const trTreeOutput = new Output({
      descriptor: `tr(${trKey},pk(${leafKey}))`,
      network: NETWORK
    });

    const psbt = createFundedPsbt();
    wpkhOutput.updatePsbtAsOutput({ psbt, value: 10_000n });
    wpkhOutput.updatePsbtAsOutput({
      psbt,
      value: 11_000n,
      includeMetadata: false
    });
    trTreeOutput.updatePsbtAsOutput({ psbt, value: 12_000n });

    for (let i = 0; i < 3; i++) {
      const out = decodePsbtOutput(psbt, i);
      expect(out.bip32Derivation).toBeUndefined();
      expect(out.redeemScript).toBeUndefined();
      expect(out.witnessScript).toBeUndefined();
      expect(out.tapInternalKey).toBeUndefined();
      expect(out.tapTree).toBeUndefined();
      expect(out.tapBip32Derivation).toBeUndefined();
    }
  });

  test('attaches BIP 174 metadata for pkh, wpkh, sh(wpkh), wsh and sh(wsh)', () => {
    const pkhKey = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/44'/1'/0'",
      change: 1,
      index: 2
    });
    const wpkhKey = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/84'/1'/0'",
      change: 1,
      index: 3
    });
    const shWpkhKey = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/49'/1'/0'",
      change: 1,
      index: 4
    });
    const multiKeyA = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/48'/1'/0'/2'",
      change: 1,
      index: 5
    });
    const multiKeyB = keyExpressionBIP32({
      masterNode: masterB,
      originPath: "/48'/1'/0'/2'",
      change: 1,
      index: 5
    });

    const pkhOut = new Output({
      descriptor: `pkh(${pkhKey})`,
      network: NETWORK
    });
    const wpkhOut = new Output({
      descriptor: `wpkh(${wpkhKey})`,
      network: NETWORK
    });
    const shWpkhOut = new Output({
      descriptor: `sh(wpkh(${shWpkhKey}))`,
      network: NETWORK
    });
    const wshOut = new Output({
      descriptor: `wsh(sortedmulti(2,${multiKeyA},${multiKeyB}))`,
      network: NETWORK
    });
    const shWshOut = new Output({
      descriptor: `sh(wsh(and_v(v:pk(${multiKeyA}),older(10))))`,
      network: NETWORK
    });

    // Use strict Transaction (no disableScriptCheck) on Scure to ensure
    // checkScript validates redeemScript and witnessScript against scriptPubKey.
    const psbt = createFundedPsbt(true);
    pkhOut.updatePsbtAsOutput({ psbt, value: 1_000n, includeMetadata: true });
    wpkhOut.updatePsbtAsOutput({ psbt, value: 2_000n, includeMetadata: true });
    shWpkhOut.updatePsbtAsOutput({
      psbt,
      value: 3_000n,
      includeMetadata: true
    });
    wshOut.updatePsbtAsOutput({ psbt, value: 4_000n, includeMetadata: true });
    shWshOut.updatePsbtAsOutput({ psbt, value: 5_000n, includeMetadata: true });

    const decodedPkh = decodePsbtOutput(psbt, 0);
    expect(decodedPkh.bip32Derivation).toHaveLength(1);
    expect(decodedPkh.bip32Derivation?.[0]?.path).toBe("m/44'/1'/0'/1/2");
    expect(decodedPkh.redeemScript).toBeUndefined();
    expect(decodedPkh.witnessScript).toBeUndefined();

    const decodedWpkh = decodePsbtOutput(psbt, 1);
    expect(decodedWpkh.bip32Derivation).toHaveLength(1);
    expect(decodedWpkh.bip32Derivation?.[0]?.path).toBe("m/84'/1'/0'/1/3");
    expect(
      compare(
        decodedWpkh.bip32Derivation![0]!.pubkey,
        wpkhOut.expand().expansionMap!['@0']!.pubkey!
      )
    ).toBe(0);
    expect(decodedWpkh.redeemScript).toBeUndefined();
    expect(decodedWpkh.witnessScript).toBeUndefined();

    const decodedShWpkh = decodePsbtOutput(psbt, 2);
    expect(decodedShWpkh.bip32Derivation).toHaveLength(1);
    expect(decodedShWpkh.bip32Derivation?.[0]?.path).toBe("m/49'/1'/0'/1/4");
    expect(
      compare(decodedShWpkh.redeemScript!, shWpkhOut.getRedeemScript()!)
    ).toBe(0);
    expect(decodedShWpkh.witnessScript).toBeUndefined();

    const decodedWsh = decodePsbtOutput(psbt, 3);
    expect(decodedWsh.bip32Derivation).toHaveLength(2);
    expect(decodedWsh.bip32Derivation?.map(entry => entry.path)).toEqual([
      "m/48'/1'/0'/2'/1/5",
      "m/48'/1'/0'/2'/1/5"
    ]);
    expect(compare(decodedWsh.witnessScript!, wshOut.getWitnessScript()!)).toBe(
      0
    );
    expect(decodedWsh.redeemScript).toBeUndefined();

    const decodedShWsh = decodePsbtOutput(psbt, 4);
    expect(decodedShWsh.bip32Derivation).toHaveLength(1);
    expect(decodedShWsh.bip32Derivation?.[0]?.path).toBe("m/48'/1'/0'/2'/1/5");
    expect(
      compare(decodedShWsh.redeemScript!, shWshOut.getRedeemScript()!)
    ).toBe(0);
    expect(
      compare(decodedShWsh.witnessScript!, shWshOut.getWitnessScript()!)
    ).toBe(0);

    // Also verify Scure can decode the serialized PSBT back without errors.
    const scureRoundTrip = btc.Transaction.fromPSBT(
      base64.decode(psbtToBase64(psbt))
    );
    expect(scureRoundTrip.outputsLength).toBe(5);
    expect(scureRoundTrip.getOutput(1).bip32Derivation).toHaveLength(1);
    expect(scureRoundTrip.getOutput(3).witnessScript).toBeDefined();
  });

  test('attaches BIP 371 metadata for Taproot key-path and script-tree outputs', () => {
    const internalKey = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/86'/1'/0'",
      change: 1,
      index: 0
    });
    const leafKey1 = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/86'/1'/0'",
      change: 1,
      index: 1
    });
    const leafKey2 = keyExpressionBIP32({
      masterNode: masterB,
      originPath: "/86'/1'/0'",
      change: 1,
      index: 2
    });
    const leafKey3 = keyExpressionBIP32({
      masterNode: masterB,
      originPath: "/86'/1'/0'",
      change: 1,
      index: 3
    });

    const trKeyOnly = new Output({
      descriptor: `tr(${internalKey})`,
      network: NETWORK
    });
    const trTreeScriptPath = new Output({
      descriptor: `tr(${internalKey},{pk(${leafKey1}),{pk(${leafKey2}),pk(${leafKey3})}})`,
      network: NETWORK,
      taprootSpendPath: 'script'
    });
    const trTreeKeyPath = new Output({
      descriptor: `tr(${internalKey},{pk(${leafKey1}),{pk(${leafKey2}),pk(${leafKey3})}})`,
      network: NETWORK,
      taprootSpendPath: 'key'
    });

    const psbt = createFundedPsbt(true);
    trKeyOnly.updatePsbtAsOutput({
      psbt,
      value: 10_000n,
      includeMetadata: true
    });
    trTreeScriptPath.updatePsbtAsOutput({
      psbt,
      value: 20_000n,
      includeMetadata: true
    });
    trTreeKeyPath.updatePsbtAsOutput({
      psbt,
      value: 30_000n,
      includeMetadata: true
    });

    const decodedKeyOnly = decodePsbtOutput(psbt, 0);
    expect(decodedKeyOnly.bip32Derivation).toBeUndefined();
    expect(decodedKeyOnly.tapInternalKey).toHaveLength(32);
    expect(decodedKeyOnly.tapTree).toBeUndefined();
    expect(decodedKeyOnly.tapBip32Derivation).toHaveLength(1);
    expect(decodedKeyOnly.tapBip32Derivation?.[0]?.path).toBe(
      "m/86'/1'/0'/1/0"
    );
    expect(decodedKeyOnly.tapBip32Derivation?.[0]?.leafHashes).toEqual([]);
    expect(
      compare(
        decodedKeyOnly.tapInternalKey!,
        decodedKeyOnly.tapBip32Derivation![0]!.pubkey
      )
    ).toBe(0);

    // Both spend-path configurations must produce identical output metadata.
    for (const idx of [1, 2]) {
      const decodedTree = decodePsbtOutput(psbt, idx);
      expect(decodedTree.bip32Derivation).toBeUndefined();
      expect(decodedTree.tapInternalKey).toHaveLength(32);
      expect(decodedTree.tapTree?.leaves).toHaveLength(3);
      expect(decodedTree.tapTree?.leaves.map(l => l.depth)).toEqual([1, 2, 2]);
      expect(decodedTree.tapTree?.leaves.map(l => l.leafVersion)).toEqual([
        0xc0, 0xc0, 0xc0
      ]);
      expect(decodedTree.tapBip32Derivation).toHaveLength(4);

      const internalHex = toHex(decodedTree.tapInternalKey!);
      const internalEntry = decodedTree.tapBip32Derivation?.find(
        entry => toHex(entry.pubkey) === internalHex
      );
      expect(internalEntry?.path).toBe("m/86'/1'/0'/1/0");
      expect(internalEntry?.leafHashes).toEqual([]);

      const leafEntries = decodedTree.tapBip32Derivation?.filter(
        entry => toHex(entry.pubkey) !== internalHex
      );
      expect(leafEntries).toHaveLength(3);
      leafEntries?.forEach(entry => {
        expect(entry.leafHashes).toHaveLength(1);
        expect(entry.leafHashes[0]).toHaveLength(32);
      });
    }

    const scureRoundTrip = btc.Transaction.fromPSBT(
      base64.decode(psbtToBase64(psbt))
    );
    expect(scureRoundTrip.outputsLength).toBe(3);
    expect(scureRoundTrip.getOutput(0).tapBip32Derivation).toHaveLength(1);
    expect(scureRoundTrip.getOutput(1).tapTree).toHaveLength(3);
    expect(scureRoundTrip.getOutput(1).tapBip32Derivation).toHaveLength(4);
    if (isScurePsbt(psbt)) {
      expect(psbt.getOutput(1).tapTree?.map(l => l.depth)).toEqual([1, 2, 2]);
    }
  });

  test('handles raw pubkeys and addr() descriptors cleanly with includeMetadata: true', () => {
    const wpkhRaw = new Output({
      descriptor: `wpkh(${RAW_PUBKEY_HEX})`,
      network: NETWORK
    });
    const wshRaw = new Output({
      descriptor: `wsh(pk(${RAW_PUBKEY_HEX}))`,
      network: NETWORK
    });
    const trRaw = new Output({
      descriptor: `tr(${RAW_PUBKEY_HEX})`,
      network: NETWORK
    });
    const addrWpkh = new Output({
      descriptor: `addr(${wpkhRaw.getAddress()})`,
      network: NETWORK
    });
    const addrTr = new Output({
      descriptor: `addr(${trRaw.getAddress()})`,
      network: NETWORK
    });

    const psbt = createFundedPsbt(true);
    wpkhRaw.updatePsbtAsOutput({ psbt, value: 1_000n, includeMetadata: true });
    wshRaw.updatePsbtAsOutput({ psbt, value: 2_000n, includeMetadata: true });
    trRaw.updatePsbtAsOutput({ psbt, value: 3_000n, includeMetadata: true });
    addrWpkh.updatePsbtAsOutput({ psbt, value: 4_000n, includeMetadata: true });
    addrTr.updatePsbtAsOutput({ psbt, value: 5_000n, includeMetadata: true });

    const out0 = decodePsbtOutput(psbt, 0);
    expect(out0.bip32Derivation).toBeUndefined();
    expect(out0.witnessScript).toBeUndefined();

    const out1 = decodePsbtOutput(psbt, 1);
    expect(out1.bip32Derivation).toBeUndefined();
    expect(compare(out1.witnessScript!, wshRaw.getWitnessScript()!)).toBe(0);

    const out2 = decodePsbtOutput(psbt, 2);
    expect(out2.tapInternalKey).toHaveLength(32);
    expect(out2.tapBip32Derivation).toBeUndefined();
    expect(out2.tapTree).toBeUndefined();

    for (const idx of [3, 4]) {
      const out = decodePsbtOutput(psbt, idx);
      expect(out.bip32Derivation).toBeUndefined();
      expect(out.redeemScript).toBeUndefined();
      expect(out.witnessScript).toBeUndefined();
      expect(out.tapInternalKey).toBeUndefined();
      expect(out.tapTree).toBeUndefined();
      expect(out.tapBip32Derivation).toBeUndefined();
    }
  });

  test('populates in-memory output metadata even before inputs are added', () => {
    const wpkhKey = keyExpressionBIP32({
      masterNode: masterA,
      originPath: "/84'/1'/0'",
      change: 1,
      index: 9
    });
    const wpkhOut = new Output({
      descriptor: `wpkh(${wpkhKey})`,
      network: NETWORK
    });

    const psbt = createPsbt(isScure, NETWORK);
    wpkhOut.updatePsbtAsOutput({ psbt, value: 9_000n, includeMetadata: true });

    if (isScurePsbt(psbt)) {
      expect(psbt.getOutput(0).bip32Derivation).toHaveLength(1);
    } else {
      expect(psbt.data.outputs[0]?.bip32Derivation).toHaveLength(1);
      expect(psbt.data.outputs[0]?.bip32Derivation?.[0]?.path).toBe(
        "m/84'/1'/0'/1/9"
      );
    }
  });
});
