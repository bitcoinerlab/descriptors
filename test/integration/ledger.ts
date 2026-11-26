// Copyright (c) 2023 Jose-Luis Landabaso - https://bitcoinerlab.com
// Distributed under the MIT software license

/*
This test will create a set of UTXOs for a Ledger wallet:
  * 1 P2PKH output on an internal address, change 1, in account 0, index 0
  * 1 P2PKH output on an external address, change 0, in account 0, index 0
  * 1 P2WSH output corresponding to a script based on this policy:
    and(and(and(pk(@ledger),pk(@soft)),older(${OLDER})),sha256(${SHA256_DIGEST})),
    which means it can be spent by co-signing with a Ledger and a Software
    wallet after BLOCKS blocks since it was mined and providing a preimage for
    a certain SHA256_DIGEST.

In the test, the UTXOs are created, funded (each one with UTXO_VALUE),
and finally spent by co-signing (Ledger + Soft) a partially-signed Bitcoin
Transaction (PSBT), finalizing it and broadcasting it to the network.

================================================================================

To run this test, follow these steps:

1. Clone the `descriptors` repository by running
   `git clone https://github.com/bitcoinerlab/descriptors.git`.

2. Install the necessary dependencies by running `npm install`.

3. Ensure that you are running a Bitcoin regtest node and have set up this
   Express-based bitcoind manager: https://github.com/bitcoinjs/regtest-server
   running on 127.0.0.1:8080.
   You can use the following steps to install and run a Docker image already
   configured with the mentioned services:

   docker pull junderw/bitcoinjs-regtest-server
   docker run -d -p 127.0.0.1:8080:8080 junderw/bitcoinjs-regtest-server

4. Connect your Ledger device, unlock it, and open the Bitcoin Testnet 2.1 App.

5. You are now ready to run the test:
   npx ts-node test/integration/ledger.ts

*/

console.log(
  'Ledger integration tests: 2 pkh inputs (one internal & external addresses) + 1 miniscript input (co-signed with a software wallet) -> 1 output'
);
import { networks } from '../../dist';
// eslint-disable-next-line @typescript-eslint/no-require-imports
const { encode: olderEncode } = require('bip68');
import { RegtestUtils } from 'regtest-client';
import {
  createPsbt,
  psbtToHex,
  psbtToTxId,
  psbtAddOutput,
  psbtToBase64
} from '../helpers/psbt';
import { createMasterNode } from '../helpers/keys';
const regtestUtils = new RegtestUtils();

const NETWORK = networks.regtest;
const isScure = process.env['BITCOIN_LIB'] === 'scure';

const UTXO_VALUE = 2e4;
const CHANGE_VALUE = 5_000;
const FINAL_ADDRESS = regtestUtils.RANDOM_ADDRESS;
const FEE = 1000;
const BLOCKS = 5;
const OLDER = olderEncode({ blocks: BLOCKS });
const PREIMAGE =
  '107661134f21fc7c02223d50ab9eb3600bc3ffc3712423a1e47bb1f9a9dbf55f';
const SHA256_DIGEST =
  '6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333';

const POLICY = `and(and(and(pk(@ledger),pk(@soft)),older(${OLDER})),sha256(${SHA256_DIGEST}))`;

const WSH_ORIGIN_PATH = `/69420'/1'/0'`; //Actually, this could be any random path. Note that the Ledger will show a warning for non-standardness, though.
const WSH_RECEIVE_INDEX = 0;

const SOFT_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

import * as ecc from '@bitcoinerlab/secp256k1';
import { loadDmk, loadNodeHidDmk } from '../helpers/dmk';
import { keyExpressionBIP32, DescriptorsFactory } from '../../dist/';
import { signBIP32 } from '../../dist/signers';
import * as ledger from '../../dist/ledger/index';
import { createBitcoinjsLib } from '../../dist/bitcoinjs';
import { createScureLib } from '../../dist/scure';
const { Output } = DescriptorsFactory(
  isScure ? createScureLib() : createBitcoinjsLib(ecc)
);

import { compilePolicy, ready } from '@bitcoinerlab/miniscript-policies';

//Create the psbt that will spend the pkh and wsh outputs and send funds to FINAL_ADDRESS:
const psbt = createPsbt(isScure, NETWORK);

let txHex: string;
let txId: string;
let vout: number;
//In this array, we will keep track the previous output of each input:
const finalizers = [];

let closeSession = async () => {};
(async () => {
  await ready;

  // Scenario 1: Standard single-policy wpkh spend with silent change via Ledger DMK
  const { DeviceManagementKitBuilder } = loadDmk();
  const { nodeHidTransportFactory } = loadNodeHidDmk();
  const dmk = new DeviceManagementKitBuilder()
    .addTransport(nodeHidTransportFactory)
    .build();
  const dmkSession = await ledger.connect({
    driver: {
      dmk,
      bitcoinApi: import('@ledgerhq/ledger-bitcoin'),
      listenTimeout: 10_000,
      app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
    },
    network: NETWORK,
    store: {}
  });
  closeSession = async () => {
    await dmkSession.close();
    dmk.close();
  };

  try {
    const wpkhDescriptor = await ledger.scriptExpressions.wpkh({
      session: dmkSession,
      account: 0,
      change: 0,
      index: 0
    });
    const wpkhChangeDescriptor = await ledger.scriptExpressions.wpkh({
      session: dmkSession,
      account: 0,
      change: 1,
      index: 0
    });
    const wpkhOutput = new Output({
      network: NETWORK,
      descriptor: wpkhDescriptor
    });
    const wpkhChangeOutput = new Output({
      network: NETWORK,
      descriptor: wpkhChangeDescriptor
    });
    const wpkhFunding = await regtestUtils.faucet(
      wpkhOutput.getAddress(),
      UTXO_VALUE
    );
    const wpkhFundingTxHex = (await regtestUtils.fetch(wpkhFunding.txId)).txHex;
    const wpkhPsbt = createPsbt(isScure, NETWORK);
    const finalizeWpkh = wpkhOutput.updatePsbtAsInput({
      psbt: wpkhPsbt,
      txHex: wpkhFundingTxHex,
      vout: wpkhFunding.vout
    });
    psbtAddOutput(
      wpkhPsbt,
      {
        address: FINAL_ADDRESS,
        value: BigInt(UTXO_VALUE - CHANGE_VALUE - FEE)
      },
      NETWORK
    );
    wpkhChangeOutput.updatePsbtAsOutput({
      psbt: wpkhPsbt,
      value: BigInt(CHANGE_VALUE),
      includeMetadata: true
    });
    console.log(
      `Sign and broadcast standard wpkh spend via DMK (Ledger should hide the ${CHANGE_VALUE} sat change output)`
    );
    await ledger.signers.sign({ psbt: wpkhPsbt, session: dmkSession });
    finalizeWpkh({ psbt: wpkhPsbt });
    const wpkhResultSpend = await regtestUtils.broadcast(psbtToHex(wpkhPsbt));
    await regtestUtils.mine(1);
    await regtestUtils.verify({
      txId: psbtToTxId(wpkhPsbt),
      address: FINAL_ADDRESS,
      vout: 0,
      value: UTXO_VALUE - CHANGE_VALUE - FEE
    });
    await regtestUtils.verify({
      txId: psbtToTxId(wpkhPsbt),
      vout: 1,
      value: CHANGE_VALUE
    });
    console.log({
      wpkhDmkResult: wpkhResultSpend === null ? 'success' : wpkhResultSpend,
      wpkhDmkTx: psbtToHex(wpkhPsbt)
    });
  } finally {
    await closeSession();
    closeSession = async () => {};
  }

  // Give the OS HID handle a moment to release before opening classic node-hid.
  await new Promise(resolve => setTimeout(resolve, 300));

  // Scenario 2: Multi-policy pkh + wsh Miniscript spend via classic node-hid transport
  const ledgerSession = await ledger.connect({
    driver: {
      transport: import('@ledgerhq/hw-transport-node-hid'),
      bitcoinApi: import('@ledgerhq/ledger-bitcoin'),
      app: { name: 'Bitcoin Test', minVersion: '2.1.0' }
    },
    network: NETWORK,
    store: {}
  });
  closeSession = ledgerSession.close;

  //Build the miniscript-based descriptor.
  //POLICY will be: 'and(and(and(pk(@ledger),pk(@soft)),older(5)),sha256(6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333))'
  //and miniscript: 'and_v(v:sha256(6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333),and_v(and_v(v:pk(@ledger),v:pk(@soft)),older(5)))'
  const { miniscript, issane }: { miniscript: string; issane: boolean } =
    compilePolicy(POLICY);
  if (!issane) throw new Error(`Error: miniscript not sane`);

  //Let's create the utxos. First create a descriptor expression using a Ledger.
  //pkhExternalDescriptor will be something like this:
  //pkh([1597be92/44'/1'/0']tpubDCxfn3TkomFUmqNzKq5AEDS6VHA7RupajLi38JkahFrNeX3oBGp2C7SVWi5a1kr69M8GpeqnGkgGLdja5m5Xbe7E87PEwR5kM2PWKcSZMoE/0/0)
  const pkhExternalDescriptor: string = await ledger.scriptExpressions.pkh({
    session: ledgerSession,
    account: 0,
    change: 0,
    index: 0
  });
  const pkhExternalOutput = new Output({
    network: NETWORK,
    descriptor: pkhExternalDescriptor
  });
  //Fund this utxo. regtestUtils communicates with the regtest node manager on port 8080.
  ({ txId, vout } = await regtestUtils.faucet(
    pkhExternalOutput.getAddress(),
    UTXO_VALUE
  ));
  //Retrieve the tx from the mempool:
  txHex = (await regtestUtils.fetch(txId)).txHex;
  //Now add an input to the psbt. updatePsbt would also update timelock if needed (not in this case).
  finalizers.push(pkhExternalOutput.updatePsbtAsInput({ psbt, txHex, vout }));

  //Repeat the same for another pkh change address:
  const pkhChangeDescriptor = await ledger.scriptExpressions.pkh({
    session: ledgerSession,
    account: 0,
    change: 1,
    index: 0
  });
  const pkhChangeOutput = new Output({
    network: NETWORK,
    descriptor: pkhChangeDescriptor
  });
  ({ txId, vout } = await regtestUtils.faucet(
    pkhChangeOutput.getAddress(),
    UTXO_VALUE
  ));
  txHex = (await regtestUtils.fetch(txId)).txHex;
  finalizers.push(pkhChangeOutput.updatePsbtAsInput({ psbt, txHex, vout }));

  //Here we create the BIP32 software wallet that will be used to co-sign the 3rd utxo of this test:
  const masterNode = createMasterNode(SOFT_MNEMONIC, NETWORK, isScure);

  //Let's prepare the wsh utxo. First create the Ledger and Soft key expressions
  //that will be used to co-sign the wsh output.
  //First, create a ranged key expression (index: '*') using the software wallet
  //on the WSH_ORIGIN_PATH origin path.
  //We could have also created a non-ranged key expression by providing a number
  //to index.
  //softKeyExpression will be something like this:
  //[73c5da0a/69420'/1'/0']tpubDDB5ZuMuWmdzs7r4h58fwZQ1eYJvziXaLMiAfHYrAev3jFrfLtsYsu7Cp1hji8KcG9z9CcvHe1FfkvpsjbvMd2JTLwFkwXQCYjTZKGy8jWg/0/*
  const softKeyExpression: string = keyExpressionBIP32({
    masterNode,
    originPath: WSH_ORIGIN_PATH,
    change: 0,
    index: '*'
  });
  //Create the equivalent ranged key expression using the Ledger wallet.
  //ledgerKeyExpression will be something like this:
  //[1597be92/69420'/1'/0']tpubDCNNkdMMfhdsCFf1uufBVvHeHSEAEMiXydCvxuZKgM2NS3NcRCUP7dxihYVTbyu1H87pWakBynbYugEQcCbpR66xyNRVQRzr1TcTqqsWJsK/0/*
  //Since WSH_ORIGIN_PATH is a non-standard path, the Ledger will warn the user about this.
  const ledgerKeyExpression: string = await ledger.keyExpression({
    session: ledgerSession,
    originPath: WSH_ORIGIN_PATH,
    change: 0,
    index: '*'
  });

  //Now, we prepare the ranged miniscript descriptor expression for external addresses (change = 0).
  //expression will be something like this:
  //wsh(and_v(v:sha256(6c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd5333),and_v(and_v(v:pk([1597be92/69420'/1'/0']tpubDCNNkdMMfhdsCFf1uufBVvHeHSEAEMiXydCvxuZKgM2NS3NcRCUP7dxihYVTbyu1H87pWakBynbYugEQcCbpR66xyNRVQRzr1TcTqqsWJsK/0/*),v:pk([73c5da0a/69420'/1'/0']tpubDDB5ZuMuWmdzs7r4h58fwZQ1eYJvziXaLMiAfHYrAev3jFrfLtsYsu7Cp1hji8KcG9z9CcvHe1FfkvpsjbvMd2JTLwFkwXQCYjTZKGy8jWg/0/*)),older(5))))
  const miniscriptDescriptor = `wsh(${miniscript
    .replace('@ledger', ledgerKeyExpression)
    .replace('@soft', softKeyExpression)})`;
  //Get the descriptor for index WSH_RECEIVE_INDEX. Here we need to pass the index because
  //we used range key expressions above. `index` is only necessary when using range expressions.
  //We also pass the PREIMAGE so that miniscriptOutput will be able to finalize the tx later (creating the scriptWitness)
  const miniscriptOutput = new Output({
    descriptor: miniscriptDescriptor,
    index: WSH_RECEIVE_INDEX,
    preimages: [{ digest: `sha256(${SHA256_DIGEST})`, preimage: PREIMAGE }],
    network: NETWORK
  });
  //We can now fund the wsh utxo:
  ({ txId, vout } = await regtestUtils.faucet(
    miniscriptOutput.getAddress(),
    UTXO_VALUE
  ));
  txHex = (await regtestUtils.fetch(txId)).txHex;

  //Now add a the input to the psbt (including bip32 derivation info & sequence) and
  //set the tx timelock, if needed.
  //In this case the timelock won't be set since this is a relative-timelock
  //script (it will set the sequence in the input)
  finalizers.push(miniscriptOutput.updatePsbtAsInput({ psbt, txHex, vout }));

  //Now add an ouput. This is where we'll send the funds. We'll send them to
  //some random address that we don't care about in this test.
  //The helper now supports both script and address for both backends
  psbtAddOutput(
    psbt,
    {
      address: FINAL_ADDRESS,
      value: BigInt(UTXO_VALUE * 3 - FEE)
    },
    NETWORK
  );

  //=============
  //Register Ledger policies of non-standard descriptors.
  //Registration is stored in session store and is a necessary step before
  //signing with non-standard policies when using a Ledger wallet.
  //registerPolicy internally takes all the necessary steps to register
  //the generalized Ledger format: a policy template finished with /** and its keyRoots.
  //So, even though this wallet policy is created using a descriptor representing
  //an external address, the policy will be used interchangeably with internal
  //and external addresses.
  await ledger.registerPolicy({
    session: ledgerSession,
    descriptor: miniscriptDescriptor,
    name: 'BitcoinerLab'
  });

  //=============
  //Sign the psbt with the Ledger. The relevant wallet policy is automatically
  //retrieved from store by parsing the descriptors of each input and retrieving
  //the wallet policy that can sign it. Also a Default Policy is automatically
  //constructed when the input is of BIP 44, 49, 84 or 86 type.
  await ledger.signers.sign({ psbt, session: ledgerSession });
  //Now sign the PSBT with the BIP32 node (the software wallet)
  signBIP32({ psbt, masterNode });

  //=============
  //Finalize the psbt:
  //outputs correspond to the corresponding previous tx output for each input
  //and must be indexed wrt its psbt input index.
  //finalizePsbt uses the miniscript satisfier from @bitcoinerlab/miniscript to
  //create the scriptWitness among other things.
  finalizers.forEach(finalizer => finalizer({ psbt }));

  //Since the miniscript uses a relative-timelock, we need to mine BLOCKS before
  //broadcasting the tx so that it can be accepted by the network
  await regtestUtils.mine(BLOCKS);
  //Broadcast the tx:
  const resultSpend = await regtestUtils.broadcast(psbtToHex(psbt));
  //Mine it
  await regtestUtils.mine(1);
  //Verify that the tx was accepted. This will throw if not ok:
  await regtestUtils.verify({
    txId: psbtToTxId(psbt),
    address: FINAL_ADDRESS,
    vout: 0,
    value: UTXO_VALUE * 3 - FEE
  });

  console.log({
    result: resultSpend === null ? 'success' : resultSpend,
    psbt: psbtToBase64(psbt),
    tx: psbtToHex(psbt)
  });
})()
  .then(async () => {
    try {
      await closeSession();
    } finally {
      // @ledgerhq/device-transport-kit-node-hid keeps libusb hotplug listeners
      // ref'd on the event loop; exit explicitly once cleanup finishes.
      process.exit(0);
    }
  })
  .catch(async err => {
    console.error(err);
    try {
      await closeSession();
    } catch {
      // Preserve the original failure.
    }
    process.exit(1);
  });
