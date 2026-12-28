/**
 * Challenge game: predict which composite signatures an attacker can forge.
 *
 * Four signers published signatures, and an attacker recovered some of their component keys. The
 * student receives both lists and predicts, for each of six targets, whether the attacker can build
 * a signature that the verifier accepts and that the signer never made. Then the lab makes all keys
 * and signatures with its own code, lets the attacker try, and asks the lab's own verifier.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import {
  COMPOSITE_LABEL_BYTES,
  ML_DSA_65,
  buildCompositeMessage,
  compositePublicKeyFrom,
  compositeSign,
  compositeVerify,
  generateCompositeKeyPair,
} from '../composite';
import { mldsaSign, sha512Hash } from '../primitives';
import {
  createScenarioGame,
  drawAnswers,
  pick,
  randomBelow,
  shuffled,
  yesOrNo,
  type Outcome,
  type ScenarioRound,
} from './scenario-game';

const SIGNERS = ['A', 'B', 'C', 'D'] as const;
const COMPONENTS = ['ML-DSA-65', 'Ed25519'] as const;
const MESSAGES = ['M1', 'M2', 'M3'] as const;
const CONTEXTS = ['orders', 'reports'] as const;
export const TARGETS = ['T1', 'T2', 'T3', 'T4', 'T5', 'T6'] as const;
const SIGNATURES = 6;
/** At least this many targets can be forged, and at least this many cannot. */
export const LEAST = 2;
/** At least this many targets are a message and context that the signer never signed. */
export const NEW = 3;

export interface Place { readonly signer: string; readonly message: string; readonly context: string }
export interface Target extends Place { readonly target: string }
export interface RecoveredKey { readonly signer: string; readonly component: string }

export interface Scenario {
  readonly recovered: readonly RecoveredKey[];
  readonly signatures: readonly Place[];
  readonly targets: readonly Target[];
}

export const rules = yesOrNo({
  exercise: 'which-forgeries-pass',
  noun: 'target',
  shape: 'True if the attacker can build an accepted signature that the signer never made, False if not.',
  yes: 'that the attacker succeeds',
  no: 'that the attacker does not succeed',
});

const same = (left: Place, right: Place): boolean =>
  left.signer === right.signer && left.message === right.message && left.context === right.context;

/** What the scenario alone says about each target: the right answer, and eight careless ones. */
export function readScenario({ recovered, signatures }: Pick<Scenario, 'recovered' | 'signatures'>, targets: readonly Place[]) {
  return targets.map((one) => {
    const [pq, ed] = COMPONENTS.map((component) => recovered.some((key) => key.signer === one.signer && key.component === component));
    const copied = signatures.some((made) => same(made, one));
    const otherContext = signatures.some((made) => made.signer === one.signer && made.message === one.message);
    const otherSigner = signatures.some((made) => made.message === one.message && made.context === one.context);
    const both = pq! && ed!;
    const some = pq! || ed!;
    return {
      right: both || (some && copied),
      isNew: !copied,
      careless: {
        bothKeysAlways: both,
        oneKeyIsEnough: some,
        ignoresContext: both || (some && otherContext),
        ignoresSigner: both || (some && otherSigner),
        countsOldSignatures: both || copied,
        onlySignatures: copied,
        onlyMldsaKey: pq!,
        onlyEd25519Key: ed!,
      },
    };
  });
}

function randomScenario(): { recovered: RecoveredKey[]; signatures: Place[]; targets: Place[] } {
  // The first signer lost both keys, the second lost one, the third lost none, the last any number.
  const signers = shuffled(SIGNERS);
  const [both, one, none] = signers as [string, string, string, string];
  const lost = [2, 1, 0, randomBelow(3)];
  const recovered = signers.flatMap((signer, place) =>
    shuffled(COMPONENTS).slice(0, lost[place]).map((component) => ({ signer, component })));
  // Four targets that every game has. The first two were signed before, the other two never.
  const [context, other] = shuffled(CONTEXTS) as [string, string];
  const message = pick(MESSAGES);
  const old: Place[] = [{ signer: one, message, context }, { signer: none, message: pick(MESSAGES), context: pick(CONTEXTS) }];
  const never: Place[] = [{ signer: one, message, context: other }, { signer: both, message: pick(MESSAGES), context: pick(CONTEXTS) }];
  // Everything else is random.
  const all = SIGNERS.flatMap((signer) => MESSAGES.flatMap((text) => CONTEXTS.map((use) => ({ signer, message: text, context: use }))));
  const left = shuffled(all.filter((place) => ![...old, ...never].some((used) => same(used, place))));
  return {
    recovered: shuffled(recovered),
    signatures: shuffled([...old, ...left.slice(0, SIGNATURES - old.length)]),
    targets: shuffled([...old, ...never, ...shuffled(left).slice(0, TARGETS.length - 4)]),
  };
}

/** Draw the answers first, then a scenario that has them and in which every careless rule is wrong somewhere. */
export function drawScenario(): Scenario {
  const answers = drawAnswers(TARGETS.length, LEAST);
  const wanted = answers.filter(Boolean).length;
  for (;;) {
    const { recovered, signatures, targets } = randomScenario();
    const reading = readScenario({ recovered, signatures }, targets);
    if (reading.filter((one) => one.right).length !== wanted) continue;
    if (reading.filter((one) => one.isNew).length < NEW) continue;
    const names = Object.keys(reading[0]!.careless) as (keyof (typeof reading)[number]['careless'])[];
    if (!names.every((name) => reading.some((one) => one.careless[name] !== one.right))) continue;
    // Put the targets where the answers say.
    const yes = targets.filter((_, place) => reading[place]!.right);
    const no = targets.filter((_, place) => !reading[place]!.right);
    return { recovered, signatures, targets: TARGETS.map((target, place) => ({ target, ...(answers[place] ? yes : no).pop()! })) };
  }
}

/* ---------- Running it ---------- */

const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);
const equal = (left: Uint8Array, right: Uint8Array): boolean => left.length === right.length && left.every((value, place) => value === right[place]);
const joined = (...parts: Uint8Array[]): Uint8Array => Uint8Array.from(parts.flatMap((part) => [...part]));

const number = (little: Uint8Array): bigint => little.reduceRight((total, value) => total * 256n + BigInt(value), 0n);
const littleEndian = (value: bigint): Uint8Array => Uint8Array.from({ length: 32 }, (_, place) => Number((value >> BigInt(8 * place)) & 255n));

/**
 * The attacker's own Ed25519 signer. The standard derives the secret number r from the key and the
 * message, so the same input always gives the same signature. An attacker with the key can choose r
 * freely instead. The verifier cannot tell, and accepts a different signature on the same bytes.
 */
export function anotherEd25519Signature(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  const order = ed25519.Point.Fn.ORDER;
  const { scalar, pointBytes } = ed25519.utils.getExtendedPublicKey(privateKey);
  const r = (number(crypto.getRandomValues(new Uint8Array(64))) % (order - 1n)) + 1n;
  const start = ed25519.Point.BASE.multiply(r).toBytes();
  const k = number(sha512Hash(joined(start, pointBytes, message))) % order;
  return joined(start, littleEndian((r + k * scalar) % order));
}

/** Let the page draw between two targets, because ML-DSA works on the main thread. */
const pause = () => new Promise<void>((done) => { setTimeout(done); });

/** Make all keys and signatures, then let the attacker build what it can for every target. */
export async function attack({ recovered, signatures, targets }: Scenario): Promise<Outcome<boolean>[]> {
  const keys = new Map(SIGNERS.map((signer) => [signer as string, generateCompositeKeyPair()]));
  const own = generateCompositeKeyPair();
  const has = (signer: string, component: string) => recovered.some((key) => key.signer === signer && key.component === component);
  const split = ML_DSA_65.signatureBytes;

  const published = signatures.map((made) => {
    const pair = keys.get(made.signer)!;
    const signature = compositeSign(pair, bytes(made.message), bytes(made.context));
    if (!compositeVerify(compositePublicKeyFrom(pair), bytes(made.message), signature, bytes(made.context)).valid) {
      throw new Error('The verifier refused a signature of the signer. Run again.');
    }
    return { signer: made.signer, signature };
  });

  const outcomes: Outcome<boolean>[] = [];
  for (const { target, signer, message, context } of targets) {
    await pause();
    const pair = keys.get(signer)!;
    const verify = (signature: Uint8Array) => compositeVerify(compositePublicKeyFrom(pair), bytes(message), signature, bytes(context));
    const signed = buildCompositeMessage(bytes(message), bytes(context));
    // One half of each kind made for this target, with the recovered key or with the attacker's own.
    const mldsaKey = has(signer, 'ML-DSA-65') ? pair.mldsa.privateKey : own.mldsa.privateKey;
    const ed25519Key = has(signer, 'Ed25519') ? pair.ed25519.privateKey : own.ed25519.privateKey;
    const made = joined(mldsaSign(signed, mldsaKey, COMPOSITE_LABEL_BYTES), anotherEd25519Signature(signed, ed25519Key));
    // And the halves of every signature that this signer published.
    const copies = published.filter((one) => one.signer === signer).map((one) => one.signature);
    const tries = [made, ...copies];
    const checked = tries.map(verify);
    const pq = checked.findIndex((one) => one.mldsaValid);
    const ed = checked.findIndex((one) => one.ed25519Valid);
    const forged = pq >= 0 && ed >= 0 ? joined(tries[pq]!.slice(0, split), tries[ed]!.slice(split)) : undefined;
    const accepted = forged !== undefined && verify(forged).valid;
    const isNew = forged !== undefined && !copies.some((copy) => equal(copy, forged));
    const from = (place: number) => (place < 0 ? 'none' : place === 0 ? 'made' : 'copied');
    outcomes.push({
      answer: accepted && isNew,
      why: explain(target, signer, from(pq), from(ed), accepted, isNew),
      evidence: { mldsa_half: from(pq), ed25519_half: from(ed), pairs_tried: tries.length + (forged ? 1 : 0) },
    });
  }
  return outcomes;
}

function explain(target: string, signer: string, pq: string, ed: string, accepted: boolean, isNew: boolean): string {
  if (accepted && !isNew) {
    return `The only signature for ${target} that the attacker has and the verifier accepts is the one that signer ${signer} made, so the attacker has nothing new.`;
  }
  if (accepted && pq === 'made' && ed === 'made') {
    return `The verifier accepted a signature for ${target}. Both halves were made with recovered keys of signer ${signer}.`;
  }
  if (accepted) {
    const [fresh, copy] = pq === 'made' ? COMPONENTS : [COMPONENTS[1], COMPONENTS[0]];
    return `The verifier accepted a new signature for ${target}. The ${fresh} half was made with the recovered key, and the ${copy} half was copied from a signature that signer ${signer} made for the same message and context.`;
  }
  const reason = pq === 'none' && ed === 'none' ? 'neither half' : `no ${pq === 'none' ? COMPONENTS[0] : COMPONENTS[1]} half`;
  return `The verifier rejected everything that the attacker built for ${target}, because ${reason} was valid for this message and context.`;
}

export function roundOf(scenario: Scenario): ScenarioRound<boolean> {
  return {
    info: {
      recovered: scenario.recovered.map((one) => ({ ...one })),
      signatures: scenario.signatures.map((one) => ({ ...one })),
      targets: scenario.targets.map((one) => ({ ...one })),
    },
    names: scenario.targets.map((one) => `target ${one.target}`),
    run: () => attack(scenario),
  };
}

/** One fresh game for the browser Challenge. */
export function createWhichForgeriesPassGame(scenario: Scenario = drawScenario()): StudentGame<boolean[]> {
  return createScenarioGame(rules, roundOf(scenario));
}
