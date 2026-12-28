import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/scenarios.json';
import { generateEd25519KeyPair, ed25519Sign, ed25519Verify, generateMLDSAKeyPair, mldsaSign } from '../primitives';
import {
  LEAST,
  NEW,
  TARGETS,
  anotherEd25519Signature,
  attack,
  createWhichForgeriesPassGame,
  drawScenario,
  readScenario,
  type Place,
  type RecoveredKey,
  type Target,
} from './which-forgeries-pass';

/** Scenarios with answers worked out by hand. The Python kit reproduces the same file. */
const scenarios = fixture.scenarios as { why: string; recovered: RecoveredKey[]; signatures: Place[]; targets: Target[]; accepted: boolean[] }[];

interface Info { recovered: RecoveredKey[]; signatures: Place[]; targets: Target[] }

/** A student's program, written again here from the rules of the game. */
function answer(info: Info, bothKeysAlways = false): boolean[] {
  return info.targets.map((one) => {
    const keys = info.recovered.filter((key) => key.signer === one.signer).length;
    const signed = info.signatures.some((made) => made.signer === one.signer && made.message === one.message && made.context === one.context);
    return keys === 2 || (!bothKeysAlways && keys === 1 && signed);
  });
}

describe('Which forgeries pass Challenge', () => {
  it('reproduces every scenario that was worked out by hand, with real signatures', async () => {
    expect(scenarios).toHaveLength(7);
    for (const scenario of scenarios) {
      expect((await attack(scenario)).map((one) => one.answer), scenario.why).toEqual(scenario.accepted);
      expect(readScenario(scenario, scenario.targets).map((one) => one.right), scenario.why).toEqual(scenario.accepted);
    }
  });

  it('gives the program the three lists and nothing about the outcome', async () => {
    const { recovered, signatures, targets } = scenarios[2]!;
    expect(await createWhichForgeriesPassGame({ recovered, signatures, targets }).oracles.info!(null)).toEqual({ recovered, signatures, targets });
  });

  it('is won in fresh games by looking for a half to copy, and never by asking for both keys', async () => {
    for (let trial = 0; trial < 6; trial += 1) {
      const scenario = drawScenario();
      const game = createWhichForgeriesPassGame(scenario);
      const info = await game.oracles.info!(null) as unknown as Info;
      expect(await game.finish(game.parseResult(answer(info)))).toMatchObject({ won: true, title: 'All 6 predictions are right' });
      const careless = createWhichForgeriesPassGame(scenario);
      const lost = await careless.finish(careless.parseResult(answer(info, true)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the attacker does not succeed\. The verifier accepted a new signature for T[1-6]\./);
    }
  });

  it('draws scenarios in which every list of answers can occur and all eight careless rules fail', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const scenario = drawScenario();
      const reading = readScenario(scenario, scenario.targets);
      const answers = reading.map((one) => one.right);
      const yes = answers.filter(Boolean).length;
      expect(yes >= LEAST && TARGETS.length - yes >= LEAST).toBe(true);
      const isNew = reading.filter((one) => one.isNew);
      expect(isNew.length).toBeGreaterThanOrEqual(NEW);
      // A new message is forged somewhere and refused somewhere in every game.
      expect(new Set(isNew.map((one) => one.right)).size).toBe(2);
      for (const rule of Object.keys(reading[0]!.careless) as (keyof (typeof reading)[0]['careless'])[]) {
        expect(reading.some((one) => one.careless[rule] !== one.right), rule).toBe(true);
      }
      lists.add(answers.join());
    }
    expect(lists.size).toBe(50);
  });

  it('lets an attacker with a key make many valid halves for the same message', () => {
    const message = new TextEncoder().encode('the same bytes');
    const { privateKey, publicKey } = generateEd25519KeyPair();
    const usual = ed25519Sign(message, privateKey);
    const other = anotherEd25519Signature(message, privateKey);
    expect(ed25519Sign(message, privateKey)).toEqual(usual);
    expect(other).not.toEqual(usual);
    expect(ed25519Verify(other, message, publicKey)).toBe(true);
    expect(ed25519Verify(other, message.slice(1), publicKey)).toBe(false);
    // The lab's ML-DSA-65 signer already uses fresh randomness each time.
    const mldsa = generateMLDSAKeyPair();
    expect(mldsaSign(message, mldsa.privateKey)).not.toEqual(mldsaSign(message, mldsa.privateKey));
  });

  it('says how each signature was built, and keeps that in the record', async () => {
    const place = { signer: 'A', message: 'M1', context: 'orders' };
    const targets = [
      { target: 'T1', ...place },
      { target: 'T2', ...place, context: 'reports' },
      { target: 'T3', ...place, signer: 'B' },
      { target: 'T4', ...place, signer: 'C' },
      { target: 'T5', ...place, signer: 'C', message: 'M2' },
    ];
    const recovered = [
      { signer: 'A', component: 'Ed25519' },
      { signer: 'B', component: 'Ed25519' },
      { signer: 'B', component: 'ML-DSA-65' },
    ];
    const outcomes = await attack({ recovered, signatures: [place, { ...place, signer: 'C' }], targets });
    expect(outcomes.map((one) => one.why)).toEqual([
      'The verifier accepted a new signature for T1. The Ed25519 half was made with the recovered key, and the ML-DSA-65 half was copied from a signature that signer A made for the same message and context.',
      'The verifier rejected everything that the attacker built for T2, because no ML-DSA-65 half was valid for this message and context.',
      'The verifier accepted a signature for T3. Both halves were made with recovered keys of signer B.',
      'The only signature for T4 that the attacker has and the verifier accepts is the one that signer C made, so the attacker has nothing new.',
      'The verifier rejected everything that the attacker built for T5, because neither half was valid for this message and context.',
    ]);
    expect(outcomes[0]!.evidence).toEqual({ mldsa_half: 'copied', ed25519_half: 'made', pairs_tried: 3 });
  });
});
