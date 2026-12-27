/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-forgeries-pass.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every scenario that was worked out by hand, with real signatures";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: 'is won only when every prediction is right', file: frame,
    before: 'prediction === answer,',
    after: 'prediction !== answer,' },
  // The lab's own outcome.
  { name: "a signature that was already published counts as a forgery", owner: byHand,
    before: "answer: accepted && isNew,",
    after: "answer: accepted," },
  { name: "the attacker never copies a half", owner: byHand,
    before: "const tries = [made, ...copies];",
    after: "const tries = [made];" },
  { name: "the attacker uses the signer's key without recovering it", owner: byHand,
    before: "has(signer, 'Ed25519') ? pair",
    after: "true ? pair" },
];
