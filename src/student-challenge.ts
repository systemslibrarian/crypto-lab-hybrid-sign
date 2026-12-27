import starter from '../python/starters/which_forgeries_pass.py?raw';
import solution from '../python/solutions/which_forgeries_pass.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhichForgeriesPassGame } from './challenge/which-forgeries-pass';

export function mountHybridSignChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'hybrid-sign',
    level: 'Advanced',
    goal: 'Predict when an attacker with some of the keys can build a composite signature that the verifier accepts.',
    intro:
      'In the Break Scenarios exhibit an attacker breaks one component or both and tries to sign a new message. A real attacker also has every signature that was ever published. In this game four signers lost some of their keys, and the attacker wants signatures on six targets. You write the rule that says which attempts succeed, and then the lab lets the attacker build them and asks the real verifier.',
    rules:
      'Every game is a new set of 6 targets. At least 2 of them can be forged and at least 2 cannot. There are 50 possible lists of answers and all are equally likely, so guessing wins about 1 game in 50. You win a game when all 6 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-forgeries-pass',
      label: 'Find the forgeries that pass',
      description:
        'Each signer has an ML-DSA-65 key and an Ed25519 key. The attacker recovered some of these private keys and has a copy of every published signature. A target names a signer, a message and a context. The attacker succeeds when the verifier accepts its signature for the target and the signer never made that signature. Your program must decide for each target whether the attacker succeeds.',
      inputHint:
        'Return a list of 6 answers, in the order of the targets: True if the attacker can build an accepted signature that the signer never made, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "recovered", "signatures" and "targets". Each recovered key has "signer" and "component", which is "ML-DSA-65" or "Ed25519". Each published signature has "signer", "message" and "context". Each target has "target", its name, and "signer", "message" and "context". The context is "orders" or "reports".',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about this composite signature and about keys that the attacker already has. It does not say how hard it is to recover a key, and it does not test ML-DSA-65 or Ed25519.',
      card: {
        construction:
          'A composite signature is an ML-DSA-65 half followed by an Ed25519 half. Both halves sign the same bytes, which contain the context and the hash of the message. The verifier checks each half with the public key of the signer and accepts only when both are valid. A half carries no mark that says which other half it was made with.',
        game: 'The attacker can make a half with a recovered key, for any message and any context. With a private key it can also make many different valid halves for the same message. It can copy halves from published signatures, but it cannot change them. Handing in a published signature again does not count.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Exhibit 3 shows that one broken component is not enough to sign a new message. Before you run anything, decide whether one recovered key is ever useful to the attacker.',
        notes: [
          'A key belongs to one signer. It is useless for the signatures of the others.',
          'The same message for another context is not the same signed content.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC10073', label: 'RFC 10073: Composite ML-DSA, with the security considerations' },
          { href: 'https://doi.org/10.1007/978-3-032-25317-0_8', label: 'Bird of Prey: signature combiners that keep strong unforgeability' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Count the keys, then look for a half to copy.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program counts the recovered keys of the signer. With both keys the attacker makes both halves, so every target passes. With one key it makes one half and needs the other half from somewhere. Only a signature of the same signer, for the same message and the same context, has a half that fits. Then the result is a new signature on a message that was already signed. It does not give the attacker a new message, but a system that takes every new signature for a new approval would be wrong. With no key there is only the old signature. A program that always asks for both keys gives the right answer for new messages, and it is still wrong in every game here.',
      createGame: () => createWhichForgeriesPassGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 6 answers, for example <code>return [True, False, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write next to each target which keys of that signer the attacker has.',
        'Write down your six answers before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that it ignores the context. Find a target that it gets wrong and say which half was not valid.',
        'A payment system pays once for every different signature that it sees on an order. Say what an attacker with one recovered key can do to it, and how the system should be changed.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
