# Hybrid Sign Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_forgeries_pass.py` and read it. It prints the recovered keys, the published signatures and the targets.
2. Run it. It says that the attacker always fails, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_forgeries_pass.py
   ```

3. Finish the program, so that it names exactly the targets for which the attacker succeeds.

On Windows, type `py` instead of `python3`.

## The exercise

Four signers, A, B, C and D, make composite signatures. Each signer has an ML-DSA-65 key and an Ed25519
key. A composite signature has two halves, one from each key, and the verifier accepts it only when
both halves are valid for the same message and the same context.

An attacker recovered some of the private keys and has a copy of every published signature. There are
six targets. A target names a signer, a message and a context. The attacker succeeds when it can build
a signature for the target that the verifier accepts and that the signer never made.

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `recovered` | a list of recovered private keys, each a dictionary with `signer` and `component` |
| `signatures` | a list of six published signatures, each a dictionary with `signer`, `message` and `context` |
| `targets` | a list of six targets, each a dictionary with `target`, `signer`, `message` and `context` |

`component` is `"ML-DSA-65"` or `"Ed25519"`. `context` is `"orders"` or `"reports"`. It says what a
signature is for, and both halves cover it. A target can be for a message that was never signed, or for
one that was. Handing in a published signature again does not count.

Whoever has a private key can make many different valid halves with it, also for a message that was
signed before. A half that is copied from a published signature stays exactly as it is.

`predict(scenario)` must return a list of six answers, in the same order as `targets`: `True` if the
attacker can build an accepted signature that the signer never made, `False` if not.

You win a game when all six answers are right. The attacker succeeds for at least two targets and fails
for at least two. At least three targets are for a message and context that the signer never signed.
Guessing wins about 1 game in 50. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attacker's attempt runs only after your answer is in. Your
program may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole
run, and the stopped game is not a win and not a loss.

## One difference from the page

The page uses ML-DSA-65. Python has no ML-DSA of its own, so this kit uses an HMAC-SHA-256 tag with a
random salt in its place. A tag still fits only one key and one message, so the right answers are the
same. It is not a real signature: whoever can check such a tag could also make one. In this game only
the verifier checks. Ed25519, SHA-512 and the bytes that both halves sign are the real ones.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the scenarios, the signatures, the verifier and the attacker.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to sign real documents. Real
systems should use a maintained and reviewed library.
