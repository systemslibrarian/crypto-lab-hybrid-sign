"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

SCENARIOS = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]


class HybridSignTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-forgeries-pass"
    SOLUTION = STARTER = "which_forgeries_pass.py"
    # This program always asks for both keys. That rule holds only for messages that were never signed.
    CONTROL = ('possible = (signer, one["message"], one["context"]) in signed', "possible = False")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_scenarios_worked_out_by_hand_are_reproduced(self):
        for one in SCENARIOS:
            with self.subTest(one["why"]):
                scenario = one["recovered"], one["signatures"], one["targets"]
                self.assertEqual([outcome.answer for outcome in oracle.attack(*scenario)], one["accepted"])
                self.assertEqual([line[0] for line in oracle.read_scenario(*scenario)], one["accepted"])
                game = oracle.create_game(self.EXERCISE, scenario)
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["accepted"])

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(3000):
            recovered, signatures, targets = oracle.draw_scenario()
            self.assertEqual([one["target"] for one in targets], oracle.TARGETS)
            signed, asked = ({oracle._place(one) for one in places} for places in (signatures, targets))
            self.assertEqual((len(signed), len(asked)), (oracle.SIGNATURES, len(oracle.TARGETS)))
            self.assertEqual(len({(one["signer"], one["component"]) for one in recovered}), len(recovered))
            self.assertIn(len(recovered), (3, 4, 5))
            right, *careless = zip(*oracle.read_scenario(recovered, signatures, targets))
            self.assertNotIn(right, careless)
            new = [answer for one, answer in zip(targets, right) if oracle._place(one) not in signed]
            self.assertTrue(len(new) >= oracle.NEW and len(set(new)) == 2)
            answers[right] += 1
        # C(6,2) + C(6,3) + C(6,4) = 50 lists, 60 games each on average. 8 is about one deviation.
        self.assertEqual(len(answers), 50)
        self.assertTrue(all(10 < count < 125 for count in answers.values()))

    def test_ed25519_matches_the_published_values(self):
        # RFC 8032, section 7.1, test 1: the empty message.
        private, public, signature = map(bytes.fromhex, (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"))
        self.assertEqual((oracle.ed25519_public(private), oracle.ed25519_sign(private, b"")), (public, signature))
        self.assertTrue(oracle.ed25519_verify(public, b"", signature))
        self.assertFalse(oracle.ed25519_verify(public, b"another message", signature))
        self.assertFalse(oracle.ed25519_verify(public, b"", signature[:-1] + b"\x7f"))

    def test_the_holder_of_a_key_can_make_another_valid_half_for_the_same_message(self):
        keys = oracle.new_keys()
        for place, component in enumerate(oracle.COMPONENTS):
            honest = [oracle.sign_half(one, keys[one], "M1", "orders") for one in oracle.COMPONENTS]
            changed = list(honest)
            changed[place] = oracle.sign_half(component, keys[component], "M1", "orders", another=True)
            self.assertNotEqual(changed, honest)
            self.assertEqual(oracle.verify(keys, "M1", "orders", honest), (True, True))
            self.assertEqual(oracle.verify(keys, "M1", "orders", changed), (True, True))
            for message, context in (("M2", "orders"), ("M1", "reports")):
                self.assertEqual(oracle.verify(keys, message, context, changed), (False, False))
            self.assertEqual(oracle.verify(oracle.new_keys(), "M1", "orders", honest), (False, False))


if __name__ == "__main__":
    unittest.main()
