"""The Hybrid Sign game: four signers, some recovered keys, some published signatures, and six targets.

Your job is to predict for which targets the attacker can build a signature that the verifier accepts.

This file is a separate Python version of the game on the page. The message representative, SHA-512 and
Ed25519 are real here, and Ed25519 is written out in plain Python. ML-DSA-65 is not part of the Python
standard library, so an HMAC-SHA-256 tag with a random salt takes its place. It fits only one key and one
message, as an ML-DSA-65 signature does, but whoever can check such a tag could also make one. In this
game only the verifier checks, so what the attacker can build is the same as on the page.
"""

import functools
import hashlib
import hmac
import itertools
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("which-forgeries-pass",)
SIGNERS, MESSAGES, CONTEXTS = ["A", "B", "C", "D"], ["M1", "M2", "M3"], ["orders", "reports"]
COMPONENTS = ["ML-DSA-65", "Ed25519"]  # the order of the two halves in a composite signature
TARGETS = ["T1", "T2", "T3", "T4", "T5", "T6"]
LEAST = 2      # at least this many targets can be forged, and at least this many cannot
SIGNATURES = 6  # published signatures in one game
NEW = 3        # at least this many targets are for a message and context that the signer never signed

RULES = yes_or_no("target", "True if the attacker can build an accepted signature that the signer never made, False if not.",
                  "that the attacker succeeds", "that the attacker fails")


# ---------- One half: Ed25519 (RFC 8032) ----------

FIELD, ORDER = 2**255 - 19, 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, FIELD) % FIELD


def _add(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % FIELD, (p[1] + p[0]) * (q[1] + q[0]) % FIELD
    c, d = 2 * p[3] * q[3] * D % FIELD, 2 * p[2] * q[2] % FIELD
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % FIELD, g * h % FIELD, f * g % FIELD, e * h % FIELD


def _multiply(s, p, k=0, q=(0, 1, 1, 0)):
    """The point s*p + k*q."""
    both, total = _add(p, q), (0, 1, 1, 0)
    for bit in range(max(s.bit_length(), k.bit_length()) - 1, -1, -1):
        total = _add(total, total)
        if s >> bit & 1 or k >> bit & 1:
            total = _add(total, both if s >> bit & k >> bit & 1 else p if s >> bit & 1 else q)
    return total


def _pack(point):
    x, y = (value * pow(point[2], -1, FIELD) % FIELD for value in point[:2])
    return (y | (x & 1) << 255).to_bytes(32, "little")


def _unpack(data):
    """The point with this encoding, or None."""
    number = int.from_bytes(data, "little")
    y, sign = number % 2**255, number >> 255
    square = (y * y - 1) * pow(D * y * y + 1, -1, FIELD) % FIELD
    x = pow(square, (FIELD + 3) // 8, FIELD)
    if (x * x - square) % FIELD:
        x = x * pow(2, (FIELD - 1) // 4, FIELD) % FIELD
    if y >= FIELD or (x * x - square) % FIELD:
        return None
    x = FIELD - x if x & 1 != sign else x
    return x, y, 1, x * y % FIELD


BASE = _unpack(bytes.fromhex("58" + "66" * 31))


def _hash(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def _secret(private):
    return _hash(private) % 2**255 & ~7 | 1 << 254


@functools.cache
def ed25519_public(private):
    return _pack(_multiply(_secret(private) % ORDER, BASE))


def ed25519_sign(private, message, another=False):
    """Sign as RFC 8032 says. With another=True, choose the secret number r at random instead.

    The honest signer always gets the same signature for the same message. Somebody else who has the
    private key can choose r freely, and the verifier cannot see the difference.
    """
    public, prefix = ed25519_public(private), hashlib.sha512(private).digest()[32:]
    r = secrets.randbelow(ORDER - 1) + 1 if another else _hash(prefix, message) % ORDER
    commitment = _pack(_multiply(r, BASE))
    return commitment + ((r + _hash(commitment, public, message) * _secret(private)) % ORDER).to_bytes(32, "little")


def ed25519_verify(public, message, signature):
    s, point = int.from_bytes(signature[32:], "little"), _unpack(public)
    if len(signature) != 64 or s >= ORDER or point is None:
        return False
    minus = (FIELD - point[0], point[1], 1, FIELD - point[3])
    return _pack(_multiply(s, BASE, _hash(signature[:32], public, message) % ORDER, minus)) == signature[:32]


# ---------- The other half: a stand-in for ML-DSA-65 ----------

def mldsa_sign(key, message):
    salt = secrets.token_bytes(32)
    return salt + hmac.digest(key, salt + message, "sha256")


def mldsa_verify(key, message, signature):
    return hmac.compare_digest(signature[32:], hmac.digest(key, signature[:32] + message, "sha256"))


# ---------- The composite signature ----------

def representative(message, context):
    """The bytes that both halves sign: prefix, label, length of the context, context, SHA-512 of the message."""
    context = context.encode()
    return (b"CompositeAlgorithmSignatures2025" + b"COMPSIG-MLDSA65-Ed25519-SHA512"
            + bytes([len(context)]) + context + hashlib.sha512(message.encode()).digest())


def new_keys():
    return {component: secrets.token_bytes(32) for component in COMPONENTS}


def sign_half(component, key, message, context, another=False):
    signed = representative(message, context)
    return mldsa_sign(key, signed) if component == "ML-DSA-65" else ed25519_sign(key, signed, another)


def verify(keys, message, context, signature):
    """Check both halves. The composite signature is valid only when both answers are True."""
    signed = representative(message, context)
    return mldsa_verify(keys["ML-DSA-65"], signed, signature[0]), ed25519_verify(ed25519_public(keys["Ed25519"]), signed, signature[1])


# ---------- Drawing a scenario ----------

def _place(one):
    return one["signer"], one["message"], one["context"]


def read_scenario(recovered, signatures, targets):
    """Work the scenario out on paper. For each target: the right answer, and eight careless ones."""
    got = {(one["signer"], one["component"]) for one in recovered}
    signed = {_place(one) for one in signatures}
    lines = []
    for one in targets:
        pq, ed = ((one["signer"], component) in got for component in COMPONENTS)
        copied = _place(one) in signed
        any_context = any((one["signer"], one["message"], context) in signed for context in CONTEXTS)
        any_signer = any((signer, one["message"], one["context"]) in signed for signer in SIGNERS)
        lines.append((pq and ed or (pq or ed) and copied,
                      pq and ed,                               # always asks for both keys
                      pq or ed,                                # one recovered key is enough
                      pq and ed or (pq or ed) and any_context,  # does not look at the context
                      pq and ed or (pq or ed) and any_signer,   # does not look at who signed
                      pq and ed or copied,                     # counts an old signature as a new one
                      copied,                                  # looks only at the published signatures
                      pq,                                      # looks only at the ML-DSA-65 key
                      ed))                                     # looks only at the Ed25519 key
    return lines


def _random_scenario():
    # The first signer lost both keys, the second lost one, the third lost none, the last any number.
    both, one, none, _ = signers = shuffled(SIGNERS)
    recovered = [{"signer": signer, "component": component} for signer, lost in zip(signers, (2, 1, 0, secrets.randbelow(3)))
                 for component in shuffled(COMPONENTS)[:lost]]
    # Four targets that every game has. The first two were signed before, the other two never.
    context, other = shuffled(CONTEXTS)
    message = secrets.choice(MESSAGES)
    old = [(one, message, context), (none, secrets.choice(MESSAGES), secrets.choice(CONTEXTS))]
    new = [(one, message, other), (both, secrets.choice(MESSAGES), secrets.choice(CONTEXTS))]
    # Everything else is random.
    left = shuffled({*itertools.product(SIGNERS, MESSAGES, CONTEXTS)} - {*old, *new})
    signed = old + left[:SIGNATURES - len(old)]
    targets = old + new + shuffled(left)[:len(TARGETS) - 4]
    signatures, targets = ([dict(zip(("signer", "message", "context"), place)) for place in shuffled(places)] for places in (signed, targets))
    return shuffled(recovered), signatures, targets


def draw_scenario():
    """Draw the answers first, then a scenario that has them and that catches every careless answer."""
    answers = draw_answers(len(TARGETS), LEAST)
    while True:
        recovered, signatures, targets = _random_scenario()
        right, *careless = (list(column) for column in zip(*read_scenario(recovered, signatures, targets)))
        signed = [_place(one) for one in signatures]
        new = [answer for one, answer in zip(targets, right) if _place(one) not in signed]
        if sum(right) != sum(answers) or right in careless or len(new) < NEW:
            continue
        # Give the targets new names, so that the forged ones stand where the answers say.
        yes = [one for one, answer in zip(targets, right) if answer]
        no = [one for one, answer in zip(targets, right) if not answer]
        targets = [{"target": name, **(yes if answer else no).pop()} for name, answer in zip(TARGETS, answers)]
        return recovered, signatures, targets


# ---------- Running it ----------

def attack(recovered, signatures, targets):
    """Make all keys and signatures, then let the attacker build what it can for every target."""
    keys = {signer: new_keys() for signer in SIGNERS}
    attacker = new_keys()
    got = {(one["signer"], one["component"]) for one in recovered}
    published = [(one, tuple(sign_half(component, keys[one["signer"]][component], one["message"], one["context"])
                             for component in COMPONENTS)) for one in signatures]
    outcomes = []
    for one in targets:
        signer, message, context = _place(one)
        # For each half: one made for this target, and a copy from every published signature of this signer.
        copies = [signature for made, signature in published if made["signer"] == signer]
        tries = []
        for place, component in enumerate(COMPONENTS):
            known = (signer, component) in got
            key = keys[signer][component] if known else attacker[component]
            tries.append([sign_half(component, key, message, context, another=True), *(copy[place] for copy in copies)])
        checked = [verify(keys[signer], message, context, pair) for pair in zip(*tries)]
        halves = [next((half for half, good in zip(tries[place], checked) if good[place]), None) for place in (0, 1)]
        forged = tuple(halves) if None not in halves else None
        accepted = forged is not None and all(verify(keys[signer], message, context, forged))
        outcomes.append(_outcome(one, accepted and forged not in copies, accepted, halves, tries))
    return outcomes


def _outcome(one, success, accepted, halves, tries):
    name, signer = one["target"], one["signer"]
    if success:
        fresh = [half == made[0] for half, made in zip(halves, tries)]
        if all(fresh):
            return Outcome(True, f"The verifier accepted a signature for {name}. Both halves were made with recovered keys of signer {signer}.")
        made, copied = COMPONENTS[fresh.index(True)], COMPONENTS[fresh.index(False)]
        return Outcome(True, f"The verifier accepted a new signature for {name}. The {made} half was made with the recovered key, and the "
                             f"{copied} half was copied from a signature that signer {signer} made for the same message and context.")
    if accepted:
        return Outcome(False, f"The only signature for {name} that the attacker has and the verifier accepts is the one that signer {signer} made, "
                              "so the attacker has nothing new.")
    missing = [component for component, half in zip(COMPONENTS, halves) if half is None]
    reason = f"no {missing[0]} half" if len(missing) == 1 else "neither half"
    return Outcome(False, f"The verifier rejected everything that the attacker built for {name}, because {reason} was valid for this message and context.")


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    recovered, signatures, targets = scenario or draw_scenario()
    info = {"recovered": recovered, "signatures": signatures, "targets": targets}
    return Game(RULES, Round(info, [f"target {one['target']}" for one in targets], lambda: attack(recovered, signatures, targets)))
