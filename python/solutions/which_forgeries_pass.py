def predict(scenario) -> list[bool]:
    info = scenario.info()
    recovered = {(one["signer"], one["component"]) for one in info["recovered"]}
    signed = {(one["signer"], one["message"], one["context"]) for one in info["signatures"]}

    answers = []
    for one in info["targets"]:
        signer = one["signer"]
        keys = sum((signer, component) in recovered for component in ("ML-DSA-65", "Ed25519"))
        if keys == 2:
            # The attacker makes both halves itself, for any message and any context.
            possible = True
        elif keys == 1:
            # The attacker makes one half. The other half must be a copy, and a copy fits only
            # when this signer signed exactly this message under exactly this context.
            possible = (signer, one["message"], one["context"]) in signed
        else:
            # Without a key there is only the old signature, and that one is not new.
            possible = False
        answers.append(possible)
    return answers
