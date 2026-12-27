def predict(scenario) -> list[bool]:
    info = scenario.info()

    print("Private keys that the attacker recovered:")
    for one in info["recovered"]:
        print("  ", one["component"], "key of signer", one["signer"])
    print("Published signatures:")
    for one in info["signatures"]:
        print("   signer", one["signer"], "signed", one["message"], "for", one["context"])

    for one in info["targets"]:
        print(one["target"], "asks for signer", one["signer"], "on", one["message"], "for", one["context"])
        # TODO: a signature has two halves, ML-DSA-65 and Ed25519.
        # For each half: can the attacker hand in one that the verifier accepts here?

    # One answer for each target, in this order: True if the attacker can build an accepted
    # signature that the signer never made. For now this says that the attacker always fails.
    return [False for one in info["targets"]]
