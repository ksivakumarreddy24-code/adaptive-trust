
from security import (
    generate_device_keys,
    sign_challenge,
    verify_challenge
)

keys = generate_device_keys()

nonce = "test-challenge-123"

signature = sign_challenge(
    keys["private_key"],
    nonce
)

result = verify_challenge(
    keys["public_key"],
    nonce,
    signature
)

print("Signature valid:", result)

wrong_result = verify_challenge(
    keys["public_key"],
    "different-challenge",
    signature
)

print("Wrong challenge accepted:", wrong_result)

if result and not wrong_result:
    print("Security test passed.")
else:
    print("Security test failed.")