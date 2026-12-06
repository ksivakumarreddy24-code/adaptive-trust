
import getpass

from security import sign_challenge


def main():
    print("AdaptiveTrust - Device Challenge Signing")
    print("----------------------------------------")

    private_key = getpass.getpass(
        "Enter Siva Android private key: "
    )

    nonce = input(
        "Enter the challenge nonce: "
    ).strip()

    try:
        if not nonce:
            raise ValueError("Challenge nonce cannot be empty.")

        signature = sign_challenge(private_key, nonce)

        print("\nChallenge signature:")
        print(signature)

    except (ValueError, TypeError) as error:
        print("\nChallenge signing failed:", error)


if __name__ == "__main__":
    main()
