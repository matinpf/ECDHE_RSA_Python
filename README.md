# ECDHE with RSA signatures in Python

A from-scratch Python implementation of **Ephemeral Elliptic-Curve Diffie–Hellman (ECDHE)** key agreement, authenticated with **RSA signatures**. I wrote it in 2019 as a programming assignment for the Security Protocols course during my M.Sc.

ECDHE lets two parties agree on a shared secret over an insecure channel. Because a fresh key pair is generated for every session, the protocol provides *forward secrecy*: compromising a long-term key later does not expose past session keys. Signing the ephemeral public keys with RSA protects the exchange against man-in-the-middle attacks.

> **Educational code only.** This project was written to learn how the protocol works. It is not constant-time, uses textbook RSA without padding, and must not be used to protect real data.

## How it works

The `ECDHE_RSA` class (in `ECDHE_RSA.py`) implements the main building blocks:

| Function | Purpose |
| --- | --- |
| `xgcd` | Computes modular inverses with the extended Euclidean algorithm. |
| `double`, `addition` | Point doubling and point addition on the curve. |
| `DoubleandAdd` | Scalar multiplication with the double-and-add algorithm. |
| `gen_ECkeypair` | Generates an ephemeral key pair: the private scalar `d` and the public point `dpub = d·G`. Recovering `d` from `dpub` is the elliptic-curve discrete logarithm problem. |
| `gen_ECkeyAg` | Derives the shared secret from the peer's public point and your own private scalar. |
| `rsakeygenarate`, `ras_sign`, `rsa_verification` | 1024-bit RSA key generation, signing, and verification of the ephemeral public keys. |
| `in_Curve` | Checks that a point lies on the curve. |

`main.py` walks through a full exchange between two parties: key generation, signing and verifying the ephemeral public keys, and deriving the same shared secret on both sides.

## Curve P-192

The implementation uses the NIST P-192 curve from FIPS 186-4:

```
p  = 6277101735386680763835789423207666416083908700390324961279
b  = 2455155546008943817740293915197451784769108058161191238065
gx = 602046282375688656758213480587526111916698976636884684818
gy = 174050332293622031404857552280219410364023488927386650641
n  = 6277101735386680763835789423176059013767194773182842284081
```

## Running it

Requires Python 3 and only the standard library.

```bash
python main.py
```

## Security notes

- RSA is used in its basic (textbook) form, without PSS or any other padding, so it is not secure against known attacks.
- Hashing uses SHA-1, which is no longer considered collision-resistant (see [SHAttered](https://shattered.io/)).
- P-192 is a small curve by today's standards; modern systems use curves such as P-256 or X25519.

## Acknowledgements

Prime generation in `prime.py` is adapted from [Inndy/python-rsa](https://github.com/Inndy/python-rsa/blob/master/prime.py).
