# Test fixtures

The certificates and private keys in this folder were generated only for the tests in this repository.

- They are public, so they protect nothing. **Never use them on a real server or PC.**
- No HelixServer, HelixProbe or HelixCommander uses them. Real keys are created on each PC when it is set up, and never leave it.
- The subjects are `CN=helix-test-...`. `rsa`, `p384` and `ed25519` are key types that the server must refuse.
