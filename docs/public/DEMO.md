# Public demonstration

Do not deploy this against a directory that already holds a real group's credentials, and do not present `/tmp` data as a public service.

## Safe local shape

- `./scripts/public-demo.sh` creates a new `VVP_DATA` directory, binds `127.0.0.1`, and exits if that port is already taken.
- A new `VVP_DATA` directory per demonstration.
- The platform UI and the host on loopback.
- Synthetic contests only.
- The status banner left intact: digital ballots are not software-independent, and the system is not for binding government elections.
- No registrar token, casting token, or coordinator key in the public process. Those stay in the other local processes. An administrator of the machine can still read the files. Say so.

## What can run in the visitor's browser

The playground and the platform encrypt or sign in the page. A visitor can audit a spoiled ballot and check inclusion without sending a secret-ballot choice to the host. The host still holds the bulletin board and runs the tally. A static GitHub Pages build of the playground is the closest no-server demo. The platform UI expects the host API, so it is not a complete GitHub Pages application by itself.

## What must not be published

- Trustee shares, coordinator keys, and bearer tokens.
- A data directory copied from a previous demonstration if you cannot explain every election in it.
- Any claim that a successful verify screen makes the election suitable for a government.

## Research

The mathematics lab is a separate workspace. It does not change the election cryptography. Do not lead a public tour there.
