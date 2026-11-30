TESTING COVERAGE:
I ran the tests with coverage turned on. The tests cover the code that makes
the keys, makes the JWTs, handles the routes, and does the base64 encoding.
The test also covers the new features including AES encryption, user registration, password hashing, and authentication logging.

| File | Coverage |
| --- | ---: |
| `Base64Url.cpp` | 37 out of 38 lines (97%) |
| `KeyManager.cpp` | 180 out of 204 lines (88%) |
| `JwtService.cpp` | 40 out of 52 lines (76%) |
| `RequestRouter.cpp` | 96 out of 104 lines (92%) |
| **Total** | **353 out of 398 lines (88.7%)** |

The total coverage is above 80%

HttpServer.cpp is not included in this number because it keeps waiting for
real network connections. The route handling was separated into
RequestRouter.cpp so it could be tested without starting the whole server.

BEFORE RUNNING: make sure the NOT_MY_KEY environment var is set. 

To run the coverage check, just use:

```bash
./coverage.sh
```

To get a fresh report in case there is problem with old coverage, use instead:
```bash
rm -rf build-coverage
./coverage.sh
```