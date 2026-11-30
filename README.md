# JWKS PROJECT
## Made by Uriel Trejo uht0001

#### UPDATES: 
For project 2, I added SQLite so the private keys are saved in a database instead of only being kept in memory. Updates were made to KeyManager.h, KeyManager.cpp, and JwtService.cpp to implement SQLite.
For project 3, I added AES encryption for the private keys stored in the database, user registration, password hashing using Argon2, and logging of authentication requests. The tests were also updated to test the new features.

This project is a small HTTP server I made in C++. It creates RSA keys, shows
the public key in JWKS format, and creates signed JWTs. OpenSSL is used for the
RSA keys and signatures.

What my project does:
- Makes one valid RSA key and one expired RSA key
- Gives each key its own kid
- Runs the server on port 8080
- GET /.well-known/jwks.json shows the valid public key
- The expired key is not shown in the JWKS response
- POST /auth creates a valid JWT
- POST /auth?expired=true creates an expired JWT
- The JWT header includes the kid for the key that signed it
- Stores private keys in a SQLite database
- Encrypts private keys using AES-256
- Uses the NOT_MY_KEY environment variable for encryption
- POST /register registers a new user
- Generates passwords using UUIDv4
- Hashes passwords using Argon2id before storing them
- Logs authentication requests with the IP address, timestamp, and user ID
- Tests are included for the main parts of the project like needed

## How to build:
Install the new dependencies:
```bash
brew install argon2 nlohmann-json
brew install openssl@3 sqlite argon2 nlohmann-json
```

Open the terminal in the project folder and run this FIRST:
```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH="$(brew --prefix)"
cmake --build build
```

## How to run:
Set the encryption key before running the server for the first time:
```bash
export NOT_MY_KEY="$(openssl rand -hex 32)"
```

Use the same encryption key when opening an existing database.
Move any old project 2 database out of the project folder first.

Input this:
```bash
./build/jwks_server
```

The server should say that it is running on port 8080. Just leave that terminal
open because closing it stops the server. To quit: ctrl + c

#### Open another terminal window to run these below: 
```bash
curl http://localhost:8080/.well-known/jwks.json
curl -X POST http://localhost:8080/auth
curl -X POST "http://localhost:8080/auth?expired=true"
```

To register a user:
```bash
curl -X POST http://localhost:8080/register \
-H "Content-Type: application/json" \
-d '{"username":"testuser","email":"test@example.com"}'
```

To make an authentication request:
```bash
curl -X POST http://localhost:8080/auth \
-H "Content-Type: application/json" \
-d '{"username":"testuser"}'
```

To check the database:
```bash
sqlite3 totally_not_my_privateKeys.db
```

To run the tests:
```bash
ctest --test-dir build --output-on-failure
```

## To check coverage:
First install "gcovr" if it is not already installed:
```bash
python3 -m pip install gcovr
```

Then run:
```bash
./coverage.sh
```

The script runs the tests displays results

## Running Gradebot
Make sure gradebot is in project folder and the server is stopped, and the NOT_MY_KEY environment var is set.
```bash
./gradebot project-3 --run="./build/jwks_server"
```
## Project Files
- include/ has the header files.
- src/ has the C++ source files.
- tests/tests.cpp/ has the file that holds tests.
- coverage.sh runs the coverage check.
- COVERAGE.md explains the coverage results
- CMakeLists.txt tells CMake how to build everything.
- README.md explains how to build, run, and test my project
build/ and build-coverage/ folders are generated when building or testing.
