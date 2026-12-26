# passcheck

A Python command-line tool that checks password strength, looks for known data
breaches without sending your password anywhere, and generates secure passwords.

## Features
- Strength scoring (0-4): length, character variety, common passwords, repeats, sequences
- Breach check using the Have I Been Pwned range API with **k-anonymity**:
  only the first 5 characters of the SHA-1 hash are sent, never the password
- Secure password generator built on Python's `secrets` module
- Hidden password entry with `getpass` (nothing in the terminal or shell history)
- Unit tests (network calls are mocked) and CI via GitHub Actions

## Install
```bash
git clone https://github.com/ndlovuthubelihle5434-ai/password-checker.git
cd password-checker
python -m venv .venv
.venv\Scripts\activate        # Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt
```

## Usage
```bash
cd src
python -m passcheck check                  # strength only
python -m passcheck check --breach         # strength + breach lookup
python -m passcheck generate               # one 16-character password
python -m passcheck generate -l 24 -n 5    # five 24-character passwords
python -m passcheck generate --no-symbols
python -m passcheck passphrase              # 5 random words
python -m passcheck passphrase -n 3 -w 6    # three 6-word passphrases
```

## How the breach check works
1. Your password is hashed with SHA-1 locally.
2. Only the first 5 hex characters of the hash are sent to the API.
3. The API returns every hash suffix that starts with those 5 characters.
4. The match is made on your computer, so the service never learns your password.

## Run tests
```bash
python -m pytest
```

## What I learned
- How SHA-1 hashing works and why the HIBP API only needs a 5-character prefix (k-anonymity)
- Why `secrets` is the right module for passwords and `random` is not
- How to hide password input with `getpass`
- How to test code that calls the internet by mocking `requests.get`
- How entropy is calculated for passphrases (words × log2 of the word-list size)

## Roadmap
- [x] Passphrase generator (random words)
- [ ] Load a larger common-password list (for example from SecLists)
- [ ] `--file` mode to check many passwords from a file
- [ ] Estimate crack time from entropy
- [ ] Simple Flask web interface
