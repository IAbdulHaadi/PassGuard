# PassGuard: Password Strength Checker & Generator

PassGuard is a web application that checks how strong a password really is and generates strong
passwords and passphrases. It rates a password the way an attacker would crack it: common passwords,
words, names, dates and keyboard patterns are guessed first, so they make a password weak even when it
"looks" complex.

> Example: `Password@123` has 12 characters, uppercase, lowercase, numbers and a symbol, so most
> websites would call it strong. PassGuard rates it **Very weak**: it is a common password plus a
> sequence, and a GPU cracks it in less than a second.

Built as the capstone project for the **Lenovo LEAP NextGen Scholar Program: Cybersecurity & Ethical Hacking**.

![Strength checker](docs/screenshots/02_weak_password.png)

## Features

| Feature | What it does |
| --- | --- |
| Live strength checker | Scores a password from *Very weak* to *Very strong* as you type, with an estimate in bits |
| Pattern detection | Finds common passwords, dictionary words, names, leetspeak (`p@ssw0rd`), sequences, keyboard walks, repeats, years and dates |
| Crack-time estimates | Time to crack in three real attack scenarios: rate-limited online login, bcrypt-hashed database, MD5/SHA-1 database on a GPU |
| Checklist and advice | Shows what the password is missing and how to fix it |
| Breach check | Checks the Have I Been Pwned database of leaked passwords using k-anonymity, so the password never leaves the computer |
| Password generator | Random passwords (8–64 characters, choice of character types, option to avoid look-alikes) using a cryptographically secure generator |
| Passphrase generator | Diceware-style passphrases from the EFF Large Wordlist (7,776 words), 6 words by default as the EFF recommends |
| Learn page | Explains how attackers crack passwords and how to protect accounts |

## How the strength checker works

1. **Find patterns.** The analyser searches the password for every guessable piece: a common password,
   a dictionary word, a word or name, a sequence (`abc`, `123`), a keyboard pattern (`qwerty`),
   a repeat (`aaa`), a year or a date.
2. **Cost each piece in bits.** A common password ranked 50th costs about 6 bits (about 50 guesses).
   A dictionary word costs about 13 bits. A random character costs log2(charset size) bits.
3. **Find the attacker's cheapest path.** Dynamic programming picks the cheapest way to build the
   whole password out of patterns and random characters. That total is the strength in bits.
4. **Report.** Bits are turned into a 0–4 score, crack times for three attack speeds, a checklist,
   warnings and suggestions.

## Security design

- **Runs locally:** the server listens only on `127.0.0.1`, and debug mode is off.
- **Nothing stored:** passwords are analysed in memory and never saved or logged.
- **k-anonymity breach check:** only the first 5 characters of the SHA-1 hash are sent to the Have I Been Pwned API.
- **Secure randomness:** generators use Python's `secrets` module, never `random`.
- **Security headers:** Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and `Cache-Control: no-store` on API responses.
- **XSS-safe output:** the front end inserts results with `textContent`, never `innerHTML`.
- **Input validation:** JSON only, type checks, 128-character limit and a 4 KB request size limit.

## Tech stack

Python 3, Flask, HTML, CSS, JavaScript (no frameworks), pytest. Optional: Have I Been Pwned Pwned Passwords API.

## Run it

Requires Python 3.10 or newer.

```bash
git clone https://github.com/IAbdulHaadi/PassGuard.git
cd PassGuard
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux / macOS / Kali:
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

## Project structure

```
PassGuard/
├── app.py                    # starts the web server
├── passguard/
│   ├── __init__.py           # Flask app, API routes, security headers
│   ├── analyzer.py           # strength analysis (patterns, bits, crack times, advice)
│   ├── generator.py          # password and passphrase generators
│   ├── breach.py             # Have I Been Pwned k-anonymity check
│   ├── data/                 # common passwords list, EFF wordlist
│   ├── templates/            # HTML pages
│   └── static/               # CSS, JavaScript, icon
├── tests/                    # pytest test suite (28 tests)
└── docs/screenshots/         # screenshots of the app
```

## API

| Method | Endpoint | Body | Returns |
| --- | --- | --- | --- |
| POST | `/api/analyze` | `{"password": "..."}` | score, label, bits, crack times, checks, patterns, warnings, suggestions |
| POST | `/api/generate` | `{"length": 16, "lowercase": true, "uppercase": true, "digits": true, "symbols": true, "exclude_ambiguous": false}` | password, bits, label, crack times |
| POST | `/api/passphrase` | `{"words": 6, "separator": "-", "capitalize": true, "add_number": true}` | passphrase, bits, label, crack times |
| POST | `/api/breach` | `{"password": "..."}` | whether it appears in known breaches, and how often |

## Screenshots

| | |
| --- | --- |
| ![Home](docs/screenshots/01_home.png) | ![Strong password](docs/screenshots/03_strong_password.png) |
| ![Generator](docs/screenshots/04_generator_password.png) | ![Passphrase](docs/screenshots/05_generator_passphrase.png) |

## Future scope

- Browser extension that checks passwords on sign-up forms
- Larger password and name lists (for example the top 100,000 leaked passwords)
- Mobile app version
- Hindi and other Indian-language word lists for passphrases
- Organisation mode: check a password policy and report weak patterns for awareness training

## Credits

- Passphrase words: [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, published under a Creative Commons Attribution (CC BY) license.
- Breach data: [Have I Been Pwned](https://haveibeenpwned.com/Passwords) Pwned Passwords API.
- Attack-speed figures follow the approach of Dropbox's zxcvbn estimator.

## License

MIT. See [LICENSE](LICENSE).
