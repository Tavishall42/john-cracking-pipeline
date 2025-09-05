# John Multi-Wordlist Cracking Pipeline

This is a Bash helper script that wraps [John the Ripper](https://www.openwall.com/john/) (Jumbo) and [SecLists](https://github.com/danielmiessler/SecLists).

## Features
- Detects and extracts hashes from ZIP, RAR, 7z, PDF, and Office files
- Runs multiple SecLists wordlists sequentially (10k-most-common, darkweb2017, xato-1M, rockyou)
- Applies John’s Wordlist rules, KoreLogic rules (optional), and loopback mode
- Collects cracked results into a summary file (`~/john-cracked-results.txt`)
- Stores logs per target in `~/john-pipeline-logs/`

## Usage
```bash
./john_multi_pipeline.sh <file-or-folder>

## 🛠 Skills Demonstrated
- **Bash scripting**: wrote a modular script with functions, error handling, and logging
- **Git & GitHub**: version control, project structure, documentation
- **Password auditing techniques (with permission)**: used John the Ripper with SecLists wordlists, rulesets, and loopback
- **Automation & pipelines**: automated multi-stage cracking workflows and result reporting
