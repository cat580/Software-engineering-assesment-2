# Password Vault

A local desktop password manager built with Python, Tkinter and SQLite.

## Requirements

- Python 3.12+
- pip

## Installation

```
pip install -r requirements.txt
```

## Running the app

```
python main.py
```

## First run

You will be prompted to create a master password (minimum 8 characters).  
This password cannot be recovered if lost — the vault will be permanently inaccessible.

## Security

- Master password hashed with Argon2id
- All vault entries encrypted with AES-256-GCM
- Encryption key derived from master password, held in memory only during session
- No internet connection required or made
- `vault.db` is excluded from version control via `.gitignore`
