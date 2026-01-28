# Quick Start

## Setup

```bash
python setup.py
```

Installs deps and checks requirements.

## Run

```bash
python security_scanner.py
```

PDF auto-opens when done.

## Notes

- **Windows**: Run as admin for full scan
- **Linux/Mac**: Use `sudo python security_scanner.py`
- Takes 15-30 min
- Outputs PDF, TXT, JSON

## Options

```bash
# Localhost
python security_scanner.py

# Remote target
python security_scanner.py --target 192.168.1.100

# Specific ports
python security_scanner.py --ports 80,443,8080
```

## Deploy

1. Copy folder
2. Run `python setup.py`
3. Run scanner
