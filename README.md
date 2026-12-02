# VirusTotal Intelligence

A modern, dark-themed desktop GUI for querying VirusTotal's threat intelligence API. Built with Python and Tkinter.

![VirusTotal Intelligence](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

## Features

- **Multiple lookup types**: File hashes (SHA256, SHA1, MD5), IP addresses, domains, and URLs
- **Modern dark UI**: GitHub-inspired theme with color-coded threat levels
- **Rich detection data**: Per-engine results with visual indicators (malicious/suspicious/harmless/undetected)
- **Statistics dashboard**: Visual detection bars with percentages
- **Related objects**: Contacted IPs, domains, URLs, dropped files, and more
- **Raw JSON viewer**: Full API response with syntax highlighting
- **CSV export**: Export detections, raw data, and relations to CSV
- **Secure API key storage**: Config file or environment variable (no hardcoded keys)
- **Cross-platform**: Works on Windows, Linux, and macOS

## Screenshots

![Main](images/main.jpg)
![Detections](images/detections.jpg)

## Installation

### Prerequisites

- Python 3.8+
- VirusTotal API key (free at [virustotal.com](https://www.virustotal.com/))

### Quick Start

```bash
# Clone the repository
git clone https://github.com/sidoyle/virustotal-intelligence.git
cd virustotal-intelligence

# Install dependencies
python3 -m pip install -r requirements.txt

# Run the application
python3 vt_gui.py
```

> **Windows note:** If `python3` is not recognized, use `python` instead (e.g. `python -m pip install -r requirements.txt` and `python vt_gui.py`). On Windows, `python3` is only available if you installed it via the Microsoft Store or set up an alias. Note that `install` is a `pip` command, not a Python script—always run it as `python3 -m pip install -r requirements.txt` (not `python3 install ...`).

> **Linux note (Debian/Ubuntu):** `tkinter` is not bundled with Python and must be installed via the system package manager, not `pip`. If you see `ModuleNotFoundError: No module named 'tkinter'`, run:
>
> ```bash
> sudo apt update
> sudo apt install python3-tk
> ```

> **WSL note (Windows Subsystem for Linux):** This is a GUI app and needs a graphical display. If you see `TclError: no display name and no $DISPLAY environment variable`, WSL has no display server configured. Either:
>
> - **Run on Windows natively** (recommended): install Python on Windows and run the commands in PowerShell instead of WSL.
> - **Enable WSLg** (Windows 11): update WSL with `wsl --update` in an elevated PowerShell, then `echo $DISPLAY` inside WSL should show `:0`.
> - **Windows 10 / WSL1:** install a third-party X server (e.g. VcXsrv or X410) and export `DISPLAY` before running.

### Configuration

On first run, you'll be prompted to enter your VirusTotal API key. It will be saved to `vt_config.ini` in the application directory.

Alternatively, set the `VT_API_KEY` environment variable:

```bash
# Linux/macOS
export VT_API_KEY="your_api_key_here"

# Windows PowerShell
$env:VT_API_KEY="your_api_key_here"

# Windows CMD
set VT_API_KEY=your_api_key_here
```

## Usage

1. **Select lookup type**: Hash, IP, Domain, or URL from the dropdown
2. **Enter value**: Input your indicator of compromise
3. **Click Lookup**: Query VirusTotal API
4. **Explore results**:
   - **Overview**: Threat level, key metadata, timestamps, reputation
   - **Detections**: Per-engine results with visual bars and export
   - **Raw Data**: Full JSON response
   - **Relations**: Related IPs, domains, URLs, dropped files
5. **Export data**: Click "Export CSV" on any tab to save data

## Supported Indicators

| Type | Example |
|------|---------|
| File Hash (SHA256) | `3f25bd9bd235e8749243e21a9f58a6b37855dbc8df5d0d8e05e2ab9f9e277b8b` |
| File Hash (MD5) | `d41d8cd98f00b204e9800998ecf8427e` |
| IPv4 | `8.8.8.8` |
| IPv6 | `2001:4860:4860::8888` |
| Domain | `google.com` |
| URL | `https://example.com/malware.exe` |

## Dependencies

- `vt-py` - Official VirusTotal Python client
- `truststore` - SSL certificate verification using system trust store
- Standard library: `tkinter`, `asyncio`, `json`, `csv`, `configparser`

## API Rate Limits

Free VirusTotal API keys have rate limits:
- 4 requests/minute
- 500 requests/day

The application respects these limits. For higher limits, upgrade to a paid VirusTotal plan.

## Building Executable (Optional)

Create a standalone executable with PyInstaller:

```bash
python3 -m pip install pyinstaller
pyinstaller --onefile --windowed --name "VT-Intelligence" --icon=icon.ico vt_gui.py
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Disclaimer

This tool is for educational and authorized security testing purposes only. Users are responsible for complying with VirusTotal's Terms of Service and applicable laws. The author is not responsible for any misuse.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

## Support

- Report issues on [GitHub Issues](https://github.com/sidoyle/virustotal-intelligence/issues)
- VirusTotal API documentation: [developers.virustotal.com](https://developers.virustotal.com/)