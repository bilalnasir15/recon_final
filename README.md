📘 Overview

This project is a modular reconnaissance automation tool that gathers detailed information about a given domain — including WHOIS data, DNS records, subdomains, open ports, and web information — and produces clean text and HTML reports.

🧩 Features

WHOIS lookup

DNS enumeration

Subdomain discovery

Port scanning

Web page info extraction

Automatic HTML + TXT report generation

Unified execution via one-command runner

🧱 Project Structure
recon_final/
├── runner.py                # Main controller script
├── webinfo.py               # Website info collector
├── whois_lookup.py          # WHOIS lookup module
├── dns_lookup.py            # DNS records enumerator
├── subdomain_enum.py        # Subdomain finder
├── portscan.py              # Port scanner
├── detect_tech.py           # Technology detector
├── report_generator.py      # Report writer (txt + html)
├── show_all.sh              # Unified run script
├── requirements.txt         # Python dependencies
├── README.md                # Project documentation
└── collected_<domain>.json  # Generated scan data

⚙️ Setup
# Clone repository
git clone https://github.com/<yourusername>/recon_final.git
cd recon_final

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

🚀 Usage

Run everything in one go with:

./show_all.sh example.com 80 443 | tee last_full_run.txt


Or run just the Python controller directly:

python3 runner.py example.com --ports 80 443


Reports will be automatically generated as:

report_example.com.txt
report_example.com.html
collected_example.com.json

📊 Sample Output

Example of final summary section:

== SUMMARY ==
Target: facebook.com
Ports: 80, 443
Scan Duration: 0:00:22
WHOIS, DNS, Subdomains, Webinfo, and Port details shown above.

🧠 Requirements

Python 3.13+

Works on Linux / Kali / macOS

Internet connection for external queries

🛠 Dependencies

All dependencies are listed in requirements.txt.
To reinstall:

pip install -r requirements.txt

💡 Contributing

Pull requests are welcome. For major changes, open an issue first to discuss your ideas.

🪪 License

This project is licensed under the MIT License — see the LICENSE
 file for details.
