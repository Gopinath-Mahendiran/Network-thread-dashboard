# IDS Dashboard

This project includes a simple IDS engine and a dashboard to monitor live traffic and scan uploaded PCAP files.

## Run the dashboard

1. Activate the virtual environment:

```bash
source venv/bin/activate
```

2. Install Flask if needed:

```bash
pip install -r requirements.txt
```

3. Start the dashboard:

```bash
python web_dashboard.py
```

4. Open your browser at `http://127.0.0.1:5000`.

## Features

- live capture scanning from an interface such as `lo0`
- file upload analysis for `.pcap` or `.pcapng`
- display malicious alerts in a web dashboard
