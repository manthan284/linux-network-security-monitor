# Linux Network Security Monitor

A Python-based network security monitoring tool built on Ubuntu Linux. It monitors TCP connections, detects suspicious SSH login attempts, tracks firewall-blocked connections, and stores security events in an SQLite database.

## Features

- **TCP Connection Monitoring:** Tracks active TCP connections, new connections, closed connections, and suspicious port activity.
- **SSH Brute-Force Detection:** Monitors failed SSH login attempts and generates alerts when repeated failures are detected.
- **Firewall Monitoring:** Monitors UFW logs in real time and detects repeated blocked connection attempts.
- **SQLite Database:** Stores detected security events for later analysis.
- **CSV Reporting:** Exports stored security events into timestamped CSV reports.

## Technologies Used

- Python
- Ubuntu Linux
- psutil
- SQLite
- UFW (Uncomplicated Firewall)
- CSV

## Project Structure

```text
linux-network-security-monitor/
├── src/
│   ├── main.py
│   ├── ssh_monitor.py
│   ├── firewall_monitor.py
│   └── database.py
├── log/
├── reports/
├── screenshots/
├── .gitignore
└── README.md
```

## Screenshots

### 1. TCP Connection Monitoring
![TCP Monitor](screenshots/tcp-monitor.png)

### 2. SSH Brute-Force Detection
![SSH Detection](screenshots/ssh-detection.png)

### 3. Firewall Monitoring
![Firewall Monitor](screenshots/firewall-monitor.png)

### 4. Security Event Report
![Security Report](screenshots/security-report.png)



## Installation and Setup

Clone the repository:

```bash
git clone https://github.com/manthan284/linux-network-security-monitor.git
cd linux-network-security-monitor
```

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install the dependency:

```bash
pip install psutil
```

## Running the Project

Initialize the database and generate a report:

```bash
python src/database.py
```

Start TCP monitoring:

```bash
python src/main.py
```

Start SSH monitoring:

```bash
sudo "$(which python)" src/ssh_monitor.py
```

Start firewall monitoring:

```bash
sudo "$(which python)" src/firewall_monitor.py
```

Run each monitor in a separate terminal.

## Learning Outcomes

- Practical understanding of TCP connections and network monitoring.
- Experience with Linux system logs and firewall logs.
- Basic detection of suspicious network activity.
- Working with Python file handling and process monitoring.
- Storing and exporting security events using SQLite and CSV.

## Future Improvements

- Add a graphical dashboard.
- Implement IP reputation checks.
- Add email notifications for critical alerts.
- Improve event analysis and reporting.
