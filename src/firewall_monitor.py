import logging
from database import insert_event, recent_event_exists
from datetime import datetime
import os
import time

os.makedirs("logs", exist_ok=True)

logging.basicConfig(
 filename = "log/network_monitor.log",
 level = logging.INFO,
 format = "%(asctime)s - %(levelname)s - %(message)s"
)


LOG_FILE = "/var/log/ufw.log"


blocked_attempts = {}
TIME_WINDOW = 90
alerted_ips = set()



def process_firewall_event(line):

    if "UFW BLOCK" not in line:
        return

    timestamp_text = line.split()[0]
    event_time = datetime.fromisoformat(timestamp_text)

    parts = line.split()

    source_ip = None
    destination_ip = None
    protocol = None
    destination_port = None

    for part in parts:

        if part.startswith("SRC="):
            source_ip = part.split("=")[1]

        elif part.startswith("DST="):
            destination_ip = part.split("=")[1]

        elif part.startswith("PROTO="):
            protocol = part.split("=")[1]

        elif part.startswith("DPT="):
            destination_port = part.split("=")[1]

    if not source_ip:
        return

    if source_ip not in blocked_attempts:
        blocked_attempts[source_ip] = []

    blocked_attempts[source_ip].append(event_time)

    blocked_attempts[source_ip] = [
        timestamp
        for timestamp in blocked_attempts[source_ip]
        if 0 <= (event_time - timestamp).total_seconds() <= TIME_WINDOW
    ]

    count = len(blocked_attempts[source_ip])

    print(
        f"[BLOCKED] Source: {source_ip} | "
        f"Destination: {destination_ip} | "
        f"Protocol: {protocol} | "
        f"Port: {destination_port} | "
        f"Attempts: {count}"
    )

    if count > 10 and source_ip not in alerted_ips:

        print(
            f"\n[WARNING] Possible suspicious firewall activity "
            f"from {source_ip} | Blocked Attempts: {count}\n"
        )

        logging.warning(
            f"Possible suspicious firewall activity | "
            f"Source IP: {source_ip} | "
            f"Blocked Attempts: {count}"
        )

        if not recent_event_exists("FIREWALL", source_ip):
            insert_event(
                "FIREWALL",
                source_ip,
                f"Repeated blocked connection attempts detected | "
                f"Blocked Attempts: {count}"
            )

        alerted_ips.add(source_ip)





def monitor_firewall_logs():

 print("\n==== REAL-TIME FIREWALL MONITOR ====")
 print("Monitoring UFW logs....")
 print("Press CTRL+C to stop.\n")

 with open(LOG_FILE, "r") as file:
  file.seek(0,2)

  while True:

   line = file.readline()

   if not line:
    time.sleep(2)
    continue

   process_firewall_event(line)



monitor_firewall_logs()
