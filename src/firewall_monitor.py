import logging
from database import insert_event, recent_event_exists
from datetime import datetime
import os

os.makedirs("logs", exist_ok=True)

logging.basicConfig(
 filename = "log/network_monitor.log",
 level = logging.INFO,
 format = "%(asctime)s - %(levelname)s - %(message)s"
)


LOG_FILE = "/var/log/ufw.log"

def read_firewall_logs():

 with open(LOG_FILE, "r") as file:
  logs = file.readlines()

 return logs

logs = read_firewall_logs()


blocked_attempts = {}
TIME_WINDOW = 90

for line in logs:
 if "UFW BLOCK" in line:

  timestamp_text = line.split()[0]
  event_time = datetime.fromisoformat(timestamp_text)

  parts = line.split()

  for part in parts:
   if part.startswith("SRC="):
    source_ip = part.split("=")[1]
   # print("Source IP: ", source_ip)


    if source_ip not in blocked_attempts:
     blocked_attempts[source_ip] = []

    blocked_attempts[source_ip].append(event_time)

    blocked_attempts[source_ip] = [
     timestamp
     for timestamp in blocked_attempts[source_ip]
     if 0 <= (event_time - timestamp).total_seconds() <= TIME_WINDOW
    ]


   if part.startswith("DST="):
    destination_ip = part.split("=")[1]
    #print("Destination IP: ", destination_ip)

   if part.startswith("PROTO="):
    protocol = part.split("=")[1]
    #print("Protocol: ", protocol)

   if part.startswith("DPT="):
    destination_port = part.split("=")[1]
    #print("Destination Port: ", destination_port)


print("\n==== BLOCKED ATTEMPT SUMMARY ====")

for ip, timestamps in blocked_attempts.items():

 count = len(timestamps)

 print(f"Source IP: {ip} | Blocked Attempts: {count}")


print("\n==== SECURITY ALERTS ====")

alerted_ips = set()

for ip, timestamps in blocked_attempts.items():

 count = len(timestamps)

 if count > 10 and ip not in alerted_ips:
  print(f"[WARNING] Possible suspicious activty "
        f"from {ip} | Blocked Attempts: {count}"
  )


  logging.warning(
   f"Possible suspicious firewall activity | "
   f"Source IP: {ip} | "
   f"Blocked Attempts: {count}"
  )

  if not recent_event_exists("FIREWALL", ip):
   insert_event(
    "FIREWALL",
    ip,
    f"Repeated blocked connection attempts detected | "
    f"Blocked Attempts: {count}"
   )


  alerted_ips.add(ip)
