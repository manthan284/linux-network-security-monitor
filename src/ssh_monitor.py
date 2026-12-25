import logging
import time
from database import insert_event
import os


os.makedirs("log", exist_ok=True)

logging.basicConfig(
 filename = "log/network_monitor.log",
 level = logging.INFO,
 format = "%(asctime)s - %(levelname)s - %(message)s"
)


LOG_FILE = "/var/log/auth.log"

failed_attempts = {}

TIME_WINDOW = 60

alerted_ips = set()


def read_auth_log():
 with open(LOG_FILE, "r") as file:
  file.seek(0,2)
  last_position = file.tell()

  while True:
   file.seek(last_position)
   new_logs = file.readlines()
   last_position = file.tell()
   
   for line in new_logs:
    if "sshd-session" in line and "Failed password" in line:
      parts = line.split()

      ip_address = parts[parts.index("from")+1]

      current_time = time.time()

      if ip_address not in failed_attempts:
       failed_attempts[ip_address] = []

      failed_attempts[ip_address].append(current_time)

      failed_attempts[ip_address] = [
       timestamp
       for timestamp in failed_attempts[ip_address]
       if current_time - timestamp <= TIME_WINDOW
      ]

      count = len(failed_attempts[ip_address])


      print("Source IP", ip_address,
            "| Failed Attempts", count)

      if count > 5 and ip_address not in alerted_ips:
       print("[WARNING] Possible SSH brute-force attack detected! ")
       print("Suspicious IP: ", ip_address)

       logging.warning(
        f"Possible SSH brute-force activity | "
        f"Source IP: {ip_address} | "
        f"Failed Attempts: {count} "
        f"Time Window: {TIME_WINDOW} seconds "
       )

       insert_event(
        "SSH",
        ip_address,
        f"Possible SSH brute force activity | Failed Attempts: {count}"
       )

       alerted_ips.add(ip_address)



   
   time.sleep(2)


read_auth_log()
