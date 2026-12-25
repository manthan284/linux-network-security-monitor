import psutil
import time
from datetime import datetime
import logging
import os

suspicious_ports = [21, 23, 445, 3389] #FTP, Telnet, SMB, RemoteDekstop(RDP)

connections_events = {}
WINDOW_SECONDS = 60


os.makedirs("log", exist_ok=True)


logging.basicConfig(
 
 filename="log/network_monitor.log",
 level=logging.INFO,
 format="%(asctime)s - %(levelname)s - %(message)s",
 datefmt="%Y-%m-%d %H:%M:%S"
)

logging.info("Network monitor started")


def get_timestamps():
 
 return datetime.now().strftime("%Y-%m-%d %H:%M:%S")



def check_suspicious_port(port):
 
 return port in suspicious_ports



def track_connection(remote_ip):
 
 current_time = time.time() #gets the current time in seconds

 if remote_ip not in connections_events: #Checks whether the IP address is already being tracked
  connections_events[remote_ip] = [] #Creates an empty list for a new IP address.

 connections_events[remote_ip].append(current_time) #Stores the time when a new connection is detected.

 # Remove connections older than 60 seconds
 connections_events[remote_ip] = [
  timestamp
  for timestamp in connections_events[remote_ip]
  if current_time - timestamp <= WINDOW_SECONDS
 ]

 return len(connections_events[remote_ip]) #Returns the number of connections within that time window.




def  detect_repeated_connections(count):
 
 if count > 5:
  return "HIGH ACTIVITY"

 elif count >= 4:
  return "INCREASED ACTIVITY"

 else:
  return "NORMAL ACTIVITY"




def get_process_name(pid):
 if pid is None:
  return "Permission denied / Unknown"
 
 try:
  process = psutil.Process(pid)
  return process.name()
 except(psutil.NoSuchProcess, psutil.AccessDenied):
  return "Unknown"




def get_active_connections():
 
 connections = psutil.net_connections(kind="tcp")

 active = {}
 seen_connections = set()

 for conn in connections:
  
  if conn.status == psutil.CONN_ESTABLISHED:
   
   local_endpoint = (
    conn.laddr.ip, conn.laddr.port
   )

   remote_endpoint = (
    conn.raddr.ip, conn.raddr.port
   )

   connection_id = tuple(
    sorted((local_endpoint, remote_endpoint))
   )

   if connection_id not in seen_connections:
    
    seen_connections.add(connection_id)

    key = (conn.laddr.ip, conn.laddr.port, conn.raddr.ip, conn.raddr.port)

    active[key] = {"pid": conn.pid, "process": get_process_name(conn.pid)}

 return active




def monitor_continuously():
 
 previous_connections = {}

 print("==== CONTINUOUS NETWORK MONITOR ====")
 print("Scanning every 5 seconds...")
 print("Press CTRL+C to stop.\n")

 try:
  
  while True:
   
   current_connections = get_active_connections()

   new_connections = (current_connections.keys() - previous_connections.keys() )
   closed_connections = (previous_connections.keys() - current_connections.keys() )
   
   for connections in new_connections:
    
    details = current_connections[connections]

    remote_ip = connections[2]
    count =  track_connection(remote_ip)
    print("Remote IP: ", remote_ip)
    print("Connection Count: ", count)


    activity_status = detect_repeated_connections(count)
    print("Activity Status: ", activity_status)

    if activity_status == "HIGH ACTIVITY":
     print("[WARNING] Repeated connection activity detected")

     logging.warning(
      f"HIGH CONNECTION ACTIVITY | "
      f"Remote IP: {remote_ip} | "
      f"Connections: {count} | "
      f"Time Window: {WINDOW_SECONDS} seconds"
     )


    print(f"[{get_timestamps()}] NEW CONNECTION DETECTED")

    logging.info(
     
     f"NEW CONNECTION |"
     f"Local: {connections[0]} : {connections[1]} | "
     f"Remote: {connections[2]} : {connections[3]} |  "
     f"PID: {details["pid"]} | "
     f"Process: {details["process"]}"
    )


    if check_suspicious_port(connections[3]):
     
     logging.warning(
      
      f"SUSPICIOUS REMOTE PORT | "
      f"Port: {connections[3]} | "
      f"Remote IP: {connections[2]}"
     )



   
   for connections in closed_connections:

    print(f"[{get_timestamps()}] CONNECTIONS CLOSED")

    logging.info(
     
     f"CONNECTION CLOSED | "
     f"Local: {connections[0]}, {connections[1]} | "
     f"Remote: {connections[2]}, {connections[3]}"
    )

   previous_connections = current_connections

   time.sleep(5)
  
 except KeyboardInterrupt:

  print("\nMonitoring Stopped")




if __name__ == "__main__":

 monitor_continuously()
