import sqlite3
import csv
from datetime import datetime

DATABASE = "database/security_events.db"


def create_table():

 connection = sqlite3.connect(DATABASE)

 cursor = connection.cursor()

 cursor.execute("""
  CREATE TABLE IF NOT EXISTS security_events (
   id INTEGER PRIMARY KEY AUTOINCREMENT,
   event_type TEXT,
   source_ip TEXT,
   description TEXT,
   timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
 )
 """)

 connection.commit()
 connection.close()



def insert_event(event_type, source_ip, description):

 connection = sqlite3.connect(DATABASE)

 cursor = connection.cursor()

 cursor.execute("""
 INSERT INTO security_events
 (event_type, source_ip, description)
 VALUES(?, ?, ?)
 """, (event_type, source_ip, description)
 )

 connection.commit()
 connection.commit()


def get_events():

 connection = sqlite3.connect(DATABASE)

 cursor = connection.cursor()

 cursor.execute("SELECT * FROM security_events")

 events = cursor.fetchall()

 connection.close()

 return events


def recent_event_exists(event_type, source_ip):

 connections = sqlite3.connect(DATABASE)

 cursor = connection.cursor()

 cursor.execute("""
  SELECT COUNT (*) FROM security_events
  WHERE event_type = ?
  AND source_ip = ?
  AND timestamp >= datetime('now', '-90 seconds')
 """, (event_type, source_ip))

 count = cursor.fetchone()[0]

 connection.close()

 return count > 0


def export_to_csv():

 events = get_events()

 timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

 filename = f"reports/security_events_{timestamp}.csv"

 with open(filename, "w", newline="") as file:

  writer = csv.writer(file)

  writer.writerow([
   "ID ",
   "EVENT TYPE ",
   "SOURCE IP ",
   "DESCRIPTION ",
   "TIMESTAMP "
  ])

  writer.writerows(events)

 print("Security report exported successfully!")



if __name__ == "__main__":

 create_table()

 export_to_csv()

 print("Security event table created successfully!")

 events = get_events()

 print("\n====STORED SECURITY EVENTS====")

 for event in events:
  print(event)
