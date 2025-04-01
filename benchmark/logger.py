import os
import csv
import psutil
import pandas as pd

LOG_FILE = "results/encryption_results.csv"

class DataLogger:
    LOG_FILE = "results/encryption_results.csv"

    @staticmethod
    def init_csv():
        if not os.path.exists(LOG_FILE):
            with open(LOG_FILE, mode='w', newline='') as file:
                writer = csv.writer(file)
                writer.writerow(["Algorithm", "Group Size", "Message Size", 
                                 "Encryption Time (ms)", "Decryption Time (ms)", 
                                 "CPU Usage (%)", "Memory Usage (%)", "Message Overhead (bytes)"])
    @staticmethod
    def log_result(algorithm, group_size, message_size, enc_time, dec_time, overhead):
        ## if first row is empty, write header
        if os.path.getsize(LOG_FILE) > 0:
            with open(LOG_FILE, mode='r') as file:
                reader = csv.reader(file)
                first_row = next(reader)
                if len(first_row) == 0 or all(cell == "" for cell in first_row):
                    with open(LOG_FILE, mode='w', newline='') as file:
                        writer = csv.writer(file)
                        writer.writerow(["Algorithm", "Group Size", "Message Size", 
                                         "Encryption Time (ms)", "Decryption Time (ms)", 
                                         "CPU Usage (%)", "Memory Usage (%)", "Message Overhead (bytes)"])
        cpu_usage = psutil.cpu_percent()
        memory_usage = psutil.virtual_memory().percent

        with open(LOG_FILE, mode='a', newline='') as file:
            writer = csv.writer(file)
            writer.writerow([algorithm, group_size, message_size, enc_time, dec_time, 
                             cpu_usage, memory_usage, overhead])

    @staticmethod
    def load_data():
        if os.path.exists(LOG_FILE):
            return pd.read_csv(LOG_FILE)
        return pd.DataFrame()
