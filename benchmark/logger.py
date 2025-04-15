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
        cpu_usage = psutil.cpu_percent(interval=0.5)  # or 1.0 for a full second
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

    

