import os
import csv
import psutil
import pandas as pd

LOG_FILE = "/Users/aukjeheijthuijzen/Documents/ProjectSecurity/team03/results/encryption_results.csv"


class DataLogger:
    LOG_FILE = "results/encryption_results.csv"

    @staticmethod
    def init_csv():
        if not os.path.exists(LOG_FILE):
            with open(LOG_FILE, mode='w', newline='') as file:
                writer = csv.writer(file)
                writer.writerow(["Algorithm", "Group Size", "Message Size",
                                 "Encryption Time (ms)", "Decryption Time (ms)",
                                 "CPU Usage (%)", "Memory Usage (%)", "Message Overhead (bytes)", "Total Time (s)"])

    @staticmethod
    def log_result(algorithm, group_size, message_size, enc_time, dec_time, cpu_usage, memory_usage, overhead,
                   total_time):
        # cpu_usage = psutil.cpu_percent(interval=0.5)  # or 1.0 for a full second
        # memory_usage = psutil.virtual_memory().percent
        with open(LOG_FILE, mode='a', newline='') as file:
            writer = csv.writer(file)
            writer.writerow([algorithm, group_size, message_size, enc_time, dec_time,
                             cpu_usage, memory_usage, overhead, total_time])

    @staticmethod
    def log_rekey_time(algorithm, group_size, time_ms, operation_type):
        """Logs rekeying operations for analysis"""
        with open("rekey_logs.csv", 'a', newline='') as f:
            writer = csv.writer(f)
            if os.stat("rekey_logs.csv").st_size == 0:  # Write header if empty
                writer.writerow(["Algorithm", "Group Size", "Operation", "Time (ms)"])
            writer.writerow([algorithm, group_size, operation_type, time_ms])

    @staticmethod
    def load_data():
        if os.path.exists(LOG_FILE):
            return pd.read_csv(LOG_FILE)
        return pd.DataFrame()
