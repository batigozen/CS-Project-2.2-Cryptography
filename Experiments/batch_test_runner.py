# batch_test_runner.py

from benchmark.simulationRunner import EncryptionManager
import time
from datetime import datetime

algorithms = ["DoubleRatchet"]
group_sizes = [5, 50, 100, 1000, 10000]
message_sizes = [128, 1024, 10240]

repetitions = 10

for algo in algorithms:
    print(f"\n--- Testing Algorithm: {algo} ---\n")
    for group_size in group_sizes:
        for msg_size in message_sizes:
            for i in range(repetitions):
                print(f"Run {i+1}/{repetitions} - Group: {group_size}, Msg: {msg_size}B")
                runner = EncryptionManager(algo)
                runner.run_test(group_size, msg_size)
                time.sleep(0.2)  # Small pause to reduce CPU spikes
        print(f"[✓] Completed {repetitions} runs for {algo} - Group: {group_size}, Msg: {msg_size} bytes at {datetime.now().strftime('%H:%M:%S')}")
