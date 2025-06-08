from benchmark1.rekeyRunner import RekeyManager
import time

algorithms = ["AES-GCM", "RatchetTree", "Hybrid", "TreeKEM"]
initial_sizes = [5, 50, 100, 1000, 10000]
rekeys_per_group = 10  # how many times to rekey (add user)
repetitions = 5 # Number of times to test 1 experiment

def run_rekeying_experiments():
    for algo in algorithms:
        print(f"\n--- Running rekey tests for {algo} ---")
        for start_size in initial_sizes:
            manager = RekeyManager(algo)
            current_size = start_size
            print(f"Starting group size: {current_size}")

            for i in range(rekeys_per_group):
                for rep in range(repetitions):
                    elapsed = manager.add_user(current_size)
                    print(f"[{algo}] Rekey {i+1}: {current_size} → {current_size + 1} = {elapsed:.2f} ms")
                current_size += 1

if __name__ == "__main__":
    run_rekeying_experiments()
