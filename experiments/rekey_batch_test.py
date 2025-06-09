import pandas as pd
from benchmark1.rekeyRunner import RekeyManager
import time

# --- Configuration ---
algorithms = ["AES-GCM", "RatchetTree", "Hybrid", "TreeKEM"]
initial_sizes = [5, 50, 100, 1000] # Reduced 10000 for a quicker test run
rekeys_per_group = 5  # How many sequential user additions to test
repetitions = 4        # Number of times to repeat each measurement for averaging
output_file = "rekeying_results.csv"

def run_rekeying_experiments():
    """
    Runs rekeying experiments for adding and removing users across different
    algorithms and group sizes, saving the results to a CSV file.
    """
    results = [] # A list to store all our measurement dictionaries

    print("Starting rekeying performance experiments...")

    for algo in algorithms:
        print(f"\n--- Testing Algorithm: {algo} ---")
        for start_size in initial_sizes:
            print(f"  Testing initial group size: {start_size}")

            # --- 1. Test ADD USER performance ---
            current_size = start_size
            for i in range(rekeys_per_group):
                transition_label = f"{current_size} -> {current_size + 1}"
                print(f"    Measuring ADD: {transition_label} ({repetitions} repetitions)")

                for rep in range(repetitions):
                    try:
                        # RESET STATE: Create a fresh manager and group for each repetition
                        manager = RekeyManager(algo)
                        manager.initialize_group(current_size)

                        # Measure the single "add_user" operation
                        elapsed_add = manager.add_user(current_size)

                        # Store the result
                        results.append({
                            "Algorithm": algo,
                            "Operation": "add_user",
                            "GroupSize_Start": current_size,
                            "GroupSize_End": current_size + 1,
                            "Repetition": rep + 1,
                            "Time (ms)": elapsed_add
                        })

                    except Exception as e:
                        print(f"      ERROR during add_user test for {algo} at size {current_size}: {e}")

                current_size += 1 # Move to the next size for the sequential test

            # --- 2. Test REMOVE USER performance ---
            # (Starts from a slightly larger group to have users to remove)
            current_size = start_size + rekeys_per_group
            for i in range(rekeys_per_group):
                transition_label = f"{current_size} -> {current_size - 1}"
                print(f"    Measuring REMOVE: {transition_label} ({repetitions} repetitions)")

                for rep in range(repetitions):
                    try:
                        # RESET STATE for this measurement
                        manager = RekeyManager(algo)
                        manager.initialize_group(current_size)

                        # Measure the single "remove_user" operation
                        elapsed_remove = manager.remove_user(current_size)

                        # Store the result
                        results.append({
                            "Algorithm": algo,
                            "Operation": "remove_user",
                            "GroupSize_Start": current_size,
                            "GroupSize_End": current_size - 1,
                            "Repetition": rep + 1,
                            "Time (ms)": elapsed_remove
                        })

                    except Exception as e:
                        print(f"      ERROR during remove_user test for {algo} at size {current_size}: {e}")

                current_size -= 1 # Decrease the size for the next removal test

    # --- Save all results to a CSV file ---
    if results:
        df = pd.DataFrame(results)
        df.to_csv(output_file, index=False)
        print(f"\n✅ Experiments complete. Results saved to '{output_file}'")
    else:
        print("\nNo results were generated.")


if __name__ == "__main__":
    run_rekeying_experiments()